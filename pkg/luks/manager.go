// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

package luks

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Phase is where a volume is in its life as a LUKS volume. It is recorded
// outside the node (StateStore), so it survives node plugin restarts.
type Phase string

const (
	// PhaseNone: nothing recorded. A device without a header is never
	// formatted in this phase.
	PhaseNone Phase = ""
	// PhaseNew: provisioned empty; the first stage formats it.
	PhaseNew Phase = "new"
	// PhaseFormatting: luksFormat was about to run. A device without a header
	// in this phase is formatted again: the volume was never handed out.
	PhaseFormatting Phase = "formatting"
	// PhaseFormatted: the header is written; the payload may still need a
	// filesystem. The caller creates one and calls MarkReady.
	PhaseFormatted Phase = "formatted"
	// PhaseReady: in use. A missing header in this phase is an error.
	PhaseReady Phase = "ready"
	// PhaseRawRestore: a restore writes ciphertext, header included, into the
	// raw device. Until a header appears the device is staged without LUKS.
	PhaseRawRestore Phase = "raw-restore"
)

// State is what a StateStore keeps per volume.
type State struct {
	Phase Phase
	// UUID of the LUKS header, once known.
	UUID string
	// KEKID is the ID of the KEK the header's keyslot opens with, once known.
	// A copy under the same key inherits it.
	KEKID string
}

// StateStore persists State outside the node.
type StateStore interface {
	Load(ctx context.Context) (State, error)
	Save(ctx context.Context, st State) error
}

var (
	// ErrPrecondition: the device is not in a state this package will touch.
	// Nothing was written.
	ErrPrecondition = errors.New("failed precondition")
	// ErrNoKey: the KEK does not open the header.
	ErrNoKey = errors.New("the key does not open the volume")
	// ErrInProgress: the volume is not ready yet; retry later.
	ErrInProgress = errors.New("in progress")
	// ErrNotExclusive: the volume needs formatting, but another node holds
	// it open.
	ErrNotExclusive = errors.New("volume is open on another node")
	// ErrNotStaged: no mapping exists for the volume on this node.
	ErrNotStaged = errors.New("volume is not staged on this node")
)

// Request names one volume on this node.
type Request struct {
	// Name is the device-mapper name, see MapperName.
	Name string
	// Device is the backing block device.
	Device string
	KEK    *KEK
	// Token is the KMS-wrapped KEK to record in the header, nil for a KEK
	// that came from the Secret as is. It is written on format, and replaced
	// on open when the KMS re-wrapped the KEK since.
	Token *KEKToken
	Store StateStore
	// PayloadBytes is the size the mapping exposes; 0 exposes everything
	// behind the header. The storage rounds a device up in its own way, so
	// without it a volume would show a little more than was asked for, and
	// a copy of it would not fit into a plain volume of the same request.
	PayloadBytes int64
	// Exclusive is true when no other node holds the device open. A format
	// runs only then.
	Exclusive bool
}

// Result is what a successful Open produced.
type Result struct {
	// Path is the device to stage: the mapper, or the raw device for a
	// PhaseRawRestore volume whose header is not there yet.
	Path      string
	Encrypted bool
	Phase     Phase
	// Opened is true when this call opened the mapper, false when it found
	// it open or staged the raw device.
	Opened bool
}

// Manager runs the state machine for the volumes of one node.
type Manager struct {
	C *Cryptsetup
	// SameDevice reports whether two paths name the same block device.
	SameDevice func(a, b string) (bool, error)
}

// NewManager returns a Manager running c.
func NewManager(c *Cryptsetup) *Manager {
	return &Manager{C: c, SameDevice: SameBlockDevice}
}

// MapperName is the device-mapper name for a volume ID.
func MapperName(volumeID string) string {
	return "bcsi-" + strings.NewReplacer("/", "-", " ", "-").Replace(volumeID)
}

// MapperPath is where a mapping appears.
func MapperPath(name string) string {
	return filepath.Join("/dev/mapper", name)
}

// SameBlockDevice compares the device numbers behind two paths.
func SameBlockDevice(a, b string) (bool, error) {
	ra, err := rdev(a)
	if err != nil {
		return false, err
	}

	rb, err := rdev(b)
	if err != nil {
		return false, err
	}

	return ra == rb, nil
}

func rdev(path string) (uint64, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, err
	}

	if fi.Mode()&os.ModeDevice == 0 {
		return 0, fmt.Errorf("%s is not a device", path)
	}

	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("cannot read device number of %s", path)
	}

	return uint64(st.Rdev), nil //nolint:unconvert // Rdev is int32 on some platforms.
}

func precondition(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrPrecondition, fmt.Sprintf(format, args...))
}

// Mapped reports whether the volume is mapped on this node onto device.
func (m *Manager) Mapped(ctx context.Context, name, device string) (bool, error) {
	st, err := m.C.Status(ctx, name)
	if err != nil {
		return false, err
	}

	if !st.Active {
		return false, nil
	}

	if err := m.checkMapper(st, name, device); err != nil {
		return false, err
	}

	return true, nil
}

func (m *Manager) checkMapper(st MapperStatus, name, device string) error {
	if !strings.HasPrefix(st.Type, "LUKS2") {
		return precondition("mapping %s exists but is of type %q, not LUKS2", name, st.Type)
	}

	same, err := m.SameDevice(st.Device, device)
	if err != nil {
		return fmt.Errorf("failed to compare the backing device of %s: %w", name, err)
	}

	if !same {
		return precondition("mapping %s exists but maps %s, not %s", name, st.Device, device)
	}

	return nil
}

// Open brings the volume to a staged mapping, formatting it when its recorded
// state says it is new.
func (m *Manager) Open(ctx context.Context, req Request) (Result, error) {
	st, err := req.Store.Load(ctx)
	if err != nil {
		return Result{}, fmt.Errorf("failed to load volume state: %w", err)
	}

	ms, err := m.C.Status(ctx, req.Name)
	if err != nil {
		return Result{}, err
	}

	if ms.Active {
		if err := m.checkMapper(ms, req.Name, req.Device); err != nil {
			return Result{}, err
		}

		return Result{Path: MapperPath(req.Name), Encrypted: true, Phase: st.Phase}, nil
	}

	sig, err := m.C.Probe(ctx, req.Device)
	if err != nil {
		return Result{}, fmt.Errorf("failed to probe %s: %w", req.Device, err)
	}

	switch {
	case sig == "crypto_LUKS":
		return m.openExisting(ctx, req, st)
	case st.Phase == PhaseRawRestore:
		return Result{Path: req.Device, Phase: st.Phase}, nil
	case sig != "":
		return Result{}, precondition("%s carries %s, not a LUKS header; refusing to format it", req.Device, sig)
	}

	switch st.Phase {
	case PhaseNew, PhaseFormatting:
		return m.format(ctx, req, st)
	case PhaseNone:
		return Result{}, precondition("%s has no LUKS header and the volume is not marked new; refusing to format a device that may hold plain data", req.Device)
	default:
		return Result{}, precondition("the volume was formatted (state %q) but %s has no LUKS header; refusing to format it again", st.Phase, req.Device)
	}
}

func (m *Manager) format(ctx context.Context, req Request, st State) (Result, error) {
	if !req.Exclusive {
		return Result{}, fmt.Errorf("%w: formatting needs exclusive access", ErrNotExclusive)
	}

	st.Phase = PhaseFormatting
	if err := req.Store.Save(ctx, st); err != nil {
		return Result{}, fmt.Errorf("failed to record that formatting started: %w", err)
	}

	key := req.KEK.Key()
	defer clear(key)

	if err := m.C.Format(ctx, req.Device, key); err != nil {
		return Result{}, fmt.Errorf("failed to format %s: %w", req.Device, err)
	}

	uuid, err := m.C.UUID(ctx, req.Device)
	if err != nil {
		return Result{}, err
	}

	// Should this fail, the next stage finds a header with the volume still
	// formatting, opens it and writes the token then.
	if req.Token != nil {
		if err := m.C.SetKEKToken(ctx, req.Device, -1, *req.Token); err != nil {
			return Result{}, fmt.Errorf("failed to record the wrapped key in the header of %s: %w", req.Device, err)
		}
	}

	st = State{Phase: PhaseFormatted, UUID: uuid, KEKID: req.KEK.ID}
	if err := req.Store.Save(ctx, st); err != nil {
		return Result{}, fmt.Errorf("failed to record the new header: %w", err)
	}

	if err := m.C.Open(ctx, req.Device, req.Name, key, req.PayloadBytes); err != nil {
		return Result{}, fmt.Errorf("failed to open %s: %w", req.Device, err)
	}

	return Result{Path: MapperPath(req.Name), Encrypted: true, Phase: PhaseFormatted, Opened: true}, nil
}

func (m *Manager) openExisting(ctx context.Context, req Request, st State) (Result, error) {
	uuid, err := m.C.UUID(ctx, req.Device)
	if err != nil {
		return Result{}, err
	}

	if st.UUID != "" && st.UUID != uuid {
		return Result{}, precondition("LUKS header UUID %s on %s does not match the recorded %s", uuid, req.Device, st.UUID)
	}

	if st.KEKID != "" && st.KEKID != req.KEK.ID {
		return Result{}, fmt.Errorf("%w: the volume is under key %s, the Secret holds key %s", ErrNoKey, st.KEKID, req.KEK.ID)
	}

	tok, tokID, err := m.C.KEKToken(ctx, req.Device)
	if err != nil {
		return Result{}, err
	}

	if tok != nil && tok.KEKID != req.KEK.ID {
		return Result{}, fmt.Errorf("%w: the header of %s records key %s, the Secret holds key %s", ErrNoKey, req.Device, tok.KEKID, req.KEK.ID)
	}

	key := req.KEK.Key()
	defer clear(key)

	if err := m.C.Open(ctx, req.Device, req.Name, key, req.PayloadBytes); err != nil {
		return Result{}, fmt.Errorf("failed to open %s: %w", req.Device, err)
	}

	// The token is touched only once the key has opened the header, so a
	// Secret that does not match the volume never rewrites it.
	if req.Token != nil && (tok == nil || *tok != *req.Token) {
		if err := m.C.SetKEKToken(ctx, req.Device, tokID, *req.Token); err != nil {
			// Closed again, so that the retry takes this path once more
			// rather than finding the mapper open.
			if cerr := m.C.Close(ctx, req.Name); cerr != nil {
				err = fmt.Errorf("%w (and closing it again failed: %w)", err, cerr)
			}

			return Result{}, fmt.Errorf("failed to record the wrapped key in the header of %s: %w", req.Device, err)
		}
	}

	next := State{Phase: PhaseReady, UUID: uuid, KEKID: req.KEK.ID}
	if st.Phase == PhaseFormatting || st.Phase == PhaseFormatted {
		// The header was written but the payload may have no filesystem yet.
		next.Phase = PhaseFormatted
	}

	if next != st {
		if err := req.Store.Save(ctx, next); err != nil {
			return Result{}, fmt.Errorf("failed to record volume state: %w", err)
		}
	}

	return Result{Path: MapperPath(req.Name), Encrypted: true, Phase: next.Phase, Opened: true}, nil
}

// MarkReady records that the payload of a PhaseFormatted volume is complete.
func (m *Manager) MarkReady(ctx context.Context, store StateStore) error {
	st, err := store.Load(ctx)
	if err != nil {
		return err
	}

	if st.Phase == PhaseReady {
		return nil
	}

	st.Phase = PhaseReady

	return store.Save(ctx, st)
}

// Close removes the mapping of a volume, if there is one, and reports
// whether there was.
func (m *Manager) Close(ctx context.Context, name string) (bool, error) {
	st, err := m.C.Status(ctx, name)
	if err != nil {
		return false, err
	}

	if !st.Active {
		return false, nil
	}

	return true, m.C.Close(ctx, name)
}

// Resize grows the mapping to payloadBytes (0: everything behind the header)
// after its backing device grew. minDeviceBytes is the backing size the
// caller expects; a smaller device means the storage has not caught up yet,
// and ErrInProgress asks for a retry.
func (m *Manager) Resize(ctx context.Context, name, device string, minDeviceBytes, payloadBytes int64) error {
	st, err := m.C.Status(ctx, name)
	if err != nil {
		return err
	}

	if !st.Active {
		return ErrNotStaged
	}

	if err := m.checkMapper(st, name, device); err != nil {
		return err
	}

	size, err := m.C.DeviceSize(ctx, device)
	if err != nil {
		return err
	}

	if size < minDeviceBytes {
		return fmt.Errorf("%w: %s is %d bytes, expected at least %d", ErrInProgress, device, size, minDeviceBytes)
	}

	return m.C.Resize(ctx, name, payloadBytes)
}
