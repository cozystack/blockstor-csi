// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

package luks

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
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
	// KeyVersions are the key IDs whose keyslots the header holds, as far as
	// the last exclusive stage could tell. VersionUnknown means the list is
	// incomplete.
	KeyVersions []string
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
	// ErrNoKey: no version in the Secret opens the header.
	ErrNoKey = errors.New("no key version opens the volume")
	// ErrInProgress: the volume is not ready yet; retry later.
	ErrInProgress = errors.New("in progress")
	// ErrNotExclusive: a header change is due, but another node holds the
	// volume open.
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
	Keys   *Keyring
	Store  StateStore
	// Exclusive is true when no other node holds the device open. Format,
	// keyslot rotation run only then.
	Exclusive bool
}

// Result is what a successful Open produced.
type Result struct {
	// Path is the device to stage: the mapper, or the raw device for a
	// PhaseRawRestore volume whose header is not there yet.
	Path      string
	Encrypted bool
	Phase     Phase
	// Warnings are non-fatal problems, such as a rotation that failed after
	// the volume was opened.
	Warnings []string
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

// Open brings the volume to a staged mapping, formatting or rotating it as
// its recorded state demands.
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

	cur := req.Keys.Current()

	if err := m.C.Format(ctx, req.Device, cur.Key()); err != nil {
		return Result{}, fmt.Errorf("failed to format %s: %w", req.Device, err)
	}

	uuid, err := m.C.UUID(ctx, req.Device)
	if err != nil {
		return Result{}, err
	}

	st = State{Phase: PhaseFormatted, UUID: uuid, KeyVersions: []string{cur.ID}}
	if err := req.Store.Save(ctx, st); err != nil {
		return Result{}, fmt.Errorf("failed to record the new header: %w", err)
	}

	if err := m.C.Open(ctx, req.Device, req.Name, cur.Key()); err != nil {
		return Result{}, fmt.Errorf("failed to open %s: %w", req.Device, err)
	}

	return Result{Path: MapperPath(req.Name), Encrypted: true, Phase: PhaseFormatted}, nil
}

// findKey returns the first version, current first, that opens dev.
func (m *Manager) findKey(ctx context.Context, dev string, keys *Keyring) (Version, int, error) {
	for _, v := range keys.All() {
		slot, ok, err := m.C.TestKey(ctx, dev, v.Key())
		if err != nil {
			return Version{}, 0, err
		}

		if ok {
			return v, slot, nil
		}
	}

	return Version{}, 0, fmt.Errorf("%w: none of the %d versions in the Secret unlocks %s", ErrNoKey, len(keys.All()), dev)
}

func (m *Manager) openExisting(ctx context.Context, req Request, st State) (Result, error) {
	uuid, err := m.C.UUID(ctx, req.Device)
	if err != nil {
		return Result{}, err
	}

	if st.UUID != "" && st.UUID != uuid {
		return Result{}, precondition("LUKS header UUID %s on %s does not match the recorded %s", uuid, req.Device, st.UUID)
	}

	ver, slot, err := m.findKey(ctx, req.Device, req.Keys)
	if err != nil {
		return Result{}, err
	}

	if err := m.C.Open(ctx, req.Device, req.Name, ver.Key()); err != nil {
		return Result{}, fmt.Errorf("failed to open %s: %w", req.Device, err)
	}

	res := Result{Path: MapperPath(req.Name), Encrypted: true}

	next := State{UUID: uuid, KeyVersions: st.KeyVersions}

	switch st.Phase {
	case PhaseFormatting, PhaseFormatted:
		// The header was written but the payload may have no filesystem yet.
		next.Phase = PhaseFormatted
	default:
		next.Phase = PhaseReady
	}

	if req.Exclusive {
		versions, err := m.rotate(ctx, req, ver, slot)
		if err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("keyslot rotation failed, the volume stays on version %s: %v", ver.ID, err))
			next.KeyVersions = mergeVersions(st.KeyVersions, ver.ID)
		} else {
			next.KeyVersions = versions
		}
	} else {
		next.KeyVersions = mergeVersions(st.KeyVersions, ver.ID)
	}

	if err := req.Store.Save(ctx, next); err != nil {
		return Result{}, fmt.Errorf("failed to record volume state: %w", err)
	}

	res.Phase = next.Phase

	return res, nil
}

// mergeVersions adds id to a list recorded earlier. Without exclusive access
// the other slots cannot be inspected, so a list that was empty becomes
// incomplete rather than claiming id is the only version.
func mergeVersions(prev []string, id string) []string {
	out := slices.Clone(prev)
	if len(out) == 0 {
		out = append(out, VersionUnknown)
	}

	if !slices.Contains(out, id) {
		out = append(out, id)
	}

	slices.Sort(out)

	return slices.Compact(out)
}

// rotate leaves exactly one keyslot of the versions in the Secret: the
// current one. Keyslots no version in the Secret opens are left alone.
func (m *Manager) rotate(ctx context.Context, req Request, opened Version, openedSlot int) ([]string, error) {
	cur := req.Keys.Current()
	curSlot := openedSlot

	if !opened.Current {
		if err := m.C.AddKey(ctx, req.Device, opened.Key(), cur.Key()); err != nil {
			return nil, fmt.Errorf("failed to add a keyslot for the current version: %w", err)
		}

		slot, ok, err := m.C.TestKey(ctx, req.Device, cur.Key())
		if err != nil {
			return nil, err
		}

		if !ok {
			return nil, errors.New("the keyslot just added does not unlock the volume")
		}

		curSlot = slot

		if err := m.C.KillSlot(ctx, req.Device, openedSlot); err != nil {
			return nil, fmt.Errorf("failed to remove keyslot %d of version %s: %w", openedSlot, opened.ID, err)
		}
	}

	for _, r := range req.Keys.Retired() {
		if !opened.Current && r.ID == opened.ID {
			continue
		}

		slot, ok, err := m.C.TestKey(ctx, req.Device, r.Key())
		if err != nil {
			return nil, err
		}

		if !ok || slot == curSlot {
			continue
		}

		if err := m.C.KillSlot(ctx, req.Device, slot); err != nil {
			return nil, fmt.Errorf("failed to remove keyslot %d of version %s: %w", slot, r.ID, err)
		}
	}

	return []string{cur.ID}, nil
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

// Close removes the mapping of a volume, if there is one.
func (m *Manager) Close(ctx context.Context, name string) error {
	st, err := m.C.Status(ctx, name)
	if err != nil {
		return err
	}

	if !st.Active {
		return nil
	}

	return m.C.Close(ctx, name)
}

// Resize grows the mapping after its backing device grew. minDeviceBytes is
// the backing size the caller expects; a smaller device means the storage has
// not caught up yet, and ErrInProgress asks for a retry.
func (m *Manager) Resize(ctx context.Context, name, device string, minDeviceBytes int64) error {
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

	return m.C.Resize(ctx, name)
}
