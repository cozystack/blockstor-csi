// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

package driver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"

	lc "github.com/LINBIT/golinstor"
	"github.com/container-storage-interface/spec/lib/go/csi"
	"github.com/sirupsen/logrus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"

	"github.com/piraeusdatastore/linstor-csi/pkg/linstor"
	"github.com/piraeusdatastore/linstor-csi/pkg/luks"
	"github.com/piraeusdatastore/linstor-csi/pkg/tenantkey"
	"github.com/piraeusdatastore/linstor-csi/pkg/volume"
)

// Properties on the resource definition. They are opaque to the storage and
// survive restarts of every component: the owning namespace for the clone
// checks, and the LUKS state the node plugin keeps (luks.State). The prefix
// must not contain "encrypt", "secret" or "passphrase": blockstor's REST API
// answers properties with those in their key as "<redacted>", so the node
// plugin would read every volume as not provisioned with a tenant key.
const (
	encryptionPropPrefix     = lc.NamespcAuxiliary + "/tenant-key.cozystack.io/"
	PropEncryptionMode       = encryptionPropPrefix + "mode"
	PropEncryptionOwner      = encryptionPropPrefix + "owner-namespace"
	PropEncryptionPhase      = encryptionPropPrefix + "phase"
	PropEncryptionUUID       = encryptionPropPrefix + "luks-uuid"
	PropEncryptionKEKID      = encryptionPropPrefix + "kek-id"
	PropEncryptionMkfsParams = encryptionPropPrefix + "mkfs-params"
	// PropEncryptionReserveBytes is the space provisioned above the reported
	// capacity, for the LUKS header (or for a decrypted copy's larger source).
	PropEncryptionReserveBytes = encryptionPropPrefix + "reserve-bytes"

	// propUnset stands for "no value": a clone inherits its source's
	// properties, so every key is always written rather than left out.
	propUnset = "-"
)

// Volume context keys. VolumeContextSecretNamespace is read by the patched
// external-provisioner shipped with this driver: for a claim in a platform
// namespace it writes the PV's node secret references with this namespace.
const (
	VolumeContextEncryption      = volume.EncryptionModeParameter
	VolumeContextSecretNamespace = linstor.ParameterNamespace + "/secret-namespace"
)

// StorageClass parameters the driver checks for a tenant-key class. They are
// stripped from CreateVolume, so they are read from the class itself.
const (
	scNodeStageSecretName      = "csi.storage.k8s.io/node-stage-secret-name"
	scNodeStageSecretNamespace = "csi.storage.k8s.io/node-stage-secret-namespace"
	scPVCNamespaceTemplate     = "${pvc.namespace}"
)

// The node secret references that must follow the claim's namespace when set.
var scNodeSecretNamespaces = []string{
	scNodeStageSecretNamespace,
	"csi.storage.k8s.io/node-publish-secret-namespace",
	"csi.storage.k8s.io/node-expand-secret-namespace",
}

// encryptionBackend is the part of the LINSTOR client the encryption code
// uses, so tests can replace it.
type encryptionBackend interface {
	ResourceDefinitionProps(ctx context.Context, rdName string) (map[string]string, error)
	SetResourceDefinitionProps(ctx context.Context, rdName string, props map[string]string) error
	OtherNodesInUse(ctx context.Context, rdName, node string) (bool, error)
	FindAssignmentOnNode(ctx context.Context, id volume.ID, node string) (*volume.Assignment, error)
	FindSnapsByID(ctx context.Context, id string) ([]*volume.Snapshot, error)
}

// encryption holds what tenant-key volumes need on either side.
type encryption struct {
	// Controller side; nil when not running in Kubernetes.
	kube     kubernetes.Interface
	resolver *namespaceResolver

	// Node side.
	luks *luks.Manager
	exec luks.Executor
	// keys reads the KEK from the Secret, asking the KMS when it is wrapped.
	keys *tenantkey.Loader
	// checkKeyState makes a stage read the owner namespace's
	// LabelEncryptionState first.
	checkKeyState bool
	// holdDevice opens the backing device read-write for the duration of a
	// stage, which promotes a DRBD Secondary: a Secondary refuses even a
	// read-only probe while a peer is Primary.
	holdDevice func(path string) (func(), error)
	// peerPrimary reports whether DRBD sees a peer in role Primary.
	peerPrimary func(ctx context.Context, resource string) (bool, error)

	backend encryptionBackend

	mu    sync.Mutex
	locks map[string]*sync.Mutex
}

// EncryptionOptions configure tenant-key volumes.
type EncryptionOptions struct {
	// Kube and Dynamic serve the controller-side checks. Leave them nil on a
	// node plugin outside Kubernetes; tenant-key volumes then fail to create.
	Kube    kubernetes.Interface
	Dynamic dynamic.Interface
	// PlatformNamespaces are namespaces where CDI and Velero create claims for
	// volumes that end up in a tenant namespace (design §11).
	PlatformNamespaces []string
	// Manager runs LUKS on the node.
	Manager *luks.Manager
	// Exec runs mkfs and drbdsetup.
	Exec luks.Executor
	// CheckKeyState makes NodeStageVolume refuse a volume whose owner
	// namespace carries LabelEncryptionState Locked or Destroyed. It needs
	// Kube and get on namespaces.
	CheckKeyState bool
}

// ConfigureEncryption enables tenant-key volumes.
func ConfigureEncryption(opts EncryptionOptions) func(*Driver) error {
	return func(d *Driver) error {
		e := &encryption{
			kube:          opts.Kube,
			luks:          opts.Manager,
			exec:          opts.Exec,
			keys:          &tenantkey.Loader{},
			checkKeyState: opts.CheckKeyState,
			holdDevice:    holdDeviceRW,
			backend:       d.linstorClient,
			locks:         map[string]*sync.Mutex{},
		}

		if opts.Kube != nil && opts.Dynamic != nil {
			e.resolver = newNamespaceResolver(opts.Kube, opts.Dynamic, opts.PlatformNamespaces)
		}

		if e.exec != nil {
			e.peerPrimary = func(ctx context.Context, resource string) (bool, error) {
				return drbdPeerPrimary(ctx, e.exec, resource)
			}
		}

		d.encryption = e

		return nil
	}
}

func (e *encryption) lock(key string) func() {
	e.mu.Lock()

	l, ok := e.locks[key]
	if !ok {
		l = &sync.Mutex{}
		e.locks[key] = l
	}
	e.mu.Unlock()

	l.Lock()

	return l.Unlock
}

func holdDeviceRW(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}

	return func() { _ = f.Close() }, nil
}

type drbdStatus struct {
	Connections []struct {
		PeerRole string `json:"peer-role"`
	} `json:"connections"`
}

func drbdPeerPrimary(ctx context.Context, exec luks.Executor, resource string) (bool, error) {
	res, err := exec.Run(ctx, luks.Command{Name: "drbdsetup", Args: []string{"status", resource, "--json"}})
	if err != nil {
		return false, err
	}

	if res.ExitCode != 0 {
		return false, fmt.Errorf("drbdsetup status %s exited %d: %s", resource, res.ExitCode, strings.TrimSpace(string(res.Stderr)))
	}

	var st []drbdStatus
	if err := json.Unmarshal(res.Stdout, &st); err != nil {
		return false, fmt.Errorf("failed to parse drbdsetup status: %w", err)
	}

	for _, r := range st {
		for _, c := range r.Connections {
			if c.PeerRole == "Primary" {
				return true, nil
			}
		}
	}

	return false, nil
}

// rdStateStore keeps luks.State on the resource definition.
type rdStateStore struct {
	backend encryptionBackend
	rd      string
}

func (s *rdStateStore) Load(ctx context.Context) (luks.State, error) {
	props, err := s.backend.ResourceDefinitionProps(ctx, s.rd)
	if err != nil {
		return luks.State{}, err
	}

	return stateFromProps(props), nil
}

func stateFromProps(props map[string]string) luks.State {
	st := luks.State{
		Phase: luks.Phase(fromProp(props[PropEncryptionPhase])),
		UUID:  fromProp(props[PropEncryptionUUID]),
	}
	st.KEKID = fromProp(props[PropEncryptionKEKID])

	return st
}

func (s *rdStateStore) Save(ctx context.Context, st luks.State) error {
	return s.backend.SetResourceDefinitionProps(ctx, s.rd, map[string]string{
		PropEncryptionPhase: orUnset(string(st.Phase)),
		PropEncryptionUUID:  orUnset(st.UUID),
		PropEncryptionKEKID: orUnset(st.KEKID),
	})
}

// Reasons that start the message of a node refusal of a tenant-key volume,
// so that tools reading the pod's events can tell them apart. They are part
// of the driver's interface: never rename one.
const (
	// ReasonKeyMalformed: the Secret lacks kek or kek-id, or holds a key
	// that is not base64 of 32 bytes, as the earlier wrapped shapes do.
	ReasonKeyMalformed = "KeyMalformed"
	// ReasonKeyMismatch: the volume is recorded under another KEK ID, or the
	// KEK opens no keyslot of its header.
	ReasonKeyMismatch = "KeyMismatch"
	// ReasonKmsAccessDenied: the KMS refused the Secret's token, as it does
	// once a tenant revokes it to lock the volumes.
	ReasonKmsAccessDenied = "KmsAccessDenied"
	// ReasonKmsDecryptFailed: the KMS could not be reached or did not return
	// the key.
	ReasonKmsDecryptFailed = "KmsDecryptFailed"
	// ReasonKeyLocked: the owner namespace's key is locked.
	ReasonKeyLocked = "KeyLocked"
	// ReasonKeyDestroyed: the owner namespace's key is destroyed.
	ReasonKeyDestroyed = "KeyDestroyed"
)

// LabelEncryptionState on a tenant namespace says whether its key may be
// used: KeyStateActive, KeyStateLocked or KeyStateDestroyed. A namespace
// without it is active.
const LabelEncryptionState = "namespace.cozystack.io/encryption-state"

// Values of LabelEncryptionState.
const (
	KeyStateActive    = "Active"
	KeyStateLocked    = "Locked"
	KeyStateDestroyed = "Destroyed"
)

// checkKeyState refuses a stage while the owner namespace's key is locked or
// destroyed. It fails closed: a state it cannot read or does not know stops
// the stage too.
func (d *Driver) checkKeyState(ctx context.Context, method, volID, owner string) error {
	if !d.encryption.checkKeyState {
		return nil
	}

	if d.encryption.kube == nil {
		return status.Errorf(codes.FailedPrecondition, "%s failed for %s: the key state check is on but the plugin has no Kubernetes client", method, volID)
	}

	owner = fromProp(owner)
	if owner == "" {
		return status.Errorf(codes.FailedPrecondition, "%s failed for %s: the volume records no owner namespace", method, volID)
	}

	ns, err := d.encryption.kube.CoreV1().Namespaces().Get(ctx, owner, metav1.GetOptions{})
	if err != nil {
		return status.Errorf(codes.Unavailable, "%s failed for %s: cannot read the key state of namespace %s: %v", method, volID, owner, err)
	}

	switch state := ns.Labels[LabelEncryptionState]; state {
	case "", KeyStateActive:
		return nil
	case KeyStateLocked:
		return status.Errorf(codes.FailedPrecondition, "%s: %s failed for %s: the key of namespace %s is locked", ReasonKeyLocked, method, volID, owner)
	case KeyStateDestroyed:
		return status.Errorf(codes.FailedPrecondition, "%s: %s failed for %s: the key of namespace %s is destroyed", ReasonKeyDestroyed, method, volID, owner)
	default:
		return status.Errorf(codes.FailedPrecondition, "%s failed for %s: namespace %s has %s %q, which this plugin does not know", method, volID, owner, LabelEncryptionState, state)
	}
}

func luksStatusError(method, volID string, err error) error {
	code := codes.Internal
	reason := ""

	switch {
	case errors.Is(err, luks.ErrInvalidSecret):
		code, reason = codes.FailedPrecondition, ReasonKeyMalformed
	case errors.Is(err, luks.ErrNoKey):
		code, reason = codes.FailedPrecondition, ReasonKeyMismatch
	case errors.Is(err, tenantkey.ErrKMSAccessDenied):
		code, reason = codes.PermissionDenied, ReasonKmsAccessDenied
	case errors.Is(err, tenantkey.ErrKMSDecrypt):
		code, reason = codes.Unavailable, ReasonKmsDecryptFailed
	case errors.Is(err, luks.ErrPrecondition), errors.Is(err, luks.ErrNotStaged):
		code = codes.FailedPrecondition
	case errors.Is(err, luks.ErrInProgress), errors.Is(err, luks.ErrNotExclusive):
		code = codes.Unavailable
	}

	if reason != "" {
		return status.Errorf(code, "%s: %s failed for %s: %v", reason, method, volID, err)
	}

	return status.Errorf(code, "%s failed for %s: %v", method, volID, err)
}

func (d *Driver) nodeEncryption(method, volID string) error {
	if d.encryption == nil || d.encryption.luks == nil {
		return status.Errorf(codes.FailedPrecondition, "%s failed for %s: the volume is encrypted with a tenant key but this node plugin runs without encryption support", method, volID)
	}

	return nil
}

func (d *Driver) devicePath(ctx context.Context, volID volume.ID, publishContext map[string]string) (string, error) {
	if pc := PublishContextFromMap(publishContext); pc != nil && pc.DevicePath != "" {
		return pc.DevicePath, nil
	}

	a, err := d.encryption.backend.FindAssignmentOnNode(ctx, volID, d.nodeID)
	if err != nil {
		return "", status.Errorf(codes.Internal, "failed to find %s on node %s: %v", volID, d.nodeID, err)
	}

	if a == nil {
		return "", status.Errorf(codes.NotFound, "volume %s is not assigned to node %s", volID, d.nodeID)
	}

	return a.Path, nil
}

// exclusive decides whether this node may change the header: no peer is
// Primary as DRBD sees it, no other node is InUse as LINSTOR sees it, and
// dual-primary is not enabled on the resource definition. A volume without
// DRBD (layer list "storage") has only the LINSTOR check.
func (d *Driver) exclusive(ctx context.Context, rd, device string, props map[string]string) (bool, error) {
	if props[lc.NamespcDrbdOptions+"/Net/allow-two-primaries"] == "yes" {
		return false, nil
	}

	if d.encryption.peerPrimary != nil && isDRBDDevice(device) {
		peer, err := d.encryption.peerPrimary(ctx, rd)
		if err != nil {
			d.log.WithError(err).WithField("resource", rd).Debug("cannot read DRBD peer roles, relying on LINSTOR")
		} else if peer {
			return false, nil
		}
	}

	inUse, err := d.encryption.backend.OtherNodesInUse(ctx, rd, d.nodeID)
	if err != nil {
		return false, err
	}

	return !inUse, nil
}

// isDRBDDevice tells a DRBD device from the storage-layer device a class
// without DRBD hands out (a zvol, an LV).
func isDRBDDevice(path string) bool {
	return strings.HasPrefix(path, "/dev/drbd")
}

// stageTenantKey opens LUKS above the volume's device: DRBD, or the storage
// layer itself for a class without DRBD.
func (d *Driver) stageTenantKey(ctx context.Context, req *csi.NodeStageVolumeRequest) (*csi.NodeStageVolumeResponse, error) {
	const method = "NodeStageVolume"

	if err := d.nodeEncryption(method, req.GetVolumeId()); err != nil {
		return nil, err
	}

	volID, err := volume.ParseVolumeId(req.GetVolumeId())
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "failed to parse volume id: %v", err)
	}

	defer d.encryption.lock(volID.String())()

	props, err := d.encryption.backend.ResourceDefinitionProps(ctx, volID.ResourceName)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "%s failed for %s: %v", method, req.GetVolumeId(), err)
	}

	if props[PropEncryptionMode] != volume.EncryptionTenantKey {
		return nil, status.Errorf(codes.FailedPrecondition, "%s failed for %s: the volume context asks for a tenant key but the volume was not provisioned as one", method, req.GetVolumeId())
	}

	// Before the key is fetched, so a locked tenant's KMS is not even asked.
	if err := d.checkKeyState(ctx, method, req.GetVolumeId(), props[PropEncryptionOwner]); err != nil {
		return nil, err
	}

	kek, token, err := d.encryption.keys.Load(ctx, req.GetSecrets())
	if err != nil {
		return nil, luksStatusError(method, req.GetVolumeId(), err)
	}

	defer kek.Wipe()

	device, err := d.devicePath(ctx, volID, req.GetPublishContext())
	if err != nil {
		return nil, err
	}

	exclusive, err := d.exclusive(ctx, volID.ResourceName, device, props)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "%s failed for %s: %v", method, req.GetVolumeId(), err)
	}

	name := luks.MapperName(volID.String())

	mapped, err := d.encryption.luks.Mapped(ctx, name, device)
	if err != nil {
		return nil, luksStatusError(method, req.GetVolumeId(), err)
	}

	if !mapped {
		release, err := d.encryption.holdDevice(device)
		if err != nil {
			return nil, status.Errorf(codes.Unavailable, "%s failed for %s: cannot open %s read-write (another node may hold it): %v", method, req.GetVolumeId(), device, err)
		}

		defer release()
	}

	store := &rdStateStore{backend: d.encryption.backend, rd: volID.ResourceName}

	res, err := d.encryption.luks.Open(ctx, luks.Request{
		Name:      name,
		Device:    device,
		KEK:       kek,
		Token:     token,
		Store:     store,
		Exclusive: exclusive,
	})
	if err != nil {
		return nil, luksStatusError(method, req.GetVolumeId(), err)
	}

	log := d.log.WithFields(logrus.Fields{"volume": req.GetVolumeId(), "device": res.Path, "phase": res.Phase, "exclusive": exclusive, "kek-id": kek.ID})

	if res.Opened {
		d.tenantKeyEvent(ctx, volID, EventTenantKeyVolumeOpened, fmt.Sprintf("Opened on node %s with key %s", d.nodeID, kek.ID))
	}

	if res.Phase == luks.PhaseFormatted {
		if mnt := req.GetVolumeCapability().GetMount(); mnt != nil {
			if err := d.makeFilesystem(ctx, res.Path, mnt.GetFsType(), fromProp(props[PropEncryptionMkfsParams])); err != nil {
				return nil, status.Errorf(codes.Internal, "%s failed for %s: %v", method, req.GetVolumeId(), err)
			}
		}

		if err := d.encryption.luks.MarkReady(ctx, store); err != nil {
			return nil, status.Errorf(codes.Internal, "%s failed for %s: %v", method, req.GetVolumeId(), err)
		}
	}

	log.Info("tenant-key volume staged")

	return &csi.NodeStageVolumeResponse{}, nil
}

// makeFilesystem creates the filesystem LINSTOR would have created on a plain
// volume, on the mapper of a freshly formatted one. A mapper that already
// carries a filesystem (the first attempt died after mkfs) is left alone.
func (d *Driver) makeFilesystem(ctx context.Context, dev, fsType, mkfsParams string) error {
	if fsType == "" {
		fsType = "ext4"
	}

	sig, err := d.encryption.luks.C.Probe(ctx, dev)
	if err != nil {
		return fmt.Errorf("failed to probe %s: %w", dev, err)
	}

	if sig != "" {
		if sig != fsType {
			return fmt.Errorf("%s carries %s, expected an empty device or %s", dev, sig, fsType)
		}

		return nil
	}

	var args []string
	if strings.HasPrefix(fsType, "ext") {
		args = append(args, "-F")
	}

	args = append(args, strings.Fields(mkfsParams)...)
	args = append(args, dev)

	res, err := d.encryption.exec.Run(ctx, luks.Command{Name: "mkfs." + fsType, Args: args})
	if err != nil {
		return err
	}

	if res.ExitCode != 0 {
		return fmt.Errorf("mkfs.%s %s exited %d: %s", fsType, dev, res.ExitCode, strings.TrimSpace(string(res.Stderr)))
	}

	return nil
}

// unstageTenantKey closes the mapper, if this node has one for the volume.
func (d *Driver) unstageTenantKey(ctx context.Context, volID volume.ID) error {
	if d.encryption == nil || d.encryption.luks == nil {
		return nil
	}

	defer d.encryption.lock(volID.String())()

	closed, err := d.encryption.luks.Close(ctx, luks.MapperName(volID.String()))
	if err != nil {
		return status.Errorf(codes.Internal, "NodeUnstageVolume failed for %s: %v", volID, err)
	}

	if closed {
		msg := "Closed on node " + d.nodeID
		if props, err := d.encryption.backend.ResourceDefinitionProps(ctx, volID.ResourceName); err == nil {
			if id := fromProp(props[PropEncryptionKEKID]); id != "" {
				msg += " (key " + id + ")"
			}
		}

		d.tenantKeyEvent(ctx, volID, EventTenantKeyVolumeClosed, msg)
	}

	return nil
}

// tenantKeyPublishSource is the device NodePublishVolume mounts or binds for a
// tenant-key volume: the mapper NodeStageVolume opened, or the raw device of a
// restore target that has no header yet. It never falls back to the raw device
// of a volume that should be open: that would hand ciphertext to the workload.
func (d *Driver) tenantKeyPublishSource(ctx context.Context, volID volume.ID, device string) (string, error) {
	const method = "NodePublishVolume"

	if err := d.nodeEncryption(method, volID.String()); err != nil {
		return "", err
	}

	name := luks.MapperName(volID.String())

	mapped, err := d.encryption.luks.Mapped(ctx, name, device)
	if err != nil {
		return "", luksStatusError(method, volID.String(), err)
	}

	if mapped {
		return luks.MapperPath(name), nil
	}

	props, err := d.encryption.backend.ResourceDefinitionProps(ctx, volID.ResourceName)
	if err != nil {
		return "", status.Errorf(codes.Internal, "%s failed for %s: %v", method, volID, err)
	}

	if luks.Phase(fromProp(props[PropEncryptionPhase])) == luks.PhaseRawRestore {
		return device, nil
	}

	return "", status.Errorf(codes.FailedPrecondition, "%s failed for %s: the tenant-key volume is not open on this node; NodeStageVolume has to open it first", method, volID)
}

// publishReadOnly reports whether a volume is published read-only. A
// raw-ciphertext volume always is: it is a block copy of a tenant-key
// volume for a backup to read, and a write into it can only destroy the
// ciphertext. A read-only publish also marks the device itself read-only
// on the node, so the data mover cannot write into it even by mistake.
func publishReadOnly(req *csi.NodePublishVolumeRequest) bool {
	return req.GetReadonly() ||
		req.GetVolumeCapability().GetAccessMode().GetMode() == csi.VolumeCapability_AccessMode_MULTI_NODE_READER_ONLY ||
		req.GetVolumeContext()[VolumeContextEncryption] == volume.EncryptionRawCiphertext
}

// expandTenantKey grows the mapper once the backing device grew. It reports
// whether the volume is a mapped tenant-key volume at all.
func (d *Driver) expandTenantKey(ctx context.Context, volID volume.ID, requiredBytes int64) (bool, error) {
	if d.encryption == nil || d.encryption.luks == nil {
		return false, nil
	}

	defer d.encryption.lock(volID.String())()

	a, err := d.encryption.backend.FindAssignmentOnNode(ctx, volID, d.nodeID)
	if err != nil {
		return false, status.Errorf(codes.Internal, "NodeExpandVolume failed for %s: %v", volID, err)
	}

	if a == nil {
		return false, nil
	}

	minBytes := int64(0)
	if requiredBytes > 0 {
		minBytes = requiredBytes + luks.HeaderBytes
	}

	err = d.encryption.luks.Resize(ctx, luks.MapperName(volID.String()), a.Path, minBytes)
	if errors.Is(err, luks.ErrNotStaged) {
		return false, nil
	}

	if err != nil {
		return true, luksStatusError("NodeExpandVolume", volID.String(), err)
	}

	return true, nil
}
