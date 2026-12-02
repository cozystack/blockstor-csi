// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

package driver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"

	lc "github.com/LINBIT/golinstor"
	"github.com/LINBIT/golinstor/devicelayerkind"
	"github.com/container-storage-interface/spec/lib/go/csi"
	"github.com/sirupsen/logrus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"

	"github.com/piraeusdatastore/linstor-csi/pkg/linstor"
	"github.com/piraeusdatastore/linstor-csi/pkg/luks"
	"github.com/piraeusdatastore/linstor-csi/pkg/volume"
)

// Properties on the resource definition. They are opaque to the storage and
// survive restarts of every component: the owning namespace for the clone
// checks, and the LUKS state the node plugin keeps (luks.State).
const (
	encryptionPropPrefix      = lc.NamespcAuxiliary + "/encryption.cozystack.io/"
	PropEncryptionMode        = encryptionPropPrefix + "mode"
	PropEncryptionOwner       = encryptionPropPrefix + "owner-namespace"
	PropEncryptionPhase       = encryptionPropPrefix + "phase"
	PropEncryptionUUID        = encryptionPropPrefix + "luks-uuid"
	PropEncryptionKeyVersions = encryptionPropPrefix + "key-versions"
	PropEncryptionMkfsParams  = encryptionPropPrefix + "mkfs-params"

	// propUnset stands for "no value": a clone inherits its source's
	// properties, so every key is always written rather than left out.
	propUnset = "-"
)

// Volume context keys. VolumeContextSecretNamespace is read by the patched
// external-provisioner shipped with this driver: for a claim in a platform
// namespace it writes the PV's node secret references with this namespace.
const (
	VolumeContextEncryption      = linstor.ParameterNamespace + "/encryption"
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
}

// ConfigureEncryption enables tenant-key volumes.
func ConfigureEncryption(opts EncryptionOptions) func(*Driver) error {
	return func(d *Driver) error {
		e := &encryption{
			kube:       opts.Kube,
			luks:       opts.Manager,
			exec:       opts.Exec,
			holdDevice: holdDeviceRW,
			backend:    d.linstorClient,
			locks:      map[string]*sync.Mutex{},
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

// encryptionPlan is what CreateVolume decided for a tenant-key or
// raw-ciphertext volume.
type encryptionPlan struct {
	mode         string
	owner        string
	reserveBytes int64
	props        map[string]string
}

func (p *encryptionPlan) volumeContext() map[string]string {
	m := map[string]string{VolumeContextEncryption: p.mode}
	if p.mode == volume.EncryptionTenantKey {
		m[VolumeContextSecretNamespace] = p.owner
	}

	return m
}

func orUnset(s string) string {
	if s == "" {
		return propUnset
	}

	return s
}

func fromProp(s string) string {
	if s == propUnset {
		return ""
	}

	return s
}

// sourceEncryption returns the encryption properties of the volume a request
// copies from, nil when it copies from nothing.
func (d *Driver) sourceEncryption(ctx context.Context, req *csi.CreateVolumeRequest, targetMode string) (map[string]string, bool, error) {
	src := req.GetVolumeContentSource()
	if src == nil {
		return nil, false, nil
	}

	var rdName string

	switch {
	case src.GetSnapshot() != nil:
		snaps, err := d.encryption.backend.FindSnapsByID(ctx, src.GetSnapshot().GetSnapshotId())
		if err != nil {
			return nil, false, status.Errorf(codes.Internal, "CreateVolume failed for %s: %v", req.GetName(), err)
		}

		if len(snaps) != 1 {
			// createNewVolume reports a missing or ambiguous snapshot.
			return nil, false, nil
		}

		rdName = snaps[0].SourceName
	case src.GetVolume() != nil:
		id, err := volume.ParseVolumeId(src.GetVolume().GetVolumeId())
		if err != nil {
			return nil, false, nil
		}

		rdName = id.ResourceName
	default:
		return nil, false, nil
	}

	props, err := d.encryption.backend.ResourceDefinitionProps(ctx, rdName)
	if err != nil {
		if targetMode == "" {
			// A plain copy of something we cannot inspect behaves as before.
			return nil, true, nil
		}

		return nil, true, status.Errorf(codes.FailedPrecondition, "CreateVolume failed for %s: cannot tell whether source %s is encrypted: %v", req.GetName(), rdName, err)
	}

	return props, true, nil
}

// planEncryption validates a request against the class and its content
// source and decides the volume's initial encryption state. It returns nil
// for a plain volume.
func (d *Driver) planEncryption(ctx context.Context, req *csi.CreateVolumeRequest, params *volume.Parameters, fsType string, nfsExport bool) (*encryptionPlan, error) {
	mode := params.EncryptionMode

	if d.encryption == nil {
		if mode != "" {
			return nil, status.Errorf(codes.FailedPrecondition, "CreateVolume failed for %s: encryption %q is not enabled in this driver", req.GetName(), mode)
		}

		return nil, nil
	}

	srcProps, hasSource, err := d.sourceEncryption(ctx, req, mode)
	if err != nil {
		return nil, err
	}

	srcMode := srcProps[PropEncryptionMode]

	if mode == "" {
		if srcMode != "" {
			return nil, status.Errorf(codes.InvalidArgument, "CreateVolume failed for %s: the source is a %s volume; a copy in a class without that encryption would hold ciphertext nobody can open there", req.GetName(), srcMode)
		}

		return nil, nil
	}

	if slices.Contains(params.LayerList, devicelayerkind.Luks) {
		return nil, status.Errorf(codes.InvalidArgument, "CreateVolume failed for %s: encryption %q opens LUKS above DRBD; remove luks from the layer list", req.GetName(), mode)
	}

	if nfsExport {
		return nil, status.Errorf(codes.InvalidArgument, "CreateVolume failed for %s: encryption %q does not support ReadWriteMany filesystem volumes", req.GetName(), mode)
	}

	if mode == volume.EncryptionRawCiphertext && fsType != "" {
		return nil, status.Errorf(codes.InvalidArgument, "CreateVolume failed for %s: %q volumes hold ciphertext and are block volumes only", req.GetName(), mode)
	}

	pvcNamespace := req.GetParameters()[ParameterCsiPvcNamespace]
	pvcName := req.GetParameters()[ParameterCsiPvcName]

	if pvcNamespace == "" || pvcName == "" {
		return nil, status.Errorf(codes.FailedPrecondition, "CreateVolume failed for %s: encryption %q needs the PVC namespace; run external-provisioner with --extra-create-metadata", req.GetName(), mode)
	}

	if d.encryption.kube == nil || d.encryption.resolver == nil {
		return nil, status.Errorf(codes.FailedPrecondition, "CreateVolume failed for %s: encryption %q needs the driver to run in Kubernetes", req.GetName(), mode)
	}

	if mode == volume.EncryptionTenantKey {
		if err := d.checkTenantKeyClass(ctx, pvcNamespace, pvcName); err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "CreateVolume failed for %s: %v", req.GetName(), err)
		}
	}

	res, err := d.encryption.resolver.resolve(ctx, pvcNamespace, pvcName)
	if err != nil {
		return nil, status.Errorf(codes.FailedPrecondition, "CreateVolume failed for %s: %v", req.GetName(), err)
	}

	plan := &encryptionPlan{
		mode:  mode,
		owner: res.Namespace,
		props: map[string]string{
			PropEncryptionMode:        mode,
			PropEncryptionOwner:       res.Namespace,
			PropEncryptionPhase:       propUnset,
			PropEncryptionUUID:        propUnset,
			PropEncryptionKeyVersions: propUnset,
			PropEncryptionMkfsParams:  orUnset(params.FSOpts),
		},
	}

	if mode == volume.EncryptionTenantKey {
		plan.reserveBytes = luks.EncryptReserveBytes
	}

	if srcMode != "" {
		if srcOwner := srcProps[PropEncryptionOwner]; srcOwner != res.Namespace {
			return nil, status.Errorf(codes.InvalidArgument, "CreateVolume failed for %s: the source is under the key of namespace %q, the new volume belongs to %q; clones and restores cannot cross namespaces", req.GetName(), srcOwner, res.Namespace)
		}
	}

	var phase luks.Phase

	switch {
	case mode == volume.EncryptionRawCiphertext:
		// Never opened, never formatted.
	case srcMode == volume.EncryptionTenantKey:
		// The copy carries the source's header: same key, same state.
		phase = luks.Phase(fromProp(srcProps[PropEncryptionPhase]))
		if phase == luks.PhaseNone {
			phase = luks.PhaseReady
		}

		plan.props[PropEncryptionUUID] = orUnset(fromProp(srcProps[PropEncryptionUUID]))
		plan.props[PropEncryptionKeyVersions] = orUnset(fromProp(srcProps[PropEncryptionKeyVersions]))
	case srcMode == volume.EncryptionRawCiphertext:
		// A ciphertext copy put back: the header in it is the original's.
		phase = luks.PhaseReady
		plan.props[PropEncryptionUUID] = orUnset(fromProp(srcProps[PropEncryptionUUID]))
		plan.props[PropEncryptionKeyVersions] = orUnset(fromProp(srcProps[PropEncryptionKeyVersions]))
	case hasSource:
		// A plain image, typically a golden image: encrypted in place on the
		// first stage, into the space reserved at the end.
		phase = luks.PhaseEncryptPending
	case res.Kind == resolvedVeleroDownload:
		// Velero writes the backed-up ciphertext, header included, into the
		// raw device before the volume reaches the tenant.
		phase = luks.PhaseRawRestore
	default:
		phase = luks.PhaseNew
	}

	plan.props[PropEncryptionPhase] = orUnset(string(phase))

	return plan, nil
}

// checkTenantKeyClass refuses a class whose node-stage Secret does not come
// from the claim's own namespace: such a class would put every tenant on it
// under one key.
func (d *Driver) checkTenantKeyClass(ctx context.Context, namespace, name string) error {
	pvc, err := d.encryption.kube.CoreV1().PersistentVolumeClaims(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("failed to read PVC %s/%s: %w", namespace, name, err)
	}

	if pvc.Spec.StorageClassName == nil || *pvc.Spec.StorageClassName == "" {
		return fmt.Errorf("PVC %s/%s names no storage class", namespace, name)
	}

	sc, err := d.encryption.kube.StorageV1().StorageClasses().Get(ctx, *pvc.Spec.StorageClassName, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("failed to read storage class %s: %w", *pvc.Spec.StorageClassName, err)
	}

	if sc.Parameters[scNodeStageSecretName] == "" {
		return fmt.Errorf("storage class %s sets encryption %q but no %s", sc.Name, volume.EncryptionTenantKey, scNodeStageSecretName)
	}

	if sc.Parameters[scNodeStageSecretNamespace] != scPVCNamespaceTemplate {
		return fmt.Errorf("storage class %s must set %s to %q, so that each volume uses the key of its own namespace", sc.Name, scNodeStageSecretNamespace, scPVCNamespaceTemplate)
	}

	for _, key := range scNodeSecretNamespaces {
		if v, ok := sc.Parameters[key]; ok && v != scPVCNamespaceTemplate {
			return fmt.Errorf("storage class %s must set %s to %q", sc.Name, key, scPVCNamespaceTemplate)
		}
	}

	return nil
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

	if v := fromProp(props[PropEncryptionKeyVersions]); v != "" {
		st.KeyVersions = strings.Split(v, ",")
	}

	return st
}

func (s *rdStateStore) Save(ctx context.Context, st luks.State) error {
	return s.backend.SetResourceDefinitionProps(ctx, s.rd, map[string]string{
		PropEncryptionPhase:       orUnset(string(st.Phase)),
		PropEncryptionUUID:        orUnset(st.UUID),
		PropEncryptionKeyVersions: orUnset(strings.Join(st.KeyVersions, ",")),
	})
}

func luksStatusError(method, volID string, err error) error {
	code := codes.Internal

	switch {
	case errors.Is(err, luks.ErrPrecondition), errors.Is(err, luks.ErrNoKey),
		errors.Is(err, luks.ErrInvalidSecret), errors.Is(err, luks.ErrNotStaged):
		code = codes.FailedPrecondition
	case errors.Is(err, luks.ErrInProgress), errors.Is(err, luks.ErrNotExclusive):
		code = codes.Unavailable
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
// dual-primary is not enabled on the resource definition.
func (d *Driver) exclusive(ctx context.Context, rd string, props map[string]string) (bool, error) {
	if props[lc.NamespcDrbdOptions+"/Net/allow-two-primaries"] == "yes" {
		return false, nil
	}

	if d.encryption.peerPrimary != nil {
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

// stageTenantKey opens LUKS above the DRBD device (design §5.2).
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

	keys, err := luks.KeyringFromSecret(req.GetSecrets())
	if err != nil {
		return nil, luksStatusError(method, req.GetVolumeId(), err)
	}

	props, err := d.encryption.backend.ResourceDefinitionProps(ctx, volID.ResourceName)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "%s failed for %s: %v", method, req.GetVolumeId(), err)
	}

	if props[PropEncryptionMode] != volume.EncryptionTenantKey {
		return nil, status.Errorf(codes.FailedPrecondition, "%s failed for %s: the volume context asks for a tenant key but the volume was not provisioned as one", method, req.GetVolumeId())
	}

	device, err := d.devicePath(ctx, volID, req.GetPublishContext())
	if err != nil {
		return nil, err
	}

	exclusive, err := d.exclusive(ctx, volID.ResourceName, props)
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
		Keys:      keys,
		Store:     store,
		Exclusive: exclusive,
	})
	if err != nil {
		return nil, luksStatusError(method, req.GetVolumeId(), err)
	}

	log := d.log.WithFields(logrus.Fields{"volume": req.GetVolumeId(), "device": res.Path, "phase": res.Phase, "exclusive": exclusive})
	for _, w := range res.Warnings {
		log.Warn(w)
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

	if err := d.encryption.luks.Close(ctx, luks.MapperName(volID.String())); err != nil {
		return status.Errorf(codes.Internal, "NodeUnstageVolume failed for %s: %v", volID, err)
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

// expandTenantKey grows the mapper once the DRBD device grew. It reports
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

// withEncryption reports the payload size of an encrypted volume and adds its
// encryption to the volume context.
func withEncryption(resp *csi.CreateVolumeResponse, plan *encryptionPlan) *csi.CreateVolumeResponse {
	if plan == nil || resp.GetVolume() == nil {
		return resp
	}

	resp.Volume.CapacityBytes -= plan.reserveBytes

	if resp.Volume.VolumeContext == nil {
		resp.Volume.VolumeContext = map[string]string{}
	}

	maps.Copy(resp.Volume.VolumeContext, plan.volumeContext())

	return resp
}
