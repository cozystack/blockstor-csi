// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

package driver

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/LINBIT/golinstor/devicelayerkind"
	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/piraeusdatastore/linstor-csi/pkg/luks"
	"github.com/piraeusdatastore/linstor-csi/pkg/volume"
)

// encryptionPlan is what CreateVolume decided for an encrypted volume.
type encryptionPlan struct {
	mode         string
	owner        string
	reserveBytes int64
	props        map[string]string
}

func (p *encryptionPlan) volumeContext() map[string]string {
	m := map[string]string{}
	if p.mode != "" {
		m[VolumeContextEncryption] = p.mode
	}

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

// Reasons that start the message of a CreateVolume refusal for an encrypted
// volume. external-provisioner copies the message into the PVC's
// ProvisioningFailed event, so integrators can tell refusals apart without
// parsing prose. They are part of the driver's interface: never rename one.
const (
	// ReasonKeyBoundary: a block clone or restore whose source and target
	// differ in encryption mode or key namespace.
	ReasonKeyBoundary = "KeyBoundary"
	// ReasonSourceEncryptionUnknown: the driver cannot tell whether the
	// source is encrypted.
	ReasonSourceEncryptionUnknown = "SourceEncryptionUnknown"
	// ReasonEncryptionNotEnabled: the class asks for a mode this driver does
	// not run.
	ReasonEncryptionNotEnabled = "EncryptionNotEnabled"
	// ReasonInvalidTenantKeyClass: an unknown encryption mode, no node-stage
	// Secret, a fixed Secret namespace, or luks in the layer list.
	ReasonInvalidTenantKeyClass = "InvalidTenantKeyClass"
	// ReasonUnsupportedAccessMode: a ReadWriteMany filesystem volume, or a
	// raw-ciphertext filesystem volume.
	ReasonUnsupportedAccessMode = "UnsupportedAccessMode"
	// ReasonPVCNamespaceMissing: external-provisioner runs without
	// --extra-create-metadata.
	ReasonPVCNamespaceMissing = "PVCNamespaceMissing"
	// ReasonDataMoverUnmapped: a Velero data mover backup claim in a
	// tenant-key class, which would back up plaintext.
	ReasonDataMoverUnmapped = "DataMoverUnmapped"
)

// refuse builds a CreateVolume refusal whose message starts with reason.
func refuse(code codes.Code, reason string, req *csi.CreateVolumeRequest, format string, args ...any) error {
	return status.Errorf(code, "%s: CreateVolume failed for %s: %s", reason, req.GetName(), fmt.Sprintf(format, args...))
}

// parametersError is the CreateVolume refusal of a class whose parameters do
// not parse. An unknown encryption mode is a tenant-key class gone wrong.
func parametersError(req *csi.CreateVolumeRequest, err error) error {
	if errors.Is(err, volume.ErrInvalidEncryptionMode) {
		return refuse(codes.InvalidArgument, ReasonInvalidTenantKeyClass, req, "failed to parse parameters: %v", err)
	}

	return status.Errorf(codes.InvalidArgument, "failed to parse parameters: %v", err)
}

// invalidClassError is a class check that failed on the class itself rather
// than on reading it.
type invalidClassError struct{ msg string }

func (e *invalidClassError) Error() string { return e.msg }

func invalidClass(format string, args ...any) error {
	return &invalidClassError{msg: fmt.Sprintf(format, args...)}
}

// sourceEncryption returns the encryption properties of the volume a request
// copies from, nil when it copies from nothing. A snapshot is judged by the
// properties its source had when it was cut, so it keeps its key after the
// source volume is gone; a backend that records none falls back to the live
// source.
func (d *Driver) sourceEncryption(ctx context.Context, req *csi.CreateVolumeRequest, targetMode string) (map[string]string, bool, error) {
	src := req.GetVolumeContentSource()
	if src == nil {
		return nil, false, nil
	}

	var (
		rdName   string
		recorded map[string]string
	)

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

		// A backend that records nothing about the source leaves the
		// decision to the live source volume.
		if _, ok := snaps[0].ResourceDefinitionProps[PropEncryptionMode]; ok {
			return snaps[0].ResourceDefinitionProps, true, nil
		}

		rdName = snaps[0].SourceName
		recorded = snaps[0].ResourceDefinitionProps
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
		if recorded != nil {
			// The snapshot recorded its source without any encryption.
			return recorded, true, nil
		}

		if targetMode == "" {
			// A plain copy of something we cannot inspect behaves as before.
			return nil, true, nil
		}

		return nil, true, refuse(codes.FailedPrecondition, ReasonSourceEncryptionUnknown, req, "cannot tell whether source %s is encrypted: %v", rdName, err)
	}

	return props, true, nil
}

// keyBoundary refuses a copy whose source and target are not under the same
// key. A block clone carries the source's LUKS header, so such a copy would
// either be unreadable or hold plaintext where ciphertext is expected. A copy
// made by a pod reads through the source's mapper and writes through the
// target's instead.
func keyBoundary(req *csi.CreateVolumeRequest, format string, args ...any) error {
	const podCopy = "a pod-based copy, such as CDI's copy clone (StorageClass annotation cdi.kubevirt.io/clone-strategy: copy) or a volume populator"

	hint := "copy it with " + podCopy + ", which writes the data through the target's own key"
	if req.GetVolumeContentSource().GetSnapshot() != nil {
		hint = "restore the snapshot into a class with the same key first, then copy that volume with " + podCopy
	}

	return refuse(codes.InvalidArgument, ReasonKeyBoundary, req, "%s; a block clone or restore cannot cross keys: %s", fmt.Sprintf(format, args...), hint)
}

// sourceKey names the key a source is under: its owner namespace, and the ID
// of the KEK once a stage recorded it. The KEK of the target is not known
// here (only kubelet reads key Secrets), so a copy within one namespace
// inherits the source's KEK ID and the node refuses it if the namespace's
// key has been replaced since.
func sourceKey(props map[string]string) string {
	desc := fmt.Sprintf("the key of namespace %q", props[PropEncryptionOwner])
	if id := fromProp(props[PropEncryptionKEKID]); id != "" {
		desc += " (key " + id + ")"
	}

	return desc
}

// planEncryption validates a request against the class and its content
// source and decides the volume's initial encryption state. It returns nil
// for a plain volume.
//
// A volume is created empty, or as a block clone or restore under the same
// key as its source. Copies across a key boundary (plain into a tenant key,
// one tenant's key into another's, a tenant key into plain) are refused here:
// they belong to CDI's host-assisted copy, which reaches the driver as an
// empty CreateVolume.
func (d *Driver) planEncryption(ctx context.Context, req *csi.CreateVolumeRequest, params *volume.Parameters, fsType string, nfsExport bool) (*encryptionPlan, error) {
	mode := params.EncryptionMode

	if d.encryption == nil {
		if mode != "" {
			return nil, refuse(codes.FailedPrecondition, ReasonEncryptionNotEnabled, req, "encryption %q is not enabled in this driver", mode)
		}

		return nil, nil
	}

	srcProps, hasSource, err := d.sourceEncryption(ctx, req, mode)
	if err != nil {
		return nil, err
	}

	srcMode := srcProps[PropEncryptionMode]
	srcOwner := srcProps[PropEncryptionOwner]
	srcKey := sourceKey(srcProps)

	if mode == "" {
		if srcMode != "" {
			return nil, keyBoundary(req, "the source is a %s volume under %s and the target class is plain", srcMode, srcKey)
		}

		return nil, nil
	}

	if slices.Contains(params.LayerList, devicelayerkind.Luks) {
		return nil, refuse(codes.InvalidArgument, ReasonInvalidTenantKeyClass, req, "encryption %q opens LUKS in the node plugin; remove luks from the layer list", mode)
	}

	if nfsExport {
		return nil, refuse(codes.InvalidArgument, ReasonUnsupportedAccessMode, req, "encryption %q does not support ReadWriteMany filesystem volumes", mode)
	}

	if mode == volume.EncryptionRawCiphertext && fsType != "" {
		return nil, refuse(codes.InvalidArgument, ReasonUnsupportedAccessMode, req, "%q volumes hold ciphertext and are block volumes only", mode)
	}

	pvcNamespace := req.GetParameters()[ParameterCsiPvcNamespace]
	pvcName := req.GetParameters()[ParameterCsiPvcName]

	if pvcNamespace == "" || pvcName == "" {
		return nil, refuse(codes.FailedPrecondition, ReasonPVCNamespaceMissing, req, "encryption %q needs the PVC namespace; run external-provisioner with --extra-create-metadata", mode)
	}

	if d.encryption.kube == nil || d.encryption.resolver == nil {
		return nil, status.Errorf(codes.FailedPrecondition, "CreateVolume failed for %s: encryption %q needs the driver to run in Kubernetes", req.GetName(), mode)
	}

	if mode == volume.EncryptionTenantKey {
		if err := d.checkTenantKeyClass(ctx, pvcNamespace, pvcName); err != nil {
			var invalid *invalidClassError

			if errors.As(err, &invalid) {
				return nil, refuse(codes.InvalidArgument, ReasonInvalidTenantKeyClass, req, "%v", err)
			}

			return nil, status.Errorf(codes.InvalidArgument, "CreateVolume failed for %s: %v", req.GetName(), err)
		}
	}

	res, err := d.encryption.resolver.resolve(ctx, pvcNamespace, pvcName)
	if err != nil {
		return nil, status.Errorf(codes.FailedPrecondition, "CreateVolume failed for %s: %v", req.GetName(), err)
	}

	// A Velero data mover reads its backup claim through whatever the node
	// stages: in a tenant-key class that is the mapper, and the backup would
	// hold plaintext. Only the class's raw-ciphertext pair is fit for it.
	if mode == volume.EncryptionTenantKey && res.Kind == resolvedVeleroUpload {
		return nil, refuse(codes.FailedPrecondition, ReasonDataMoverUnmapped, req,
			"a Velero data mover backup claim in a %q class would back up plaintext; map the class to its %q pair in node-agent's backupPVC configuration", mode, volume.EncryptionRawCiphertext)
	}

	plan := &encryptionPlan{
		mode:  mode,
		owner: res.Namespace,
		props: map[string]string{
			PropEncryptionMode:       mode,
			PropEncryptionOwner:      res.Namespace,
			PropEncryptionPhase:      propUnset,
			PropEncryptionUUID:       propUnset,
			PropEncryptionKEKID:      propUnset,
			PropEncryptionMkfsParams: orUnset(params.FSOpts),
		},
	}

	if mode == volume.EncryptionTenantKey {
		plan.reserveBytes = luks.ReserveBytes
		plan.props[PropEncryptionReserveBytes] = strconv.FormatInt(plan.reserveBytes, 10)
	}

	var phase luks.Phase

	switch {
	case mode == volume.EncryptionRawCiphertext:
		// Never opened, never formatted: a block copy of an encrypted volume
		// under the same owner.
		if srcMode != "" && srcOwner != res.Namespace {
			return nil, keyBoundary(req, "the source is under %s, the copy belongs to namespace %q", srcKey, res.Namespace)
		}

		if hasSource && srcMode == "" {
			return nil, keyBoundary(req, "the source is a plain volume and the target class holds ciphertext of namespace %q", res.Namespace)
		}

		// It keeps the header it carries, so putting it back restores the
		// original's identity.
		plan.props[PropEncryptionUUID] = orUnset(fromProp(srcProps[PropEncryptionUUID]))
		plan.props[PropEncryptionKEKID] = orUnset(fromProp(srcProps[PropEncryptionKEKID]))
	case srcMode != "" && srcOwner != res.Namespace:
		return nil, keyBoundary(req, "the source is under %s, the new volume belongs to namespace %q", srcKey, res.Namespace)
	case srcMode == volume.EncryptionTenantKey, srcMode == volume.EncryptionRawCiphertext:
		// The copy carries the source's header: same key, same state. A
		// ciphertext copy put back carries the original's.
		phase = luks.Phase(fromProp(srcProps[PropEncryptionPhase]))
		if phase == luks.PhaseNone || srcMode == volume.EncryptionRawCiphertext {
			phase = luks.PhaseReady
		}

		plan.props[PropEncryptionUUID] = orUnset(fromProp(srcProps[PropEncryptionUUID]))
		plan.props[PropEncryptionKEKID] = orUnset(fromProp(srcProps[PropEncryptionKEKID]))
	case hasSource:
		return nil, keyBoundary(req, "the source is a plain volume and the target class encrypts with the key of namespace %q", res.Namespace)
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
		return invalidClass("storage class %s sets encryption %q but no %s", sc.Name, volume.EncryptionTenantKey, scNodeStageSecretName)
	}

	if sc.Parameters[scNodeStageSecretNamespace] != scPVCNamespaceTemplate {
		return invalidClass("storage class %s must set %s to %q, so that each volume uses the key of its own namespace", sc.Name, scNodeStageSecretNamespace, scPVCNamespaceTemplate)
	}

	for _, key := range scNodeSecretNamespaces {
		if v, ok := sc.Parameters[key]; ok && v != scPVCNamespaceTemplate {
			return invalidClass("storage class %s must set %s to %q", sc.Name, key, scPVCNamespaceTemplate)
		}
	}

	return nil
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

	for k, v := range plan.volumeContext() {
		resp.Volume.VolumeContext[k] = v
	}

	return resp
}

// snapshotSize is the restore size of a snapshot: the size its source
// reported, without the space reserved for a LUKS header. Otherwise a
// restore of the same size as its source would be refused, and each
// generation of snapshot and restore would grow by the reserve.
func snapshotSize(snap *volume.Snapshot) int64 {
	if r := reserveBytes(snap.ResourceDefinitionProps); r > 0 && snap.SizeBytes > r {
		return snap.SizeBytes - r
	}

	return snap.SizeBytes
}

// reserveBytes is how much a volume was provisioned above its reported
// capacity, so expansion keeps the same margin.
func reserveBytes(props map[string]string) int64 {
	n, err := strconv.ParseInt(props[PropEncryptionReserveBytes], 10, 64)
	if err == nil && n > 0 {
		return n
	}

	if props[PropEncryptionMode] == volume.EncryptionTenantKey {
		return luks.ReserveBytes
	}

	return 0
}
