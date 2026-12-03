// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

package driver

import (
	"context"
	"errors"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
)

// Names CDI v1.66.1 and Velero v1.18.4 write on the claims they create in
// their own namespaces. Each is checked against the target object, never
// trusted alone: CDI and Velero copy the target PVC's own labels and
// annotations onto these claims first, and the tenant writes those.
const (
	// pkg/controller/common/util.go: AnnPopulatorKind, AnnEventSource.
	cdiAnnPopulatorKind = "cdi.kubevirt.io/storage.populator.kind"
	cdiAnnEventSource   = "cdi.kubevirt.io/events.source"
	// AnnCloneRequest: set on the claim of a host-assisted copy.
	cdiAnnCloneRequest = "k8s.io/CloneRequest"
	// pkg/controller/populators/clone-populator.go: LabelOwnedByUID, AnnDataSourceNamespace.
	cdiLabelOwnedByUID        = "cdi.kubevirt.io/OwnedByUID"
	cdiAnnDataSourceNamespace = "cdi.kubevirt.io/dataSourceNamespace"
	// pkg/controller/datavolume/util.go: AnnOwnedByDataVolume.
	cdiAnnOwnedByDataVolume = "cdi.kubevirt.io/ownedByDataVolume"
	cdiAPIGroup             = "cdi.kubevirt.io"
	cdiVolumeCloneSource    = "VolumeCloneSource"

	veleroAPIVersion   = "velero.io/v2alpha1"
	veleroDataUpload   = "DataUpload"
	veleroDataDownload = "DataDownload"
)

var (
	gvrVolumeCloneSource = schema.GroupVersionResource{Group: cdiAPIGroup, Version: "v1beta1", Resource: "volumeclonesources"}
	gvrDataUpload        = schema.GroupVersionResource{Group: "velero.io", Version: "v2alpha1", Resource: "datauploads"}
	gvrDataDownload      = schema.GroupVersionResource{Group: "velero.io", Version: "v2alpha1", Resource: "datadownloads"}
)

// resolutionKind says which flow created a claim.
type resolutionKind string

const (
	resolvedOwn            resolutionKind = "own"
	resolvedCDIClone       resolutionKind = "cdi-clone"
	resolvedVeleroUpload   resolutionKind = "velero-upload"
	resolvedVeleroDownload resolutionKind = "velero-download"
)

type resolution struct {
	// Namespace owns the key the volume is put under.
	Namespace string
	Kind      resolutionKind
}

// errUnresolved is a claim in a platform namespace that no supported flow
// accounts for.
var errUnresolved = errors.New("cannot resolve the namespace that owns this volume")

// namespaceResolver finds the tenant a volume belongs to when a controller
// creates its claim in another namespace and rebinds the volume to the
// tenant's claim afterwards (design §11): CDI clones, whose claim lives in
// the source namespace, and Velero data movers in a platform namespace.
type namespaceResolver struct {
	kube     kubernetes.Interface
	dyn      dynamic.Interface
	platform map[string]bool
}

func newNamespaceResolver(kube kubernetes.Interface, dyn dynamic.Interface, platformNamespaces []string) *namespaceResolver {
	r := &namespaceResolver{kube: kube, dyn: dyn, platform: map[string]bool{}}

	for _, ns := range platformNamespaces {
		if ns = strings.TrimSpace(ns); ns != "" {
			r.platform[ns] = true
		}
	}

	return r
}

func unresolved(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errUnresolved, fmt.Sprintf(format, args...))
}

func (r *namespaceResolver) resolve(ctx context.Context, namespace, name string) (resolution, error) {
	pvc, err := r.kube.CoreV1().PersistentVolumeClaims(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return resolution{}, fmt.Errorf("failed to read PVC %s/%s: %w", namespace, name, err)
	}

	// CDI creates the claim of a cross-namespace clone in the source
	// namespace, which may be a tenant's: the volume belongs to the target.
	if pvc.Annotations[cdiAnnPopulatorKind] == cdiVolumeCloneSource {
		if targetNS, _, _ := strings.Cut(pvc.Annotations[cdiAnnEventSource], "/"); r.platform[namespace] || targetNS != namespace {
			return r.resolveCDIClone(ctx, pvc)
		}
	}

	if !r.platform[namespace] {
		return resolution{Namespace: namespace, Kind: resolvedOwn}, nil
	}

	if owner := metav1.GetControllerOf(pvc); owner != nil && owner.APIVersion == veleroAPIVersion {
		switch owner.Kind {
		case veleroDataUpload:
			return r.resolveVelero(ctx, pvc, owner, gvrDataUpload, resolvedVeleroUpload, "spec", "sourceNamespace")
		case veleroDataDownload:
			return r.resolveVelero(ctx, pvc, owner, gvrDataDownload, resolvedVeleroDownload, "spec", "targetVolume", "namespace")
		}
	}

	return resolution{}, unresolved("PVC %s/%s is in platform namespace %s but was not created by a CDI clone or a Velero data mover", namespace, name, namespace)
}

// resolveCDIClone follows a CDI temporary clone claim to the DataVolume's PVC
// it is rebound to. Every link is checked against an object only CDI or the
// tenant's own namespace can hold, so the answer leads back to the tenant
// that asked for the clone and to no other.
func (r *namespaceResolver) resolveCDIClone(ctx context.Context, tmp *corev1.PersistentVolumeClaim) (resolution, error) {
	targetNS, targetName, ok := strings.Cut(tmp.Annotations[cdiAnnEventSource], "/")
	if !ok || targetNS == "" || targetName == "" {
		return resolution{}, unresolved("CDI claim %s/%s has no valid %s", tmp.Namespace, tmp.Name, cdiAnnEventSource)
	}

	// A host-assisted copy also names its source; it lives where the claim does.
	if src, ok := tmp.Annotations[cdiAnnCloneRequest]; ok {
		if srcNS, _, _ := strings.Cut(src, "/"); srcNS != tmp.Namespace {
			return resolution{}, unresolved("CDI claim %s/%s copies from namespace %q, not its own", tmp.Namespace, tmp.Name, srcNS)
		}
	}

	if r.platform[targetNS] && r.platform[tmp.Namespace] {
		// A clone between platform namespaces stays where it is.
		return resolution{Namespace: tmp.Namespace, Kind: resolvedOwn}, nil
	}

	target, err := r.kube.CoreV1().PersistentVolumeClaims(targetNS).Get(ctx, targetName, metav1.GetOptions{})
	if err != nil {
		return resolution{}, unresolved("failed to read the clone target %s/%s: %v", targetNS, targetName, err)
	}

	if uid := tmp.Labels[cdiLabelOwnedByUID]; uid == "" || uid != string(target.UID) {
		return resolution{}, unresolved("CDI claim %s/%s is not owned by the target %s/%s (%s=%q, target UID %s)", tmp.Namespace, tmp.Name, targetNS, targetName, cdiLabelOwnedByUID, uid, target.UID)
	}

	ref := target.Spec.DataSourceRef
	if ref == nil || ref.APIGroup == nil || *ref.APIGroup != cdiAPIGroup || ref.Kind != cdiVolumeCloneSource || ref.Name == "" {
		return resolution{}, unresolved("target %s/%s does not take its data from a CDI VolumeCloneSource", targetNS, targetName)
	}

	if ref.Namespace != nil && *ref.Namespace != tmp.Namespace {
		return resolution{}, unresolved("target %s/%s names a VolumeCloneSource in %s, not %s", targetNS, targetName, *ref.Namespace, tmp.Namespace)
	}

	if got := target.Annotations[cdiAnnDataSourceNamespace]; got != tmp.Namespace {
		return resolution{}, unresolved("target %s/%s clones from namespace %q, not %s", targetNS, targetName, got, tmp.Namespace)
	}

	if tmp.Spec.StorageClassName == nil || target.Spec.StorageClassName == nil || *tmp.Spec.StorageClassName != *target.Spec.StorageClassName {
		return resolution{}, unresolved("CDI claim %s/%s and target %s/%s use different storage classes", tmp.Namespace, tmp.Name, targetNS, targetName)
	}

	vcs, err := r.dyn.Resource(gvrVolumeCloneSource).Namespace(tmp.Namespace).Get(ctx, ref.Name, metav1.GetOptions{})
	if err != nil {
		return resolution{}, unresolved("failed to read VolumeCloneSource %s/%s: %v", tmp.Namespace, ref.Name, err)
	}

	dvNS, dvName, ok := strings.Cut(vcs.GetAnnotations()[cdiAnnOwnedByDataVolume], "/")
	if !ok || dvNS != targetNS || dvName == "" {
		return resolution{}, unresolved("VolumeCloneSource %s/%s is not owned by a DataVolume in %s", tmp.Namespace, ref.Name, targetNS)
	}

	return resolution{Namespace: targetNS, Kind: resolvedCDIClone}, nil
}

func (r *namespaceResolver) resolveVelero(ctx context.Context, pvc *corev1.PersistentVolumeClaim, owner *metav1.OwnerReference, gvr schema.GroupVersionResource, kind resolutionKind, field ...string) (resolution, error) {
	obj, err := r.dyn.Resource(gvr).Namespace(pvc.Namespace).Get(ctx, owner.Name, metav1.GetOptions{})
	if err != nil {
		return resolution{}, unresolved("failed to read %s %s/%s: %v", owner.Kind, pvc.Namespace, owner.Name, err)
	}

	if obj.GetUID() != owner.UID {
		return resolution{}, unresolved("%s %s/%s is not the owner of PVC %s (UID mismatch)", owner.Kind, pvc.Namespace, owner.Name, pvc.Name)
	}

	ns, found, err := unstructured.NestedString(obj.Object, field...)
	if err != nil || !found || ns == "" {
		return resolution{}, unresolved("%s %s/%s has no %s", owner.Kind, pvc.Namespace, owner.Name, strings.Join(field, "."))
	}

	if r.platform[ns] {
		return resolution{}, unresolved("%s %s/%s points at platform namespace %s", owner.Kind, pvc.Namespace, owner.Name, ns)
	}

	return resolution{Namespace: ns, Kind: kind}, nil
}
