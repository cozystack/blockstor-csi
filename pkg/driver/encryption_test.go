// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

package driver

import (
	"context"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"github.com/sirupsen/logrus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"

	"github.com/piraeusdatastore/linstor-csi/pkg/luks"
	"github.com/piraeusdatastore/linstor-csi/pkg/luks/lukstest"
	"github.com/piraeusdatastore/linstor-csi/pkg/tenantkey"
	"github.com/piraeusdatastore/linstor-csi/pkg/volume"
)

const (
	tenantKeyClass = "replicated-tenant-key"
	rawClass       = "replicated-raw-ciphertext"
)

var testKEK = []byte("0123456789abcdef0123456789abcdef")

type fakeBackend struct {
	mu      sync.Mutex
	props   map[string]map[string]string
	inUse   map[string]bool
	devices map[string]string
	snaps   map[string]*volume.Snapshot
}

func newFakeBackend() *fakeBackend {
	return &fakeBackend{
		props: map[string]map[string]string{}, inUse: map[string]bool{}, devices: map[string]string{},
		snaps: map[string]*volume.Snapshot{},
	}
}

func (b *fakeBackend) ResourceDefinitionProps(_ context.Context, rd string) (map[string]string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	p, ok := b.props[rd]
	if !ok {
		return nil, status.Error(codes.NotFound, "no such resource definition")
	}

	out := map[string]string{}
	for k, v := range p {
		out[k] = v
	}

	return out, nil
}

func (b *fakeBackend) SetResourceDefinitionProps(_ context.Context, rd string, props map[string]string) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.props[rd] == nil {
		b.props[rd] = map[string]string{}
	}

	for k, v := range props {
		b.props[rd][k] = v
	}

	return nil
}

func (b *fakeBackend) OtherNodesInUse(_ context.Context, rd, _ string) (bool, error) {
	return b.inUse[rd], nil
}

func (b *fakeBackend) FindAssignmentOnNode(_ context.Context, id volume.ID, _ string) (*volume.Assignment, error) {
	dev, ok := b.devices[id.ResourceName]
	if !ok {
		return nil, nil
	}

	return &volume.Assignment{Path: dev}, nil
}

func (b *fakeBackend) FindSnapsByID(_ context.Context, id string) ([]*volume.Snapshot, error) {
	if s, ok := b.snaps[id]; ok {
		return []*volume.Snapshot{s}, nil
	}

	return nil, nil
}

func tenantKeySC(params map[string]string) *storagev1.StorageClass {
	p := map[string]string{
		"blockstor.cozystack.io/encryption":               "tenant-key",
		"linstor.csi.linbit.com/layerList":                "drbd storage",
		"csi.storage.k8s.io/node-stage-secret-name":       "default.encryption-key",
		"csi.storage.k8s.io/node-stage-secret-namespace":  "${pvc.namespace}",
		"csi.storage.k8s.io/node-expand-secret-name":      "default.encryption-key",
		"csi.storage.k8s.io/node-expand-secret-namespace": "${pvc.namespace}",
	}

	for k, v := range params {
		if v == "" {
			delete(p, k)
		} else {
			p[k] = v
		}
	}

	return &storagev1.StorageClass{ObjectMeta: metav1.ObjectMeta{Name: tenantKeyClass}, Provisioner: "linstor.csi.linbit.com", Parameters: p}
}

func pvc(ns, name, class string) *corev1.PersistentVolumeClaim {
	return &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, UID: types.UID("uid-" + ns + "-" + name)},
		Spec:       corev1.PersistentVolumeClaimSpec{StorageClassName: &class},
	}
}

type testEnv struct {
	d       *Driver
	backend *fakeBackend
	host    *lukstest.Host
	kube    *kubefake.Clientset
}

func newTestEnv(t *testing.T, kubeObjs []runtime.Object, dynObjs ...runtime.Object) *testEnv {
	t.Helper()

	kube := kubefake.NewClientset(kubeObjs...)
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		gvrVolumeCloneSource: "VolumeCloneSourceList",
		gvrDataUpload:        "DataUploadList",
		gvrDataDownload:      "DataDownloadList",
	}, dynObjs...)

	host := lukstest.NewHost()
	mgr := luks.NewManager(&luks.Cryptsetup{Exec: host})
	mgr.SameDevice = func(a, b string) (bool, error) { return a == b, nil }

	backend := newFakeBackend()

	logger := logrus.New()
	logger.SetOutput(&strings.Builder{})

	d := &Driver{
		log:    logrus.NewEntry(logger),
		nodeID: "node-a",
		encryption: &encryption{
			kube:       kube,
			resolver:   newNamespaceResolver(kube, dyn, []string{"cozy-public", "cozy-velero"}),
			luks:       mgr,
			exec:       host,
			holdDevice: func(string) (func(), error) { return func() {}, nil },
			keys:       &tenantkey.Loader{Timeout: 2 * time.Second},
			backend:    backend,
			locks:      map[string]*sync.Mutex{},
		},
	}

	return &testEnv{d: d, backend: backend, host: host, kube: kube}
}

func createReq(ns, name string, src *csi.VolumeContentSource) *csi.CreateVolumeRequest {
	return &csi.CreateVolumeRequest{
		Name: "pvc-" + name,
		Parameters: map[string]string{
			ParameterCsiPvcNamespace: ns,
			ParameterCsiPvcName:      name,
		},
		VolumeContentSource: src,
	}
}

func params(t *testing.T, kv ...string) *volume.Parameters {
	t.Helper()

	m := map[string]string{}

	for i := 0; i < len(kv); i += 2 {
		if kv[i] == "encryption" {
			m[volume.EncryptionModeParameter] = kv[i+1]
			continue
		}

		m["linstor.csi.linbit.com/"+kv[i]] = kv[i+1]
	}

	p, err := volume.NewParameters(m, "Aux")
	if err != nil {
		t.Fatal(err)
	}

	return &p
}

func wantCode(t *testing.T, err error, code codes.Code) {
	t.Helper()

	if status.Code(err) != code {
		t.Fatalf("err = %v, want code %s", err, code)
	}
}

// wantReason checks a CreateVolume refusal: its code, and the reason word its
// message starts with.
func wantReason(t *testing.T, err error, code codes.Code, reason string) {
	t.Helper()

	wantCode(t, err, code)

	if msg := status.Convert(err).Message(); !strings.HasPrefix(msg, reason+": CreateVolume failed for ") {
		t.Fatalf("message = %q, want it to start with %q", msg, reason+": ")
	}
}

// wantStageReason checks a NodeStageVolume refusal like wantReason does.
func wantStageReason(t *testing.T, err error, code codes.Code, reason string) {
	t.Helper()

	wantCode(t, err, code)

	if msg := status.Convert(err).Message(); !strings.HasPrefix(msg, reason+": NodeStageVolume failed for ") {
		t.Fatalf("message = %q, want it to start with %q", msg, reason+": ")
	}
}

func TestPlanPlainVolume(t *testing.T) {
	e := newTestEnv(t, nil)

	plan, err := e.d.planEncryption(context.Background(), createReq("tenant-a", "data", nil), params(t), "ext4", false)
	if err != nil || plan != nil {
		t.Fatalf("plan = %+v, err = %v", plan, err)
	}
}

func TestUnknownEncryptionModeIsAnInvalidClass(t *testing.T) {
	req := createReq("tenant-a", "data", nil)

	_, err := volume.NewParameters(map[string]string{volume.EncryptionModeParameter: "tenant-kye"}, "Aux")
	wantReason(t, parametersError(req, err), codes.InvalidArgument, ReasonInvalidTenantKeyClass)

	// Other parameter errors keep their unprefixed message.
	_, err = volume.NewParameters(map[string]string{"blockstor.cozystack.io/other": "x"}, "Aux")
	if err == nil {
		t.Fatal("an unknown blockstor.cozystack.io key must not parse")
	}

	if msg := status.Convert(parametersError(req, err)).Message(); !strings.HasPrefix(msg, "failed to parse parameters: ") {
		t.Fatalf("message = %q", msg)
	}
}

func TestPlanWithoutEncryptionSupport(t *testing.T) {
	d := &Driver{}

	_, err := d.planEncryption(context.Background(), createReq("tenant-a", "data", nil), params(t, "encryption", "tenant-key"), "", false)
	wantReason(t, err, codes.FailedPrecondition, ReasonEncryptionNotEnabled)
}

func TestPlanNewTenantKeyVolume(t *testing.T) {
	e := newTestEnv(t, []runtime.Object{tenantKeySC(nil), pvc("tenant-a", "data", tenantKeyClass)})

	plan, err := e.d.planEncryption(context.Background(), createReq("tenant-a", "data", nil), params(t, "encryption", "tenant-key", "fsOpts", "-E nodiscard"), "ext4", false)
	if err != nil {
		t.Fatal(err)
	}

	if plan.owner != "tenant-a" || plan.props[PropEncryptionPhase] != string(luks.PhaseNew) || plan.reserveBytes != luks.ReserveBytes {
		t.Fatalf("plan = %+v", plan)
	}

	if plan.props[PropEncryptionMkfsParams] != "-E nodiscard" || plan.props[PropEncryptionUUID] != propUnset {
		t.Fatalf("props = %v", plan.props)
	}

	vc := plan.volumeContext()
	if vc[VolumeContextEncryption] != "tenant-key" || vc[VolumeContextSecretNamespace] != "tenant-a" {
		t.Fatalf("volume context = %v", vc)
	}

	resp := withEncryption(&csi.CreateVolumeResponse{Volume: &csi.Volume{CapacityBytes: 1<<30 + luks.ReserveBytes}}, plan)
	if resp.Volume.CapacityBytes != 1<<30 {
		t.Fatalf("capacity = %d: the reserve must not be reported", resp.Volume.CapacityBytes)
	}
}

func TestPlanTenantKeyWithoutDRBD(t *testing.T) {
	e := newTestEnv(t, []runtime.Object{tenantKeySC(nil), pvc("tenant-a", "data", tenantKeyClass)})

	plan, err := e.d.planEncryption(context.Background(), createReq("tenant-a", "data", nil), params(t, "encryption", "tenant-key", "layerList", "storage"), "ext4", false)
	if err != nil {
		t.Fatal(err)
	}

	if plan.mode != "tenant-key" || plan.reserveBytes != luks.ReserveBytes {
		t.Fatalf("plan = %+v", plan)
	}
}

func TestPlanRejectsBadClasses(t *testing.T) {
	for name, tc := range map[string]struct {
		sc     map[string]string
		params []string
		fsType string
		nfs    bool
		reason string
	}{
		"fixed secret namespace": {sc: map[string]string{"csi.storage.k8s.io/node-stage-secret-namespace": "tenant-root"}, reason: ReasonInvalidTenantKeyClass},
		"no node-stage secret":   {sc: map[string]string{"csi.storage.k8s.io/node-stage-secret-name": "", "csi.storage.k8s.io/node-stage-secret-namespace": ""}, reason: ReasonInvalidTenantKeyClass},
		"fixed expand namespace": {sc: map[string]string{"csi.storage.k8s.io/node-expand-secret-namespace": "kube-system"}, reason: ReasonInvalidTenantKeyClass},
		"luks below drbd":        {params: []string{"layerList", "drbd luks storage"}, reason: ReasonInvalidTenantKeyClass},
		"rwx filesystem":         {nfs: true, reason: ReasonUnsupportedAccessMode},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t, []runtime.Object{tenantKeySC(tc.sc), pvc("tenant-a", "data", tenantKeyClass)})

			p := append([]string{"encryption", "tenant-key"}, tc.params...)

			_, err := e.d.planEncryption(context.Background(), createReq("tenant-a", "data", nil), params(t, p...), tc.fsType, tc.nfs)
			wantReason(t, err, codes.InvalidArgument, tc.reason)
		})
	}
}

func TestPlanNeedsPVCMetadata(t *testing.T) {
	e := newTestEnv(t, nil)

	_, err := e.d.planEncryption(context.Background(), &csi.CreateVolumeRequest{Name: "pvc-1"}, params(t, "encryption", "tenant-key"), "", false)
	wantReason(t, err, codes.FailedPrecondition, ReasonPVCNamespaceMissing)
}

func TestPlanRawCiphertextIsBlockOnly(t *testing.T) {
	e := newTestEnv(t, []runtime.Object{pvc("tenant-a", "copy", rawClass)})

	_, err := e.d.planEncryption(context.Background(), createReq("tenant-a", "copy", nil), params(t, "encryption", "raw-ciphertext"), "ext4", false)
	wantReason(t, err, codes.InvalidArgument, ReasonUnsupportedAccessMode)
}

func volumeSource(id string) *csi.VolumeContentSource {
	return &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Volume{Volume: &csi.VolumeContentSource_VolumeSource{VolumeId: id}}}
}

func snapshotSource(id string) *csi.VolumeContentSource {
	return &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Snapshot{Snapshot: &csi.VolumeContentSource_SnapshotSource{SnapshotId: id}}}
}

func tenantKeyProps(owner, phase, uuid string) map[string]string {
	return map[string]string{
		PropEncryptionMode:  "tenant-key",
		PropEncryptionOwner: owner,
		PropEncryptionPhase: phase,
		PropEncryptionUUID:  uuid,
		PropEncryptionKEKID: "k1",
	}
}

func TestPlanCloneSameNamespace(t *testing.T) {
	e := newTestEnv(t, []runtime.Object{tenantKeySC(nil), pvc("tenant-a", "copy", tenantKeyClass)})
	e.backend.props["pvc-src"] = tenantKeyProps("tenant-a", "ready", "u-1")

	plan, err := e.d.planEncryption(context.Background(), createReq("tenant-a", "copy", volumeSource("pvc-src")), params(t, "encryption", "tenant-key"), "", false)
	if err != nil {
		t.Fatal(err)
	}

	if plan.props[PropEncryptionPhase] != "ready" || plan.props[PropEncryptionUUID] != "u-1" || plan.props[PropEncryptionKEKID] != "k1" {
		t.Fatalf("a clone must carry its source's header state: %v", plan.props)
	}
}

func TestPlanRefusesEncryptedSourceIntoPlainClass(t *testing.T) {
	e := newTestEnv(t, nil)
	e.backend.props["pvc-src"] = tenantKeyProps("tenant-a", "ready", "u-1")

	_, err := e.d.planEncryption(context.Background(), createReq("tenant-a", "copy", volumeSource("pvc-src")), params(t), "", false)
	wantReason(t, err, codes.InvalidArgument, ReasonKeyBoundary)
}

func TestPlanRestoreFromUnknownSourceRefused(t *testing.T) {
	e := newTestEnv(t, []runtime.Object{tenantKeySC(nil), pvc("tenant-a", "copy", tenantKeyClass)})
	e.backend.snaps["snap-1"] = &volume.Snapshot{SnapshotId: volume.SnapshotId{SourceName: "gone"}}

	_, err := e.d.planEncryption(context.Background(), createReq("tenant-a", "copy", snapshotSource("snap-1")), params(t, "encryption", "tenant-key"), "", false)
	wantReason(t, err, codes.FailedPrecondition, ReasonSourceEncryptionUnknown)
}

// cdiClone builds the objects CDI v1.66.1 leaves for a cross-namespace clone of
// a golden image in cozy-public into tenant-a.
func cdiClone() (tmp, target *corev1.PersistentVolumeClaim, vcs *unstructured.Unstructured) {
	target = pvc("tenant-a", "vm-disk", tenantKeyClass)
	group := "cdi.kubevirt.io"
	target.Spec.DataSourceRef = &corev1.TypedObjectReference{APIGroup: &group, Kind: "VolumeCloneSource", Name: "volume-clone-source-abc"}
	target.Annotations = map[string]string{"cdi.kubevirt.io/dataSourceNamespace": "cozy-public"}

	tmp = pvc("cozy-public", "tmp-pvc-abc", tenantKeyClass)
	tmp.Annotations = map[string]string{
		"cdi.kubevirt.io/storage.populator.kind": "VolumeCloneSource",
		"cdi.kubevirt.io/events.source":          "tenant-a/vm-disk",
	}
	tmp.Labels = map[string]string{"cdi.kubevirt.io/OwnedByUID": string(target.UID)}

	vcs = &unstructured.Unstructured{}
	vcs.SetAPIVersion("cdi.kubevirt.io/v1beta1")
	vcs.SetKind("VolumeCloneSource")
	vcs.SetNamespace("cozy-public")
	vcs.SetName("volume-clone-source-abc")
	vcs.SetAnnotations(map[string]string{"cdi.kubevirt.io/ownedByDataVolume": "tenant-a/vm-disk"})

	return tmp, target, vcs
}

func TestPlanRefusesBlockCopiesAcrossKeys(t *testing.T) {
	for name, tc := range map[string]struct {
		srcProps map[string]string
		src      *csi.VolumeContentSource
		hint     string
	}{
		"plain image into a tenant key": {srcProps: map[string]string{}, src: volumeSource("pvc-src"), hint: "clone-strategy: copy"},
		"another tenant's volume":       {srcProps: tenantKeyProps("tenant-b", "ready", "u-1"), src: volumeSource("pvc-src"), hint: "clone-strategy: copy"},
		"another tenant's snapshot":     {srcProps: tenantKeyProps("tenant-b", "ready", "u-1"), src: snapshotSource("snap-1"), hint: "restore the snapshot into a class with the same key first"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t, []runtime.Object{tenantKeySC(nil), pvc("tenant-a", "copy", tenantKeyClass)})
			e.backend.props["pvc-src"] = tc.srcProps
			e.backend.snaps["snap-1"] = &volume.Snapshot{SnapshotId: volume.SnapshotId{SourceName: "pvc-src"}}

			_, err := e.d.planEncryption(context.Background(), createReq("tenant-a", "copy", tc.src), params(t, "encryption", "tenant-key"), "", false)
			wantReason(t, err, codes.InvalidArgument, ReasonKeyBoundary)

			if !strings.Contains(err.Error(), tc.hint) {
				t.Fatalf("err = %v, want a hint containing %q", err, tc.hint)
			}
		})
	}
}

// TestPlanKeyBoundary walks every pairing of source and target a CSI content
// source can produce. The decision rests on the mode and owner the source
// recorded when it was created, never on class names.
func TestPlanKeyBoundary(t *testing.T) {
	const (
		plain = ""
		tk    = "tenant-key"
		raw   = "raw-ciphertext"
	)

	for name, tc := range map[string]struct {
		live     map[string]string // the source volume's props; nil when it is gone
		recorded map[string]string // the snapshot's record of its source; nil for a volume source
		target   string
		allowed  bool
	}{
		"encrypted volume into a plain class":              {live: tenantKeyProps("tenant-a", "ready", "u-1"), target: plain},
		"encrypted snapshot into a plain class":            {live: tenantKeyProps("tenant-a", "ready", "u-1"), recorded: tenantKeyProps("tenant-a", "ready", "u-1"), target: plain},
		"snapshot of a deleted encrypted volume to plain":  {recorded: tenantKeyProps("tenant-a", "ready", "u-1"), target: plain},
		"ciphertext copy into a plain class":               {live: rawProps("tenant-a"), target: plain},
		"plain volume into a tenant-key class":             {live: map[string]string{}, target: tk},
		"plain snapshot into a tenant-key class":           {live: map[string]string{}, recorded: map[string]string{}, target: tk},
		"snapshot of a deleted plain volume to tenant-key": {recorded: map[string]string{"Aux/other": "x"}, target: tk},
		"plain volume into a ciphertext class":             {live: map[string]string{}, target: raw},
		"another namespace's volume":                       {live: tenantKeyProps("tenant-b", "ready", "u-1"), target: tk},
		"another namespace's snapshot":                     {live: tenantKeyProps("tenant-b", "ready", "u-1"), recorded: tenantKeyProps("tenant-b", "ready", "u-1"), target: tk},
		"snapshot cut before the volume changed owner":     {live: tenantKeyProps("tenant-a", "ready", "u-1"), recorded: tenantKeyProps("tenant-b", "ready", "u-1"), target: tk},
		"another namespace's volume as ciphertext":         {live: tenantKeyProps("tenant-b", "ready", "u-1"), target: raw},
		"plain volume into a plain class":                  {live: map[string]string{}, target: plain, allowed: true},
		"same-namespace block clone":                       {live: tenantKeyProps("tenant-a", "ready", "u-1"), target: tk, allowed: true},
		"same-namespace restore":                           {live: tenantKeyProps("tenant-a", "ready", "u-1"), recorded: tenantKeyProps("tenant-a", "ready", "u-1"), target: tk, allowed: true},
		"same-namespace restore of a deleted volume":       {recorded: tenantKeyProps("tenant-a", "ready", "u-1"), target: tk, allowed: true},
		"same-namespace ciphertext copy":                   {live: tenantKeyProps("tenant-a", "ready", "u-1"), target: raw, allowed: true},
		"same-namespace ciphertext put back":               {live: rawProps("tenant-a"), target: tk, allowed: true},
	} {
		t.Run(name, func(t *testing.T) {
			class := tenantKeyClass
			if tc.target == raw {
				class = rawClass
			}

			e := newTestEnv(t, []runtime.Object{tenantKeySC(nil), pvc("tenant-a", "copy", class)})
			if tc.live != nil {
				e.backend.props["pvc-src"] = tc.live
			}

			src := volumeSource("pvc-src")
			if tc.recorded != nil {
				src = snapshotSource("snap-1")
				e.backend.snaps["snap-1"] = &volume.Snapshot{SnapshotId: volume.SnapshotId{SourceName: "pvc-src"}, ResourceDefinitionProps: tc.recorded}
			}

			kv := []string{}
			if tc.target != plain {
				kv = []string{"encryption", tc.target}
			}

			plan, err := e.d.planEncryption(context.Background(), createReq("tenant-a", "copy", src), params(t, kv...), "", false)
			if !tc.allowed {
				wantReason(t, err, codes.InvalidArgument, ReasonKeyBoundary)

				if !strings.Contains(err.Error(), "pod-based copy") {
					t.Fatalf("err = %v, want it to point at a pod-based copy", err)
				}

				return
			}

			if err != nil {
				t.Fatal(err)
			}

			if tc.target == plain {
				if plan != nil {
					t.Fatalf("plan = %+v, want a plain volume", plan)
				}

				return
			}

			if plan.props[PropEncryptionMode] != tc.target || plan.props[PropEncryptionOwner] != "tenant-a" {
				t.Fatalf("the volume must record its mode and key namespace: %v", plan.props)
			}

			if plan.props[PropEncryptionUUID] != "u-1" {
				t.Fatalf("a copy under the same key must inherit its source's header: %v", plan.props)
			}
		})
	}
}

func rawProps(owner string) map[string]string {
	return map[string]string{
		PropEncryptionMode:  "raw-ciphertext",
		PropEncryptionOwner: owner,
		PropEncryptionUUID:  "u-1",
	}
}

// A CDI host-assisted copy creates its claim empty, in the source namespace,
// with the target's class: the volume is new and belongs to the target.
func TestPlanHostAssistedCopyClaim(t *testing.T) {
	tmp, target, vcs := cdiClone()
	tmp.Annotations["k8s.io/CloneRequest"] = "cozy-public/golden"
	e := newTestEnv(t, []runtime.Object{tenantKeySC(nil), tmp, target}, vcs)

	plan, err := e.d.planEncryption(context.Background(), createReq("cozy-public", "tmp-pvc-abc", nil), params(t, "encryption", "tenant-key"), "", false)
	if err != nil {
		t.Fatal(err)
	}

	if plan.owner != "tenant-a" || plan.props[PropEncryptionPhase] != string(luks.PhaseNew) {
		t.Fatalf("plan = %+v", plan)
	}

	if plan.volumeContext()[VolumeContextSecretNamespace] != "tenant-a" {
		t.Fatal("the PV must name the tenant's Secret, not cozy-public's")
	}
}

func TestResolverFollowsCDICloneOutOfATenantNamespace(t *testing.T) {
	tmp, target, vcs := cdiClone()
	tmp.Namespace = "tenant-b"
	target.Annotations["cdi.kubevirt.io/dataSourceNamespace"] = "tenant-b"

	vcs.SetNamespace("tenant-b")

	e := newTestEnv(t, []runtime.Object{tenantKeySC(nil), tmp, target}, vcs)

	res, err := e.d.encryption.resolver.resolve(context.Background(), "tenant-b", tmp.Name)
	if err != nil || res.Namespace != "tenant-a" || res.Kind != resolvedCDIClone {
		t.Fatalf("resolution = %+v, %v", res, err)
	}
}

func TestResolverRefusesCDIMismatches(t *testing.T) {
	for name, mutate := range map[string]func(tmp, target *corev1.PersistentVolumeClaim, vcs *unstructured.Unstructured) bool{
		"owner UID": func(tmp, _ *corev1.PersistentVolumeClaim, _ *unstructured.Unstructured) bool {
			tmp.Labels["cdi.kubevirt.io/OwnedByUID"] = "someone-else"
			return true
		},
		"data source kind": func(_, target *corev1.PersistentVolumeClaim, _ *unstructured.Unstructured) bool {
			target.Spec.DataSourceRef.Kind = "VolumeImportSource"
			return true
		},
		"data source namespace": func(_, target *corev1.PersistentVolumeClaim, _ *unstructured.Unstructured) bool {
			target.Annotations["cdi.kubevirt.io/dataSourceNamespace"] = "tenant-b"
			return true
		},
		"storage class": func(_, target *corev1.PersistentVolumeClaim, _ *unstructured.Unstructured) bool {
			other := "replicated"
			target.Spec.StorageClassName = &other

			return true
		},
		"data volume elsewhere": func(_, _ *corev1.PersistentVolumeClaim, vcs *unstructured.Unstructured) bool {
			vcs.SetAnnotations(map[string]string{"cdi.kubevirt.io/ownedByDataVolume": "tenant-b/vm-disk"})
			return true
		},
		"missing clone source": func(_, _ *corev1.PersistentVolumeClaim, _ *unstructured.Unstructured) bool {
			return false
		},
		"copy from another namespace": func(tmp, _ *corev1.PersistentVolumeClaim, _ *unstructured.Unstructured) bool {
			tmp.Annotations["k8s.io/CloneRequest"] = "tenant-b/disk"
			return true
		},
		"not a CDI claim": func(tmp, _ *corev1.PersistentVolumeClaim, _ *unstructured.Unstructured) bool {
			delete(tmp.Annotations, "cdi.kubevirt.io/storage.populator.kind")
			return true
		},
	} {
		t.Run(name, func(t *testing.T) {
			tmp, target, vcs := cdiClone()

			var dyn []runtime.Object

			if mutate(tmp, target, vcs) {
				dyn = append(dyn, vcs)
			}

			e := newTestEnv(t, []runtime.Object{tenantKeySC(nil), tmp, target}, dyn...)
			e.backend.props["pvc-golden"] = map[string]string{}

			_, err := e.d.planEncryption(context.Background(), createReq("cozy-public", "tmp-pvc-abc", nil), params(t, "encryption", "tenant-key"), "", false)
			wantCode(t, err, codes.FailedPrecondition)
		})
	}
}

func veleroObject(kind, name, uid string, spec map[string]any) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{"spec": spec}}
	u.SetAPIVersion("velero.io/v2alpha1")
	u.SetKind(kind)
	u.SetNamespace("cozy-velero")
	u.SetName(name)
	u.SetUID(types.UID(uid))

	return u
}

func veleroPVC(name, class, kind, owner, uid string) *corev1.PersistentVolumeClaim {
	p := pvc("cozy-velero", name, class)
	isController := true
	p.OwnerReferences = []metav1.OwnerReference{{APIVersion: "velero.io/v2alpha1", Kind: kind, Name: owner, UID: types.UID(uid), Controller: &isController}}

	return p
}

func TestPlanVeleroBackupKeepsCiphertext(t *testing.T) {
	du := veleroObject("DataUpload", "backup-1", "du-uid", map[string]any{"sourceNamespace": "tenant-a"})
	backup := veleroPVC("backup-1", rawClass, "DataUpload", "backup-1", "du-uid")

	e := newTestEnv(t, []runtime.Object{backup}, du)
	e.backend.props["pvc-src"] = tenantKeyProps("tenant-a", "ready", "u-1")
	e.backend.snaps["snap-1"] = &volume.Snapshot{SnapshotId: volume.SnapshotId{SourceName: "pvc-src"}}

	plan, err := e.d.planEncryption(context.Background(), createReq("cozy-velero", "backup-1", snapshotSource("snap-1")), params(t, "encryption", "raw-ciphertext"), "", false)
	if err != nil {
		t.Fatal(err)
	}

	if plan.mode != "raw-ciphertext" || plan.owner != "tenant-a" || plan.reserveBytes != 0 {
		t.Fatalf("plan = %+v", plan)
	}

	if _, ok := plan.volumeContext()[VolumeContextSecretNamespace]; ok {
		t.Fatal("a ciphertext copy names no Secret")
	}
}

func TestPlanVeleroBackupOfAnotherTenantRefused(t *testing.T) {
	du := veleroObject("DataUpload", "backup-1", "du-uid", map[string]any{"sourceNamespace": "tenant-b"})
	backup := veleroPVC("backup-1", rawClass, "DataUpload", "backup-1", "du-uid")

	e := newTestEnv(t, []runtime.Object{backup}, du)
	e.backend.props["pvc-src"] = tenantKeyProps("tenant-a", "ready", "u-1")

	_, err := e.d.planEncryption(context.Background(), createReq("cozy-velero", "backup-1", volumeSource("pvc-src")), params(t, "encryption", "raw-ciphertext"), "", false)
	wantReason(t, err, codes.InvalidArgument, ReasonKeyBoundary)
}

func TestPlanVeleroOwnerUIDMismatch(t *testing.T) {
	du := veleroObject("DataUpload", "backup-1", "other-uid", map[string]any{"sourceNamespace": "tenant-a"})
	backup := veleroPVC("backup-1", rawClass, "DataUpload", "backup-1", "du-uid")

	e := newTestEnv(t, []runtime.Object{backup}, du)

	_, err := e.d.planEncryption(context.Background(), createReq("cozy-velero", "backup-1", nil), params(t, "encryption", "raw-ciphertext"), "", false)
	wantCode(t, err, codes.FailedPrecondition)
}

func TestPlanVeleroRestore(t *testing.T) {
	dd := veleroObject("DataDownload", "restore-1", "dd-uid", map[string]any{"targetVolume": map[string]any{"namespace": "tenant-a", "pvc": "data"}})
	restore := veleroPVC("restore-1", tenantKeyClass, "DataDownload", "restore-1", "dd-uid")

	e := newTestEnv(t, []runtime.Object{tenantKeySC(nil), restore}, dd)

	plan, err := e.d.planEncryption(context.Background(), createReq("cozy-velero", "restore-1", nil), params(t, "encryption", "tenant-key"), "", false)
	if err != nil {
		t.Fatal(err)
	}

	if plan.owner != "tenant-a" || plan.props[PropEncryptionPhase] != string(luks.PhaseRawRestore) {
		t.Fatalf("plan = %+v", plan)
	}
}

func TestPlanPlatformNamespaceWithoutOwnerRefused(t *testing.T) {
	e := newTestEnv(t, []runtime.Object{tenantKeySC(nil), pvc("cozy-public", "stray", tenantKeyClass)})

	_, err := e.d.planEncryption(context.Background(), createReq("cozy-public", "stray", nil), params(t, "encryption", "tenant-key"), "", false)
	wantCode(t, err, codes.FailedPrecondition)
}

// Node side.

const (
	testVolume = "pvc-1"
	testDevice = "/dev/drbd1000"
)

func stageReq(secrets map[string]string, fs bool) *csi.NodeStageVolumeRequest {
	capability := &csi.VolumeCapability{AccessType: &csi.VolumeCapability_Block{Block: &csi.VolumeCapability_BlockVolume{}}}
	if fs {
		capability = &csi.VolumeCapability{AccessType: &csi.VolumeCapability_Mount{Mount: &csi.VolumeCapability_MountVolume{FsType: "ext4"}}}
	}

	return &csi.NodeStageVolumeRequest{
		VolumeId:          testVolume,
		StagingTargetPath: "/var/lib/kubelet/staging/" + testVolume,
		VolumeCapability:  capability,
		VolumeContext:     map[string]string{VolumeContextEncryption: "tenant-key"},
		PublishContext:    (&PublishContext{DevicePath: testDevice}).ToMap(),
		Secrets:           secrets,
	}
}

func keySecret() map[string]string {
	return lukstest.Secret("k1", testKEK)
}

func newNodeEnv(t *testing.T, phase luks.Phase) *testEnv {
	t.Helper()

	pv := &corev1.PersistentVolume{
		ObjectMeta: metav1.ObjectMeta{Name: testVolume},
		Spec:       corev1.PersistentVolumeSpec{ClaimRef: &corev1.ObjectReference{Namespace: "tenant-a", Name: "data", UID: "uid-data"}},
	}

	e := newTestEnv(t, []runtime.Object{pv})
	e.backend.props[testVolume] = map[string]string{PropEncryptionMode: "tenant-key", PropEncryptionPhase: orUnset(string(phase)), PropEncryptionUUID: propUnset, PropEncryptionKEKID: propUnset}
	e.backend.devices[testVolume] = testDevice
	e.host.AddDev(testDevice, "")
	e.host.Handlers = map[string]func(luks.Command) luks.CommandResult{
		"mkfs.ext4": func(c luks.Command) luks.CommandResult {
			e.host.AddDev(c.Args[len(c.Args)-1], "ext4")
			return luks.CommandResult{}
		},
		"drbdsetup": func(luks.Command) luks.CommandResult {
			return luks.CommandResult{Stdout: []byte(`[{"name":"pvc-1","role":"Secondary","connections":[{"name":"node-b","peer-role":"Secondary"}]}]`)}
		},
	}
	e.d.encryption.peerPrimary = func(ctx context.Context, rd string) (bool, error) {
		return drbdPeerPrimary(ctx, e.host, rd)
	}

	return e
}

func TestStageFormatsAndMakesFilesystem(t *testing.T) {
	e := newNodeEnv(t, luks.PhaseNew)

	if _, err := e.d.NodeStageVolume(context.Background(), stageReq(keySecret(), true)); err != nil {
		t.Fatal(err)
	}

	mapper := luks.MapperPath(luks.MapperName(testVolume))
	if e.host.Devs[mapper] == nil || e.host.Devs[mapper].Sig != "ext4" {
		t.Fatal("no filesystem on the mapper")
	}

	props := e.backend.props[testVolume]
	if props[PropEncryptionPhase] != "ready" || props[PropEncryptionUUID] == propUnset || props[PropEncryptionKEKID] != "k1" {
		t.Fatalf("props = %v", props)
	}

	// A second stage reuses the mapper and changes nothing.
	calls := len(e.host.Calls)
	if _, err := e.d.NodeStageVolume(context.Background(), stageReq(keySecret(), true)); err != nil {
		t.Fatal(err)
	}

	if e.host.Count("luksFormat") != 1 || e.host.Count("open") != 1 || len(e.host.Calls) <= calls {
		t.Fatalf("restage was not idempotent: %v", e.host.Subcommands())
	}
}

func TestStageBlockVolumeMakesNoFilesystem(t *testing.T) {
	e := newNodeEnv(t, luks.PhaseNew)

	if _, err := e.d.NodeStageVolume(context.Background(), stageReq(keySecret(), false)); err != nil {
		t.Fatal(err)
	}

	for _, c := range e.host.Calls {
		if strings.HasPrefix(c.Name, "mkfs") {
			t.Fatal("mkfs on a block volume")
		}
	}

	if e.backend.props[testVolume][PropEncryptionPhase] != "ready" {
		t.Fatal("block volume not marked ready")
	}
}

func TestStageWithoutSecretTouchesNothing(t *testing.T) {
	e := newNodeEnv(t, luks.PhaseNew)

	_, err := e.d.NodeStageVolume(context.Background(), stageReq(nil, false))
	wantStageReason(t, err, codes.FailedPrecondition, ReasonKeyMalformed)

	if len(e.host.Calls) != 0 {
		t.Fatalf("commands ran without a key: %v", e.host.Subcommands())
	}
}

func TestStagePlainVolumeIsNoop(t *testing.T) {
	e := newNodeEnv(t, luks.PhaseNew)
	req := stageReq(nil, true)
	req.VolumeContext = nil

	if _, err := e.d.NodeStageVolume(context.Background(), req); err != nil {
		t.Fatal(err)
	}

	if len(e.host.Calls) != 0 {
		t.Fatal("a plain volume was touched")
	}
}

func TestStageRefusesVolumeNotProvisionedAsTenantKey(t *testing.T) {
	e := newNodeEnv(t, luks.PhaseNew)
	e.backend.props[testVolume][PropEncryptionMode] = propUnset

	_, err := e.d.NodeStageVolume(context.Background(), stageReq(keySecret(), false))
	wantCode(t, err, codes.FailedPrecondition)

	// Not a key problem, so no key reason.
	if msg := status.Convert(err).Message(); !strings.HasPrefix(msg, "NodeStageVolume failed for ") {
		t.Fatalf("message = %q", msg)
	}
}

func TestStageWaitsForExclusiveAccess(t *testing.T) {
	for name, setup := range map[string]func(e *testEnv){
		"LINSTOR in use": func(e *testEnv) { e.backend.inUse[testVolume] = true },
		"DRBD peer Primary": func(e *testEnv) {
			e.host.Handlers["drbdsetup"] = func(luks.Command) luks.CommandResult {
				return luks.CommandResult{Stdout: []byte(`[{"connections":[{"peer-role":"Primary"}]}]`)}
			}
		},
		"dual primary allowed": func(e *testEnv) {
			e.backend.props[testVolume]["DrbdOptions/Net/allow-two-primaries"] = "yes"
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newNodeEnv(t, luks.PhaseNew)
			setup(e)

			_, err := e.d.NodeStageVolume(context.Background(), stageReq(keySecret(), false))
			wantCode(t, err, codes.Unavailable)

			if e.host.Count("luksFormat") != 0 {
				t.Fatal("formatted while another node holds the volume")
			}
		})
	}
}

// A class without DRBD stages LUKS straight above the storage-layer device;
// drbdsetup is never asked about it.
func TestStageWithoutDRBD(t *testing.T) {
	const zvol = "/dev/zvol/data/pvc-1_00000"

	e := newNodeEnv(t, luks.PhaseNew)
	e.host.AddDev(zvol, "")
	e.host.Handlers["drbdsetup"] = func(luks.Command) luks.CommandResult {
		t.Fatal("drbdsetup ran for a volume without DRBD")
		return luks.CommandResult{}
	}

	req := stageReq(keySecret(), true)
	req.PublishContext = (&PublishContext{DevicePath: zvol}).ToMap()

	if _, err := e.d.NodeStageVolume(context.Background(), req); err != nil {
		t.Fatal(err)
	}

	if e.host.Mappers[luks.MapperName(testVolume)] != zvol {
		t.Fatalf("mappers = %v", e.host.Mappers)
	}

	e.backend.inUse[testVolume] = true
	delete(e.host.Mappers, luks.MapperName(testVolume))
	e.host.Devs[zvol] = &lukstest.Dev{Size: 1 << 30}
	e.backend.props[testVolume][PropEncryptionPhase] = "new"

	_, err := e.d.NodeStageVolume(context.Background(), req)
	wantCode(t, err, codes.Unavailable)
}

func TestStageOpensOnSecondAttachment(t *testing.T) {
	e := newNodeEnv(t, luks.PhaseReady)
	e.backend.inUse[testVolume] = true

	d := e.host.Devs[testDevice]
	d.Sig = "crypto_LUKS"
	d.UUID = "u-1"

	d.Key = string(testKEK)

	if _, err := e.d.NodeStageVolume(context.Background(), stageReq(keySecret(), false)); err != nil {
		t.Fatal(err)
	}

	if _, ok := e.host.Mappers[luks.MapperName(testVolume)]; !ok {
		t.Fatal("not opened on the migration target")
	}
}

// After a key is destroyed and set again the namespace has a new KEK; a
// volume of the old one says so instead of failing in cryptsetup.
func TestStageRefusesAnotherKey(t *testing.T) {
	e := newNodeEnv(t, luks.PhaseReady)
	e.backend.props[testVolume][PropEncryptionKEKID] = "k-old"

	d := e.host.Devs[testDevice]
	d.Sig = "crypto_LUKS"
	d.Key = "old"

	_, err := e.d.NodeStageVolume(context.Background(), stageReq(keySecret(), false))
	wantStageReason(t, err, codes.FailedPrecondition, ReasonKeyMismatch)

	if !strings.Contains(err.Error(), "k-old") {
		t.Fatalf("err = %v", err)
	}
}

// A header whose keyslot the KEK does not open, under the same KEK ID or
// before one was recorded.
func TestStageRefusesAKeyThatOpensNoKeyslot(t *testing.T) {
	for _, id := range []string{"k1", propUnset} {
		e := newNodeEnv(t, luks.PhaseReady)
		e.backend.props[testVolume][PropEncryptionKEKID] = id

		d := e.host.Devs[testDevice]
		d.Sig = "crypto_LUKS"
		d.Key = "another key"

		_, err := e.d.NodeStageVolume(context.Background(), stageReq(keySecret(), false))
		wantStageReason(t, err, codes.FailedPrecondition, ReasonKeyMismatch)
	}
}

// Only kek-id and kek are read; earlier shapes that carried a wrapped KEK
// are refused, never formatted with something else.
func TestStageRefusesASecretWithoutAKEK(t *testing.T) {
	for name, secret := range map[string]map[string]string{
		"wrapped kek with a wrap key": {
			"kek-id":      "k1",
			"wrapped-kek": "AAAAAAAAAAAAAAAAUbbs/e7iUH1YXaIXWQGpeU7oqR5nsMQepeKW5Sx2OnnwkqxS3eDa7rey1ZJ23g6p",
			"wrap-key":    "CyIGN7Lx6gQl48Pk6lxcFP2RsPJrVyaDmgTy44f3X3M=",
			"salt":        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
			"wrap":        "passphrase",
		},
		"wrapped kek with a raw key": {
			"kek-id":      "k1",
			"wrapped-kek": "AAAAAAAAAAAAAAAAywQIMSjCO2Q3vV/LK/RcyXC4PF1kZWF+Zi1qEJ3oVbW00BZ2LjrCzC1QgSNgxptZ",
			"raw-key":     "QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8=",
			"salt":        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
			"wrap":        "raw-key",
		},
		"kek of the wrong size": {"kek-id": "k1", "kek": "AAAA"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newNodeEnv(t, luks.PhaseNew)

			_, err := e.d.NodeStageVolume(context.Background(), stageReq(secret, false))
			wantStageReason(t, err, codes.FailedPrecondition, ReasonKeyMalformed)

			if e.host.Count("luksFormat") != 0 {
				t.Fatal("formatted without a key")
			}
		})
	}
}

// kmsSecret returns a Secret for the KMS source, served by a fake transit
// endpoint that decrypts "vault:v1:sealed" to testKEK while the token is
// valid and answers with status otherwise.
func kmsSecret(t *testing.T, kekID string, status *int) map[string]string {
	t.Helper()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch *status {
		case http.StatusOK:
		case http.StatusForbidden:
			http.Error(w, `{"errors":["permission denied"]}`, *status)
			return
		default:
			http.Error(w, `{"errors":["upstream unavailable"]}`, *status)
			return
		}

		fmt.Fprintf(w, `{"data":{"plaintext":%q}}`, base64.StdEncoding.EncodeToString(testKEK))
	}))
	t.Cleanup(srv.Close)

	return map[string]string{
		"kek-id":      kekID,
		"wrapped-kek": "vault:v1:sealed",
		"kms-address": srv.URL,
		"kms-key":     "tenant-a",
		"kms-token":   "s.token",
		"kms-ca":      string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})),
	}
}

func TestStageWithAKMSKey(t *testing.T) {
	e := newNodeEnv(t, luks.PhaseNew)
	status := http.StatusOK

	if _, err := e.d.NodeStageVolume(context.Background(), stageReq(kmsSecret(t, "k1", &status), false)); err != nil {
		t.Fatal(err)
	}

	if tok := e.host.KEKToken(testDevice); tok == nil || *tok != (luks.KEKToken{KEKID: "k1", WrappedKEK: "vault:v1:sealed"}) {
		t.Fatalf("token = %+v", tok)
	}

	if e.host.Devs[testDevice].Key != string(testKEK) {
		t.Fatal("formatted with something other than the KEK the KMS returned")
	}
}

func TestStageRefusesWhatTheKMSRefuses(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		code   codes.Code
		reason string
	}{
		"revoked token": {status: http.StatusForbidden, code: codes.PermissionDenied, reason: ReasonKmsAccessDenied},
		"kms down":      {status: http.StatusBadGateway, code: codes.Unavailable, reason: ReasonKmsDecryptFailed},
	} {
		t.Run(name, func(t *testing.T) {
			e := newNodeEnv(t, luks.PhaseNew)

			_, err := e.d.NodeStageVolume(context.Background(), stageReq(kmsSecret(t, "k1", &tc.status), false))
			wantStageReason(t, err, tc.code, tc.reason)

			if len(e.host.Calls) != 0 {
				t.Fatalf("commands ran without a key: %v", e.host.Subcommands())
			}
		})
	}
}

func TestStageRefusesAKMSKeyOfAnotherID(t *testing.T) {
	e := newNodeEnv(t, luks.PhaseReady)
	e.backend.props[testVolume][PropEncryptionKEKID] = "k1"

	d := e.host.Devs[testDevice]
	d.Sig = "crypto_LUKS"
	d.Key = string(testKEK)

	status := http.StatusOK

	_, err := e.d.NodeStageVolume(context.Background(), stageReq(kmsSecret(t, "k2", &status), false))
	wantStageReason(t, err, codes.FailedPrecondition, ReasonKeyMismatch)
}

func TestStageRefusesASecretWithBothSources(t *testing.T) {
	e := newNodeEnv(t, luks.PhaseNew)
	status := http.StatusOK

	secret := kmsSecret(t, "k1", &status)
	secret["kek"] = keySecret()["kek"]

	_, err := e.d.NodeStageVolume(context.Background(), stageReq(secret, false))
	wantStageReason(t, err, codes.FailedPrecondition, ReasonKeyMalformed)
}

func (e *testEnv) events(t *testing.T) []corev1.Event {
	t.Helper()

	list, err := e.kube.CoreV1().Events("tenant-a").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}

	return list.Items
}

func TestStageAndUnstageRecordEvents(t *testing.T) {
	e := newNodeEnv(t, luks.PhaseNew)

	for range 2 {
		if _, err := e.d.NodeStageVolume(context.Background(), stageReq(keySecret(), false)); err != nil {
			t.Fatal(err)
		}
	}

	evs := e.events(t)
	if len(evs) != 1 || evs[0].Reason != EventTenantKeyVolumeOpened || evs[0].InvolvedObject.Name != "data" || evs[0].InvolvedObject.UID != "uid-data" {
		t.Fatalf("events after two stages = %+v, want one open on the claim", evs)
	}

	if !strings.Contains(evs[0].Message, "node-a") || !strings.Contains(evs[0].Message, "k1") || strings.Contains(evs[0].Message, string(testKEK)) {
		t.Fatalf("message = %q", evs[0].Message)
	}

	for range 2 {
		if _, err := e.d.NodeUnstageVolume(context.Background(), &csi.NodeUnstageVolumeRequest{VolumeId: testVolume, StagingTargetPath: "/staging"}); err != nil {
			t.Fatal(err)
		}
	}

	evs = e.events(t)
	if len(evs) != 2 || evs[1].Reason != EventTenantKeyVolumeClosed || !strings.Contains(evs[1].Message, "k1") {
		t.Fatalf("events after two unstages = %+v, want one close", evs)
	}
}

// Without a PV, or without a client at all, staging goes on.
func TestStageWithoutEventsStillOpens(t *testing.T) {
	e := newNodeEnv(t, luks.PhaseNew)
	e.d.encryption.kube = nil

	if _, err := e.d.NodeStageVolume(context.Background(), stageReq(keySecret(), false)); err != nil {
		t.Fatal(err)
	}
}

func TestPublishSource(t *testing.T) {
	e := newNodeEnv(t, luks.PhaseReady)
	id := volume.ID{ResourceName: testVolume}

	_, err := e.d.tenantKeyPublishSource(context.Background(), id, testDevice)
	wantCode(t, err, codes.FailedPrecondition)

	e.host.Mappers[luks.MapperName(testVolume)] = testDevice

	src, err := e.d.tenantKeyPublishSource(context.Background(), id, testDevice)
	if err != nil || src != luks.MapperPath(luks.MapperName(testVolume)) {
		t.Fatalf("source = %q, %v", src, err)
	}

	delete(e.host.Mappers, luks.MapperName(testVolume))
	e.backend.props[testVolume][PropEncryptionPhase] = string(luks.PhaseRawRestore)

	src, err = e.d.tenantKeyPublishSource(context.Background(), id, testDevice)
	if err != nil || src != testDevice {
		t.Fatalf("a restore target is published raw: %q, %v", src, err)
	}
}

func TestUnstageClosesMapper(t *testing.T) {
	e := newNodeEnv(t, luks.PhaseReady)
	e.host.Mappers[luks.MapperName(testVolume)] = testDevice

	for range 2 {
		_, err := e.d.NodeUnstageVolume(context.Background(), &csi.NodeUnstageVolumeRequest{VolumeId: testVolume, StagingTargetPath: "/staging"})
		if err != nil {
			t.Fatal(err)
		}
	}

	if len(e.host.Mappers) != 0 {
		t.Fatal("mapper left open")
	}
}

func TestExpandTenantKey(t *testing.T) {
	e := newNodeEnv(t, luks.PhaseReady)
	id := volume.ID{ResourceName: testVolume}

	encrypted, err := e.d.expandTenantKey(context.Background(), id, 1<<30)
	if err != nil || encrypted {
		t.Fatalf("unmapped volume: %v %v", encrypted, err)
	}

	e.host.Mappers[luks.MapperName(testVolume)] = testDevice
	e.host.Devs[testDevice].Size = 1 << 30

	_, err = e.d.expandTenantKey(context.Background(), id, 1<<30)
	wantCode(t, err, codes.Unavailable)

	e.host.Devs[testDevice].Size = 1<<30 + luks.ReserveBytes

	encrypted, err = e.d.expandTenantKey(context.Background(), id, 1<<30)
	if err != nil || !encrypted || e.host.Count("resize") != 1 {
		t.Fatalf("encrypted = %v err = %v calls = %v", encrypted, err, e.host.Subcommands())
	}
}

func TestSnapshotSizeIsTheUserVisibleSize(t *testing.T) {
	const user = 2 << 30

	for name, tc := range map[string]struct {
		props map[string]string
		size  int64
		want  int64
	}{
		"tenant-key":            {props: map[string]string{PropEncryptionMode: "tenant-key", PropEncryptionReserveBytes: strconv.Itoa(luks.ReserveBytes)}, size: user + luks.ReserveBytes, want: user},
		"tenant-key, no record": {props: map[string]string{PropEncryptionMode: "tenant-key"}, size: user + luks.ReserveBytes, want: user},
		"plain":                 {props: map[string]string{}, size: user, want: user},
		"not reported":          {size: user, want: user},
	} {
		got := snapshotSize(&volume.Snapshot{SizeBytes: tc.size, ResourceDefinitionProps: tc.props})
		if got != tc.want {
			t.Fatalf("%s: size = %d, want %d", name, got, tc.want)
		}
	}
}

func TestRawCiphertextIsPublishedReadOnly(t *testing.T) {
	rw := &csi.VolumeCapability{AccessMode: &csi.VolumeCapability_AccessMode{Mode: csi.VolumeCapability_AccessMode_SINGLE_NODE_WRITER}}

	for name, tc := range map[string]struct {
		req  *csi.NodePublishVolumeRequest
		want bool
	}{
		"plain":          {req: &csi.NodePublishVolumeRequest{VolumeCapability: rw}},
		"tenant-key":     {req: &csi.NodePublishVolumeRequest{VolumeCapability: rw, VolumeContext: map[string]string{VolumeContextEncryption: "tenant-key"}}},
		"raw-ciphertext": {req: &csi.NodePublishVolumeRequest{VolumeCapability: rw, VolumeContext: map[string]string{VolumeContextEncryption: "raw-ciphertext"}}, want: true},
		"asked readonly": {req: &csi.NodePublishVolumeRequest{VolumeCapability: rw, Readonly: true}, want: true},
	} {
		if got := publishReadOnly(tc.req); got != tc.want {
			t.Fatalf("%s: read-only = %v, want %v", name, got, tc.want)
		}
	}
}

func TestKeyBoundaryNamesTheSourceKey(t *testing.T) {
	e := newTestEnv(t, []runtime.Object{tenantKeySC(nil), pvc("tenant-a", "copy", tenantKeyClass)})
	e.backend.props["pvc-src"] = tenantKeyProps("tenant-b", "ready", "u-1")

	_, err := e.d.planEncryption(context.Background(), createReq("tenant-a", "copy", volumeSource("pvc-src")), params(t, "encryption", "tenant-key"), "", false)
	wantCode(t, err, codes.InvalidArgument)

	if !strings.Contains(err.Error(), `namespace "tenant-b" (key k1)`) {
		t.Fatalf("err = %v", err)
	}
}

// A plain golden image copied by CDI into a tenant-key volume of the same
// request must fit. A plain volume of request R exposes R plus whatever the
// storage rounds it up by (8 KiB on DRBD over a zvol as measured, less than
// 1 MiB in general); a tenant-key volume is provisioned R plus the reserve and
// exposes all of it behind the 32 MiB header, at least R + 1 MiB.
func TestSameSizeGoldenCopyFits(t *testing.T) {
	const request = 1 << 30

	e := newTestEnv(t, []runtime.Object{tenantKeySC(nil), pvc("tenant-a", "data", tenantKeyClass)})

	plan, err := e.d.planEncryption(context.Background(), createReq("tenant-a", "data", nil), params(t, "encryption", "tenant-key"), "", false)
	if err != nil {
		t.Fatal(err)
	}

	backing := request + plan.reserveBytes

	if resp := withEncryption(&csi.CreateVolumeResponse{Volume: &csi.Volume{CapacityBytes: backing}}, plan); resp.Volume.CapacityBytes != request {
		t.Fatalf("capacity = %d, want the request", resp.Volume.CapacityBytes)
	}

	for _, rounding := range []int64{0, 8 << 10, 1<<20 - 512} {
		if exposed, plain := backing-luks.HeaderBytes, request+rounding; exposed < plain {
			t.Fatalf("a tenant-key volume exposes %d, a plain one rounded up by %d exposes %d: the copy does not fit", exposed, rounding, plain)
		}
	}

	// The node maps everything behind the header, not a fixed size.
	n := newNodeEnv(t, luks.PhaseNew)
	n.host.Devs[testDevice].Size = backing

	if _, err := n.d.NodeStageVolume(context.Background(), stageReq(keySecret(), false)); err != nil {
		t.Fatal(err)
	}

	if open := n.host.Args("open")[0]; slices.Contains(open, "--size") {
		t.Fatalf("open %v limits the mapping", open)
	}
}

// A data mover backing up through a tenant-key class would read the
// plaintext; the claim is refused, so the backup fails instead.
func TestPlanRefusesADataMoverBackupInATenantKeyClass(t *testing.T) {
	du := veleroObject("DataUpload", "backup-1", "du-uid", map[string]any{"sourceNamespace": "tenant-a"})
	backup := veleroPVC("backup-1", tenantKeyClass, "DataUpload", "backup-1", "du-uid")

	e := newTestEnv(t, []runtime.Object{tenantKeySC(nil), backup}, du)
	e.backend.props["pvc-src"] = tenantKeyProps("tenant-a", "ready", "u-1")
	e.backend.snaps["snap-1"] = &volume.Snapshot{SnapshotId: volume.SnapshotId{SourceName: "pvc-src"}}

	_, err := e.d.planEncryption(context.Background(), createReq("cozy-velero", "backup-1", snapshotSource("snap-1")), params(t, "encryption", "tenant-key"), "", false)
	wantReason(t, err, codes.FailedPrecondition, ReasonDataMoverRefused)
}

func TestStageChecksTheKeyState(t *testing.T) {
	for name, tc := range map[string]struct {
		check  bool
		labels map[string]string
		noNS   bool
		code   codes.Code
		reason string
	}{
		"check off, locked": {labels: map[string]string{LabelEncryptionState: "Locked"}},
		"no label":          {check: true},
		"active":            {check: true, labels: map[string]string{LabelEncryptionState: "Active"}},
		"locked":            {check: true, labels: map[string]string{LabelEncryptionState: "Locked"}, code: codes.FailedPrecondition, reason: ReasonKeyLocked},
		"destroyed":         {check: true, labels: map[string]string{LabelEncryptionState: "Destroyed"}, code: codes.FailedPrecondition, reason: ReasonKeyDestroyed},
		"unknown state":     {check: true, labels: map[string]string{LabelEncryptionState: "Frozen"}, code: codes.FailedPrecondition},
		"namespace unread":  {check: true, noNS: true, code: codes.Unavailable},
	} {
		t.Run(name, func(t *testing.T) {
			e := newNodeEnv(t, luks.PhaseNew)
			e.d.encryption.checkKeyState = tc.check
			e.backend.props[testVolume][PropEncryptionOwner] = "tenant-a"

			if !tc.noNS {
				ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant-a", Labels: tc.labels}}
				if _, err := e.kube.CoreV1().Namespaces().Create(context.Background(), ns, metav1.CreateOptions{}); err != nil {
					t.Fatal(err)
				}
			}

			_, err := e.d.NodeStageVolume(context.Background(), stageReq(keySecret(), false))

			if tc.code == codes.OK {
				if err != nil {
					t.Fatal(err)
				}

				return
			}

			if tc.reason != "" {
				wantStageReason(t, err, tc.code, tc.reason)
			} else {
				wantCode(t, err, tc.code)
			}

			if len(e.host.Calls) != 0 {
				t.Fatalf("commands ran for a refused key: %v", e.host.Subcommands())
			}
		})
	}
}
