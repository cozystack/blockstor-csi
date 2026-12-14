# Tenant-key encryption

A StorageClass with `blockstor.cozystack.io/encryption: tenant-key` gives volumes that are encrypted with the key of the namespace their PVC lives in. The storage provisions plain resources; the node plugin opens LUKS2 above the volume's device (DRBD, or the storage-layer device of a class without DRBD) on the node where the volume is attached, so replicas, resync, diskless attach and the storage pool carry only ciphertext. kubelet delivers the key as the node-stage Secret. No other component reads a tenant Secret, and the storage stays plain LINSTOR: nothing here depends on blockstor.

The mode has its own parameter, outside `linstor.csi.linbit.com/`, because other tools parse that namespace with the upstream rules: the piraeus-operator admission webhook reads `linstor.csi.linbit.com/encryption` as a boolean and refuses a class that sets it to anything else. That parameter keeps its upstream meaning (LINSTOR's own LUKS layer).

## StorageClass

```yaml
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: replicated-tenant-key
  labels:
    encryption.cozystack.io/mode: tenant-key
  annotations:
    # Copies into this class go through CDI's host-assisted copy, see below.
    cdi.kubevirt.io/clone-strategy: copy
provisioner: linstor.csi.linbit.com
parameters:
  linstor.csi.linbit.com/storagePool: "data"
  linstor.csi.linbit.com/autoPlace: "3"
  linstor.csi.linbit.com/layerList: "drbd storage"
  linstor.csi.linbit.com/allowRemoteVolumeAccess: "true"
  blockstor.cozystack.io/encryption: "tenant-key"
  csi.storage.k8s.io/node-stage-secret-name: default.encryption-key
  csi.storage.k8s.io/node-stage-secret-namespace: ${pvc.namespace}
  csi.storage.k8s.io/node-expand-secret-name: default.encryption-key
  csi.storage.k8s.io/node-expand-secret-namespace: ${pvc.namespace}
volumeBindingMode: Immediate
allowVolumeExpansion: true
```

The driver reads only the parameters; the label is for discovery by UIs and integrators. CreateVolume refuses (`InvalidArgument`) a tenant-key class whose node-stage Secret namespace is anything but `${pvc.namespace}`, one without a node-stage Secret, `luks` in the layer list, ReadWriteMany filesystem volumes and consistency groups, and any value of `blockstor.cozystack.io/encryption` other than `tenant-key` and `raw-ciphertext`. It needs `--extra-create-metadata` on external-provisioner (`FailedPrecondition` otherwise).

The message of each such refusal starts with a stable reason word and a colon, `<Reason>: <message>`; external-provisioner copies it into the claim's `ProvisioningFailed` event, so tools can match on the word. The gRPC codes are unchanged.

| Reason | Code | When |
|---|---|---|
| `KeyBoundary` | `InvalidArgument` | a block clone or restore whose source and target differ in encryption mode or key namespace |
| `SourceEncryptionUnknown` | `FailedPrecondition` | the driver cannot tell whether the source is encrypted |
| `EncryptionNotEnabled` | `FailedPrecondition` | the class asks for a mode this driver does not run |
| `InvalidTenantKeyClass` | `InvalidArgument` | no node-stage Secret, a fixed Secret namespace, or `luks` in the layer list |
| `UnsupportedAccessMode` | `InvalidArgument` | a ReadWriteMany filesystem volume, or a raw-ciphertext filesystem volume |
| `PVCNamespaceMissing` | `FailedPrecondition` | external-provisioner runs without `--extra-create-metadata` |

A class with `layerList: storage` works the same way: LUKS opens above the zvol or LV the storage layer hands out, under the same rules. Only the check whether another node holds the volume differs, since there is no DRBD to ask.

`blockstor.cozystack.io/encryption: raw-ciphertext` makes a class for block copies of tenant-key volumes that are staged without opening LUKS, for backups; see below.

## Key Secret

The key is a random 32-byte key-encryption key (KEK). It is made once, when the namespace's key is first set, and never changes while the key exists. The Secret holds it wrapped:

| Data key | Meaning |
|---|---|
| `kek-id` | stable ID of the KEK |
| `wrapped-kek` | base64 of a 12-byte nonce followed by AES-256-GCM(wrapKey, KEK), with `kek-id` as additional data |
| `wrap-key` | base64 of the 32-byte wrapKey |
| `salt` | base64 of the salt wrapKey was derived with; the node plugin ignores it |
| `wrap` | how wrapKey was derived, `passphrase` or `raw-key`; the node plugin ignores it |

The API that owns the key derives wrapKey once, when the tenant sets a passphrase or a raw key: Argon2id(passphrase, salt; 3 passes, 64 MiB, 4 lanes, 32 bytes) for a passphrase, HKDF-SHA256(raw key, salt, info `cozystack.io/tenant-kek-wrap/v1`, 32 bytes) for a raw key. It stores the result and discards the passphrase or raw key, so neither ever reaches the cluster's storage or a node. `salt` and `wrap` let the API tell a repeated `set` of the same secret from a new one. Every value is text, because kubelet hands the Secret to the plugin as protobuf strings and refuses bytes that are not UTF-8. `pkg/luks/keys_test.go` unwraps the golden `wrapped-kek` values from `wrap-key` alone.

The node plugin decodes wrapKey, unwraps the KEK, opens or formats the volume with it and wipes both. It derives nothing. A Secret without `wrap-key`, such as one carrying a `passphrase` or `raw-key` instead, is refused at stage with `FailedPrecondition` and nothing is formatted. A new tenant secret re-wraps the same KEK under a new wrapKey: no header changes, no per-volume work, and it works with volumes open, during live migration, and for snapshots and ciphertext backups made before. Deleting the Secret deletes the only copy of the KEK, after which nothing opens the volumes again; a backup of the Secret (an etcd backup, for instance) keeps the key alive until it expires.

## What the node plugin does

The plugin advertises `STAGE_UNSTAGE_VOLUME`. Staging is a no-op for every volume that is not tenant-key; those are published straight from their device as before. For tenant-key volumes:

- `NodeStageVolume` opens the device as `/dev/mapper/bcsi-<volume>`. A mapper of that name is reused only if it is LUKS2 and maps that device. A header is opened with the KEK; its UUID and the ID of its KEK must match the ones recorded, so a volume of a destroyed key is refused with both key IDs named. A device without a header is formatted only if its recorded phase is `new` (or `formatting`, a first attempt that never finished) and blkid finds nothing on it; `formatting` is recorded before `luksFormat`. A volume recorded as formatted whose header is gone is refused, never formatted again. A filesystem volume gets its filesystem on the mapper (LINSTOR does not create one for these volumes; it would land below LUKS).
- A format runs only when no other node holds the volume: no DRBD peer is Primary (`drbdsetup status`, DRBD devices only), LINSTOR reports no other node `InUse`, and `allow-two-primaries` is not set on the resource definition. Otherwise a new volume waits (`Unavailable`); an existing one is opened, which is what a live-migration target needs.
- Mappers are opened with `--allow-discards`, so space freed in the volume returns to thin storage. Whoever reads the backing device sees which blocks are free; the data is what this protects.
- Every open and close of a mapper records an event on the claim, `TenantKeyVolumeOpened` or `TenantKeyVolumeClosed`, with the node and the KEK ID and never key material. Events are best effort: without a ServiceAccount token or RBAC the plugin logs them and carries on.
- `NodePublishVolume` mounts or binds the mapper. It never falls back to the raw device of a tenant-key volume that is not open.
- `NodeUnstageVolume` closes the mapper. `NodeExpandVolume` waits until the device has grown by the requested size plus the header, then runs `cryptsetup resize` and grows the filesystem. Mappers are opened with `--disable-keyring`, so resize needs no key.
- A missing or malformed Secret, or one whose wrapping secret does not unwrap its KEK, fails the stage with `FailedPrecondition` before anything is touched; kubelet itself keeps the pod in `ContainerCreating` while the Secret does not exist.
- All binaries run with `DM_DISABLE_UDEV=1`: inside a container that shares the host's `/run/udev` (Talos), cryptsetup otherwise waits forever for a udev cookie. cryptsetup keeps its locks in `/run/cryptsetup`, which must be writable (a hostPath, so the locks are shared with every other cryptsetup on the node).

## State on the resource definition

| Property | Meaning |
|---|---|
| `Aux/tenant-key.cozystack.io/mode` | `tenant-key` or `raw-ciphertext` |
| `Aux/tenant-key.cozystack.io/owner-namespace` | namespace whose key the volume is under |
| `Aux/tenant-key.cozystack.io/phase` | `new`, `formatting`, `formatted`, `ready`, `raw-restore` |
| `Aux/tenant-key.cozystack.io/luks-uuid` | UUID of the header, once known |
| `Aux/tenant-key.cozystack.io/kek-id` | ID of the KEK the keyslot opens with, once known |
| `Aux/tenant-key.cozystack.io/mkfs-params` | mkfs options from the class, applied on the mapper |
| `Aux/tenant-key.cozystack.io/reserve-bytes` | space provisioned above the reported capacity; expansion keeps it |
| `Aux/tenant-key.cozystack.io/size-bytes` | the size the mapper exposes: the request, updated on expansion |

`-` stands for an empty value. The prefix avoids the words blockstor's REST API redacts in property names (`encrypt`, `secret`, `passphrase`).

## Sizes

The payload starts at a fixed 32 MiB (`luksFormat --offset`): left to itself, cryptsetup aligned it there anyway on the devices measured, and a fixed offset keeps it independent of the device and of the cryptsetup version. A tenant-key volume is provisioned 33 MiB above the request, reports the request, and its mapper exposes exactly the request (`cryptsetup open --size`, rounded up to 4 KiB), however the storage rounded the device up. A copy of a tenant-key volume therefore fits into any volume of the same request. A snapshot reports the same size as its source, so it restores into a claim of the source's size, and a restore does not grow from one generation to the next.

The other direction depends on the plain volume. DRBD on a zvol exposes a few KiB more than was asked for (8 KiB per GiB-sized request on the stand), and a block copy reads the whole device, so a copy of such a plain volume needs a tenant-key target that much larger than the source's request. No driver-side size can match both: the slack of a plain volume depends on its own size, pool and DRBD settings.

## Clones, snapshots, golden images, backups

A block clone or snapshot restore carries the source's LUKS header, so it is right only when source and target are under the same key. The driver allows exactly those and refuses every other one with `InvalidArgument`:

| Source | Target | CreateVolume |
|---|---|---|
| tenant key of namespace A | tenant-key, owned by A | block clone; the header, its UUID and KEK ID come along |
| tenant key of A | `raw-ciphertext`, owned by A | block clone (Velero backups) |
| `raw-ciphertext` of A | tenant-key, owned by A | block clone, the header is the original's |
| plain | plain | block clone, as in linstor-csi |
| anything else (plain into a tenant key or into `raw-ciphertext`, A into B, a tenant key or ciphertext into plain) | | refused: the message names the source's key and points to a pod-based copy (CDI's copy clone or a volume populator), and for a snapshot source to restore it into a class with the same key first |

The decision rests on what the source recorded about itself, its `mode`, `owner-namespace` and `kek-id` properties, never on class names. A snapshot is judged by the properties its source had when it was cut (LINSTOR keeps them with the snapshot), so it keeps its key after the source volume is deleted; only when the backend recorded nothing does the driver read the live source. CreateVolume cannot see which KEK the target namespace holds now, since only kubelet reads key Secrets; a copy within one namespace inherits the source's KEK ID, and the node refuses it if the namespace's key was destroyed and set again since.

Copies across a key boundary are CDI's host-assisted copy. CDI picks the clone strategy from the profile of the target class (`planner.go:330-344` in CDI v1.66.1); `cdi.kubevirt.io/clone-strategy: copy` on the tenant-key class makes every DataVolume clone into it a copy: CDI creates an empty claim `tmp-pvc-<uid>` with the target's class in the source namespace, a source pod reads the source and an upload pod writes into the new volume, then CDI rebinds the volume to the target claim. The driver sees an empty CreateVolume, formats a fresh LUKS2 header with a fresh volume key at the first stage, and the data arrives through the mapper. Golden images in `cozy-public` reach tenant-key disks this way, and so do clones from one tenant into another, which CDI authorises with its clone token.

The new volume belongs to the namespace of the target claim, not to the namespace its claim was created in. The driver follows a CDI clone claim (annotation `cdi.kubevirt.io/storage.populator.kind: VolumeCloneSource`) in any namespace to its target: the target PVC named by `cdi.kubevirt.io/events.source` must have the UID in the claim's `cdi.kubevirt.io/OwnedByUID` label, take its data from a `VolumeCloneSource` in the claim's namespace (`cdi.kubevirt.io/dataSourceNamespace`), use the same class, and that `VolumeCloneSource` must be owned by a DataVolume in the target namespace; a host-assisted claim's `k8s.io/CloneRequest` must name a source in its own namespace. Velero's claims in its namespace take the namespace of the owning `DataUpload` or `DataDownload`. A claim in `--encryption-platform-namespaces` (default `cozy-public,cozy-velero`) must be one of these. Anything that does not match is refused with `FailedPrecondition`. The driver returns the owner in the volume context as `linstor.csi.linbit.com/secret-namespace`.

The PV's Secret reference is fixed when the PV is written, from the namespace of the claim that created it. The external-provisioner patch in [`external-provisioner/`](../external-provisioner) makes references templated on `${pvc.namespace}` take the driver's answer instead, for claims in allowlisted namespaces and for CDI clone claims:

```
--driver-resolved-secret-namespaces=cozy-public,cozy-velero
--driver-resolved-secret-namespace-key=linstor.csi.linbit.com/secret-namespace
```

Without them, a host-assisted copy's PV names the source namespace's Secret: the upload pod stages the volume with the wrong key (or none), and after the rebind the tenant cannot open it.

Backups:

- A `raw-ciphertext` class holds block copies of tenant-key volumes that are staged without opening LUKS. Mapped to the tenant-key class in Velero's node-agent `backupPVC` configuration (with `readOnly: true`), the data mover backs up ciphertext, header included; it is useless without the tenant's key, and deleting the key shreds it too. Without that mapping the data mover would open the volume with the tenant's key and back up plaintext. Filesystem volumes cannot be backed up this way.
- A raw-ciphertext volume is always published read-only, and its device is marked read-only on the node: nothing legitimate writes into it, and a write destroys the ciphertext. Anyone who can still write to the device (a privileged pod on the node, the storage itself) can destroy a backup copy in the same way; the copy protects confidentiality, not integrity.
- A Velero restore target in a tenant-key class is recorded as `raw-restore`: it is staged without LUKS while it has no header, so the data mover writes the backed-up ciphertext; once a header is there, it is opened like any other volume. The KEK never changes, so a backup opens with the namespace's key for as long as the key exists.

## On-disk format

| | |
|---|---|
| keyslot | one, PBKDF2-SHA256 with 1000 iterations (the minimum): its key file is the random 32-byte KEK, so stretching buys nothing and would slow every stage |
| header | LUKS2, `--luks2-metadata-size 16k --luks2-keyslots-size 16352k`, payload at 32 MiB (`--offset 65536`) |
| cipher | `aes-xts-plain64`, 512-bit volume key, random per volume |
| discards | passed through (`--allow-discards` on every open) |
| sector size | cryptsetup's choice |

## Admission

[`deploy/tenant-key/admission.yaml`](../deploy/tenant-key/admission.yaml) is a ValidatingAdmissionPolicy with its parameters: a PVC or a DataVolume in a tenant-key class is refused outside a tenant namespace, unless CDI or Velero creates it, so the claim does not wait for a CreateVolume the driver refuses. A policy is enough because the rule needs only the new object, its namespace and the requester; a webhook would add a TLS-serving component whose outage blocks every claim. Admission cannot see the class of a clone's source; block clones across keys are kept away by the `copy` strategy on the tenant-key class, and the driver refuses whatever still arrives, with the reason in an event on the claim that CDI copies to the DataVolume's.

## Deployment

- Image: `ghcr.io/cozystack/blockstor-csi`, with cryptsetup, blkid and drbdsetup. Patched provisioner: `ghcr.io/cozystack/blockstor-csi-provisioner`.
- Controller RBAC in addition to linstor-csi's is in [`deploy/tenant-key/rbac.yaml`](../deploy/tenant-key/rbac.yaml): `get` on PVCs, StorageClasses, `volumeclonesources.cdi.kubevirt.io`, `datauploads.velero.io` and `datadownloads.velero.io`. No Secret access.
- The node plugin needs `/run/cryptsetup` writable (hostPath), and for the events a ServiceAccount token with the node rules in the same file: `get` on PersistentVolumes, `create` and `patch` on events. With a token the plugin also starts the controller's watchers (RWX block validation, VolumeSnapshotClass handling) unless the node runs with `--disable-rwx-block-validation --enable-volume-snapshot-classes=false`; a node never uses them, so pass both flags and the rules above are complete. Without the flags it also needs `list` and `watch` on PersistentVolumes and VolumeSnapshotClasses. Either way it never waits for those caches to start: RWX block validation refuses an attachment until its cache has synced, so the attacher retries.
- Rolling back to linstor-csi once a tenant-key volume exists is not supported: linstor-csi would publish the LUKS device itself.

## Testing

`go test ./pkg/...` runs the key format against golden vectors, the node-side state machine against a fake cryptsetup and blkid (`pkg/luks/lukstest`), and the controller's checks and owner resolution against fake LINSTOR and Kubernetes clients; the provisioner patch has its own tests. `hack/e2e-tenant-key.sh` runs on a real cluster and writes key Secrets with `hack/tenant-key-secret`: ciphertext on DRBD, one keyslot with the payload at 32 MiB and discards on, an open event, restart, a volume provisioned before its key, a change of the wrap key that leaves the header alone, block clones refused into a plain class and across keys, a read-only ciphertext copy that carries the header, CDI copies of a plain volume and into another tenant, lock on key deletion, and with the matching variables set, a snapshot restored at the source's size and a class without DRBD.
