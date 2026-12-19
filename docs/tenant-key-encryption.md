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
| `InvalidTenantKeyClass` | `InvalidArgument` | an unknown `blockstor.cozystack.io/encryption` value, no node-stage Secret, a fixed Secret namespace, or `luks` in the layer list |
| `UnsupportedAccessMode` | `InvalidArgument` | a ReadWriteMany filesystem volume, or a raw-ciphertext filesystem volume |
| `PVCNamespaceMissing` | `FailedPrecondition` | external-provisioner runs without `--extra-create-metadata` |
| `DataMoverRefused` | `FailedPrecondition` | a Velero data mover backup claim (owned by a DataUpload) in a tenant-key class, which would back up plaintext |

A class with `layerList: storage` works the same way: LUKS opens above the zvol or LV the storage layer hands out, under the same rules. Only the check whether another node holds the volume differs, since there is no DRBD to ask.

`blockstor.cozystack.io/encryption: raw-ciphertext` makes a class for block copies of tenant-key volumes that are staged without opening LUKS, for backups; see below.

## Key Secret

The key is a random 32-byte key-encryption key (KEK), the key file of every volume's only keyslot. It reaches the node in one of two ways, and the Secret names which by the keys it holds: `kek` for a local key, `wrapped-kek` for a key held by the tenant's KMS. A Secret with both or neither is refused with `KeyMalformed`. Values are text, because kubelet hands the Secret to the plugin as protobuf strings and refuses bytes that are not UTF-8. Who writes the Secret (an operator, External Secrets Operator, a platform controller) is not the driver's concern.

A local key:

| Data key | Meaning |
|---|---|
| `kek-id` | stable ID of the KEK |
| `kek` | standard base64 of the 32-byte KEK |

A KMS key:

| Data key | Meaning |
|---|---|
| `kek-id` | stable ID of the KEK |
| `wrapped-kek` | the ciphertext of the KEK exactly as the KMS returned it, such as `vault:v1:...` |
| `kms-address` | base URL of a transit-compatible KMS (OpenBao, Vault); `https` only |
| `kms-key` | name of the transit key |
| `kms-token` | a token allowed `decrypt` on that key, and nothing else |
| `kms-mount` | optional: where the transit engine is mounted, `transit` by default |
| `kms-namespace` | optional: sent as `X-Vault-Namespace` |
| `kms-ca` | optional: PEM of the CAs to trust for the KMS; the system roots otherwise |

For a local key the node plugin decodes `kek`. For a KMS key it calls `POST {kms-address}/v1/{kms-mount}/decrypt/{kms-key}` with `X-Vault-Token` and `{"ciphertext": wrapped-kek}` on every stage, with a 10 second timeout and without following redirects, and takes the KEK from `data.plaintext`. Either way it opens or formats the volume with the KEK and wipes it; the KEK is never logged, and every request log masks the Secret's values. A KMS that refuses the token (HTTP 403, or "permission denied") fails the stage with `KmsAccessDenied`, anything else that keeps the KEK from arriving with `KmsDecryptFailed`; nothing is formatted in either case. Revoking the token is how a tenant locks its volumes: the ones open stay open until they close, and none opens again until the Secret carries a token the KMS accepts.

A volume formatted with a KMS key records `{kek-id, wrapped-kek}` in its LUKS2 header as a token of type `cozystack-kek`. The token names no keyslot and opens nothing by itself; it makes the header say which key opens it and how to get that key back from the KMS, for instance after a restore elsewhere. When the KMS re-wraps the KEK (a transit key rotation followed by `rewrap`) and the Secret carries the new ciphertext, the next stage replaces the token, and only after the KEK has opened the header. A header whose token names another KEK ID is refused with `KeyMismatch`.

The KEK itself never changes while the key exists: there is no rotation of the KEK, and a new key means a pod-based copy into a new volume under it. Deleting a local key's Secret deletes the only copy of the KEK, after which nothing opens the volumes again; a backup of the Secret (an etcd backup, for instance) keeps the key alive until it expires. A KMS key lives as long as the KMS keeps the transit key.

## What the node plugin does

The plugin advertises `STAGE_UNSTAGE_VOLUME`. Staging is a no-op for every volume that is not tenant-key; those are published straight from their device as before. For tenant-key volumes:

- `NodeStageVolume` opens the device as `/dev/mapper/bcsi-<volume>`. A mapper of that name is reused only if it is LUKS2 and maps that device. A header is opened with the KEK; its UUID and the ID of its KEK must match the ones recorded, so a volume of a destroyed key is refused with both key IDs named. A device without a header is formatted only if its recorded phase is `new` (or `formatting`, a first attempt that never finished) and blkid finds nothing on it; `formatting` is recorded before `luksFormat`. A volume recorded as formatted whose header is gone is refused, never formatted again. A filesystem volume gets its filesystem on the mapper (LINSTOR does not create one for these volumes; it would land below LUKS).
- A format runs only when no other node holds the volume: no DRBD peer is Primary (`drbdsetup status`, DRBD devices only), LINSTOR reports no other node `InUse`, and `allow-two-primaries` is not set on the resource definition. Otherwise a new volume waits (`Unavailable`); an existing one is opened, which is what a live-migration target needs.
- Mappers are opened with `--allow-discards`, so space freed in the volume returns to thin storage. Whoever reads the backing device sees which blocks are free; the data is what this protects.
- Every open and close of a mapper records an event on the claim, `TenantKeyVolumeOpened` or `TenantKeyVolumeClosed`, with the node and the KEK ID and never key material. Events are best effort: without a ServiceAccount token or RBAC the plugin logs them and carries on.
- `NodePublishVolume` mounts or binds the mapper. It never falls back to the raw device of a tenant-key volume that is not open.
- `NodeUnstageVolume` closes the mapper. `NodeExpandVolume` waits until the device has grown by the requested size plus the header, then runs `cryptsetup resize` and grows the filesystem. Mappers are opened with `--disable-keyring`, so resize needs no key.
- A missing or malformed Secret fails the stage with `FailedPrecondition` before anything is touched; kubelet itself keeps the pod in `ContainerCreating` while the Secret does not exist.
- All binaries run with `DM_DISABLE_UDEV=1`: inside a container that shares the host's `/run/udev` (Talos), cryptsetup otherwise waits forever for a udev cookie. cryptsetup keeps its locks in `/run/cryptsetup`, which must be writable (a hostPath, so the locks are shared with every other cryptsetup on the node).

Key refusals start their message with a stable reason word, `<Reason>: <message>`, which kubelet carries into the pod's `FailedMount` event. Other refusals of the stage carry no reason word.

| Reason | Code | When |
|---|---|---|
| `KeyMalformed` | `FailedPrecondition` | the Secret has both `kek` and `wrapped-kek` or neither, lacks `kek-id`, a `kek` that is base64 of 32 bytes, or for a KMS key the token, an `https` address or the key name |
| `KeyMismatch` | `FailedPrecondition` | the volume or its header token is recorded under another KEK ID, or the KEK opens no keyslot of the header |
| `KmsAccessDenied` | `PermissionDenied` | the KMS refused the token: revoked, expired, or without `decrypt` on the key |
| `KmsDecryptFailed` | `Unavailable` | the KMS was not reached in time, answered with another error, or returned no 32-byte key |
| `KeyLocked` | `FailedPrecondition` | with `--check-encryption-state`, the owner namespace is labeled `namespace.cozystack.io/encryption-state: Locked` |
| `KeyDestroyed` | `FailedPrecondition` | with `--check-encryption-state`, the owner namespace is labeled `namespace.cozystack.io/encryption-state: Destroyed` |

With `--check-encryption-state` (off by default) the node plugin reads that label of the volume's owner namespace before it fetches the key, so a locked tenant's KMS is not even asked. A namespace without the label, or with `Active`, stages as before. The check fails closed: a namespace it cannot read stops the stage with `Unavailable`, a value it does not know with `FailedPrecondition`. It needs `get` on namespaces, in its own ClusterRole in [`deploy/tenant-key/rbac.yaml`](../deploy/tenant-key/rbac.yaml) to be bound only when the flag is on.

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

`-` stands for an empty value. The prefix avoids the words blockstor's REST API redacts in property names (`encrypt`, `secret`, `passphrase`).

## Sizes

The payload starts at a fixed 32 MiB (`luksFormat --offset`): left to itself, cryptsetup aligned it there anyway on the devices measured, and a fixed offset keeps it independent of the device and of the cryptsetup version. A tenant-key volume is provisioned 33 MiB above the request and reports the request, so its payload is never smaller than a plain volume of the same request, whatever the storage rounds to: a copy of a plain image into a tenant-key volume of the image's size fits. A snapshot reports the same user-visible size as its source, so it restores into a claim of the source's size, and a restore does not grow from one generation to the next.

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

- A `raw-ciphertext` class holds block copies of tenant-key volumes that are staged without opening LUKS. Mapped to the tenant-key class in Velero's node-agent `backupPVC` configuration (with `readOnly: true`), the data mover backs up ciphertext, header included; it is useless without the tenant's key, and deleting the key shreds it too. Without that mapping the data mover would open the volume with the tenant's key and back up plaintext, so the driver refuses its backup claim in a tenant-key class (`DataMoverRefused`) and the backup fails instead. Filesystem volumes cannot be backed up this way.
- A raw-ciphertext volume is always published read-only, and its device is marked read-only on the node: nothing legitimate writes into it, and a write destroys the ciphertext. Anyone who can still write to the device (a privileged pod on the node, the storage itself) can destroy a backup copy in the same way; the copy protects confidentiality, not integrity.
- A Velero restore target in a tenant-key class is recorded as `raw-restore`: it is staged without LUKS while it has no header, so the data mover writes the backed-up ciphertext; once a header is there, it is opened like any other volume. The KEK never changes, so a backup opens with the namespace's key for as long as the key exists.

## On-disk format

| | |
|---|---|
| keyslot | one, PBKDF2-SHA256 with 1000 iterations (the minimum): its key file is the random 32-byte KEK, so stretching buys nothing and would slow every stage |
| header | LUKS2, `--luks2-metadata-size 16k --luks2-keyslots-size 16352k`, payload at 32 MiB (`--offset 65536`) |
| cipher | `aes-xts-plain64`, 512-bit volume key, random per volume |
| discards | passed through (`--allow-discards` on every open) |
| token | for a KMS key, one `cozystack-kek` token with `kek-id` and `wrapped-kek`, bound to no keyslot |
| sector size | cryptsetup's choice |

## Admission

[`deploy/tenant-key/admission.yaml`](../deploy/tenant-key/admission.yaml) is a ValidatingAdmissionPolicy with its parameters: a PVC or a DataVolume in a tenant-key class is refused outside a tenant namespace, unless CDI or Velero creates it, so the claim does not wait for a CreateVolume the driver refuses. A policy is enough because the rule needs only the new object, its namespace and the requester; a webhook would add a TLS-serving component whose outage blocks every claim. Admission cannot see the class of a clone's source; block clones across keys are kept away by the `copy` strategy on the tenant-key class, and the driver refuses whatever still arrives, with the reason in an event on the claim that CDI copies to the DataVolume's.

## Deployment

- Image: `ghcr.io/cozystack/blockstor-csi`, with cryptsetup, blkid and drbdsetup. Patched provisioner: `ghcr.io/cozystack/blockstor-csi-provisioner`.
- Controller RBAC in addition to linstor-csi's is in [`deploy/tenant-key/rbac.yaml`](../deploy/tenant-key/rbac.yaml): `get` on PVCs, StorageClasses, `volumeclonesources.cdi.kubevirt.io`, `datauploads.velero.io` and `datadownloads.velero.io`. No Secret access.
- The node plugin needs `/run/cryptsetup` writable (hostPath), and for the events a ServiceAccount token with the node rules in the same file: `get` on PersistentVolumes, `create` and `patch` on events. With a token the plugin also starts the controller's watchers (RWX block validation, VolumeSnapshotClass handling) unless the node runs with `--disable-rwx-block-validation --enable-volume-snapshot-classes=false`; a node never uses them, so pass both flags and the rules above are complete. Without the flags it also needs `list` and `watch` on PersistentVolumes and VolumeSnapshotClasses. Either way it never waits for those caches to start: RWX block validation refuses an attachment until its cache has synced, so the attacher retries.
- With KMS keys, the node plugin needs HTTPS egress to every tenant KMS it is pointed at; a plugin on the host network connects from the node's address, so that is what a KMS allowlist sees. The Secret names the address, so whoever may write a tenant's key Secret chooses where the node sends that tenant's token.
- Rolling back to linstor-csi once a tenant-key volume exists is not supported: linstor-csi would publish the LUKS device itself.

## Testing

`go test ./pkg/...` runs the key format, the KMS client against a fake transit endpoint over TLS (success, denied, server errors, timeout, malformed responses and Secrets), the node-side state machine against a fake cryptsetup and blkid (`pkg/luks/lukstest`), and the controller's checks and owner resolution against fake LINSTOR and Kubernetes clients; the provisioner patch has its own tests. `hack/e2e-tenant-key.sh` runs on a real cluster and writes key Secrets with `hack/tenant-key-secret`: ciphertext on DRBD, one keyslot with the payload at 32 MiB and discards on, an open event, restart, a volume provisioned before its key, block clones refused into a plain class and across keys, a read-only ciphertext copy that carries the header, CDI copies of a plain volume and into another tenant, a KMS key from an OpenBao dev server whose wrapped KEK lands in the header token and whose revoked token fails the next stage with `KmsAccessDenied`, lock on key deletion, and with the matching variables set, a snapshot restored at the source's size and a class without DRBD.
