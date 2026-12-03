# Tenant-key encryption

A StorageClass with `linstor.csi.linbit.com/encryption: tenant-key` gives volumes that are encrypted with the key of the namespace their PVC lives in. The storage provisions plain DRBD resources; the node plugin opens LUKS2 above the DRBD device on the node where the volume is attached, so replicas, resync and diskless attach carry only ciphertext. kubelet delivers the key as the node-stage Secret. No other component reads a tenant Secret, and the storage stays plain LINSTOR: nothing here depends on blockstor.

## StorageClass

```yaml
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: replicated-tenant-key
  annotations:
    # Copies into this class go through CDI's host-assisted copy, see below.
    cdi.kubevirt.io/clone-strategy: copy
provisioner: linstor.csi.linbit.com
parameters:
  linstor.csi.linbit.com/storagePool: "data"
  linstor.csi.linbit.com/autoPlace: "3"
  linstor.csi.linbit.com/layerList: "drbd storage"
  linstor.csi.linbit.com/allowRemoteVolumeAccess: "true"
  linstor.csi.linbit.com/encryption: "tenant-key"
  csi.storage.k8s.io/node-stage-secret-name: default.encryption-key
  csi.storage.k8s.io/node-stage-secret-namespace: ${pvc.namespace}
  csi.storage.k8s.io/node-expand-secret-name: default.encryption-key
  csi.storage.k8s.io/node-expand-secret-namespace: ${pvc.namespace}
volumeBindingMode: Immediate
allowVolumeExpansion: true
```

CreateVolume refuses (`InvalidArgument`) a tenant-key class whose node-stage Secret namespace is anything but `${pvc.namespace}`, one without a node-stage Secret, `luks` in the layer list, ReadWriteMany filesystem volumes and consistency groups. It needs `--extra-create-metadata` on external-provisioner (`FailedPrecondition` otherwise).

`linstor.csi.linbit.com/encryption: raw-ciphertext` makes a class for block copies of tenant-key volumes that are staged without opening LUKS. Map the tenant-key class to it in Velero's node-agent `backupPVC` configuration and the data mover backs up ciphertext, header included; the backup is then useless without the tenant's passphrase and salt, and deleting the key shreds it too. Filesystem volumes cannot be backed up this way.

## Key Secret

| Data key | Meaning |
|---|---|
| `passphrase` | current passphrase |
| `passphrase.<keyID>` | an earlier passphrase, kept while a volume still needs it |
| `salt` | at least 16 random bytes (cozystack-api writes 32), fixed while the key exists |
| `key-id` | public ID of the current version (optional, see below) |

The keyslot key of every version is HKDF-SHA256(passphrase, salt, info `cozystack.io/tenant-key/v1`), 32 bytes, passed to cryptsetup on stdin or through a pipe. Each volume's LUKS2 header holds a random volume key; Argon2id protects the keyslot. Deleting the Secret deletes the salt, after which no passphrase opens the volumes again.

`key-id` is an addition to the canonical Secret of the design: kubelet passes a node-stage Secret's data but not its annotations, so without it the node cannot name the version a volume was rotated to. Without `key-id` the volume records the version as `unknown`, which keeps every retired version in use.

## What the node plugin does

The plugin now advertises `STAGE_UNSTAGE_VOLUME`. Staging is a no-op for every volume that is not tenant-key; those are published straight from DRBD as before. For tenant-key volumes:

- `NodeStageVolume` opens `/dev/drbdN` as `/dev/mapper/bcsi-<volume>`. A mapper of that name is reused only if it is LUKS2 and maps that DRBD device. A header is opened with the current version, or a retired one; its UUID must match the one recorded. A device without a header is formatted only if its recorded phase is `new` (or `formatting`, a first attempt that never finished) and blkid finds nothing on it; `formatting` is recorded before `luksFormat`. A volume recorded as formatted whose header is gone is refused, never formatted again. A filesystem volume gets its filesystem on the mapper (LINSTOR does not create one for these volumes; it would land below LUKS).
- Header changes (format, rotation) run only when no other node holds the volume: no DRBD peer is Primary (`drbdsetup status`), LINSTOR reports no other node `InUse`, and `allow-two-primaries` is not set on the resource definition. Otherwise a new volume waits (`Unavailable`) and an existing one is only opened, which is what a live-migration target needs.
- Rotation: when the current version has no keyslot, it is added with the version that opened the header and the retired version's keyslot is removed; keyslots of other retired versions in the Secret are removed too, keyslots nothing in the Secret opens are kept.
- `NodePublishVolume` mounts or binds the mapper. It never falls back to the DRBD device of a tenant-key volume that is not open.
- `NodeUnstageVolume` closes the mapper. `NodeExpandVolume` waits until the DRBD device has grown by the requested size plus the header, then runs `cryptsetup resize` and grows the filesystem. Mappers are opened with `--disable-keyring`, so resize needs no key.
- A missing or malformed Secret fails the stage with `FailedPrecondition` before anything is touched; kubelet itself keeps the pod in `ContainerCreating` while the Secret does not exist.
- All binaries run with `DM_DISABLE_UDEV=1`: inside a container that shares the host's `/run/udev` (Talos), cryptsetup otherwise waits forever for a udev cookie.

## State on the resource definition

| Property | Meaning |
|---|---|
| `Aux/tenant-key.cozystack.io/mode` | `tenant-key` or `raw-ciphertext` |
| `Aux/tenant-key.cozystack.io/owner-namespace` | namespace whose key the volume is under |
| `Aux/tenant-key.cozystack.io/phase` | `new`, `formatting`, `formatted`, `ready`, `raw-restore` |
| `Aux/tenant-key.cozystack.io/luks-uuid` | UUID of the header, once known |
| `Aux/tenant-key.cozystack.io/key-versions` | comma-separated key IDs the header holds; `unknown` marks an incomplete list |
| `Aux/tenant-key.cozystack.io/mkfs-params` | mkfs options from the class, applied on the mapper |
| `Aux/tenant-key.cozystack.io/reserve-bytes` | space provisioned above the reported capacity; expansion keeps it |

`-` stands for an empty value. These properties are how a controller counts the versions volumes still need (design §4 `Usage`): a retired version may be pruned once no volume of the namespace lists it and none lists `unknown`.

## Clones, snapshots, golden images, backups

A block clone or snapshot restore carries the source's LUKS header, so it is right only when source and target are under the same key. The driver allows exactly those and refuses every other one with `InvalidArgument`:

| Source | Target | CreateVolume |
|---|---|---|
| tenant key of namespace A | tenant-key, owned by A | block clone; the header, its UUID and versions come along |
| tenant key of A | `raw-ciphertext`, owned by A | block clone (Velero backups) |
| `raw-ciphertext` of A | tenant-key, owned by A | block clone, the header is the original's |
| plain | plain | block clone, as in linstor-csi |
| anything else (plain into a tenant key or into `raw-ciphertext`, A into B, a tenant key or ciphertext into plain) | | refused: the message points to a pod-based copy (CDI's copy clone or a volume populator), and for a snapshot source to restore it into a class with the same key first |

The decision rests on what the source recorded about itself at creation, its `mode` and `owner-namespace` properties, never on class names: a volume records both when it is created, and a clone or restore inherits them. A snapshot is judged by the properties its source had when it was cut (LINSTOR keeps them with the snapshot), so it keeps its key after the source volume is deleted; only when the backend recorded nothing does the driver read the live source.

Copies across a key boundary are CDI's host-assisted copy. CDI picks the clone strategy from the profile of the target class (`planner.go:330-344` in CDI v1.66.1); `cdi.kubevirt.io/clone-strategy: copy` on the tenant-key class makes every DataVolume clone into it a copy: CDI creates an empty claim `tmp-pvc-<uid>` with the target's class in the source namespace, a source pod reads the source and an upload pod writes into the new volume, then CDI rebinds the volume to the target claim. The driver sees an empty CreateVolume, formats a fresh LUKS2 header with a fresh volume key at the first stage, and the data arrives through the mapper. Golden images in `cozy-public` reach tenant-key disks this way, and so do clones from one tenant into another, which CDI authorises with its clone token.

The new volume belongs to the namespace of the target claim, not to the namespace its claim was created in. The driver follows a CDI clone claim (annotation `cdi.kubevirt.io/storage.populator.kind: VolumeCloneSource`) in any namespace to its target: the target PVC named by `cdi.kubevirt.io/events.source` must have the UID in the claim's `cdi.kubevirt.io/OwnedByUID` label, take its data from a `VolumeCloneSource` in the claim's namespace (`cdi.kubevirt.io/dataSourceNamespace`), use the same class, and that `VolumeCloneSource` must be owned by a DataVolume in the target namespace; a host-assisted claim's `k8s.io/CloneRequest` must name a source in its own namespace. Velero's claims in its namespace take the namespace of the owning `DataUpload` or `DataDownload`. A claim in `--encryption-platform-namespaces` (default `cozy-public,cozy-velero`) must be one of these. Anything that does not match is refused with `FailedPrecondition`. The driver returns the owner in the volume context as `linstor.csi.linbit.com/secret-namespace`.

The PV's Secret reference is fixed when the PV is written, from the namespace of the claim that created it. The external-provisioner patch in [`external-provisioner/`](../external-provisioner) makes references templated on `${pvc.namespace}` take the driver's answer instead, for claims in allowlisted namespaces and for CDI clone claims:

```
--driver-resolved-secret-namespaces=cozy-public,cozy-velero
--driver-resolved-secret-namespace-key=linstor.csi.linbit.com/secret-namespace
```

Without them, a host-assisted copy's PV names the source namespace's Secret: the upload pod stages the volume with the wrong key (or none), and after the rebind the tenant cannot open it.

Backups:

- `linstor.csi.linbit.com/encryption: raw-ciphertext` makes a class for block copies of tenant-key volumes that are staged without opening LUKS. Mapped to the tenant-key class in Velero's node-agent `backupPVC` configuration, the data mover backs up ciphertext, header included; deleting the key shreds the backup too. Filesystem volumes cannot be backed up this way.
- A Velero restore target in a tenant-key class is recorded as `raw-restore`: it is staged without LUKS while it has no header, so the data mover writes the backed-up ciphertext; once a header is there, it is opened like any other volume.

## On-disk format

| | |
|---|---|
| keyslot key | HKDF-SHA256(passphrase, salt, `cozystack.io/tenant-key/v1`), 32 raw bytes, fed to `cryptsetup --key-file -` |
| header | LUKS2, `--luks2-metadata-size 16k --luks2-keyslots-size 16352k`, data at 16 MiB |
| cipher | `aes-xts-plain64`, 512-bit volume key, random per volume |
| keyslot | Argon2id; memory and time from `--encryption-pbkdf-memory-kib` (default 262144) and `--encryption-iter-time-ms` (default: cryptsetup's) |
| sector size | cryptsetup's choice |

Tenant-key volumes are provisioned 32 MiB above the requested size and report only the request, so the payload under the 16 MiB header is never smaller than what was asked for.

## Admission

[`deploy/tenant-key/admission.yaml`](../deploy/tenant-key/admission.yaml) is a ValidatingAdmissionPolicy with its parameters: a PVC or a DataVolume in a tenant-key class is refused outside a tenant namespace, unless CDI or Velero creates it, so the claim does not wait for a CreateVolume the driver refuses. A policy is enough because the rule needs only the new object, its namespace and the requester; a webhook would add a TLS-serving component whose outage blocks every claim. Admission cannot see the class of a clone's source; block clones across keys are kept away by the `copy` strategy on the tenant-key class, and the driver refuses whatever still arrives, with the reason in an event on the claim that CDI copies to the DataVolume's.

## Deployment

- Image: `ghcr.io/cozystack/blockstor-csi`, with cryptsetup, blkid and drbdsetup. Patched provisioner: `ghcr.io/cozystack/blockstor-csi-provisioner`.
- Controller RBAC in addition to linstor-csi's is in [`deploy/tenant-key/rbac.yaml`](../deploy/tenant-key/rbac.yaml): `get` on PVCs, StorageClasses, `volumeclonesources.cdi.kubevirt.io`, `datauploads.velero.io` and `datadownloads.velero.io`. No Secret access.
- `--encryption-pbkdf-memory-kib` (default 262144) and `--encryption-iter-time-ms` bound the Argon2id cost of new keyslots, so concurrent stages do not exhaust the plugin's memory.
- Rolling back to linstor-csi once a tenant-key volume exists is not supported: linstor-csi would publish the LUKS device itself.

## Testing

`go test ./pkg/...` runs the node-side state machine against a fake cryptsetup and blkid (`pkg/luks/lukstest`) and the controller's checks and owner resolution against fake LINSTOR and Kubernetes clients; the provisioner patch has its own tests. `hack/e2e-tenant-key.sh` runs on a real cluster: ciphertext on DRBD, restart, a volume provisioned before its key, rotation, block clones refused into a plain class and across keys, CDI copies of a plain volume and into another tenant, and lock on key deletion.
