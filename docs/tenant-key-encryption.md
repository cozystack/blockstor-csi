# Tenant-key encryption

A StorageClass with `linstor.csi.linbit.com/encryption: tenant-key` gives volumes that are encrypted with the key of the namespace their PVC lives in. The storage provisions plain DRBD resources; the node plugin opens LUKS2 above the DRBD device on the node where the volume is attached, so replicas, resync and diskless attach carry only ciphertext. kubelet delivers the key as the node-stage Secret; no storage component reads a tenant Secret.

## StorageClass

```yaml
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: replicated-tenant-key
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
- Header changes (format, rotation, in-place encryption) run only when no other node holds the volume: no DRBD peer is Primary (`drbdsetup status`), LINSTOR reports no other node `InUse`, and `allow-two-primaries` is not set on the resource definition. Otherwise a new volume waits (`Unavailable`) and an existing one is only opened, which is what a live-migration target needs.
- Rotation: when the current version has no keyslot, it is added with the version that opened the header and the retired version's keyslot is removed; keyslots of other retired versions in the Secret are removed too, keyslots nothing in the Secret opens are kept.
- `NodePublishVolume` mounts or binds the mapper. It never falls back to the DRBD device of a tenant-key volume that is not open.
- `NodeUnstageVolume` closes the mapper. `NodeExpandVolume` waits until the DRBD device has grown by the requested size plus the header, then runs `cryptsetup resize` and grows the filesystem. Mappers are opened with `--disable-keyring`, so resize needs no key.
- A missing or malformed Secret fails the stage with `FailedPrecondition` before anything is touched; kubelet itself keeps the pod in `ContainerCreating` while the Secret does not exist.
- All binaries run with `DM_DISABLE_UDEV=1`: inside a container that shares the host's `/run/udev` (Talos), cryptsetup otherwise waits forever for a udev cookie.

## State on the resource definition

| Property | Meaning |
|---|---|
| `Aux/encryption.cozystack.io/mode` | `tenant-key` or `raw-ciphertext` |
| `Aux/encryption.cozystack.io/owner-namespace` | namespace whose key the volume is under |
| `Aux/encryption.cozystack.io/phase` | `new`, `formatting`, `formatted`, `ready`, `encrypt-pending`, `encrypting`, `raw-restore` |
| `Aux/encryption.cozystack.io/luks-uuid` | UUID of the header, once known |
| `Aux/encryption.cozystack.io/key-versions` | comma-separated key IDs the header holds; `unknown` marks an incomplete list |
| `Aux/encryption.cozystack.io/mkfs-params` | mkfs options from the class, applied on the mapper |

`-` stands for an empty value. These properties are how a controller counts the versions volumes still need (design §4 `Usage`): a retired version may be pruned once no volume of the namespace lists it and none lists `unknown`.

## Clones, snapshots, golden images, backups

- A clone or restore of a tenant-key volume carries the header and records the same UUID and versions. It is refused when the target belongs to another namespace or uses a class without tenant-key encryption.
- A copy of a plain volume into a tenant-key class (a golden image) is recorded as `encrypt-pending`. Its first stage encrypts it in place with `cryptsetup reencrypt --encrypt --reduce-device-size 32M` in the background; the stage returns `Unavailable` until it is done, and kubelet retries. One encryption runs per node at a time (`--encryption-max-concurrent-encryptions`). Tenant-key volumes are provisioned 32 MiB larger than requested for this and for the header, and report only the requested payload.
- A Velero restore target in a tenant-key class is recorded as `raw-restore`: it is staged without LUKS while it has no header, so the data mover writes the backed-up ciphertext; once a header is there, it is opened like any other volume.
- CDI creates the claim of a cross-namespace clone in the source namespace, Velero in its own; both rebind the volume to the tenant's claim later. For claims in `--encryption-platform-namespaces` (default `cozy-public,cozy-velero`) the driver resolves the owning namespace from CDI v1.66.1 and Velero v1.18.4 objects (the target PVC and its `VolumeCloneSource`, the owning `DataUpload` or `DataDownload`), checking each link, and refuses with `FailedPrecondition` when anything does not match. It returns the namespace in the volume context as `linstor.csi.linbit.com/secret-namespace`.

The PV's Secret reference is fixed when the PV is written. The external-provisioner patch in [`external-provisioner/`](../external-provisioner) makes it follow the driver's answer for claims in allowlisted namespaces:

```
--driver-resolved-secret-namespaces=cozy-public,cozy-velero
--driver-resolved-secret-namespace-key=linstor.csi.linbit.com/secret-namespace
```

Without these flags, golden-image clones and Velero restores into tenant-key classes get PVs that name the platform namespace's Secret and never stage.

## Deployment

- Image: `ghcr.io/cozystack/blockstor-csi`, with cryptsetup, blkid and drbdsetup. Patched provisioner: `ghcr.io/cozystack/blockstor-csi-provisioner`.
- Controller RBAC in addition to linstor-csi's: `get` on `persistentvolumeclaims` and `storageclasses`, on `volumeclonesources.cdi.kubevirt.io`, and on `datauploads.velero.io` and `datadownloads.velero.io`.
- Node plugin flags: `--encryption-pbkdf-memory-kib` (default 262144) and `--encryption-iter-time-ms` bound the Argon2id cost of new keyslots, so concurrent stages do not exhaust the plugin's memory.
- Rolling back to linstor-csi once a tenant-key volume exists is not supported: linstor-csi would publish the LUKS device itself.

## Testing

`go test ./pkg/luks/... ./pkg/driver/...` runs the state machine against a fake cryptsetup and blkid (`pkg/luks/lukstest`). `hack/e2e-tenant-key.sh` runs on a real cluster: ciphertext on DRBD, restart, a volume provisioned before its key, rotation, clone refusal into a plain class, and lock on key deletion.
