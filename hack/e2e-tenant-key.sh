#!/usr/bin/env bash
# End-to-end check of tenant-key volumes on a real cluster that runs this
# driver with the patched external-provisioner (the resolved-namespace
# flags). It plays the part of cozystack-api by writing the key Secrets
# itself. The CDI copies run only where CDI is installed.
#
# Usage:
#   KUBE_CONTEXT=my-cluster hack/e2e-tenant-key.sh          # run
#   KUBE_CONTEXT=my-cluster hack/e2e-tenant-key.sh cleanup  # remove what it made
#
# Resources stay in place after a failure, for inspection; run cleanup after.
set -euo pipefail

: "${KUBE_CONTEXT:?set KUBE_CONTEXT to the kubectl context of the test cluster}"
CSI_NAMESPACE=${CSI_NAMESPACE:-cozy-linstor}
CSI_NODE_SELECTOR=${CSI_NODE_SELECTOR:-app.kubernetes.io/component=linstor-csi-node}
CSI_NODE_CONTAINER=${CSI_NODE_CONTAINER:-linstor-csi}
STORAGE_POOL=${STORAGE_POOL:-data}
PLACEMENT_COUNT=${PLACEMENT_COUNT:-2}
IMAGE=${IMAGE:-busybox:1.37}
TIMEOUT=${TIMEOUT:-300s}

NS_A=e2e-tenant-key-a
NS_B=e2e-tenant-key-b
SC=e2e-tenant-key
SC_PLAIN=e2e-tenant-key-plain
MARKER=TENANT-KEY-E2E-PLAINTEXT-MARKER

k() { kubectl --context "$KUBE_CONTEXT" "$@"; }
log() { printf '\n== %s\n' "$*"; }
fail() {
  echo "FAIL: $*" >&2
  exit 1
}

cleanup() {
  k delete namespace "$NS_A" "$NS_B" --ignore-not-found --wait=true
  k delete storageclass "$SC" "$SC_PLAIN" --ignore-not-found
}

if [ "${1:-}" = cleanup ]; then
  cleanup
  exit 0
fi

workdir=$(mktemp -d)

# key_secret NAMESPACE PASSPHRASE KEY_ID [SALT_FILE] [RETIRED_ID RETIRED_PASSPHRASE]
# Writes the canonical Secret. Passphrases go through files, never argv.
key_secret() {
  local ns=$1 pass=$2 id=$3 salt=${4:-} rid=${5:-} rpass=${6:-}
  if [ -z "$salt" ]; then
    salt=$workdir/salt-$ns
    head -c 32 /dev/urandom >"$salt"
  fi
  printf '%s' "$pass" >"$workdir/pass"
  local args=(--from-file=passphrase="$workdir/pass" --from-file=salt="$salt" --from-literal=key-id="$id")
  if [ -n "$rid" ]; then
    printf '%s' "$rpass" >"$workdir/rpass"
    args+=("--from-file=passphrase.$rid=$workdir/rpass")
  fi
  k -n "$ns" create secret generic default.encryption-key --type=cozystack.io/encryption-key \
    "${args[@]}" --dry-run=client -o yaml | k apply -f -
  rm -f "$workdir/pass" "$workdir/rpass"
}

pvc() { # NAMESPACE NAME CLASS MODE [SOURCE_PVC]
  local source=""
  if [ -n "${5:-}" ]; then
    source="  dataSource: {kind: PersistentVolumeClaim, name: $5}"
  fi
  k apply -f - <<EOF
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: $2, namespace: $1}
spec:
  storageClassName: $3
  volumeMode: $4
  accessModes: [ReadWriteOnce]
  resources: {requests: {storage: 1Gi}}
$source
EOF
}

pod() { # NAMESPACE NAME PVC MODE COMMAND
  local volume
  if [ "$4" = Block ]; then
    volume="volumeDevices: [{name: data, devicePath: /dev/xvda}]"
  else
    volume="volumeMounts: [{name: data, mountPath: /data}]"
  fi
  k apply -f - <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $2, namespace: $1}
spec:
  terminationGracePeriodSeconds: 1
  containers:
  - name: main
    image: $IMAGE
    command: [sh, -c, '$5; sleep 3600']
    $volume
  volumes:
  - name: data
    persistentVolumeClaim: {claimName: $3}
EOF
}

ready() { k -n "$1" wait pod/"$2" --for=condition=Ready --timeout="$TIMEOUT"; }

# stays_pending NAMESPACE POD SECONDS: the pod must not start.
stays_pending() {
  sleep "$3"
  local phase
  phase=$(k -n "$1" get pod "$2" -o jsonpath='{.status.phase}')
  if [ "$phase" != Pending ]; then
    fail "pod $1/$2 is $phase, expected it to wait for the key"
  fi
}

# node_exec NAMESPACE PVC COMMAND...: runs COMMAND in the CSI node plugin on
# the node where the PVC's pod runs, with VOLUME set to the volume handle.
node_exec() {
  local ns=$1 claim=$2
  shift 2
  local pv handle node csi
  pv=$(k -n "$ns" get pvc "$claim" -o jsonpath='{.spec.volumeName}')
  handle=$(k get pv "$pv" -o jsonpath='{.spec.csi.volumeHandle}')
  node=$(k -n "$ns" get pods -o json | jq -r --arg c "$claim" '.items[] | select(any(.spec.volumes[]; .persistentVolumeClaim.claimName == $c)) | .spec.nodeName' | head -n1)
  csi=$(k -n "$CSI_NAMESPACE" get pods -l "$CSI_NODE_SELECTOR" --field-selector spec.nodeName="$node" -o jsonpath='{.items[0].metadata.name}')
  k -n "$CSI_NAMESPACE" exec "$csi" -c "$CSI_NODE_CONTAINER" -- env VOLUME="$handle" sh -c "$*"
}

# Prints the DRBD device under the volume's mapper; expanded on the node.
# shellcheck disable=SC2016
backing_device='cryptsetup status "bcsi-$VOLUME" | awk "/device:/ {print \$2}"'

log "cleanup of an earlier run"
cleanup

log "classes and namespaces"
k apply -f - <<EOF
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: $SC
  annotations: {cdi.kubevirt.io/clone-strategy: copy}
provisioner: linstor.csi.linbit.com
parameters:
  linstor.csi.linbit.com/storagePool: "$STORAGE_POOL"
  linstor.csi.linbit.com/placementCount: "$PLACEMENT_COUNT"
  linstor.csi.linbit.com/layerList: "drbd storage"
  linstor.csi.linbit.com/allowRemoteVolumeAccess: "true"
  linstor.csi.linbit.com/encryption: "tenant-key"
  csi.storage.k8s.io/node-stage-secret-name: default.encryption-key
  csi.storage.k8s.io/node-stage-secret-namespace: \${pvc.namespace}
  csi.storage.k8s.io/node-expand-secret-name: default.encryption-key
  csi.storage.k8s.io/node-expand-secret-namespace: \${pvc.namespace}
volumeBindingMode: Immediate
allowVolumeExpansion: true
---
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata: {name: $SC_PLAIN}
provisioner: linstor.csi.linbit.com
parameters:
  linstor.csi.linbit.com/storagePool: "$STORAGE_POOL"
  linstor.csi.linbit.com/placementCount: "$PLACEMENT_COUNT"
  linstor.csi.linbit.com/layerList: "drbd storage"
volumeBindingMode: Immediate
EOF
k create namespace "$NS_A"
k create namespace "$NS_B"
key_secret "$NS_A" "first passphrase for tenant a" k1

log "block volume: the workload sees plaintext, DRBD carries ciphertext"
pvc "$NS_A" block "$SC" Block
pod "$NS_A" block block Block "yes $MARKER | head -c 4194304 | dd of=/dev/xvda bs=1M conv=fsync"
ready "$NS_A" block
sleep 5
node_exec "$NS_A" block "cryptsetup status bcsi-\$VOLUME | grep -q 'type: *LUKS2'" || fail "no LUKS2 mapper for the block volume"
node_exec "$NS_A" block "dev=\$($backing_device); [ \"\$(blkid -p -o value -s TYPE \$dev)\" = crypto_LUKS ]" || fail "the DRBD device has no LUKS header"
plain=$(node_exec "$NS_A" block "dd if=/dev/mapper/bcsi-\$VOLUME bs=1M count=8 iflag=direct 2>/dev/null | grep -c $MARKER || true")
raw=$(node_exec "$NS_A" block "dd if=\$($backing_device) bs=1M count=64 iflag=direct 2>/dev/null | grep -c $MARKER || true")
[ "$plain" -gt 0 ] || fail "the marker is not readable through the mapper"
[ "$raw" -eq 0 ] || fail "plaintext found on the DRBD device ($raw lines)"

log "filesystem volume survives a pod restart"
pvc "$NS_A" fs "$SC" Filesystem
pod "$NS_A" fs fs Filesystem "[ -f /data/hello ] || echo $MARKER > /data/hello"
ready "$NS_A" fs
k -n "$NS_A" delete pod fs --wait=true
pod "$NS_A" fs fs Filesystem "grep -q $MARKER /data/hello && touch /tmp/ok"
ready "$NS_A" fs
k -n "$NS_A" exec fs -- test -f /tmp/ok || fail "file lost across a restage"

log "a volume provisioned before the key waits for it"
pvc "$NS_B" early "$SC" Block
pod "$NS_B" early early Block "true"
stays_pending "$NS_B" early 30
key_secret "$NS_B" "passphrase of tenant b" k1
ready "$NS_B" early

log "rotation replaces the keyslot at the next stage"
salt=$workdir/salt-$NS_A
key_secret "$NS_A" "second passphrase for tenant a" k2 "$salt" k1 "first passphrase for tenant a"
k -n "$NS_A" delete pod block --wait=true
pod "$NS_A" block block Block "true"
ready "$NS_A" block
slots=$(node_exec "$NS_A" block "cryptsetup luksDump --dump-json-metadata \$($backing_device)" | jq '.keyslots | length')
[ "$slots" -eq 1 ] || fail "expected one keyslot after rotation, found $slots"

log "a clone into a plain class is refused, one in the same namespace and class opens"
pvc "$NS_A" leak "$SC_PLAIN" Block block
sleep 20
[ "$(k -n "$NS_A" get pvc leak -o jsonpath='{.status.phase}')" = Pending ] || fail "a copy of a tenant-key volume was provisioned in a plain class"
pvc "$NS_A" copy "$SC" Block block
pod "$NS_A" copy copy Block "dd if=/dev/xvda bs=1M count=4 2>/dev/null | grep -q $MARKER && touch /tmp/ok"
ready "$NS_A" copy
k -n "$NS_A" exec copy -- test -f /tmp/ok || fail "the clone does not open with the tenant's key"

log "a block clone of a plain volume into the tenant-key class is refused"
pvc "$NS_A" golden "$SC_PLAIN" Block
pod "$NS_A" golden golden Block "yes $MARKER | head -c 4194304 | dd of=/dev/xvda bs=1M conv=fsync"
ready "$NS_A" golden
k -n "$NS_A" delete pod golden --wait=true
pvc "$NS_A" golden-block "$SC" Block golden
sleep 20
[ "$(k -n "$NS_A" get pvc golden-block -o jsonpath='{.status.phase}')" = Pending ] || fail "a plain volume was block-cloned into the tenant-key class"

if k get crd datavolumes.cdi.kubevirt.io >/dev/null 2>&1; then
  # dv NAMESPACE NAME SOURCE_NAMESPACE SOURCE_PVC
  dv() {
    k apply -f - <<EOF
apiVersion: cdi.kubevirt.io/v1beta1
kind: DataVolume
metadata: {name: $2, namespace: $1}
spec:
  source: {pvc: {namespace: $3, name: $4}}
  storage:
    storageClassName: $SC
    volumeMode: Block
    accessModes: [ReadWriteOnce]
    resources: {requests: {storage: 1Gi}}
EOF
    k -n "$1" wait "datavolume/$2" --for=jsonpath='{.status.phase}'=Succeeded --timeout="$TIMEOUT"
  }

  log "a CDI copy of a plain volume is written through the tenant key"
  dv "$NS_A" from-golden "$NS_A" golden
  pod "$NS_A" from-golden from-golden Block "dd if=/dev/xvda bs=1M count=4 2>/dev/null | grep -q $MARKER && touch /tmp/ok"
  ready "$NS_A" from-golden
  k -n "$NS_A" exec from-golden -- test -f /tmp/ok || fail "the copy does not hold the plain source's data"
  raw=$(node_exec "$NS_A" from-golden "dd if=\$($backing_device) bs=1M count=64 iflag=direct 2>/dev/null | grep -c $MARKER || true")
  [ "$raw" -eq 0 ] || fail "plaintext found on the DRBD device of the copy ($raw lines)"

  log "a CDI copy into another tenant lands under that tenant's key"
  dv "$NS_B" from-a "$NS_A" block
  pod "$NS_B" from-a from-a Block "dd if=/dev/xvda bs=1M count=4 2>/dev/null | grep -q $MARKER && touch /tmp/ok"
  ready "$NS_B" from-a
  k -n "$NS_B" exec from-a -- test -f /tmp/ok || fail "the cross-tenant copy does not hold the data"
  secret_ns=$(k get pv "$(k -n "$NS_B" get pvc from-a -o jsonpath='{.spec.volumeName}')" -o jsonpath='{.spec.csi.nodeStageSecretRef.namespace}')
  [ "$secret_ns" = "$NS_B" ] || fail "the copy's PV names the Secret of $secret_ns, not $NS_B"
else
  log "CDI is not installed, skipping the copies"
fi

log "deleting the key locks the volumes once they close"
k -n "$NS_A" delete secret default.encryption-key
k -n "$NS_A" delete pod copy --wait=true
pod "$NS_A" copy copy Block "true"
stays_pending "$NS_A" copy 30

rm -rf "$workdir"
log "PASS (run '$0 cleanup' to remove the test objects)"
