// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

// Package luks opens tenant-key volumes on the node they are attached to: LUKS2
// above a block device, so the storage below holds and replicates only
// ciphertext.
//
// The package knows nothing about LINSTOR, DRBD or Kubernetes. A caller hands
// it a backing device, the key-encryption key (KEK) unwrapped from the Secret
// kubelet delivered, a StateStore that survives restarts of the node plugin,
// and whether it is the only node holding the volume open. Everything that
// runs a binary goes through an Executor, so the state machine is tested
// against a fake cryptsetup.
//
// Every volume has exactly one keyslot, opened with the KEK as its key file.
// The KEK never changes while the tenant key exists: a new tenant secret
// re-wraps the KEK under a new wrap key in the Secret and touches no header. Deleting the Secret deletes the
// only copy of the KEK.
//
// Safety rules, in the order they are checked:
//
//   - A mapper that already exists is reused only if it maps the expected
//     backing device; anything else is refused.
//   - A LUKS header is opened, never formatted. Its UUID and the ID of its KEK
//     must match the ones recorded for the volume, when they are recorded.
//   - A device without a header is formatted only when the recorded state says
//     the volume is new (or an earlier format attempt never finished), the
//     device carries no signature at all, and this node holds the volume alone.
//     The "formatting" state is recorded before luksFormat runs.
//   - A volume whose state says it was formatted, but whose header is gone, is
//     never formatted again.
//
// The format guard follows the idea of cryptbridge-csi
// (github.com/WebberHuang1118/cryptbridge-csi, Apache-2.0): format only an
// empty device and record that formatting started before writing anything.
package luks
