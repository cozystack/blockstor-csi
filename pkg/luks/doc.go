// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

// Package luks opens tenant-key volumes on the node they are attached to: LUKS2
// above a block device that replicates only ciphertext.
//
// The package knows nothing about LINSTOR, DRBD or Kubernetes. A caller hands
// it a backing device, the keys kubelet delivered, a StateStore that survives
// restarts of the node plugin, and whether it is the only node holding the
// volume open. Everything that runs a binary goes through an Executor, so the
// state machine is tested against a fake cryptsetup.
//
// Safety rules, in the order they are checked:
//
//   - A mapper that already exists is reused only if it maps the expected
//     backing device; anything else is refused.
//   - A LUKS header is opened, never formatted. Its UUID must match the one
//     recorded for the volume, when one is recorded.
//   - A device without a header is formatted only when the recorded state says
//     the volume is new (or an earlier format attempt never finished), the
//     device carries no signature at all, and this node holds the volume alone.
//     The "formatting" state is recorded before luksFormat runs.
//   - A volume whose state says it was formatted, but whose header is gone, is
//     never formatted again.
//   - Header changes (format, keyslot rotation, in-place encryption) run only
//     when the caller reports exclusive access.
//
// The format guard follows the idea of cryptbridge-csi
// (github.com/WebberHuang1118/cryptbridge-csi, Apache-2.0): format only an
// empty device and record that formatting started before writing anything.
package luks
