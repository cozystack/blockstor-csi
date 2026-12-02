// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

package luks

// JobDone exposes the completion channel of a background encryption to tests.
func JobDone(m *Manager, name string) <-chan struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()

	if j := m.jobs[name]; j != nil {
		return j.done
	}

	return nil
}
