// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

package driver

import (
	"fmt"
	"strings"
	"testing"

	"github.com/container-storage-interface/spec/lib/go/csi"
)

func TestRedactSecrets(t *testing.T) {
	req := &csi.NodeStageVolumeRequest{VolumeId: "pvc-1", Secrets: map[string]string{"passphrase": "hunter2-secret", "salt": "pepper"}}

	out := fmt.Sprintf("%+v", redactSecrets(req))
	if strings.Contains(out, "hunter2-secret") || strings.Contains(out, "pepper") || !strings.Contains(out, "pvc-1") {
		t.Fatalf("logged request = %s", out)
	}

	if req.Secrets["passphrase"] != "hunter2-secret" {
		t.Fatal("the request itself was changed")
	}

	plain := &csi.ProbeRequest{}
	if redactSecrets(plain) != any(plain) {
		t.Fatal("a request without secrets must pass through")
	}
}
