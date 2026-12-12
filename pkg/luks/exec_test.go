// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

package luks_test

import (
	"context"
	"testing"

	"github.com/piraeusdatastore/linstor-csi/pkg/luks"
	"github.com/piraeusdatastore/linstor-csi/pkg/luks/lukstest"
)

func TestOSExecutorPassesStdinAndEnv(t *testing.T) {
	res, err := luks.OSExecutor{Env: []string{"FOO=bar"}}.Run(context.Background(), luks.Command{
		Name:  "sh",
		Args:  []string{"-c", `cat; printf '|%s' "$FOO"; exit 3`},
		Stdin: []byte("in"),
	})
	if err != nil {
		t.Fatal(err)
	}

	if string(res.Stdout) != "in|bar" || res.ExitCode != 3 {
		t.Fatalf("stdout = %q exit = %d", res.Stdout, res.ExitCode)
	}
}

func TestProbe(t *testing.T) {
	for _, tc := range []struct{ sig, want string }{
		{"", ""},
		{"crypto_LUKS", "crypto_LUKS"},
		{"PTTYPE=dos", "partition table dos"},
	} {
		h := lukstest.NewHost()
		h.AddDev("/dev/x", tc.sig)

		got, err := (&luks.Cryptsetup{Exec: h}).Probe(context.Background(), "/dev/x")
		if err != nil || got != tc.want {
			t.Fatalf("Probe(%q) = %q, %v", tc.sig, got, err)
		}
	}
}

func TestCommandErrorCarriesNoStdin(t *testing.T) {
	h := lukstest.NewHost()
	h.AddDev("/dev/x", "")

	err := (&luks.Cryptsetup{Exec: h}).Open(context.Background(), "/dev/x", "n", []byte("SECRET-KEY"), 0)
	if err == nil {
		t.Fatal("expected an error")
	}

	if got := err.Error(); got == "" || contains(got, "SECRET-KEY") {
		t.Fatalf("error = %q", got)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}

	return false
}
