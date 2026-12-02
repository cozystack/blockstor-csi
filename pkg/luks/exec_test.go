// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

package luks_test

import (
	"context"
	"testing"

	"github.com/piraeusdatastore/linstor-csi/pkg/luks"
	"github.com/piraeusdatastore/linstor-csi/pkg/luks/lukstest"
)

func TestOSExecutorPassesStdinAndExtraFiles(t *testing.T) {
	res, err := luks.OSExecutor{Env: []string{"FOO=bar"}}.Run(context.Background(), luks.Command{
		Name:       "sh",
		Args:       []string{"-c", `cat; printf '|'; cat <&3; printf '|'; cat <&4; printf '|%s' "$FOO"; exit 3`},
		Stdin:      []byte("in"),
		ExtraFiles: [][]byte{[]byte("three"), []byte("four")},
	})
	if err != nil {
		t.Fatal(err)
	}

	if string(res.Stdout) != "in|three|four|bar" || res.ExitCode != 3 {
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

	err := (&luks.Cryptsetup{Exec: h}).Open(context.Background(), "/dev/x", "n", []byte("SECRET-KEY"))
	if err == nil {
		t.Fatal("expected an error")
	}

	if got := err.Error(); len(got) == 0 || contains(got, "SECRET-KEY") {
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
