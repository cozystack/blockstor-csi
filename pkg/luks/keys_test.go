// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

package luks_test

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/piraeusdatastore/linstor-csi/pkg/luks"
)

const (
	testKEKID = "kek-1"
	testKEK   = "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
)

func secret(t *testing.T) map[string]string {
	t.Helper()

	key, err := hex.DecodeString(testKEK)
	if err != nil {
		t.Fatal(err)
	}

	return map[string]string{"kek-id": testKEKID, "kek": base64.StdEncoding.EncodeToString(key)}
}

func TestKEKFromSecret(t *testing.T) {
	kek, err := luks.KEKFromSecret(secret(t))
	if err != nil {
		t.Fatal(err)
	}

	if kek.ID != testKEKID || hex.EncodeToString(kek.Key()) != testKEK {
		t.Fatalf("KEK %s = %x", kek.ID, kek.Key())
	}
}

func TestKEKAcceptsUnpaddedBase64(t *testing.T) {
	data := secret(t)
	data["kek"] = strings.TrimRight(data["kek"], "=")

	if _, err := luks.KEKFromSecret(data); err != nil {
		t.Fatal(err)
	}
}

func TestKEKFromSecretRejects(t *testing.T) {
	for name, mutate := range map[string]func(map[string]string){
		"nothing delivered": func(m map[string]string) { clear(m) },
		"no kek-id":         func(m map[string]string) { delete(m, "kek-id") },
		"bad kek-id":        func(m map[string]string) { m["kek-id"] = "../x" },
		"no kek":            func(m map[string]string) { delete(m, "kek") },
		"kek not base64":    func(m map[string]string) { m["kek"] = strings.Repeat("\xff", 32) },
		"short kek":         func(m map[string]string) { m["kek"] = base64.StdEncoding.EncodeToString([]byte("short")) },
		"long kek":          func(m map[string]string) { m["kek"] = base64.StdEncoding.EncodeToString(make([]byte, 64)) },
		"wrapped kek only": func(m map[string]string) {
			delete(m, "kek")

			m["wrapped-kek"] = "AAAAAAAAAAAAAAAAUbbs/e7iUH1YXaIXWQGpeU7oqR5nsMQepeKW5Sx2OnnwkqxS3eDa7rey1ZJ23g6p"
			m["wrap-key"] = "CyIGN7Lx6gQl48Pk6lxcFP2RsPJrVyaDmgTy44f3X3M="
		},
	} {
		t.Run(name, func(t *testing.T) {
			data := secret(t)
			encoded := data["kek"]

			mutate(data)

			_, err := luks.KEKFromSecret(data)
			if !errors.Is(err, luks.ErrInvalidSecret) {
				t.Fatalf("err = %v", err)
			}

			if strings.Contains(err.Error(), encoded) || strings.Contains(err.Error(), testKEK) {
				t.Fatalf("the error leaks the key: %v", err)
			}
		})
	}
}

func TestKEKNeverPrintsKey(t *testing.T) {
	kek, err := luks.KEKFromSecret(secret(t))
	if err != nil {
		t.Fatal(err)
	}

	raw := string(kek.Key())

	for _, s := range []string{fmt.Sprint(kek), fmt.Sprintf("%v %+v %#v %s", kek, kek, kek, kek)} {
		if strings.Contains(s, raw) || strings.Contains(s, testKEK) {
			t.Fatalf("printed key: %q", s)
		}
	}

	kek.Wipe()

	if hex.EncodeToString(kek.Key()) == testKEK {
		t.Fatal("Wipe left the key in memory")
	}
}
