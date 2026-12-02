// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

package luks_test

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/piraeusdatastore/linstor-csi/pkg/luks"
)

var testSalt = strings.Repeat("s", 32)

// hkdfReference is RFC 5869 written out, independent of crypto/hkdf.
func hkdfReference(ikm, salt, info []byte, n int) []byte {
	ext := hmac.New(sha256.New, salt)
	ext.Write(ikm)
	prk := ext.Sum(nil)

	var out, t []byte

	for i := byte(1); len(out) < n; i++ {
		exp := hmac.New(sha256.New, prk)
		exp.Write(t)
		exp.Write(info)
		exp.Write([]byte{i})
		t = exp.Sum(nil)
		out = append(out, t...)
	}

	return out[:n]
}

func TestDeriveKeyMatchesRFC5869(t *testing.T) {
	for _, tc := range []struct{ pass, salt string }{
		{"correct horse battery staple", testSalt},
		{"x", strings.Repeat("\x00", 16)},
		{strings.Repeat("long passphrase ", 64), "\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10"},
	} {
		got, err := luks.DeriveKey([]byte(tc.pass), []byte(tc.salt))
		if err != nil {
			t.Fatal(err)
		}

		want := hkdfReference([]byte(tc.pass), []byte(tc.salt), []byte(luks.HKDFInfo), luks.KeySize)
		if !bytes.Equal(got, want) {
			t.Fatalf("luks.DeriveKey(%q) = %x, want %x", tc.pass, got, want)
		}
	}
}

// The derivation is part of the on-disk format: a change locks every volume.
func TestDeriveKeyGolden(t *testing.T) {
	got, err := luks.DeriveKey([]byte("correct horse battery staple"), []byte(testSalt))
	if err != nil {
		t.Fatal(err)
	}

	want := hex.EncodeToString(hkdfReference([]byte("correct horse battery staple"), []byte(testSalt), []byte("cozystack.io/tenant-key/v1"), 32))
	if hex.EncodeToString(got) != want {
		t.Fatalf("golden key changed: %x", got)
	}
}

func TestDeriveKeyDependsOnSalt(t *testing.T) {
	a, _ := luks.DeriveKey([]byte("same"), []byte(testSalt))
	b, _ := luks.DeriveKey([]byte("same"), []byte(strings.Repeat("t", 32)))

	if bytes.Equal(a, b) {
		t.Fatal("a new salt must give a new key: that is what makes deleting the Secret final")
	}
}

func TestKeyringFromSecret(t *testing.T) {
	k, err := luks.KeyringFromSecret(map[string]string{
		"passphrase":    "new one",
		"passphrase.b2": "older",
		"passphrase.a1": "oldest",
		"salt":          testSalt,
		"key-id":        "c3",
		"unrelated":     "ignored",
	})
	if err != nil {
		t.Fatal(err)
	}

	if cur := k.Current(); cur.ID != "c3" || !cur.Current {
		t.Fatalf("current = %v", cur)
	}

	var ids []string
	for _, v := range k.Retired() {
		ids = append(ids, v.ID)
	}

	if strings.Join(ids, ",") != "a1,b2" {
		t.Fatalf("retired = %v", ids)
	}

	want, _ := luks.DeriveKey([]byte("older"), []byte(testSalt))
	if !bytes.Equal(k.Retired()[1].Key(), want) {
		t.Fatal("retired key not derived with the shared salt")
	}
}

func TestKeyringWithoutKeyID(t *testing.T) {
	k, err := luks.KeyringFromSecret(map[string]string{"passphrase": "p", "salt": testSalt})
	if err != nil {
		t.Fatal(err)
	}

	if k.Current().ID != luks.VersionUnknown {
		t.Fatalf("current ID = %q, want %q", k.Current().ID, luks.VersionUnknown)
	}
}

func TestKeyringRejects(t *testing.T) {
	for name, data := range map[string]map[string]string{
		"nothing delivered": nil,
		"no salt":           {"passphrase": "p"},
		"short salt":        {"passphrase": "p", "salt": "short"},
		"no passphrase":     {"salt": testSalt},
		"bad key id":        {"passphrase": "p", "salt": testSalt, "key-id": "../x"},
		"bad retired name":  {"passphrase": "p", "salt": testSalt, "passphrase./x": "q"},
		"empty retired":     {"passphrase": "p", "salt": testSalt, "passphrase.a": ""},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := luks.KeyringFromSecret(data)
			if !errors.Is(err, luks.ErrInvalidSecret) {
				t.Fatalf("err = %v, want luks.ErrInvalidSecret", err)
			}

			for _, v := range data {
				if len(v) > 3 && strings.Contains(err.Error(), v) {
					t.Fatalf("error leaks secret data: %v", err)
				}
			}
		})
	}
}

func TestVersionNeverPrintsKey(t *testing.T) {
	k, err := luks.KeyringFromSecret(map[string]string{"passphrase": "p", "salt": testSalt, "key-id": "id1"})
	if err != nil {
		t.Fatal(err)
	}

	v := k.Current()
	key := v.Key()

	for _, s := range []string{fmt.Sprint(v), fmt.Sprintf("%v %+v %#v", v, v, v), fmt.Sprint(k)} {
		if strings.Contains(s, string(key)) || strings.Contains(s, hex.EncodeToString(key)) || strings.Contains(s, fmt.Sprint(key)) {
			t.Fatalf("formatted version leaks its key: %s", s)
		}
	}
}
