// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

package luks_test

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/piraeusdatastore/linstor-csi/pkg/luks"
)

// Golden vectors shared with the API that writes the Secret: salt 00..1f,
// KEK a0..bf, raw key 40..5f, KEK ID "kek-golden-1", an all-zero nonce. The
// HKDF and AES-GCM values were checked against Python's hmac and
// cryptography modules.
const (
	goldenSalt       = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
	goldenRawKey     = "QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8="
	goldenPassphrase = "correct horse battery staple"
	goldenKEKID      = "kek-golden-1"
	goldenKEK        = "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"

	goldenPassWrapKey = "0b220637b2f1ea0425e3c3e4ea5c5c14fd91b0f26b5726839a04f2e387f75f73"
	goldenPassWrapped = "AAAAAAAAAAAAAAAAUbbs/e7iUH1YXaIXWQGpeU7oqR5nsMQepeKW5Sx2OnnwkqxS3eDa7rey1ZJ23g6p"
	goldenRawWrapKey  = "badabc0cff2969ca6e5a99e3c620799d58ae6ab0ac6f138d54a757969cdc56fa"
	goldenRawWrapped  = "AAAAAAAAAAAAAAAAywQIMSjCO2Q3vV/LK/RcyXC4PF1kZWF+Zi1qEJ3oVbW00BZ2LjrCzC1QgSNgxptZ"
)

func b64(t *testing.T, s string) []byte {
	t.Helper()

	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}

	return b
}

func passphraseSecret() map[string]string {
	return map[string]string{
		"kek-id":      goldenKEKID,
		"wrapped-kek": goldenPassWrapped,
		"salt":        goldenSalt,
		"wrap":        "passphrase",
		"passphrase":  goldenPassphrase,
	}
}

func rawKeySecret() map[string]string {
	return map[string]string{
		"kek-id":      goldenKEKID,
		"wrapped-kek": goldenRawWrapped,
		"salt":        goldenSalt,
		"wrap":        "raw-key",
		"raw-key":     goldenRawKey,
	}
}

func TestWrapKeyGolden(t *testing.T) {
	for _, tc := range []struct {
		method, want string
		secret       []byte
	}{
		{"passphrase", goldenPassWrapKey, []byte(goldenPassphrase)},
		{"raw-key", goldenRawWrapKey, b64(t, goldenRawKey)},
	} {
		got, err := luks.WrapKey(tc.method, tc.secret, b64(t, goldenSalt))
		if err != nil {
			t.Fatal(err)
		}

		if hex.EncodeToString(got) != tc.want {
			t.Fatalf("%s: wrapKey = %x, want %s", tc.method, got, tc.want)
		}
	}
}

func TestKEKFromSecretGolden(t *testing.T) {
	for name, data := range map[string]map[string]string{"passphrase": passphraseSecret(), "raw-key": rawKeySecret()} {
		kek, err := luks.KEKFromSecret(data)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		if kek.ID != goldenKEKID || hex.EncodeToString(kek.Key()) != goldenKEK {
			t.Fatalf("%s: KEK %s = %x", name, kek.ID, kek.Key())
		}
	}
}

func TestWrapRoundTrip(t *testing.T) {
	wk := make([]byte, luks.KEKSize)
	kek := []byte(strings.Repeat("k", luks.KEKSize))

	wrapped, err := luks.Wrap(wk, kek, "id-1")
	if err != nil {
		t.Fatal(err)
	}

	got, err := luks.Unwrap(wk, wrapped, "id-1")
	if err != nil || !bytes.Equal(got, kek) {
		t.Fatalf("Unwrap = %q, %v", got, err)
	}

	if _, err := luks.Unwrap(wk, wrapped, "id-2"); !errors.Is(err, luks.ErrUnwrap) {
		t.Fatalf("a wrapped KEK must not unwrap under another ID: %v", err)
	}
}

func TestSaltAcceptsUnpaddedBase64(t *testing.T) {
	data := passphraseSecret()
	data["salt"] = strings.TrimRight(goldenSalt, "=")

	if _, err := luks.KEKFromSecret(data); err != nil {
		t.Fatal(err)
	}
}

func TestKEKFromSecretRejects(t *testing.T) {
	for name, mutate := range map[string]func(map[string]string){
		"nothing delivered":         func(m map[string]string) { clear(m) },
		"no kek-id":                 func(m map[string]string) { delete(m, "kek-id") },
		"bad kek-id":                func(m map[string]string) { m["kek-id"] = "../x" },
		"raw salt bytes":            func(m map[string]string) { m["salt"] = strings.Repeat("\xff", 32) },
		"short salt":                func(m map[string]string) { m["salt"] = base64.StdEncoding.EncodeToString([]byte("short")) },
		"unknown wrap":              func(m map[string]string) { m["wrap"] = "kms" },
		"no wrap":                   func(m map[string]string) { delete(m, "wrap") },
		"passphrase missing":        func(m map[string]string) { delete(m, "passphrase") },
		"empty passphrase":          func(m map[string]string) { m["passphrase"] = "" },
		"both secrets":              func(m map[string]string) { m["raw-key"] = goldenRawKey },
		"wrong passphrase":          func(m map[string]string) { m["passphrase"] = "wrong" },
		"wrapped under another id":  func(m map[string]string) { m["kek-id"] = "kek-golden-2" },
		"wrapped-kek not base64":    func(m map[string]string) { m["wrapped-kek"] = "!!" },
		"wrapped-kek truncated":     func(m map[string]string) { m["wrapped-kek"] = goldenPassWrapped[:20] },
		"raw-key method, no key":    func(m map[string]string) { m["wrap"] = "raw-key" },
		"raw-key of the wrong size": func(m map[string]string) { m["wrap"] = "raw-key"; delete(m, "passphrase"); m["raw-key"] = "AAAA" },
	} {
		t.Run(name, func(t *testing.T) {
			data := passphraseSecret()
			mutate(data)

			_, err := luks.KEKFromSecret(data)
			if !errors.Is(err, luks.ErrInvalidSecret) && !errors.Is(err, luks.ErrUnwrap) {
				t.Fatalf("err = %v", err)
			}

			if strings.Contains(err.Error(), goldenPassphrase) || strings.Contains(err.Error(), goldenSalt) {
				t.Fatalf("the error leaks Secret data: %v", err)
			}
		})
	}
}

func TestKEKNeverPrintsKey(t *testing.T) {
	kek, err := luks.KEKFromSecret(rawKeySecret())
	if err != nil {
		t.Fatal(err)
	}

	raw := string(kek.Key())

	for _, s := range []string{fmt.Sprint(kek), fmt.Sprintf("%v %+v %#v %s", kek, kek, kek, kek)} {
		if strings.Contains(s, raw) || strings.Contains(s, goldenKEK) {
			t.Fatalf("printed key: %q", s)
		}
	}

	kek.Wipe()

	if hex.EncodeToString(kek.Key()) == goldenKEK {
		t.Fatal("Wipe left the key in memory")
	}
}
