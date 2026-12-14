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

// Golden vectors shared with the API that writes the Secret: KEK a0..bf, KEK
// ID "kek-golden-1", an all-zero nonce. The API derived the two wrap keys
// from salt 00..1f with Argon2id over the passphrase "correct horse battery
// staple" and with HKDF-SHA256 over the raw key 40..5f; the node only ever
// sees the result. The AES-GCM values were checked against Python's
// cryptography module.
const (
	goldenKEKID = "kek-golden-1"
	goldenKEK   = "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"

	goldenPassWrapKey = "CyIGN7Lx6gQl48Pk6lxcFP2RsPJrVyaDmgTy44f3X3M="
	goldenPassWrapped = "AAAAAAAAAAAAAAAAUbbs/e7iUH1YXaIXWQGpeU7oqR5nsMQepeKW5Sx2OnnwkqxS3eDa7rey1ZJ23g6p"
	goldenRawWrapKey  = "utq8DP8pacpuWpnjxiB5nViuarCsbxONVKdXlpzcVvo="
	goldenRawWrapped  = "AAAAAAAAAAAAAAAAywQIMSjCO2Q3vV/LK/RcyXC4PF1kZWF+Zi1qEJ3oVbW00BZ2LjrCzC1QgSNgxptZ"
)

func passphraseSecret() map[string]string {
	return map[string]string{
		"kek-id":      goldenKEKID,
		"wrapped-kek": goldenPassWrapped,
		"salt":        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
		"wrap":        "passphrase",
		"wrap-key":    goldenPassWrapKey,
	}
}

func TestKEKFromSecretGolden(t *testing.T) {
	for name, tc := range map[string]struct{ wrapKey, wrapped string }{
		"passphrase": {goldenPassWrapKey, goldenPassWrapped},
		"raw-key":    {goldenRawWrapKey, goldenRawWrapped},
	} {
		// The wrap key and the wrapped KEK alone are enough.
		kek, err := luks.KEKFromSecret(map[string]string{
			"kek-id":      goldenKEKID,
			"wrapped-kek": tc.wrapped,
			"wrap-key":    tc.wrapKey,
		})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		if kek.ID != goldenKEKID || hex.EncodeToString(kek.Key()) != goldenKEK {
			t.Fatalf("%s: KEK %s = %x", name, kek.ID, kek.Key())
		}
	}
}

func TestKEKFromSecretIgnoresHowTheWrapKeyWasDerived(t *testing.T) {
	data := passphraseSecret()
	data["wrap"] = "kms"
	data["salt"] = "!!"

	if _, err := luks.KEKFromSecret(data); err != nil {
		t.Fatal(err)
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

func TestWrapKeyAcceptsUnpaddedBase64(t *testing.T) {
	data := passphraseSecret()
	data["wrap-key"] = strings.TrimRight(goldenPassWrapKey, "=")

	if _, err := luks.KEKFromSecret(data); err != nil {
		t.Fatal(err)
	}
}

func TestKEKFromSecretRejects(t *testing.T) {
	for name, mutate := range map[string]func(map[string]string){
		"nothing delivered":      func(m map[string]string) { clear(m) },
		"no kek-id":              func(m map[string]string) { delete(m, "kek-id") },
		"bad kek-id":             func(m map[string]string) { m["kek-id"] = "../x" },
		"no wrap-key":            func(m map[string]string) { delete(m, "wrap-key") },
		"wrap-key not base64":    func(m map[string]string) { m["wrap-key"] = strings.Repeat("\xff", 32) },
		"short wrap-key":         func(m map[string]string) { m["wrap-key"] = base64.StdEncoding.EncodeToString([]byte("short")) },
		"wrong wrap-key":         func(m map[string]string) { m["wrap-key"] = goldenRawWrapKey },
		"wrapped under other id": func(m map[string]string) { m["kek-id"] = "kek-golden-2" },
		"wrapped-kek not base64": func(m map[string]string) { m["wrapped-kek"] = "!!" },
		"wrapped-kek truncated":  func(m map[string]string) { m["wrapped-kek"] = goldenPassWrapped[:20] },
		"old shape, passphrase": func(m map[string]string) {
			delete(m, "wrap-key")

			m["passphrase"] = "correct horse battery staple"
		},
		"old shape, raw key": func(m map[string]string) {
			delete(m, "wrap-key")

			m["wrap"] = "raw-key"
			m["raw-key"] = "QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8="
		},
	} {
		t.Run(name, func(t *testing.T) {
			data := passphraseSecret()
			mutate(data)

			_, err := luks.KEKFromSecret(data)
			if !errors.Is(err, luks.ErrInvalidSecret) && !errors.Is(err, luks.ErrUnwrap) {
				t.Fatalf("err = %v", err)
			}

			for _, v := range data {
				if len(v) >= 8 && strings.Contains(err.Error(), v) && v != goldenKEKID {
					t.Fatalf("the error leaks Secret data: %v", err)
				}
			}
		})
	}
}

func TestKEKNeverPrintsKey(t *testing.T) {
	kek, err := luks.KEKFromSecret(passphraseSecret())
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
