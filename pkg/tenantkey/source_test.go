// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

package tenantkey_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/piraeusdatastore/linstor-csi/pkg/luks"
	"github.com/piraeusdatastore/linstor-csi/pkg/tenantkey"
)

const (
	testToken      = "s.decrypt-only-token"
	testCiphertext = "vault:v1:c2VhbGVkIGtleQ=="
)

var testKEK = bytes.Repeat([]byte{0xa5}, luks.KEKSize)

// transit fakes the decrypt endpoint of a transit-compatible KMS.
type transit struct {
	t *testing.T
	// reply writes the response; nil decrypts testCiphertext with key
	// "tenant-a" under the mount "transit" for testToken.
	reply func(w http.ResponseWriter, r *http.Request)
	calls int
	// namespace is the X-Vault-Namespace the last call sent.
	namespace string
}

func (f *transit) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.calls++
	f.namespace = r.Header.Get("X-Vault-Namespace")

	if f.reply != nil {
		f.reply(w, r)
		return
	}

	var body struct {
		Ciphertext string `json:"ciphertext"`
	}

	switch {
	case r.Method != http.MethodPost || r.URL.Path != "/v1/transit/decrypt/tenant-a":
		http.Error(w, `{"errors":["no handler for route"]}`, http.StatusNotFound)
	case r.Header.Get("X-Vault-Token") != testToken:
		http.Error(w, `{"errors":["permission denied"]}`, http.StatusForbidden)
	case json.NewDecoder(r.Body).Decode(&body) != nil || body.Ciphertext != testCiphertext:
		http.Error(w, `{"errors":["invalid ciphertext"]}`, http.StatusBadRequest)
	default:
		fmt.Fprintf(w, `{"data":{"plaintext":%q}}`, base64.StdEncoding.EncodeToString(testKEK))
	}
}

func newTransit(t *testing.T) (*transit, *httptest.Server, map[string]string) {
	t.Helper()

	f := &transit{t: t}
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)

	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})

	return f, srv, map[string]string{
		"kek-id":      "kek-1",
		"wrapped-kek": testCiphertext,
		"kms-address": srv.URL,
		"kms-key":     "tenant-a",
		"kms-token":   testToken,
		"kms-ca":      string(ca),
	}
}

func load(data map[string]string) (*luks.KEK, *luks.KEKToken, error) {
	return (&tenantkey.Loader{Timeout: 2 * time.Second}).Load(context.Background(), data)
}

// checkErr wants err to wrap want and to carry no Secret data.
func checkErr(t *testing.T, err, want error, data map[string]string) {
	t.Helper()

	if !errors.Is(err, want) {
		t.Fatalf("err = %v, want %v", err, want)
	}

	for _, secret := range []string{data["kms-token"], data["kek"], base64.StdEncoding.EncodeToString(testKEK)} {
		if secret != "" && strings.Contains(err.Error(), secret) {
			t.Fatalf("the error leaks Secret data: %v", err)
		}
	}
}

func TestKMSDecrypts(t *testing.T) {
	f, _, data := newTransit(t)
	data["kms-namespace"] = "tenants/a"

	kek, tok, err := load(data)
	if err != nil {
		t.Fatal(err)
	}

	if kek.ID != "kek-1" || !bytes.Equal(kek.Key(), testKEK) {
		t.Fatalf("KEK %s = %x", kek.ID, kek.Key())
	}

	if *tok != (luks.KEKToken{KEKID: "kek-1", WrappedKEK: testCiphertext}) {
		t.Fatalf("token = %+v", tok)
	}

	if f.namespace != "tenants/a" {
		t.Fatalf("X-Vault-Namespace = %q", f.namespace)
	}
}

func TestKMSMount(t *testing.T) {
	f, _, data := newTransit(t)
	data["kms-mount"] = "/tenants/transit/"

	var path string

	f.reply = func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path

		fmt.Fprintf(w, `{"data":{"plaintext":%q}}`, base64.StdEncoding.EncodeToString(testKEK))
	}

	if _, _, err := load(data); err != nil {
		t.Fatal(err)
	}

	if path != "/v1/tenants/transit/decrypt/tenant-a" {
		t.Fatalf("path = %q", path)
	}
}

func TestKMSFailures(t *testing.T) {
	for name, tc := range map[string]struct {
		reply  func(w http.ResponseWriter, r *http.Request)
		mutate func(m map[string]string)
		want   error
	}{
		"revoked token": {
			mutate: func(m map[string]string) { m["kms-token"] = "s.revoked" },
			want:   tenantkey.ErrKMSAccessDenied,
		},
		"permission denied as 400": {
			reply: func(w http.ResponseWriter, _ *http.Request) {
				http.Error(w, `{"errors":["1 error occurred:\n\t* permission denied\n\n"]}`, http.StatusBadRequest)
			},
			want: tenantkey.ErrKMSAccessDenied,
		},
		"server error": {
			reply: func(w http.ResponseWriter, _ *http.Request) {
				http.Error(w, `{"errors":["internal error"]}`, http.StatusInternalServerError)
			},
			want: tenantkey.ErrKMSDecrypt,
		},
		"sealed": {
			reply: func(w http.ResponseWriter, _ *http.Request) {
				http.Error(w, `{"errors":["Vault is sealed"]}`, http.StatusServiceUnavailable)
			},
			want: tenantkey.ErrKMSDecrypt,
		},
		"wrong ciphertext": {
			mutate: func(m map[string]string) { m["wrapped-kek"] = "vault:v1:other" },
			want:   tenantkey.ErrKMSDecrypt,
		},
		"response not JSON": {
			reply: func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "<html>") },
			want:  tenantkey.ErrKMSDecrypt,
		},
		"no plaintext": {
			reply: func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"data":{}}`) },
			want:  tenantkey.ErrKMSDecrypt,
		},
		"plaintext not base64": {
			reply: func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"data":{"plaintext":"!!"}}`) },
			want:  tenantkey.ErrKMSDecrypt,
		},
		"plaintext of the wrong size": {
			reply: func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"data":{"plaintext":"c2hvcnQ="}}`) },
			want:  tenantkey.ErrKMSDecrypt,
		},
		"redirect": {
			reply: func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "https://elsewhere.example/v1/transit/decrypt/tenant-a", http.StatusTemporaryRedirect)
			},
			want: tenantkey.ErrKMSDecrypt,
		},
		"untrusted certificate": {
			mutate: func(m map[string]string) { delete(m, "kms-ca") },
			want:   tenantkey.ErrKMSDecrypt,
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, _, data := newTransit(t)
			f.reply = tc.reply

			if tc.mutate != nil {
				tc.mutate(data)
			}

			_, _, err := load(data)
			checkErr(t, err, tc.want, data)
		})
	}
}

func TestKMSTimeout(t *testing.T) {
	f, _, data := newTransit(t)

	release := make(chan struct{})

	t.Cleanup(func() { close(release) })

	f.reply = func(http.ResponseWriter, *http.Request) { <-release }

	start := time.Now()

	_, _, err := (&tenantkey.Loader{Timeout: 200 * time.Millisecond}).Load(context.Background(), data)
	checkErr(t, err, tenantkey.ErrKMSDecrypt, data)

	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("took %s", elapsed)
	}
}

func TestMalformedSecrets(t *testing.T) {
	for name, mutate := range map[string]func(m map[string]string){
		"both kek and wrapped-kek": func(m map[string]string) { m["kek"] = base64.StdEncoding.EncodeToString(testKEK) },
		"neither":                  func(m map[string]string) { delete(m, "wrapped-kek") },
		"no kek-id":                func(m map[string]string) { delete(m, "kek-id") },
		"empty wrapped-kek":        func(m map[string]string) { m["wrapped-kek"] = "" },
		"no token":                 func(m map[string]string) { delete(m, "kms-token") },
		"no address":               func(m map[string]string) { delete(m, "kms-address") },
		"plain http":               func(m map[string]string) { m["kms-address"] = strings.Replace(m["kms-address"], "https:", "http:", 1) },
		"address with a query":     func(m map[string]string) { m["kms-address"] += "?x=1" },
		"address with credentials": func(m map[string]string) {
			m["kms-address"] = strings.Replace(m["kms-address"], "https://", "https://u:p@", 1)
		},
		"no key name":             func(m map[string]string) { delete(m, "kms-key") },
		"key name with a slash":   func(m map[string]string) { m["kms-key"] = "../sys" },
		"mount with dot-dot":      func(m map[string]string) { m["kms-mount"] = "transit/../sys" },
		"ca without certificates": func(m map[string]string) { m["kms-ca"] = "not pem" },
	} {
		t.Run(name, func(t *testing.T) {
			f, _, data := newTransit(t)
			mutate(data)

			_, _, err := load(data)
			checkErr(t, err, luks.ErrInvalidSecret, data)

			if f.calls != 0 {
				t.Fatal("called the KMS with a malformed Secret")
			}
		})
	}
}

func TestLocalSource(t *testing.T) {
	kek, tok, err := load(map[string]string{"kek-id": "kek-1", "kek": base64.StdEncoding.EncodeToString(testKEK)})
	if err != nil {
		t.Fatal(err)
	}

	if tok != nil || !bytes.Equal(kek.Key(), testKEK) {
		t.Fatalf("KEK %x, token %+v", kek.Key(), tok)
	}

	if _, _, err := load(nil); !errors.Is(err, luks.ErrInvalidSecret) {
		t.Fatalf("err = %v", err)
	}
}
