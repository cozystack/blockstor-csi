// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

package main

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// TestKMSRoundTrip wraps a KEK with a fake transit that stores what it was
// asked to encrypt, and checks the Secret decrypts to it.
func TestKMSRoundTrip(t *testing.T) {
	var plaintext string

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string

		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		switch {
		case r.URL.Path == "/v1/transit/encrypt/tenant-a" && r.Header.Get("X-Vault-Token") == "encrypt":
			plaintext = body["plaintext"]

			fmt.Fprint(w, `{"data":{"ciphertext":"vault:v1:sealed"}}`)
		case r.URL.Path == "/v1/transit/decrypt/tenant-a" && r.Header.Get("X-Vault-Token") == "decrypt" && body["ciphertext"] == "vault:v1:sealed":
			fmt.Fprintf(w, `{"data":{"plaintext":%q}}`, plaintext)
		default:
			http.Error(w, `{"errors":["permission denied"]}`, http.StatusForbidden)
		}
	}))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}

		return p
	}

	o := options{
		kekID:              "k1",
		out:                filepath.Join(dir, "out"),
		kmsAddress:         srv.URL,
		kmsKey:             "tenant-a",
		kmsTokenFile:       write("encrypt", "encrypt\n"),
		kmsSecretTokenFile: write("decrypt", "decrypt"),
		kmsCAFile:          write("ca", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))),
	}

	if err := run(context.Background(), o); err != nil {
		t.Fatal(err)
	}

	for key, want := range map[string]string{"kek-id": "k1", "wrapped-kek": "vault:v1:sealed", "kms-token": "decrypt", "kms-key": "tenant-a"} {
		got, err := os.ReadFile(filepath.Join(o.out, key))
		if err != nil || string(got) != want {
			t.Fatalf("%s = %q, %v", key, got, err)
		}
	}

	if _, err := os.Stat(filepath.Join(o.out, "kek")); err == nil {
		t.Fatal("a KMS Secret must not hold the KEK")
	}
}
