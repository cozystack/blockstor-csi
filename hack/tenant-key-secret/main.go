// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

// Command tenant-key-secret writes the data of a tenant key Secret for tests,
// playing the part of the API that owns the keys: one file per data key in
// -out, ready for kubectl create secret --from-file. The KEK comes from -kek
// and is wrapped under a fresh random wrap key on every run, so running it
// again for the same KEK is what a change of the tenant's secret looks like
// to the node. The real API also writes "salt" and "wrap", which record how
// it derived the wrap key; the node plugin reads neither, so they are left
// out here.
package main

import (
	"crypto/rand"
	"encoding/base64"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/piraeusdatastore/linstor-csi/pkg/luks"
)

func main() {
	kekFile := flag.String("kek", "", "file holding the 32-byte KEK")
	kekID := flag.String("kek-id", "", "ID of the KEK")
	out := flag.String("out", "", "directory to write one file per Secret data key into")

	flag.Parse()

	if err := run(*kekFile, *kekID, *out); err != nil {
		fmt.Fprintln(os.Stderr, "tenant-key-secret:", err)
		os.Exit(1)
	}
}

func run(kekFile, kekID, out string) error {
	if kekFile == "" || kekID == "" || out == "" {
		return fmt.Errorf("-kek, -kek-id and -out are required")
	}

	kek, err := os.ReadFile(kekFile)
	if err != nil {
		return err
	}

	defer clear(kek)

	wk := make([]byte, luks.KEKSize)
	if _, err := rand.Read(wk); err != nil {
		return err
	}

	defer clear(wk)

	wrapped, err := luks.Wrap(wk, kek, kekID)
	if err != nil {
		return err
	}

	data := map[string]string{
		luks.SecretKeyKEKID:      kekID,
		luks.SecretKeyWrappedKEK: wrapped,
		luks.SecretKeyWrapKey:    base64.StdEncoding.EncodeToString(wk),
	}

	// Check the result the way the node plugin reads it.
	got, err := luks.KEKFromSecret(data)
	if err != nil {
		return err
	}

	got.Wipe()

	if err := os.MkdirAll(out, 0o700); err != nil {
		return err
	}

	for k, v := range data {
		if err := os.WriteFile(filepath.Join(out, k), []byte(v), 0o600); err != nil {
			return err
		}
	}

	return nil
}
