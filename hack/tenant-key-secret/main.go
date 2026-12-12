// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

// Command tenant-key-secret writes the data of a tenant key Secret for tests,
// playing the part of the API that owns the keys: one file per data key in
// -out, ready for kubectl create secret --from-file. The KEK comes from -kek,
// so a test can wrap the same KEK again under a new passphrase.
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
	passFile := flag.String("passphrase-file", "", "file holding the passphrase")
	out := flag.String("out", "", "directory to write one file per Secret data key into")

	flag.Parse()

	if err := run(*kekFile, *kekID, *passFile, *out); err != nil {
		fmt.Fprintln(os.Stderr, "tenant-key-secret:", err)
		os.Exit(1)
	}
}

func run(kekFile, kekID, passFile, out string) error {
	if kekFile == "" || kekID == "" || passFile == "" || out == "" {
		return fmt.Errorf("-kek, -kek-id, -passphrase-file and -out are required")
	}

	kek, err := os.ReadFile(kekFile)
	if err != nil {
		return err
	}

	pass, err := os.ReadFile(passFile)
	if err != nil {
		return err
	}

	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return err
	}

	wk, err := luks.WrapKey(luks.WrapPassphrase, pass, salt)
	if err != nil {
		return err
	}

	wrapped, err := luks.Wrap(wk, kek, kekID)
	if err != nil {
		return err
	}

	data := map[string]string{
		luks.SecretKeyKEKID:      kekID,
		luks.SecretKeyWrappedKEK: wrapped,
		luks.SecretKeySalt:       base64.StdEncoding.EncodeToString(salt),
		luks.SecretKeyWrap:       luks.WrapPassphrase,
		luks.SecretKeyPassphrase: string(pass),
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
