// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

// Command tenant-key-secret writes the data of a new tenant key Secret for
// tests: a random 32-byte KEK and its ID, one file per data key in -out,
// ready for kubectl create secret --from-file.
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
	kekID := flag.String("kek-id", "", "ID of the KEK")
	out := flag.String("out", "", "directory to write one file per Secret data key into")

	flag.Parse()

	if err := run(*kekID, *out); err != nil {
		fmt.Fprintln(os.Stderr, "tenant-key-secret:", err)
		os.Exit(1)
	}
}

func run(kekID, out string) error {
	if kekID == "" || out == "" {
		return fmt.Errorf("-kek-id and -out are required")
	}

	kek := make([]byte, luks.KEKSize)
	if _, err := rand.Read(kek); err != nil {
		return err
	}

	defer clear(kek)

	data := map[string]string{
		luks.SecretKeyKEKID: kekID,
		luks.SecretKeyKEK:   base64.StdEncoding.EncodeToString(kek),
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
