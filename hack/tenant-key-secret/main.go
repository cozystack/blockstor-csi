// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

// Command tenant-key-secret makes the data of a new tenant key Secret for
// tests: a random 32-byte KEK and its ID. By default the Secret holds the KEK
// as is. With -kms-address it holds the KEK encrypted by a transit-compatible
// KMS (OpenBao, Vault) instead, with what the node needs to decrypt it.
//
// With -out it writes one file per data key, ready for kubectl create secret
// --from-file; without, it prints the Secret as JSON for kubectl apply -f -.
// Tokens are read from files, never from the command line.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/piraeusdatastore/linstor-csi/pkg/luks"
	"github.com/piraeusdatastore/linstor-csi/pkg/tenantkey"
)

type options struct {
	kekID, out, namespace string

	kmsAddress, kmsKey, kmsMount, kmsNamespace  string
	kmsTokenFile, kmsSecretTokenFile, kmsCAFile string
}

func main() {
	var o options

	flag.StringVar(&o.kekID, "kek-id", "", "ID of the KEK")
	flag.StringVar(&o.out, "out", "", "directory to write one file per Secret data key into; the Secret is printed when empty")
	flag.StringVar(&o.namespace, "namespace", "", "namespace of the printed Secret")
	flag.StringVar(&o.kmsAddress, "kms-address", "", "https base URL of a transit-compatible KMS; wraps the KEK there")
	flag.StringVar(&o.kmsKey, "kms-key", "", "transit key name")
	flag.StringVar(&o.kmsMount, "kms-mount", "", "transit mount path (default "+tenantkey.DefaultMount+")")
	flag.StringVar(&o.kmsNamespace, "kms-namespace", "", "KMS namespace, sent as X-Vault-Namespace")
	flag.StringVar(&o.kmsTokenFile, "kms-token-file", "", "file holding a token allowed to encrypt with the key")
	flag.StringVar(&o.kmsSecretTokenFile, "kms-secret-token-file", "", "file holding the token the Secret carries, allowed to decrypt; -kms-token-file when empty")
	flag.StringVar(&o.kmsCAFile, "kms-ca-file", "", "PEM file of the CAs to trust for the KMS; the system roots when empty")

	flag.Parse()

	if err := run(context.Background(), o); err != nil {
		fmt.Fprintln(os.Stderr, "tenant-key-secret:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, o options) error {
	if o.kekID == "" {
		return errors.New("-kek-id is required")
	}

	kek := make([]byte, luks.KEKSize)
	if _, err := rand.Read(kek); err != nil {
		return err
	}

	defer clear(kek)

	var (
		data map[string]string
		err  error
	)

	if o.kmsAddress == "" {
		data = map[string]string{
			luks.SecretKeyKEKID: o.kekID,
			luks.SecretKeyKEK:   base64.StdEncoding.EncodeToString(kek),
		}
	} else if data, err = kmsData(ctx, o, kek); err != nil {
		return err
	}

	// Check the result the way the node plugin reads it.
	got, _, err := (&tenantkey.Loader{AllowedAddresses: []string{data[tenantkey.SecretKeyKMSAddress]}}).Load(ctx, data)
	if err != nil {
		return err
	}

	defer got.Wipe()

	if !bytes.Equal(got.Key(), kek) {
		return errors.New("the Secret does not give back the KEK")
	}

	if o.out == "" {
		return printSecret(o.namespace, data)
	}

	if err := os.MkdirAll(o.out, 0o700); err != nil {
		return err
	}

	for k, v := range data {
		if err := os.WriteFile(filepath.Join(o.out, k), []byte(v), 0o600); err != nil {
			return err
		}
	}

	return nil
}

func readTrimmed(path string) (string, error) {
	b, err := os.ReadFile(path)
	return strings.TrimSpace(string(b)), err
}

func kmsData(ctx context.Context, o options, kek []byte) (map[string]string, error) {
	if o.kmsKey == "" || o.kmsTokenFile == "" {
		return nil, errors.New("-kms-key and -kms-token-file are required with -kms-address")
	}

	token, err := readTrimmed(o.kmsTokenFile)
	if err != nil {
		return nil, err
	}

	secretToken := token

	if o.kmsSecretTokenFile != "" {
		if secretToken, err = readTrimmed(o.kmsSecretTokenFile); err != nil {
			return nil, err
		}
	}

	mount := strings.Trim(o.kmsMount, "/")
	if mount == "" {
		mount = tenantkey.DefaultMount
	}

	data := map[string]string{
		luks.SecretKeyKEKID:           o.kekID,
		tenantkey.SecretKeyKMSAddress: strings.TrimRight(o.kmsAddress, "/"),
		tenantkey.SecretKeyKMSKey:     o.kmsKey,
		tenantkey.SecretKeyKMSToken:   secretToken,
	}

	if o.kmsMount != "" {
		data[tenantkey.SecretKeyKMSMount] = mount
	}

	if o.kmsNamespace != "" {
		data[tenantkey.SecretKeyKMSNamespace] = o.kmsNamespace
	}

	client := &http.Client{Timeout: tenantkey.DefaultTimeout}

	if o.kmsCAFile != "" {
		ca, err := os.ReadFile(o.kmsCAFile)
		if err != nil {
			return nil, err
		}

		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(ca) {
			return nil, fmt.Errorf("%s holds no PEM certificate", o.kmsCAFile)
		}

		data[tenantkey.SecretKeyKMSCA] = string(ca)
		client.Transport = &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}}
	}

	ciphertext, err := encrypt(ctx, client, data[tenantkey.SecretKeyKMSAddress]+"/v1/"+mount+"/encrypt/"+o.kmsKey, token, o.kmsNamespace, kek)
	if err != nil {
		return nil, err
	}

	data[tenantkey.SecretKeyWrappedKEK] = ciphertext

	return data, nil
}

// encrypt runs transit encrypt on kek and returns the ciphertext.
func encrypt(ctx context.Context, client *http.Client, url, token, namespace string, kek []byte) (string, error) {
	body, err := json.Marshal(map[string]string{"plaintext": base64.StdEncoding.EncodeToString(kek)})
	if err != nil {
		return "", err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return "", err
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Vault-Token", token)

	if namespace != "" {
		req.Header.Set("X-Vault-Namespace", namespace)
	}

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("transit encrypt: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}

	var out struct {
		Data struct {
			Ciphertext string `json:"ciphertext"`
		} `json:"data"`
	}

	if err := json.Unmarshal(raw, &out); err != nil || out.Data.Ciphertext == "" {
		return "", errors.New("transit encrypt returned no data.ciphertext")
	}

	return out.Data.Ciphertext, nil
}

func printSecret(namespace string, data map[string]string) error {
	s := corev1.Secret{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{Name: "default.encryption-key", Namespace: namespace},
		Type:       "cozystack.io/encryption-key",
		StringData: data,
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")

	return enc.Encode(s)
}
