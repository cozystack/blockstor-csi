// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

package luks

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
)

// Data keys of the tenant key Secret. kubelet hands a node-stage Secret to the
// plugin as a map of strings that must be valid UTF-8, so every binary value
// is base64 text.
//
// The API that owns the keys also writes "salt" and "wrap": they record how
// it derived the wrap key from the tenant's passphrase or raw key, which it
// then discards. The node plugin needs neither; it never sees the tenant's
// secret and never derives anything.
const (
	// SecretKeyKEKID is the stable ID of the key-encryption key. It never
	// changes while the key exists.
	SecretKeyKEKID = "kek-id"
	// SecretKeyWrappedKEK is base64 of nonce || AES-256-GCM(wrapKey, KEK),
	// with the KEK ID as additional data.
	SecretKeyWrappedKEK = "wrapped-kek"
	// SecretKeyWrapKey is base64 of the 32-byte key that wraps the KEK.
	SecretKeyWrapKey = "wrap-key"
)

// KEKSize is the size of the KEK and of the wrap key, in bytes.
const KEKSize = 32

const gcmNonceSize = 12

var kekIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ErrInvalidSecret is returned when the delivered Secret does not have the
// canonical shape. Its message never contains Secret data.
var ErrInvalidSecret = errors.New("invalid tenant key secret")

// ErrUnwrap is returned when the wrap key in the Secret does not unwrap its
// KEK: the Secret is inconsistent or was tampered with.
var ErrUnwrap = errors.New("the wrap key does not unwrap the key")

// KEK is an unwrapped key-encryption key: the key file of a volume's only
// keyslot. It never prints its key.
type KEK struct {
	ID  string
	key []byte
}

// NewKEK wraps an unwrapped key; it takes a copy.
func NewKEK(id string, key []byte) *KEK {
	return &KEK{ID: id, key: append([]byte(nil), key...)}
}

// Key returns a copy of the key.
func (k *KEK) Key() []byte { return append([]byte(nil), k.key...) }

// Wipe overwrites the key in memory.
func (k *KEK) Wipe() { clear(k.key) }

func (k *KEK) String() string { return "kek(" + k.ID + ")" }

// GoString keeps %#v from printing the key.
func (k *KEK) GoString() string { return k.String() }

func decodeBase64(s string) ([]byte, error) {
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}

	return base64.RawStdEncoding.DecodeString(s)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	return cipher.NewGCM(block)
}

// Wrap seals kek under wrapKey, as SecretKeyWrappedKEK holds it.
func Wrap(wrapKey, kek []byte, kekID string) (string, error) {
	aead, err := newGCM(wrapKey)
	if err != nil {
		return "", err
	}

	nonce := make([]byte, gcmNonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}

	return base64.StdEncoding.EncodeToString(aead.Seal(nonce, nonce, kek, []byte(kekID))), nil
}

// Unwrap opens a wrapped KEK.
func Unwrap(wrapKey []byte, wrapped, kekID string) ([]byte, error) {
	raw, err := decodeBase64(wrapped)
	if err != nil || len(raw) < gcmNonceSize {
		return nil, fmt.Errorf("%w: %q is not base64 of a sealed key", ErrInvalidSecret, SecretKeyWrappedKEK)
	}

	aead, err := newGCM(wrapKey)
	if err != nil {
		return nil, err
	}

	kek, err := aead.Open(nil, raw[:gcmNonceSize], raw[gcmNonceSize:], []byte(kekID))
	if err != nil {
		return nil, ErrUnwrap
	}

	if len(kek) != KEKSize {
		clear(kek)
		return nil, fmt.Errorf("%w: the unwrapped key is %d bytes, not %d", ErrInvalidSecret, len(kek), KEKSize)
	}

	return kek, nil
}

// KEKFromSecret unwraps the KEK from the Secret data as kubelet hands it to
// the node plugin. The caller wipes it when done.
func KEKFromSecret(data map[string]string) (*KEK, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("%w: no secret was delivered; the storage class must name a node-stage secret", ErrInvalidSecret)
	}

	id := data[SecretKeyKEKID]
	if !kekIDPattern.MatchString(id) {
		return nil, fmt.Errorf("%w: %q is missing or not a valid key ID", ErrInvalidSecret, SecretKeyKEKID)
	}

	encoded, ok := data[SecretKeyWrapKey]
	if !ok {
		return nil, fmt.Errorf("%w: %q is missing; the key's owner must write it again", ErrInvalidSecret, SecretKeyWrapKey)
	}

	wrapKey, err := decodeBase64(encoded)
	if err != nil || len(wrapKey) != KEKSize {
		clear(wrapKey)
		return nil, fmt.Errorf("%w: %q must be base64 of %d bytes", ErrInvalidSecret, SecretKeyWrapKey, KEKSize)
	}

	defer clear(wrapKey)

	kek, err := Unwrap(wrapKey, data[SecretKeyWrappedKEK], id)
	if err != nil {
		return nil, err
	}

	return &KEK{ID: id, key: kek}, nil
}
