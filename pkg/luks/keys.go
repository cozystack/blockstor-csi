// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

package luks

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"

	"golang.org/x/crypto/argon2"
)

// Data keys of the tenant key Secret. kubelet hands a node-stage Secret to the
// plugin as a map of strings that must be valid UTF-8, so every binary value
// is base64 text.
const (
	// SecretKeyKEKID is the stable ID of the key-encryption key. It never
	// changes while the key exists.
	SecretKeyKEKID = "kek-id"
	// SecretKeyWrappedKEK is base64 of nonce || AES-256-GCM(wrapKey, KEK),
	// with the KEK ID as additional data.
	SecretKeyWrappedKEK = "wrapped-kek"
	// SecretKeySalt is base64 of the random salt wrapKey is derived with.
	SecretKeySalt = "salt"
	// SecretKeyWrap names how wrapKey is derived: WrapPassphrase or WrapRawKey.
	SecretKeyWrap = "wrap"
	// SecretKeyPassphrase is the passphrase of WrapPassphrase, as UTF-8 text.
	SecretKeyPassphrase = "passphrase"
	// SecretKeyRawKey is base64 of the 32-byte key of WrapRawKey.
	SecretKeyRawKey = "raw-key"
)

// Wrapping methods.
const (
	// WrapPassphrase: wrapKey = Argon2id(passphrase, salt) with the
	// parameters below. Changing them takes a new method name: the node gets
	// the Secret's data, never its annotations.
	WrapPassphrase = "passphrase"
	// WrapRawKey: wrapKey = HKDF-SHA256(raw key, salt, HKDFInfoWrap).
	WrapRawKey = "raw-key"
)

// Argon2id parameters of WrapPassphrase: 3 passes over 64 MiB, 4 lanes.
const (
	Argon2Time      = 3
	Argon2MemoryKiB = 64 * 1024
	Argon2Threads   = 4
)

// HKDFInfoWrap binds a WrapRawKey wrapKey to this scheme and its version.
const HKDFInfoWrap = "cozystack.io/tenant-kek-wrap/v1"

// KEKSize is the size of the KEK, of wrapKey and of a raw key, in bytes.
const KEKSize = 32

// MinSaltSize is the shortest salt accepted, decoded. cozystack-api writes 32
// bytes.
const MinSaltSize = 16

const gcmNonceSize = 12

var kekIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ErrInvalidSecret is returned when the delivered Secret does not have the
// canonical shape. Its message never contains Secret data.
var ErrInvalidSecret = errors.New("invalid tenant key secret")

// ErrUnwrap is returned when the wrapping secret in the Secret does not
// unwrap its KEK: the Secret is inconsistent or was tampered with.
var ErrUnwrap = errors.New("the wrapping secret does not unwrap the key")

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

// WrapKey derives the key that wraps the KEK.
func WrapKey(method string, secret, salt []byte) ([]byte, error) {
	switch method {
	case WrapPassphrase:
		if len(secret) == 0 {
			return nil, fmt.Errorf("%w: the passphrase is empty", ErrInvalidSecret)
		}

		return argon2.IDKey(secret, salt, Argon2Time, Argon2MemoryKiB, Argon2Threads, KEKSize), nil
	case WrapRawKey:
		if len(secret) != KEKSize {
			return nil, fmt.Errorf("%w: the raw key must be %d bytes", ErrInvalidSecret, KEKSize)
		}

		return hkdf.Key(sha256.New, secret, salt, HKDFInfoWrap, KEKSize)
	default:
		return nil, fmt.Errorf("%w: unknown %q method", ErrInvalidSecret, SecretKeyWrap)
	}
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

	salt, err := decodeBase64(data[SecretKeySalt])
	if err != nil || len(salt) < MinSaltSize {
		return nil, fmt.Errorf("%w: %q must be base64 of at least %d bytes", ErrInvalidSecret, SecretKeySalt, MinSaltSize)
	}

	_, hasPass := data[SecretKeyPassphrase]
	_, hasRaw := data[SecretKeyRawKey]

	if hasPass && hasRaw {
		return nil, fmt.Errorf("%w: it holds both %q and %q", ErrInvalidSecret, SecretKeyPassphrase, SecretKeyRawKey)
	}

	var secret []byte

	switch method := data[SecretKeyWrap]; method {
	case WrapPassphrase:
		if !hasPass {
			return nil, fmt.Errorf("%w: %q is missing", ErrInvalidSecret, SecretKeyPassphrase)
		}

		secret = []byte(data[SecretKeyPassphrase])
	case WrapRawKey:
		if !hasRaw {
			return nil, fmt.Errorf("%w: %q is missing", ErrInvalidSecret, SecretKeyRawKey)
		}

		secret, err = decodeBase64(data[SecretKeyRawKey])
		if err != nil {
			return nil, fmt.Errorf("%w: %q is not base64", ErrInvalidSecret, SecretKeyRawKey)
		}
	default:
		return nil, fmt.Errorf("%w: %q must be %q or %q", ErrInvalidSecret, SecretKeyWrap, WrapPassphrase, WrapRawKey)
	}

	defer clear(secret)

	wrapKey, err := WrapKey(data[SecretKeyWrap], secret, salt)
	if err != nil {
		return nil, err
	}

	defer clear(wrapKey)

	kek, err := Unwrap(wrapKey, data[SecretKeyWrappedKEK], id)
	if err != nil {
		return nil, err
	}

	return &KEK{ID: id, key: kek}, nil
}
