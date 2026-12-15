// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

package luks

import (
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
)

// Data keys of the tenant key Secret. kubelet hands a node-stage Secret to the
// plugin as a map of strings that must be valid UTF-8, so the key is base64
// text. Who writes the Secret is not the driver's concern.
const (
	// SecretKeyKEKID is the stable ID of the key-encryption key. It never
	// changes while the key exists.
	SecretKeyKEKID = "kek-id"
	// SecretKeyKEK is base64 of the 32-byte key-encryption key, the key file
	// of every volume's only keyslot.
	SecretKeyKEK = "kek"
)

// KEKSize is the size of the KEK, in bytes.
const KEKSize = 32

var kekIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ValidKEKID reports whether id is a well-formed KEK ID.
func ValidKEKID(id string) bool { return kekIDPattern.MatchString(id) }

// ErrInvalidSecret is returned when the delivered Secret does not have the
// canonical shape. Its message never contains Secret data.
var ErrInvalidSecret = errors.New("invalid tenant key secret")

// KEK is a key-encryption key: the key file of a volume's only keyslot. It
// never prints its key.
type KEK struct {
	ID  string
	key []byte
}

// NewKEK makes a KEK of key; it takes a copy.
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

// KEKFromSecret reads the KEK from the Secret data as kubelet hands it to the
// node plugin. The caller wipes it when done.
func KEKFromSecret(data map[string]string) (*KEK, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("%w: no secret was delivered; the storage class must name a node-stage secret", ErrInvalidSecret)
	}

	id := data[SecretKeyKEKID]
	if !kekIDPattern.MatchString(id) {
		return nil, fmt.Errorf("%w: %q is missing or not a valid key ID", ErrInvalidSecret, SecretKeyKEKID)
	}

	encoded, ok := data[SecretKeyKEK]
	if !ok {
		return nil, fmt.Errorf("%w: %q is missing", ErrInvalidSecret, SecretKeyKEK)
	}

	key, err := decodeBase64(encoded)
	if err != nil || len(key) != KEKSize {
		clear(key)
		return nil, fmt.Errorf("%w: %q must be base64 of %d bytes", ErrInvalidSecret, SecretKeyKEK, KEKSize)
	}

	return &KEK{ID: id, key: key}, nil
}
