// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

package luks

import (
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Data keys of the canonical tenant key Secret (design §3).
const (
	SecretKeyPassphrase    = "passphrase"
	SecretKeyRetiredPrefix = "passphrase."
	SecretKeySalt          = "salt"
	// SecretKeyKeyID carries the public ID of the current version. kubelet
	// passes a node-stage Secret's data but not its annotations, so without it
	// the node cannot name the version it rotated a volume to; see
	// VersionUnknown.
	SecretKeyKeyID = "key-id"
)

// HKDFInfo binds the keyslot key to this scheme and its version.
const HKDFInfo = "cozystack.io/tenant-key/v1"

// KeySize is the length of a derived keyslot key in bytes.
const KeySize = 32

// MinSaltSize is the shortest salt accepted. cozystack-api writes 32 bytes.
const MinSaltSize = 16

// VersionUnknown is recorded for the current version when the Secret does not
// carry SecretKeyKeyID. A volume that records it never lets a retired version
// be pruned, because nobody can tell which retired ID it became.
const VersionUnknown = "unknown"

var keyIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ErrInvalidSecret is returned when the delivered Secret does not have the
// canonical shape. Its message never contains Secret data.
var ErrInvalidSecret = errors.New("invalid tenant key secret")

// Version is one passphrase version of a tenant key, with its keyslot key
// already derived. It never prints its key.
type Version struct {
	// ID is the public key ID, or VersionUnknown for a current version whose ID
	// the Secret does not carry.
	ID      string
	Current bool
	key     []byte
}

// Key returns a copy of the derived keyslot key.
func (v Version) Key() []byte {
	return append([]byte(nil), v.key...)
}

func (v Version) String() string {
	if v.Current {
		return fmt.Sprintf("current(%s)", v.ID)
	}

	return fmt.Sprintf("retired(%s)", v.ID)
}

// GoString keeps %#v from printing the key.
func (v Version) GoString() string { return v.String() }

// Keyring holds every version a Secret carries, current first.
type Keyring struct {
	versions []Version
}

// DeriveKey derives a keyslot key: HKDF-SHA256(passphrase, salt, HKDFInfo).
func DeriveKey(passphrase, salt []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, passphrase, salt, HKDFInfo, KeySize)
}

// KeyringFromSecret reads the canonical Secret data as kubelet hands it to the
// node plugin.
func KeyringFromSecret(data map[string]string) (*Keyring, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("%w: no secret was delivered; the storage class must name a node-stage secret", ErrInvalidSecret)
	}

	salt := []byte(data[SecretKeySalt])
	if len(salt) < MinSaltSize {
		return nil, fmt.Errorf("%w: %q must hold at least %d bytes", ErrInvalidSecret, SecretKeySalt, MinSaltSize)
	}

	current := data[SecretKeyPassphrase]
	if current == "" {
		return nil, fmt.Errorf("%w: %q is missing or empty", ErrInvalidSecret, SecretKeyPassphrase)
	}

	currentID := data[SecretKeyKeyID]
	if currentID == "" {
		currentID = VersionUnknown
	} else if !keyIDPattern.MatchString(currentID) {
		return nil, fmt.Errorf("%w: %q is not a valid key ID", ErrInvalidSecret, SecretKeyKeyID)
	}

	key, err := DeriveKey([]byte(current), salt)
	if err != nil {
		return nil, fmt.Errorf("failed to derive key: %w", err)
	}

	k := &Keyring{versions: []Version{{ID: currentID, Current: true, key: key}}}

	var retiredIDs []string

	for name := range data {
		id, ok := strings.CutPrefix(name, SecretKeyRetiredPrefix)
		if !ok {
			continue
		}

		if !keyIDPattern.MatchString(id) {
			return nil, fmt.Errorf("%w: retired version name %q is not a valid key ID", ErrInvalidSecret, name)
		}

		if data[name] == "" {
			return nil, fmt.Errorf("%w: retired version %q is empty", ErrInvalidSecret, id)
		}

		retiredIDs = append(retiredIDs, id)
	}

	sort.Strings(retiredIDs)

	for _, id := range retiredIDs {
		key, err := DeriveKey([]byte(data[SecretKeyRetiredPrefix+id]), salt)
		if err != nil {
			return nil, fmt.Errorf("failed to derive key: %w", err)
		}

		k.versions = append(k.versions, Version{ID: id, key: key})
	}

	return k, nil
}

// Current returns the current version.
func (k *Keyring) Current() Version { return k.versions[0] }

// Retired returns the earlier versions, ordered by ID.
func (k *Keyring) Retired() []Version { return append([]Version(nil), k.versions[1:]...) }

// All returns every version, current first.
func (k *Keyring) All() []Version { return append([]Version(nil), k.versions...) }

// String lists the versions without their keys. fmt cannot call Version.String
// through an unexported field, so the Keyring needs its own.
func (k *Keyring) String() string {
	parts := make([]string, 0, len(k.versions))
	for _, v := range k.versions {
		parts = append(parts, v.String())
	}

	return "keyring[" + strings.Join(parts, " ") + "]"
}

// GoString keeps %#v from printing keys.
func (k *Keyring) GoString() string { return k.String() }
