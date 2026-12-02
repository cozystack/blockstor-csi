// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

package luks

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// HeaderBytes is the LUKS2 header this package writes on luksFormat: two 16 KiB
// metadata copies and 16352 KiB of keyslots, so data starts at 16 MiB. The
// size is fixed so that the space a volume needs above its payload does not
// depend on the cryptsetup version.
const HeaderBytes = 16 << 20

// EncryptReserveBytes is the space in-place encryption of a plain volume takes
// from the end of the device (cryptsetup --reduce-device-size). Volumes are
// provisioned this much larger than requested, which covers HeaderBytes too.
const EncryptReserveBytes = 32 << 20

const (
	metadataSize = "16k"
	keyslotsSize = "16352k"
)

// Exit codes documented in cryptsetup(8).
const (
	exitWrongPassphrase = 2
	exitNoDevice        = 4
)

var keySlotUnlocked = regexp.MustCompile(`(?m)^Key slot (\d+) unlocked`)

// Cryptsetup wraps the cryptsetup, blkid and blockdev binaries.
type Cryptsetup struct {
	Exec Executor
	// PBKDFMemoryKiB caps the Argon2id memory cost of a new keyslot. 0 leaves
	// cryptsetup's default, which can reach 1 GiB per concurrent operation.
	PBKDFMemoryKiB int
	// IterTimeMs is the Argon2id time cost target. 0 leaves cryptsetup's default.
	IterTimeMs int
}

// CommandError is a command that exited non-zero. Its message carries the
// command's stderr, never its stdin.
type CommandError struct {
	Name     string
	Args     []string
	ExitCode int
	Stderr   string
}

func (e *CommandError) Error() string {
	return fmt.Sprintf("%s %s exited %d: %s", e.Name, strings.Join(e.Args, " "), e.ExitCode, strings.TrimSpace(e.Stderr))
}

func (c *Cryptsetup) run(ctx context.Context, cmd Command, okCodes ...int) (CommandResult, error) {
	res, err := c.Exec.Run(ctx, cmd)
	if err != nil {
		return res, err
	}

	if res.ExitCode == 0 || slices.Contains(okCodes, res.ExitCode) {
		return res, nil
	}

	return res, &CommandError{Name: cmd.Name, Args: cmd.Args, ExitCode: res.ExitCode, Stderr: string(res.Stderr)}
}

func (c *Cryptsetup) pbkdfArgs() []string {
	args := []string{"--pbkdf", "argon2id"}

	if c.PBKDFMemoryKiB > 0 {
		args = append(args, "--pbkdf-memory", strconv.Itoa(c.PBKDFMemoryKiB))
	}

	if c.IterTimeMs > 0 {
		args = append(args, "--iter-time", strconv.Itoa(c.IterTimeMs))
	}

	return args
}

// Probe returns the low-level signature type blkid finds on dev, "" when the
// device carries none. An ambivalent result is an error.
func (c *Cryptsetup) Probe(ctx context.Context, dev string) (string, error) {
	// Exit 2: nothing found.
	res, err := c.run(ctx, Command{Name: "blkid", Args: []string{"--probe", "--output", "export", dev}}, 2)
	if err != nil {
		return "", err
	}

	if res.ExitCode == 2 {
		return "", nil
	}

	var typ, ptType string

	s := bufio.NewScanner(bytes.NewReader(res.Stdout))
	for s.Scan() {
		k, v, ok := strings.Cut(s.Text(), "=")
		if !ok {
			continue
		}

		switch k {
		case "TYPE":
			typ = v
		case "PTTYPE":
			ptType = v
		}
	}

	if typ == "" && ptType != "" {
		return "partition table " + ptType, nil
	}

	if typ == "" {
		// blkid found something it does not name; treat it as data.
		return "unknown", nil
	}

	return typ, nil
}

// UUID returns the UUID of the LUKS header on dev.
func (c *Cryptsetup) UUID(ctx context.Context, dev string) (string, error) {
	res, err := c.run(ctx, Command{Name: "cryptsetup", Args: []string{"luksUUID", dev}})
	if err != nil {
		return "", err
	}

	return strings.TrimSpace(string(res.Stdout)), nil
}

// Format writes a LUKS2 header with a random volume key and one keyslot
// unlocked by key.
func (c *Cryptsetup) Format(ctx context.Context, dev string, key []byte) error {
	args := []string{
		"luksFormat", "--batch-mode", "--type", "luks2",
		"--cipher", "aes-xts-plain64", "--key-size", "512",
		"--luks2-metadata-size", metadataSize, "--luks2-keyslots-size", keyslotsSize,
		"--key-file", "-",
	}
	args = append(args, c.pbkdfArgs()...)
	args = append(args, dev)

	_, err := c.run(ctx, Command{Name: "cryptsetup", Args: args, Stdin: key})

	return err
}

// TestKey reports which keyslot key unlocks, or ok=false when none does.
func (c *Cryptsetup) TestKey(ctx context.Context, dev string, key []byte) (slot int, ok bool, err error) {
	res, err := c.run(ctx, Command{
		Name:  "cryptsetup",
		Args:  []string{"open", "--test-passphrase", "--verbose", "--key-file", "-", dev},
		Stdin: key,
	}, exitWrongPassphrase)
	if err != nil {
		return 0, false, err
	}

	if res.ExitCode == exitWrongPassphrase {
		return 0, false, nil
	}

	m := keySlotUnlocked.FindSubmatch(res.Stdout)
	if m == nil {
		return 0, false, fmt.Errorf("cryptsetup accepted the key on %s but did not name a keyslot", dev)
	}

	slot, err = strconv.Atoi(string(m[1]))
	if err != nil {
		return 0, false, fmt.Errorf("failed to parse keyslot: %w", err)
	}

	return slot, true, nil
}

// Open maps dev as /dev/mapper/name. The volume key goes into the dm-crypt
// table rather than the kernel keyring, so a later resize needs no key.
func (c *Cryptsetup) Open(ctx context.Context, dev, name string, key []byte) error {
	_, err := c.run(ctx, Command{
		Name:  "cryptsetup",
		Args:  []string{"open", "--type", "luks2", "--disable-keyring", "--key-file", "-", dev, name},
		Stdin: key,
	})

	return err
}

// Close removes the mapping. An inactive mapping is not an error.
func (c *Cryptsetup) Close(ctx context.Context, name string) error {
	_, err := c.run(ctx, Command{Name: "cryptsetup", Args: []string{"close", name}}, exitNoDevice)

	return err
}

// MapperStatus describes an active mapping.
type MapperStatus struct {
	Active bool
	Type   string
	Device string
}

// Status reports whether name is mapped and onto which device.
func (c *Cryptsetup) Status(ctx context.Context, name string) (MapperStatus, error) {
	res, err := c.run(ctx, Command{Name: "cryptsetup", Args: []string{"status", name}}, exitNoDevice)
	if err != nil {
		return MapperStatus{}, err
	}

	if res.ExitCode == exitNoDevice {
		return MapperStatus{}, nil
	}

	st := MapperStatus{Active: true}

	s := bufio.NewScanner(bytes.NewReader(res.Stdout))
	for s.Scan() {
		k, v, ok := strings.Cut(strings.TrimSpace(s.Text()), ":")
		if !ok {
			continue
		}

		switch strings.TrimSpace(k) {
		case "type":
			st.Type = strings.TrimSpace(v)
		case "device":
			st.Device = strings.TrimSpace(v)
		}
	}

	return st, nil
}

// Resize grows the mapping to the current size of its backing device.
func (c *Cryptsetup) Resize(ctx context.Context, name string) error {
	_, err := c.run(ctx, Command{Name: "cryptsetup", Args: []string{"resize", "--batch-mode", name}})

	return err
}

// AddKey adds a keyslot for newKey, authorised by existing.
func (c *Cryptsetup) AddKey(ctx context.Context, dev string, existing, newKey []byte) error {
	args := []string{"luksAddKey", "--batch-mode", "--key-file", ExtraFilePath(0)}
	args = append(args, c.pbkdfArgs()...)
	args = append(args, dev, ExtraFilePath(1))

	_, err := c.run(ctx, Command{Name: "cryptsetup", Args: args, ExtraFiles: [][]byte{existing, newKey}})

	return err
}

// KillSlot wipes keyslot slot. Callers check beforehand that another slot
// still opens the volume.
func (c *Cryptsetup) KillSlot(ctx context.Context, dev string, slot int) error {
	_, err := c.run(ctx, Command{Name: "cryptsetup", Args: []string{"luksKillSlot", "--batch-mode", dev, strconv.Itoa(slot)}})

	return err
}

type luksMetadata struct {
	Config struct {
		Requirements struct {
			Mandatory []string `json:"mandatory"`
		} `json:"requirements"`
	} `json:"config"`
}

// ReencryptInProgress reports whether the header on dev records an
// unfinished in-place encryption.
func (c *Cryptsetup) ReencryptInProgress(ctx context.Context, dev string) (bool, error) {
	res, err := c.run(ctx, Command{Name: "cryptsetup", Args: []string{"luksDump", "--dump-json-metadata", dev}})
	if err != nil {
		return false, err
	}

	var md luksMetadata
	if err := json.Unmarshal(res.Stdout, &md); err != nil {
		return false, fmt.Errorf("failed to parse LUKS2 metadata of %s: %w", dev, err)
	}

	for _, r := range md.Config.Requirements.Mandatory {
		if strings.HasPrefix(r, "online-reencrypt") {
			return true, nil
		}
	}

	return false, nil
}

// Encrypt encrypts the plain content of dev in place. The last
// EncryptReserveBytes of the device must be unused: the data moves up to make
// room for the header.
func (c *Cryptsetup) Encrypt(ctx context.Context, dev string, key []byte) error {
	args := []string{
		"reencrypt", "--encrypt", "--batch-mode", "--type", "luks2",
		"--cipher", "aes-xts-plain64", "--key-size", "512",
		"--reduce-device-size", strconv.Itoa(EncryptReserveBytes/(1<<20)) + "M",
		"--key-file", "-",
	}
	args = append(args, c.pbkdfArgs()...)
	args = append(args, dev)

	_, err := c.run(ctx, Command{Name: "cryptsetup", Args: args, Stdin: key})

	return err
}

// ResumeEncrypt continues an interrupted Encrypt.
func (c *Cryptsetup) ResumeEncrypt(ctx context.Context, dev string, key []byte) error {
	_, err := c.run(ctx, Command{
		Name:  "cryptsetup",
		Args:  []string{"reencrypt", "--resume-only", "--batch-mode", "--key-file", "-", dev},
		Stdin: key,
	})

	return err
}

// DeviceSize returns the size of a block device in bytes.
func (c *Cryptsetup) DeviceSize(ctx context.Context, dev string) (int64, error) {
	res, err := c.run(ctx, Command{Name: "blockdev", Args: []string{"--getsize64", dev}})
	if err != nil {
		return 0, err
	}

	n, err := strconv.ParseInt(strings.TrimSpace(string(res.Stdout)), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("failed to parse size of %s: %w", dev, err)
	}

	return n, nil
}

// IsWrongKey reports whether err is cryptsetup refusing a key.
func IsWrongKey(err error) bool {
	var ce *CommandError

	return errors.As(err, &ce) && ce.Name == "cryptsetup" && ce.ExitCode == exitWrongPassphrase
}
