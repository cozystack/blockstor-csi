// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

package luks

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// HeaderBytes is where the payload starts on a volume this package formats:
// luksFormat gets an explicit data offset, because cryptsetup aligns the
// default one to the device and put it at 32 MiB, not after the 16 MiB of
// metadata and keyslots, on the devices measured. Fixing it keeps the space
// a volume needs above its payload independent of the device and of the
// cryptsetup version.
const HeaderBytes = 32 << 20

// ReserveBytes is how much larger than requested a tenant-key volume is
// provisioned: HeaderBytes plus 1 MiB, so that the payload is at least as
// large as a plain volume of the same request whatever the storage rounds
// to, and a copy of such a volume always fits.
const ReserveBytes = HeaderBytes + 1<<20

const (
	metadataSize = "16k"
	keyslotsSize = "16352k"
	// dataOffsetSectors is HeaderBytes in 512-byte sectors, as --offset
	// takes it.
	dataOffsetSectors = HeaderBytes / 512
	// pbkdfIterations is the minimum cryptsetup accepts for PBKDF2. The
	// keyslot key is a random 32-byte KEK, so stretching it buys nothing and
	// would only slow every stage down.
	pbkdfIterations = 1000
)

// Exit codes documented in cryptsetup(8).
const (
	exitWrongPassphrase = 2
	exitNoDevice        = 4
)

// Cryptsetup wraps the cryptsetup, blkid and blockdev binaries.
type Cryptsetup struct {
	Exec Executor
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
// unlocked by key, with the payload at HeaderBytes.
func (c *Cryptsetup) Format(ctx context.Context, dev string, key []byte) error {
	args := []string{
		"luksFormat", "--batch-mode", "--type", "luks2",
		"--cipher", "aes-xts-plain64", "--key-size", "512",
		"--luks2-metadata-size", metadataSize, "--luks2-keyslots-size", keyslotsSize,
		"--offset", strconv.Itoa(dataOffsetSectors),
		"--pbkdf", "pbkdf2", "--hash", "sha256", "--pbkdf-force-iterations", strconv.Itoa(pbkdfIterations),
		"--key-file", "-",
		dev,
	}

	_, err := c.run(ctx, Command{Name: "cryptsetup", Args: args, Stdin: key})

	return err
}

// sizeArgs limits a mapping to payloadBytes, rounded up to 4 KiB so it
// holds whole sectors of any sector size; 0 maps the whole payload.
func sizeArgs(payloadBytes int64) []string {
	if payloadBytes <= 0 {
		return nil
	}

	const align = 4096

	sectors := (payloadBytes + align - 1) / align * align / 512

	return []string{"--size", strconv.FormatInt(sectors, 10)}
}

// Open maps dev as /dev/mapper/name. The volume key goes into the dm-crypt
// table rather than the kernel keyring, so a later resize needs no key.
// Discards pass through, so space freed in the volume returns to thin
// storage; whoever reads the backing device sees which blocks are free, never
// what the others hold. A key that opens no keyslot is ErrNoKey.
// A payloadBytes above zero limits the mapping to that size; see sizeArgs.
func (c *Cryptsetup) Open(ctx context.Context, dev, name string, key []byte, payloadBytes int64) error {
	args := []string{"open", "--type", "luks2", "--disable-keyring", "--allow-discards", "--key-file", "-"}
	args = append(args, sizeArgs(payloadBytes)...)
	args = append(args, dev, name)

	_, err := c.run(ctx, Command{Name: "cryptsetup", Args: args, Stdin: key})
	if IsWrongKey(err) {
		return fmt.Errorf("%w: the key does not open %s", ErrNoKey, dev)
	}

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

// Resize sets the mapping to payloadBytes, or to the whole payload of its
// backing device for 0.
func (c *Cryptsetup) Resize(ctx context.Context, name string, payloadBytes int64) error {
	args := append([]string{"resize", "--batch-mode"}, sizeArgs(payloadBytes)...)
	args = append(args, name)

	_, err := c.run(ctx, Command{Name: "cryptsetup", Args: args})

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
