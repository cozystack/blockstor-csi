// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

// Package lukstest provides a fake host for code built on package luks: just
// enough of blkid, cryptsetup and blockdev to drive luks.Manager in tests.
package lukstest

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/piraeusdatastore/linstor-csi/pkg/luks"
)

// Dev is a block device as the fake binaries see it.
type Dev struct {
	Sig       string // blkid TYPE; "crypto_LUKS" once a header exists
	UUID      string
	Slots     map[int]string
	Reencrypt bool // header records an unfinished encryption
	Size      int64
}

// Host implements luks.Executor with just enough of blkid, cryptsetup and
// blockdev to drive luks.Manager.
type Host struct {
	mu      sync.Mutex
	Devs    map[string]*Dev
	Mappers map[string]string
	Calls   []luks.Command
	uuids   int

	// EncryptGate, when set, blocks reencrypt --encrypt until it is closed;
	// encryptRunning counts encryptions inside the gate.
	EncryptGate    chan struct{}
	encryptRunning int
	EncryptMax     int
	// FailEncrypt makes reencrypt --encrypt fail after writing the header.
	FailEncrypt bool
	// Handlers run other binaries, such as mkfs.ext4 or drbdsetup.
	Handlers map[string]func(c luks.Command) luks.CommandResult
}

// NewHost returns a host without devices.
func NewHost() *Host {
	return &Host{Devs: map[string]*Dev{}, Mappers: map[string]string{}}
}

// AddDev adds a device carrying signature sig ("" for none).
func (f *Host) AddDev(path, sig string) *Dev {
	d := &Dev{Sig: sig, Slots: map[int]string{}, Size: 1 << 30}
	f.Devs[path] = d

	return d
}

// Subcommands returns the cryptsetup actions run so far, e.g. "luksFormat".
func (f *Host) Subcommands() []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	var out []string

	for _, c := range f.Calls {
		if c.Name == "cryptsetup" {
			out = append(out, c.Args[0])
		}
	}

	return out
}

// Count returns how often cryptsetup ran the action sub.
func (f *Host) Count(sub string) int {
	n := 0

	for _, s := range f.Subcommands() {
		if s == sub {
			n++
		}
	}

	return n
}

func ok(stdout string) (luks.CommandResult, error) {
	return luks.CommandResult{Stdout: []byte(stdout)}, nil
}

func exit(code int, stderr string) (luks.CommandResult, error) {
	return luks.CommandResult{ExitCode: code, Stderr: []byte(stderr)}, nil
}

func (f *Host) newUUID() string {
	f.uuids++
	return fmt.Sprintf("00000000-0000-0000-0000-%012d", f.uuids)
}

// SlotFor returns the keyslot key opens.
func (d *Dev) SlotFor(key string) (int, bool) {
	for _, s := range slices.Sorted(maps.Keys(d.Slots)) {
		if d.Slots[s] == key {
			return s, true
		}
	}

	return 0, false
}

func (d *Dev) freeSlot() int {
	for i := 0; ; i++ {
		if _, used := d.Slots[i]; !used {
			return i
		}
	}
}

// Run implements luks.Executor.
func (f *Host) Run(ctx context.Context, c luks.Command) (luks.CommandResult, error) {
	if c.Name == "cryptsetup" && len(c.Args) > 0 && c.Args[0] == "reencrypt" && slices.Contains(c.Args, "--encrypt") {
		return f.encrypt(c)
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	f.Calls = append(f.Calls, c)

	if h := f.Handlers[c.Name]; h != nil {
		return h(c), nil
	}

	last := func() string { return c.Args[len(c.Args)-1] }

	switch c.Name {
	case "blkid":
		d := f.Devs[last()]
		if d == nil {
			return exit(2, "")
		}

		if d.Sig == "" {
			return exit(2, "")
		}

		if strings.HasPrefix(d.Sig, "PTTYPE=") {
			return ok(d.Sig + "\n")
		}

		return ok("DEVNAME=" + last() + "\nTYPE=" + d.Sig + "\n")
	case "blockdev":
		d := f.Devs[last()]
		if d == nil {
			return exit(1, "no such device")
		}

		return ok(strconv.FormatInt(d.Size, 10) + "\n")
	case "cryptsetup":
		return f.cryptsetup(c)
	}

	return exit(127, "unknown binary "+c.Name)
}

func (f *Host) cryptsetup(c luks.Command) (luks.CommandResult, error) {
	args := c.Args
	sub := args[0]
	last := args[len(args)-1]
	key := string(c.Stdin)

	switch sub {
	case "luksUUID":
		d := f.Devs[last]
		if d == nil || d.Sig != "crypto_LUKS" {
			return exit(1, "not a LUKS device")
		}

		return ok(d.UUID + "\n")
	case "luksFormat":
		d := f.Devs[last]
		d.Sig = "crypto_LUKS"
		d.UUID = f.newUUID()
		d.Slots = map[int]string{0: key}
		d.Reencrypt = false

		return ok("")
	case "open":
		if slices.Contains(args, "--test-passphrase") {
			d := f.Devs[last]
			if d == nil || d.Sig != "crypto_LUKS" {
				return exit(1, "not a LUKS device")
			}

			slot, found := d.SlotFor(key)
			if !found {
				return exit(2, "No key available with this passphrase.")
			}

			return ok(fmt.Sprintf("Key slot %d unlocked.\nCommand successful.\n", slot))
		}

		dev, name := args[len(args)-2], last
		d := f.Devs[dev]

		if d == nil || d.Sig != "crypto_LUKS" {
			return exit(1, "not a LUKS device")
		}

		if _, found := d.SlotFor(key); !found {
			return exit(2, "No key available with this passphrase.")
		}

		if _, busy := f.Mappers[name]; busy {
			return exit(5, "device already exists")
		}

		f.Mappers[name] = dev

		return ok("")
	case "close":
		if _, found := f.Mappers[last]; !found {
			return exit(4, "not active")
		}

		delete(f.Mappers, last)

		return ok("")
	case "status":
		dev, found := f.Mappers[last]
		if !found {
			return luks.CommandResult{ExitCode: 4, Stdout: []byte("/dev/mapper/" + last + " is inactive.\n")}, nil
		}

		return ok(fmt.Sprintf("/dev/mapper/%s is active.\n  type:    LUKS2\n  cipher:  aes-xts-plain64\n  device:  %s\n  mode:    read/write\n", last, dev))
	case "resize":
		if _, found := f.Mappers[last]; !found {
			return exit(4, "not active")
		}

		return ok("")
	case "luksAddKey":
		dev := args[len(args)-2]
		d := f.Devs[dev]

		existing, newKey := string(c.ExtraFiles[0]), string(c.ExtraFiles[1])
		if _, found := d.SlotFor(existing); !found {
			return exit(2, "No key available with this passphrase.")
		}

		d.Slots[d.freeSlot()] = newKey

		return ok("")
	case "luksKillSlot":
		dev := args[len(args)-2]
		slot, _ := strconv.Atoi(last)
		d := f.Devs[dev]

		if _, found := d.Slots[slot]; !found {
			return exit(1, "keyslot not active")
		}

		delete(d.Slots, slot)

		return ok("")
	case "luksDump":
		d := f.Devs[last]
		if d == nil || d.Sig != "crypto_LUKS" {
			return exit(1, "not a LUKS device")
		}

		if d.Reencrypt {
			return ok(`{"config":{"requirements":{"mandatory":["online-reencrypt-v2"]}}}`)
		}

		return ok(`{"config":{}}`)
	case "reencrypt":
		d := f.Devs[last]
		if !d.Reencrypt {
			return exit(1, "no reencryption in progress")
		}

		if _, found := d.SlotFor(key); !found {
			return exit(2, "No key available with this passphrase.")
		}

		d.Reencrypt = false

		return ok("")
	}

	return exit(1, "unsupported cryptsetup action "+sub)
}

func (f *Host) encrypt(c luks.Command) (luks.CommandResult, error) {
	f.mu.Lock()
	f.Calls = append(f.Calls, c)
	f.encryptRunning++
	f.EncryptMax = max(f.EncryptMax, f.encryptRunning)
	gate := f.EncryptGate
	f.mu.Unlock()

	if gate != nil {
		<-gate
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	f.encryptRunning--

	d := f.Devs[c.Args[len(c.Args)-1]]
	d.Sig = "crypto_LUKS"
	d.UUID = f.newUUID()
	d.Slots = map[int]string{0: string(c.Stdin)}

	if f.FailEncrypt {
		d.Reencrypt = true
		return exit(1, "interrupted")
	}

	d.Reencrypt = false

	return ok("")
}

// MemStore is a luks.StateStore that keeps every saved state.
type MemStore struct {
	mu      sync.Mutex
	State   luks.State
	History []luks.State
	FailOn  luks.Phase
}

// Load implements luks.StateStore.
func (s *MemStore) Load(context.Context) (luks.State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.State, nil
}

// Save implements luks.StateStore; it fails for the phase in FailOn.
func (s *MemStore) Save(_ context.Context, st luks.State) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.FailOn != "" && st.Phase == s.FailOn {
		return fmt.Errorf("store refuses %s", st.Phase)
	}

	s.State = st
	s.History = append(s.History, st)

	return nil
}

// Phases lists the phases saved so far.
func (s *MemStore) Phases() []luks.Phase {
	s.mu.Lock()
	defer s.mu.Unlock()

	var out []luks.Phase
	for _, st := range s.History {
		out = append(out, st.Phase)
	}

	return out
}
