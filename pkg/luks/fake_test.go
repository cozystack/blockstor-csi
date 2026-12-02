// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

package luks

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// fakeDev is a block device as the fake binaries see it.
type fakeDev struct {
	sig       string // blkid TYPE; "crypto_LUKS" once a header exists
	uuid      string
	slots     map[int]string
	reencrypt bool // header records an unfinished encryption
	size      int64
}

// fakeHost implements Executor with just enough of blkid, cryptsetup and
// blockdev to drive Manager.
type fakeHost struct {
	mu      sync.Mutex
	devs    map[string]*fakeDev
	mappers map[string]string
	calls   []Command
	uuids   int

	// encryptGate, when set, blocks reencrypt --encrypt until it is closed;
	// encryptRunning counts encryptions inside the gate.
	encryptGate    chan struct{}
	encryptRunning int
	encryptMax     int
	// failEncrypt makes reencrypt --encrypt fail after writing the header.
	failEncrypt bool
}

func newFakeHost() *fakeHost {
	return &fakeHost{devs: map[string]*fakeDev{}, mappers: map[string]string{}}
}

func (f *fakeHost) addDev(path, sig string) *fakeDev {
	d := &fakeDev{sig: sig, slots: map[int]string{}, size: 1 << 30}
	f.devs[path] = d

	return d
}

// subcommands returns the cryptsetup actions run so far, e.g. "luksFormat".
func (f *fakeHost) subcommands() []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	var out []string

	for _, c := range f.calls {
		if c.Name == "cryptsetup" {
			out = append(out, c.Args[0])
		}
	}

	return out
}

func (f *fakeHost) count(sub string) int {
	n := 0

	for _, s := range f.subcommands() {
		if s == sub {
			n++
		}
	}

	return n
}

func ok(stdout string) (CommandResult, error) { return CommandResult{Stdout: []byte(stdout)}, nil }

func exit(code int, stderr string) (CommandResult, error) {
	return CommandResult{ExitCode: code, Stderr: []byte(stderr)}, nil
}

func (f *fakeHost) newUUID() string {
	f.uuids++
	return fmt.Sprintf("00000000-0000-0000-0000-%012d", f.uuids)
}

func (d *fakeDev) slotFor(key string) (int, bool) {
	for _, s := range slices.Sorted(maps.Keys(d.slots)) {
		if d.slots[s] == key {
			return s, true
		}
	}

	return 0, false
}

func (d *fakeDev) freeSlot() int {
	for i := 0; ; i++ {
		if _, used := d.slots[i]; !used {
			return i
		}
	}
}

func (f *fakeHost) Run(ctx context.Context, c Command) (CommandResult, error) {
	if c.Name == "cryptsetup" && len(c.Args) > 0 && c.Args[0] == "reencrypt" && slices.Contains(c.Args, "--encrypt") {
		return f.encrypt(c)
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	f.calls = append(f.calls, c)

	last := func() string { return c.Args[len(c.Args)-1] }

	switch c.Name {
	case "blkid":
		d := f.devs[last()]
		if d == nil {
			return exit(2, "")
		}

		if d.sig == "" {
			return exit(2, "")
		}

		if strings.HasPrefix(d.sig, "PTTYPE=") {
			return ok(d.sig + "\n")
		}

		return ok("DEVNAME=" + last() + "\nTYPE=" + d.sig + "\n")
	case "blockdev":
		d := f.devs[last()]
		if d == nil {
			return exit(1, "no such device")
		}

		return ok(strconv.FormatInt(d.size, 10) + "\n")
	case "cryptsetup":
		return f.cryptsetup(c)
	}

	return exit(127, "unknown binary "+c.Name)
}

func (f *fakeHost) cryptsetup(c Command) (CommandResult, error) {
	args := c.Args
	sub := args[0]
	last := args[len(args)-1]
	key := string(c.Stdin)

	switch sub {
	case "luksUUID":
		d := f.devs[last]
		if d == nil || d.sig != "crypto_LUKS" {
			return exit(1, "not a LUKS device")
		}

		return ok(d.uuid + "\n")
	case "luksFormat":
		d := f.devs[last]
		d.sig = "crypto_LUKS"
		d.uuid = f.newUUID()
		d.slots = map[int]string{0: key}
		d.reencrypt = false

		return ok("")
	case "open":
		if slices.Contains(args, "--test-passphrase") {
			d := f.devs[last]
			if d == nil || d.sig != "crypto_LUKS" {
				return exit(1, "not a LUKS device")
			}

			slot, found := d.slotFor(key)
			if !found {
				return exit(exitWrongPassphrase, "No key available with this passphrase.")
			}

			return ok(fmt.Sprintf("Key slot %d unlocked.\nCommand successful.\n", slot))
		}

		dev, name := args[len(args)-2], last
		d := f.devs[dev]

		if d == nil || d.sig != "crypto_LUKS" {
			return exit(1, "not a LUKS device")
		}

		if _, found := d.slotFor(key); !found {
			return exit(exitWrongPassphrase, "No key available with this passphrase.")
		}

		if _, busy := f.mappers[name]; busy {
			return exit(5, "device already exists")
		}

		f.mappers[name] = dev

		return ok("")
	case "close":
		if _, found := f.mappers[last]; !found {
			return exit(exitNoDevice, "not active")
		}

		delete(f.mappers, last)

		return ok("")
	case "status":
		dev, found := f.mappers[last]
		if !found {
			return CommandResult{ExitCode: exitNoDevice, Stdout: []byte("/dev/mapper/" + last + " is inactive.\n")}, nil
		}

		return ok(fmt.Sprintf("/dev/mapper/%s is active.\n  type:    LUKS2\n  cipher:  aes-xts-plain64\n  device:  %s\n  mode:    read/write\n", last, dev))
	case "resize":
		if _, found := f.mappers[last]; !found {
			return exit(exitNoDevice, "not active")
		}

		return ok("")
	case "luksAddKey":
		dev := args[len(args)-2]
		d := f.devs[dev]

		existing, newKey := string(c.ExtraFiles[0]), string(c.ExtraFiles[1])
		if _, found := d.slotFor(existing); !found {
			return exit(exitWrongPassphrase, "No key available with this passphrase.")
		}

		d.slots[d.freeSlot()] = newKey

		return ok("")
	case "luksKillSlot":
		dev := args[len(args)-2]
		slot, _ := strconv.Atoi(last)
		d := f.devs[dev]

		if _, found := d.slots[slot]; !found {
			return exit(1, "keyslot not active")
		}

		delete(d.slots, slot)

		return ok("")
	case "luksDump":
		d := f.devs[last]
		if d == nil || d.sig != "crypto_LUKS" {
			return exit(1, "not a LUKS device")
		}

		var md luksMetadata
		if d.reencrypt {
			md.Config.Requirements.Mandatory = []string{"online-reencrypt-v2"}
		}

		out, _ := json.Marshal(md)

		return ok(string(out))
	case "reencrypt":
		d := f.devs[last]
		if !d.reencrypt {
			return exit(1, "no reencryption in progress")
		}

		if _, found := d.slotFor(key); !found {
			return exit(exitWrongPassphrase, "No key available with this passphrase.")
		}

		d.reencrypt = false

		return ok("")
	}

	return exit(1, "unsupported cryptsetup action "+sub)
}

func (f *fakeHost) encrypt(c Command) (CommandResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, c)
	f.encryptRunning++
	f.encryptMax = max(f.encryptMax, f.encryptRunning)
	gate := f.encryptGate
	f.mu.Unlock()

	if gate != nil {
		<-gate
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	f.encryptRunning--

	d := f.devs[c.Args[len(c.Args)-1]]
	d.sig = "crypto_LUKS"
	d.uuid = f.newUUID()
	d.slots = map[int]string{0: string(c.Stdin)}

	if f.failEncrypt {
		d.reencrypt = true
		return exit(1, "interrupted")
	}

	d.reencrypt = false

	return ok("")
}

// memStore is a StateStore that keeps every saved state.
type memStore struct {
	mu      sync.Mutex
	state   State
	history []State
	failOn  Phase
}

func (s *memStore) Load(context.Context) (State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.state, nil
}

func (s *memStore) Save(_ context.Context, st State) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.failOn != "" && st.Phase == s.failOn {
		return fmt.Errorf("store refuses %s", st.Phase)
	}

	s.state = st
	s.history = append(s.history, st)

	return nil
}

func (s *memStore) phases() []Phase {
	s.mu.Lock()
	defer s.mu.Unlock()

	var out []Phase
	for _, st := range s.history {
		out = append(out, st.Phase)
	}

	return out
}
