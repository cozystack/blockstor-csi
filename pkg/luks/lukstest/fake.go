// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

// Package lukstest provides a fake host for code built on package luks: just
// enough of blkid, cryptsetup and blockdev to drive luks.Manager in tests.
package lukstest

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/piraeusdatastore/linstor-csi/pkg/luks"
)

// Dev is a block device as the fake binaries see it.
type Dev struct {
	Sig  string // blkid TYPE; "crypto_LUKS" once a header exists
	UUID string
	// Key opens the only keyslot.
	Key  string
	Size int64
	// Tokens are the LUKS2 tokens in the header, as JSON, by ID.
	Tokens map[int]string
	// FailTokenImport makes cryptsetup token import fail.
	FailTokenImport bool
}

// Host implements luks.Executor with just enough of blkid, cryptsetup and
// blockdev to drive luks.Manager.
type Host struct {
	mu      sync.Mutex
	Devs    map[string]*Dev
	Mappers map[string]string
	Calls   []luks.Command
	uuids   int

	// Handlers run other binaries, such as mkfs.ext4 or drbdsetup.
	Handlers map[string]func(c luks.Command) luks.CommandResult
}

// NewHost returns a host without devices.
func NewHost() *Host {
	return &Host{Devs: map[string]*Dev{}, Mappers: map[string]string{}}
}

// AddDev adds a device carrying signature sig ("" for none).
func (f *Host) AddDev(path, sig string) *Dev {
	d := &Dev{Sig: sig, Size: 1 << 30}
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

// Args returns the arguments of every cryptsetup run of action sub.
func (f *Host) Args(sub string) [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()

	var out [][]string

	for _, c := range f.Calls {
		if c.Name == "cryptsetup" && c.Args[0] == sub {
			out = append(out, c.Args)
		}
	}

	return out
}

// Run implements luks.Executor.
func (f *Host) Run(ctx context.Context, c luks.Command) (luks.CommandResult, error) {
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
		d.Key = key
		d.Tokens = nil

		return ok("")
	case "luksDump":
		d := f.Devs[last]
		if d == nil || d.Sig != "crypto_LUKS" {
			return exit(1, "not a LUKS device")
		}

		tokens := map[string]json.RawMessage{}
		for id, t := range d.Tokens {
			tokens[strconv.Itoa(id)] = json.RawMessage(t)
		}

		out, err := json.Marshal(map[string]any{"keyslots": map[string]any{"0": map[string]any{"type": "luks2"}}, "tokens": tokens})
		if err != nil {
			return exit(1, err.Error())
		}

		return ok(string(out))
	case "token":
		return f.tokenImport(args, c.Stdin)
	case "open":
		dev, name := args[len(args)-2], last
		d := f.Devs[dev]

		if d == nil || d.Sig != "crypto_LUKS" {
			return exit(1, "not a LUKS device")
		}

		if d.Key != key {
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
	}

	return exit(1, "unsupported cryptsetup action "+sub)
}

func (f *Host) tokenImport(args []string, body []byte) (luks.CommandResult, error) {
	d := f.Devs[args[len(args)-1]]
	if d == nil || d.Sig != "crypto_LUKS" {
		return exit(1, "not a LUKS device")
	}

	if args[1] != "import" || d.FailTokenImport {
		return exit(1, "token action failed")
	}

	var tok struct {
		Type     string   `json:"type"`
		Keyslots []string `json:"keyslots"`
	}

	if err := json.Unmarshal(body, &tok); err != nil || tok.Type == "" || tok.Keyslots == nil {
		return exit(1, "invalid token JSON")
	}

	if d.Tokens == nil {
		d.Tokens = map[int]string{}
	}

	var id int

	if i := slices.Index(args, "--token-id"); i >= 0 {
		n, err := strconv.Atoi(args[i+1])
		if err != nil {
			return exit(1, "bad token id")
		}

		if _, taken := d.Tokens[n]; taken && !slices.Contains(args, "--token-replace") {
			return exit(1, "token in use")
		}

		id = n
	} else {
		for id = 0; ; id++ {
			if _, taken := d.Tokens[id]; !taken {
				break
			}
		}
	}

	d.Tokens[id] = string(body)

	return ok(fmt.Sprintf("Token %d created.\n", id))
}

// KEKToken returns the cozystack-kek token in the header of dev, if any.
func (f *Host) KEKToken(dev string) *luks.KEKToken {
	f.mu.Lock()
	defer f.mu.Unlock()

	for _, t := range f.Devs[dev].Tokens {
		var tok struct {
			Type string `json:"type"`
			luks.KEKToken
		}

		if json.Unmarshal([]byte(t), &tok) == nil && tok.Type == luks.TokenType {
			return &tok.KEKToken
		}
	}

	return nil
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

// Secret returns tenant key Secret data that holds kek.
func Secret(kekID string, kek []byte) map[string]string {
	return map[string]string{
		luks.SecretKeyKEKID: kekID,
		luks.SecretKeyKEK:   base64.StdEncoding.EncodeToString(kek),
	}
}
