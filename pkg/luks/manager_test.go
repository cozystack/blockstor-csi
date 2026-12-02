// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

package luks

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	testDev  = "/dev/drbd1000"
	testName = "bcsi-pvc-1"
)

type env struct {
	host  *fakeHost
	m     *Manager
	store *memStore
}

func newEnv(t *testing.T) *env {
	t.Helper()

	h := newFakeHost()
	m := NewManager(&Cryptsetup{Exec: h}, 1)
	m.SameDevice = func(a, b string) (bool, error) { return a == b, nil }

	return &env{host: h, m: m, store: &memStore{}}
}

func secret(t *testing.T, kv ...string) *Keyring {
	t.Helper()

	data := map[string]string{"salt": testSalt}
	for i := 0; i < len(kv); i += 2 {
		data[kv[i]] = kv[i+1]
	}

	k, err := KeyringFromSecret(data)
	if err != nil {
		t.Fatal(err)
	}

	return k
}

func keyOf(t *testing.T, pass string) string {
	t.Helper()

	k, err := DeriveKey([]byte(pass), []byte(testSalt))
	if err != nil {
		t.Fatal(err)
	}

	return string(k)
}

func (e *env) req(keys *Keyring, exclusive bool) Request {
	return Request{Name: testName, Device: testDev, Keys: keys, Store: e.store, Exclusive: exclusive}
}

func TestOpenFormatsNewVolume(t *testing.T) {
	e := newEnv(t)
	e.host.addDev(testDev, "")
	e.store.state = State{Phase: PhaseNew}

	res, err := e.m.Open(context.Background(), e.req(secret(t, "passphrase", "p1", "key-id", "k1"), true))
	if err != nil {
		t.Fatal(err)
	}

	if res.Path != "/dev/mapper/"+testName || !res.Encrypted || res.Phase != PhaseFormatted {
		t.Fatalf("result = %+v", res)
	}

	if got := e.store.phases(); !slices.Equal(got, []Phase{PhaseFormatting, PhaseFormatted}) {
		t.Fatalf("phases = %v: formatting must be recorded before luksFormat", got)
	}

	if e.store.state.UUID == "" || !slices.Equal(e.store.state.KeyVersions, []string{"k1"}) {
		t.Fatalf("state = %+v", e.store.state)
	}

	if e.host.mappers[testName] != testDev {
		t.Fatal("mapper not opened")
	}

	if err := e.m.MarkReady(context.Background(), e.store); err != nil {
		t.Fatal(err)
	}

	if e.store.state.Phase != PhaseReady {
		t.Fatalf("phase = %s", e.store.state.Phase)
	}
}

func TestOpenRecordsFormattingBeforeWriting(t *testing.T) {
	e := newEnv(t)
	e.host.addDev(testDev, "")
	e.store.state = State{Phase: PhaseNew}
	e.store.failOn = PhaseFormatting

	_, err := e.m.Open(context.Background(), e.req(secret(t, "passphrase", "p1"), true))
	if err == nil {
		t.Fatal("expected an error when the marker cannot be recorded")
	}

	if e.host.count("luksFormat") != 0 {
		t.Fatal("luksFormat ran although the marker was not recorded")
	}
}

func TestOpenRefusesToFormat(t *testing.T) {
	for _, tc := range []struct {
		name  string
		sig   string
		phase Phase
	}{
		{"unmarked empty device", "", PhaseNone},
		{"unmarked filesystem", "ext4", PhaseNone},
		{"new volume with data", "xfs", PhaseNew},
		{"partition table", "PTTYPE=gpt", PhaseNew},
		{"ready volume lost its header", "", PhaseReady},
		{"formatted volume lost its header", "", PhaseFormatted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.host.addDev(testDev, tc.sig)
			e.store.state = State{Phase: tc.phase}

			_, err := e.m.Open(context.Background(), e.req(secret(t, "passphrase", "p1"), true))
			if !errors.Is(err, ErrPrecondition) {
				t.Fatalf("err = %v, want ErrPrecondition", err)
			}

			if e.host.count("luksFormat") != 0 {
				t.Fatal("luksFormat ran")
			}

			if len(e.store.history) != 0 {
				t.Fatalf("state changed: %v", e.store.history)
			}
		})
	}
}

func TestOpenFormatsAgainAfterInterruptedFormat(t *testing.T) {
	e := newEnv(t)
	e.host.addDev(testDev, "")
	e.store.state = State{Phase: PhaseFormatting}

	if _, err := e.m.Open(context.Background(), e.req(secret(t, "passphrase", "p1"), true)); err != nil {
		t.Fatal(err)
	}

	if e.host.count("luksFormat") != 1 {
		t.Fatal("an interrupted first format must be retried")
	}
}

func TestOpenNewVolumeNeedsExclusiveAccess(t *testing.T) {
	e := newEnv(t)
	e.host.addDev(testDev, "")
	e.store.state = State{Phase: PhaseNew}

	_, err := e.m.Open(context.Background(), e.req(secret(t, "passphrase", "p1"), false))
	if !errors.Is(err, ErrNotExclusive) {
		t.Fatalf("err = %v", err)
	}

	if e.host.count("luksFormat") != 0 || len(e.store.history) != 0 {
		t.Fatal("something was written without exclusive access")
	}
}

func TestOpenExistingHeader(t *testing.T) {
	e := newEnv(t)
	d := e.host.addDev(testDev, "crypto_LUKS")
	d.uuid = "u-1"
	d.slots[0] = keyOf(t, "p1")
	e.store.state = State{Phase: PhaseReady, UUID: "u-1", KeyVersions: []string{"k1"}}

	res, err := e.m.Open(context.Background(), e.req(secret(t, "passphrase", "p1", "key-id", "k1"), true))
	if err != nil {
		t.Fatal(err)
	}

	if res.Phase != PhaseReady || e.host.mappers[testName] != testDev {
		t.Fatalf("result = %+v", res)
	}

	if e.host.count("luksFormat") != 0 || e.host.count("luksKillSlot") != 0 {
		t.Fatalf("unexpected header writes: %v", e.host.subcommands())
	}
}

func TestOpenRefusesForeignUUID(t *testing.T) {
	e := newEnv(t)
	d := e.host.addDev(testDev, "crypto_LUKS")
	d.uuid = "u-other"
	d.slots[0] = keyOf(t, "p1")
	e.store.state = State{Phase: PhaseReady, UUID: "u-1"}

	_, err := e.m.Open(context.Background(), e.req(secret(t, "passphrase", "p1"), true))
	if !errors.Is(err, ErrPrecondition) {
		t.Fatalf("err = %v", err)
	}

	if len(e.host.mappers) != 0 {
		t.Fatal("opened a header that is not the volume's")
	}
}

func TestOpenWithoutMatchingKey(t *testing.T) {
	e := newEnv(t)
	d := e.host.addDev(testDev, "crypto_LUKS")
	d.uuid = "u-1"
	d.slots[0] = keyOf(t, "something else")
	e.store.state = State{Phase: PhaseReady}

	_, err := e.m.Open(context.Background(), e.req(secret(t, "passphrase", "p1", "passphrase.old", "p0"), true))
	if !errors.Is(err, ErrNoKey) {
		t.Fatalf("err = %v", err)
	}
}

func TestOpenReusesMapperOnlyForItsDevice(t *testing.T) {
	e := newEnv(t)
	e.host.addDev(testDev, "crypto_LUKS")
	e.host.mappers[testName] = "/dev/drbd1001"
	e.store.state = State{Phase: PhaseReady}

	_, err := e.m.Open(context.Background(), e.req(secret(t, "passphrase", "p1"), true))
	if !errors.Is(err, ErrPrecondition) {
		t.Fatalf("err = %v: a mapper over another device must be refused", err)
	}

	e.host.mappers[testName] = testDev

	res, err := e.m.Open(context.Background(), e.req(secret(t, "passphrase", "p1"), true))
	if err != nil {
		t.Fatal(err)
	}

	if res.Path != MapperPath(testName) || e.host.count("open") != 0 {
		t.Fatalf("mapper not reused: %+v %v", res, e.host.subcommands())
	}
}

func TestRotationReplacesRetiredSlot(t *testing.T) {
	e := newEnv(t)
	d := e.host.addDev(testDev, "crypto_LUKS")
	d.uuid = "u-1"
	d.slots[0] = keyOf(t, "old")
	e.store.state = State{Phase: PhaseReady, UUID: "u-1", KeyVersions: []string{"k1"}}

	keys := secret(t, "passphrase", "new", "key-id", "k2", "passphrase.k1", "old")

	if _, err := e.m.Open(context.Background(), e.req(keys, true)); err != nil {
		t.Fatal(err)
	}

	if len(d.slots) != 1 {
		t.Fatalf("slots = %d, want only the current one", len(d.slots))
	}

	if _, found := d.slotFor(keyOf(t, "new")); !found {
		t.Fatal("current version has no keyslot")
	}

	if !slices.Equal(e.store.state.KeyVersions, []string{"k2"}) {
		t.Fatalf("versions = %v", e.store.state.KeyVersions)
	}
}

func TestRotationRemovesEveryRetiredSlot(t *testing.T) {
	e := newEnv(t)
	d := e.host.addDev(testDev, "crypto_LUKS")
	d.uuid = "u-1"
	d.slots[0] = keyOf(t, "new")
	d.slots[1] = keyOf(t, "old")
	d.slots[2] = keyOf(t, "older")
	d.slots[3] = "recovery slot nobody in the Secret knows"
	e.store.state = State{Phase: PhaseReady, UUID: "u-1"}

	keys := secret(t, "passphrase", "new", "key-id", "k3", "passphrase.k2", "old", "passphrase.k1", "older")

	if _, err := e.m.Open(context.Background(), e.req(keys, true)); err != nil {
		t.Fatal(err)
	}

	if len(d.slots) != 2 {
		t.Fatalf("slots = %v", d.slots)
	}

	if _, found := d.slotFor("recovery slot nobody in the Secret knows"); !found {
		t.Fatal("a keyslot outside the Secret was removed")
	}
}

func TestNoRotationWithoutExclusiveAccess(t *testing.T) {
	e := newEnv(t)
	d := e.host.addDev(testDev, "crypto_LUKS")
	d.uuid = "u-1"
	d.slots[0] = keyOf(t, "old")
	e.store.state = State{Phase: PhaseReady, UUID: "u-1", KeyVersions: []string{"k1"}}

	keys := secret(t, "passphrase", "new", "key-id", "k2", "passphrase.k1", "old")

	if _, err := e.m.Open(context.Background(), e.req(keys, false)); err != nil {
		t.Fatal(err)
	}

	if e.host.count("luksAddKey") != 0 || e.host.count("luksKillSlot") != 0 {
		t.Fatal("header changed while another node holds the volume")
	}

	if !slices.Equal(e.store.state.KeyVersions, []string{"k1"}) {
		t.Fatalf("versions = %v", e.store.state.KeyVersions)
	}
}

func TestVersionsIncompleteWithoutExclusiveAccess(t *testing.T) {
	e := newEnv(t)
	d := e.host.addDev(testDev, "crypto_LUKS")
	d.uuid = "u-1"
	d.slots[0] = keyOf(t, "p")
	e.store.state = State{Phase: PhaseReady}

	if _, err := e.m.Open(context.Background(), e.req(secret(t, "passphrase", "p", "key-id", "k1"), false)); err != nil {
		t.Fatal(err)
	}

	if !slices.Contains(e.store.state.KeyVersions, VersionUnknown) {
		t.Fatalf("versions = %v: an uninspected header must not look complete", e.store.state.KeyVersions)
	}
}

func TestKeysNeverOnCommandLine(t *testing.T) {
	e := newEnv(t)
	d := e.host.addDev(testDev, "crypto_LUKS")
	d.uuid = "u-1"
	d.slots[0] = keyOf(t, "old")
	e.store.state = State{Phase: PhaseReady}

	keys := secret(t, "passphrase", "new", "passphrase.k1", "old")
	if _, err := e.m.Open(context.Background(), e.req(keys, true)); err != nil {
		t.Fatal(err)
	}

	for _, c := range e.host.calls {
		for _, a := range c.Args {
			for _, v := range keys.All() {
				if strings.Contains(a, string(v.Key())) {
					t.Fatalf("key on the command line of %s %v", c.Name, c.Args)
				}
			}
		}
	}
}

func TestRawRestore(t *testing.T) {
	e := newEnv(t)
	d := e.host.addDev(testDev, "")
	e.store.state = State{Phase: PhaseRawRestore}

	res, err := e.m.Open(context.Background(), e.req(secret(t, "passphrase", "p"), true))
	if err != nil {
		t.Fatal(err)
	}

	if res.Encrypted || res.Path != testDev || e.host.count("luksFormat") != 0 {
		t.Fatalf("a restore target must be staged raw: %+v", res)
	}

	// The restore wrote the source's ciphertext, header included.
	d.sig = "crypto_LUKS"
	d.uuid = "u-src"
	d.slots[0] = keyOf(t, "p")

	res, err = e.m.Open(context.Background(), e.req(secret(t, "passphrase", "p"), true))
	if err != nil {
		t.Fatal(err)
	}

	if !res.Encrypted || e.store.state.Phase != PhaseReady || e.store.state.UUID != "u-src" {
		t.Fatalf("result = %+v state = %+v", res, e.store.state)
	}
}

func waitJob(t *testing.T, m *Manager, name string) {
	t.Helper()

	m.mu.Lock()
	j := m.jobs[name]
	m.mu.Unlock()

	if j == nil {
		t.Fatal("no job running")
	}

	select {
	case <-j.done:
	case <-time.After(5 * time.Second):
		t.Fatal("job did not finish")
	}
}

func TestEncryptInPlace(t *testing.T) {
	e := newEnv(t)
	e.host.addDev(testDev, "ext4")
	e.store.state = State{Phase: PhaseEncryptPending}

	keys := secret(t, "passphrase", "p", "key-id", "k1")

	_, err := e.m.Open(context.Background(), e.req(keys, true))
	if !errors.Is(err, ErrInProgress) {
		t.Fatalf("err = %v", err)
	}

	waitJob(t, e.m, testName)

	res, err := e.m.Open(context.Background(), e.req(keys, true))
	if err != nil {
		t.Fatal(err)
	}

	if !res.Encrypted || res.Phase != PhaseReady {
		t.Fatalf("result = %+v", res)
	}

	if got := e.store.phases(); got[0] != PhaseEncrypting || e.store.state.UUID == "" {
		t.Fatalf("phases = %v state = %+v", got, e.store.state)
	}

	if e.host.count("luksFormat") != 0 {
		t.Fatal("an image must be encrypted in place, not formatted")
	}
}

func TestEncryptNeedsExclusiveAccess(t *testing.T) {
	e := newEnv(t)
	e.host.addDev(testDev, "ext4")
	e.store.state = State{Phase: PhaseEncryptPending}

	_, err := e.m.Open(context.Background(), e.req(secret(t, "passphrase", "p"), false))
	if !errors.Is(err, ErrNotExclusive) {
		t.Fatalf("err = %v", err)
	}
}

func TestEncryptResumesAfterInterruption(t *testing.T) {
	e := newEnv(t)
	e.host.addDev(testDev, "ext4")
	e.host.failEncrypt = true
	e.store.state = State{Phase: PhaseEncryptPending}

	keys := secret(t, "passphrase", "p", "key-id", "k1")

	_, _ = e.m.Open(context.Background(), e.req(keys, true))
	waitJob(t, e.m, testName)

	_, err := e.m.Open(context.Background(), e.req(keys, true))
	if err == nil || errors.Is(err, ErrInProgress) {
		t.Fatalf("the failure must be reported once: %v", err)
	}

	// Next attempt finds the header with an unfinished encryption and resumes.
	_, err = e.m.Open(context.Background(), e.req(keys, true))
	if !errors.Is(err, ErrInProgress) {
		t.Fatalf("err = %v", err)
	}

	waitJob(t, e.m, testName)

	if _, err := e.m.Open(context.Background(), e.req(keys, true)); err != nil {
		t.Fatal(err)
	}

	if !slices.Contains(e.host.subcommands(), "reencrypt") || e.store.state.Phase != PhaseReady {
		t.Fatalf("calls = %v state = %+v", e.host.subcommands(), e.store.state)
	}
}

func TestEncryptStartedWithoutHeaderIsRefused(t *testing.T) {
	e := newEnv(t)
	e.host.addDev(testDev, "ext4")
	e.store.state = State{Phase: PhaseEncrypting}

	_, err := e.m.Open(context.Background(), e.req(secret(t, "passphrase", "p"), true))
	if !errors.Is(err, ErrPrecondition) {
		t.Fatalf("err = %v", err)
	}
}

func TestEncryptOneAtATime(t *testing.T) {
	e := newEnv(t)
	gate := make(chan struct{})
	e.host.encryptGate = gate

	keys := secret(t, "passphrase", "p")
	stores := map[string]*memStore{}

	for _, dev := range []string{"/dev/drbd1", "/dev/drbd2", "/dev/drbd3"} {
		e.host.addDev(dev, "ext4")
		stores[dev] = &memStore{state: State{Phase: PhaseEncryptPending}}

		_, err := e.m.Open(context.Background(), Request{Name: "bcsi-" + dev[5:], Device: dev, Keys: keys, Store: stores[dev], Exclusive: true})
		if !errors.Is(err, ErrInProgress) {
			t.Fatal(err)
		}
	}

	time.Sleep(50 * time.Millisecond)

	pending := 0
	for _, s := range stores {
		st, _ := s.Load(context.Background())
		if st.Phase == PhaseEncryptPending {
			pending++
		}
	}

	if pending != 2 {
		t.Fatalf("%d volumes still pending, want 2: the ones waiting for a slot must not be marked encrypting", pending)
	}

	close(gate)

	for _, dev := range []string{"/dev/drbd1", "/dev/drbd2", "/dev/drbd3"} {
		waitJob(t, e.m, "bcsi-"+dev[5:])
	}

	if e.host.encryptMax != 1 {
		t.Fatalf("%d encryptions ran at once, want 1", e.host.encryptMax)
	}
}

func TestResize(t *testing.T) {
	e := newEnv(t)
	d := e.host.addDev(testDev, "crypto_LUKS")
	d.size = 2 << 30

	if err := e.m.Resize(context.Background(), testName, testDev, 1<<30); !errors.Is(err, ErrNotStaged) {
		t.Fatalf("err = %v", err)
	}

	e.host.mappers[testName] = testDev

	if err := e.m.Resize(context.Background(), testName, testDev, 3<<30); !errors.Is(err, ErrInProgress) {
		t.Fatalf("err = %v: must wait until the backing device grew", err)
	}

	if e.host.count("resize") != 0 {
		t.Fatal("resized before the backing device grew")
	}

	if err := e.m.Resize(context.Background(), testName, testDev, 2<<30); err != nil {
		t.Fatal(err)
	}

	if e.host.count("resize") != 1 {
		t.Fatal("mapper not resized")
	}
}

func TestClose(t *testing.T) {
	e := newEnv(t)
	e.host.mappers[testName] = testDev

	for range 2 {
		if err := e.m.Close(context.Background(), testName); err != nil {
			t.Fatal(err)
		}
	}

	if len(e.host.mappers) != 0 {
		t.Fatal("mapper still open")
	}
}

func TestMapperName(t *testing.T) {
	if got := MapperName("cg-1234/3"); got != "bcsi-cg-1234-3" {
		t.Fatal(got)
	}
}
