// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

package luks_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/piraeusdatastore/linstor-csi/pkg/luks"
	"github.com/piraeusdatastore/linstor-csi/pkg/luks/lukstest"
)

const (
	testDev  = "/dev/drbd1000"
	testName = "bcsi-pvc-1"
)

type env struct {
	host  *lukstest.Host
	m     *luks.Manager
	store *lukstest.MemStore
}

func newEnv(t *testing.T) *env {
	t.Helper()

	h := lukstest.NewHost()
	m := luks.NewManager(&luks.Cryptsetup{Exec: h}, 1)
	m.SameDevice = func(a, b string) (bool, error) { return a == b, nil }

	return &env{host: h, m: m, store: &lukstest.MemStore{}}
}

func secret(t *testing.T, kv ...string) *luks.Keyring {
	t.Helper()

	data := map[string]string{"salt": testSalt}
	for i := 0; i < len(kv); i += 2 {
		data[kv[i]] = kv[i+1]
	}

	k, err := luks.KeyringFromSecret(data)
	if err != nil {
		t.Fatal(err)
	}

	return k
}

func keyOf(t *testing.T, pass string) string {
	t.Helper()

	k, err := luks.DeriveKey([]byte(pass), []byte(testSalt))
	if err != nil {
		t.Fatal(err)
	}

	return string(k)
}

func (e *env) req(keys *luks.Keyring, exclusive bool) luks.Request {
	return luks.Request{Name: testName, Device: testDev, Keys: keys, Store: e.store, Exclusive: exclusive}
}

func TestOpenFormatsNewVolume(t *testing.T) {
	e := newEnv(t)
	e.host.AddDev(testDev, "")
	e.store.State = luks.State{Phase: luks.PhaseNew}

	res, err := e.m.Open(context.Background(), e.req(secret(t, "passphrase", "p1", "key-id", "k1"), true))
	if err != nil {
		t.Fatal(err)
	}

	if res.Path != "/dev/mapper/"+testName || !res.Encrypted || res.Phase != luks.PhaseFormatted {
		t.Fatalf("result = %+v", res)
	}

	if got := e.store.Phases(); !slices.Equal(got, []luks.Phase{luks.PhaseFormatting, luks.PhaseFormatted}) {
		t.Fatalf("phases = %v: formatting must be recorded before luksFormat", got)
	}

	if e.store.State.UUID == "" || !slices.Equal(e.store.State.KeyVersions, []string{"k1"}) {
		t.Fatalf("state = %+v", e.store.State)
	}

	if e.host.Mappers[testName] != testDev {
		t.Fatal("mapper not opened")
	}

	if err := e.m.MarkReady(context.Background(), e.store); err != nil {
		t.Fatal(err)
	}

	if e.store.State.Phase != luks.PhaseReady {
		t.Fatalf("phase = %s", e.store.State.Phase)
	}
}

func TestOpenRecordsFormattingBeforeWriting(t *testing.T) {
	e := newEnv(t)
	e.host.AddDev(testDev, "")
	e.store.State = luks.State{Phase: luks.PhaseNew}
	e.store.FailOn = luks.PhaseFormatting

	_, err := e.m.Open(context.Background(), e.req(secret(t, "passphrase", "p1"), true))
	if err == nil {
		t.Fatal("expected an error when the marker cannot be recorded")
	}

	if e.host.Count("luksFormat") != 0 {
		t.Fatal("luksFormat ran although the marker was not recorded")
	}
}

func TestOpenRefusesToFormat(t *testing.T) {
	for _, tc := range []struct {
		name  string
		sig   string
		phase luks.Phase
	}{
		{"unmarked empty device", "", luks.PhaseNone},
		{"unmarked filesystem", "ext4", luks.PhaseNone},
		{"new volume with data", "xfs", luks.PhaseNew},
		{"partition table", "PTTYPE=gpt", luks.PhaseNew},
		{"ready volume lost its header", "", luks.PhaseReady},
		{"formatted volume lost its header", "", luks.PhaseFormatted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.host.AddDev(testDev, tc.sig)
			e.store.State = luks.State{Phase: tc.phase}

			_, err := e.m.Open(context.Background(), e.req(secret(t, "passphrase", "p1"), true))
			if !errors.Is(err, luks.ErrPrecondition) {
				t.Fatalf("err = %v, want luks.ErrPrecondition", err)
			}

			if e.host.Count("luksFormat") != 0 {
				t.Fatal("luksFormat ran")
			}

			if len(e.store.History) != 0 {
				t.Fatalf("state changed: %v", e.store.History)
			}
		})
	}
}

func TestOpenFormatsAgainAfterInterruptedFormat(t *testing.T) {
	e := newEnv(t)
	e.host.AddDev(testDev, "")
	e.store.State = luks.State{Phase: luks.PhaseFormatting}

	if _, err := e.m.Open(context.Background(), e.req(secret(t, "passphrase", "p1"), true)); err != nil {
		t.Fatal(err)
	}

	if e.host.Count("luksFormat") != 1 {
		t.Fatal("an interrupted first format must be retried")
	}
}

func TestOpenNewVolumeNeedsExclusiveAccess(t *testing.T) {
	e := newEnv(t)
	e.host.AddDev(testDev, "")
	e.store.State = luks.State{Phase: luks.PhaseNew}

	_, err := e.m.Open(context.Background(), e.req(secret(t, "passphrase", "p1"), false))
	if !errors.Is(err, luks.ErrNotExclusive) {
		t.Fatalf("err = %v", err)
	}

	if e.host.Count("luksFormat") != 0 || len(e.store.History) != 0 {
		t.Fatal("something was written without exclusive access")
	}
}

func TestOpenExistingHeader(t *testing.T) {
	e := newEnv(t)
	d := e.host.AddDev(testDev, "crypto_LUKS")
	d.UUID = "u-1"
	d.Slots[0] = keyOf(t, "p1")
	e.store.State = luks.State{Phase: luks.PhaseReady, UUID: "u-1", KeyVersions: []string{"k1"}}

	res, err := e.m.Open(context.Background(), e.req(secret(t, "passphrase", "p1", "key-id", "k1"), true))
	if err != nil {
		t.Fatal(err)
	}

	if res.Phase != luks.PhaseReady || e.host.Mappers[testName] != testDev {
		t.Fatalf("result = %+v", res)
	}

	if e.host.Count("luksFormat") != 0 || e.host.Count("luksKillSlot") != 0 {
		t.Fatalf("unexpected header writes: %v", e.host.Subcommands())
	}
}

func TestOpenRefusesForeignUUID(t *testing.T) {
	e := newEnv(t)
	d := e.host.AddDev(testDev, "crypto_LUKS")
	d.UUID = "u-other"
	d.Slots[0] = keyOf(t, "p1")
	e.store.State = luks.State{Phase: luks.PhaseReady, UUID: "u-1"}

	_, err := e.m.Open(context.Background(), e.req(secret(t, "passphrase", "p1"), true))
	if !errors.Is(err, luks.ErrPrecondition) {
		t.Fatalf("err = %v", err)
	}

	if len(e.host.Mappers) != 0 {
		t.Fatal("opened a header that is not the volume's")
	}
}

func TestOpenWithoutMatchingKey(t *testing.T) {
	e := newEnv(t)
	d := e.host.AddDev(testDev, "crypto_LUKS")
	d.UUID = "u-1"
	d.Slots[0] = keyOf(t, "something else")
	e.store.State = luks.State{Phase: luks.PhaseReady}

	_, err := e.m.Open(context.Background(), e.req(secret(t, "passphrase", "p1", "passphrase.old", "p0"), true))
	if !errors.Is(err, luks.ErrNoKey) {
		t.Fatalf("err = %v", err)
	}
}

func TestOpenReusesMapperOnlyForItsDevice(t *testing.T) {
	e := newEnv(t)
	e.host.AddDev(testDev, "crypto_LUKS")
	e.host.Mappers[testName] = "/dev/drbd1001"
	e.store.State = luks.State{Phase: luks.PhaseReady}

	_, err := e.m.Open(context.Background(), e.req(secret(t, "passphrase", "p1"), true))
	if !errors.Is(err, luks.ErrPrecondition) {
		t.Fatalf("err = %v: a mapper over another device must be refused", err)
	}

	e.host.Mappers[testName] = testDev

	res, err := e.m.Open(context.Background(), e.req(secret(t, "passphrase", "p1"), true))
	if err != nil {
		t.Fatal(err)
	}

	if res.Path != luks.MapperPath(testName) || e.host.Count("open") != 0 {
		t.Fatalf("mapper not reused: %+v %v", res, e.host.Subcommands())
	}
}

func TestRotationReplacesRetiredSlot(t *testing.T) {
	e := newEnv(t)
	d := e.host.AddDev(testDev, "crypto_LUKS")
	d.UUID = "u-1"
	d.Slots[0] = keyOf(t, "old")
	e.store.State = luks.State{Phase: luks.PhaseReady, UUID: "u-1", KeyVersions: []string{"k1"}}

	keys := secret(t, "passphrase", "new", "key-id", "k2", "passphrase.k1", "old")

	if _, err := e.m.Open(context.Background(), e.req(keys, true)); err != nil {
		t.Fatal(err)
	}

	if len(d.Slots) != 1 {
		t.Fatalf("slots = %d, want only the current one", len(d.Slots))
	}

	if _, found := d.SlotFor(keyOf(t, "new")); !found {
		t.Fatal("current version has no keyslot")
	}

	if !slices.Equal(e.store.State.KeyVersions, []string{"k2"}) {
		t.Fatalf("versions = %v", e.store.State.KeyVersions)
	}
}

func TestRotationRemovesEveryRetiredSlot(t *testing.T) {
	e := newEnv(t)
	d := e.host.AddDev(testDev, "crypto_LUKS")
	d.UUID = "u-1"
	d.Slots[0] = keyOf(t, "new")
	d.Slots[1] = keyOf(t, "old")
	d.Slots[2] = keyOf(t, "older")
	d.Slots[3] = "recovery slot nobody in the Secret knows"
	e.store.State = luks.State{Phase: luks.PhaseReady, UUID: "u-1"}

	keys := secret(t, "passphrase", "new", "key-id", "k3", "passphrase.k2", "old", "passphrase.k1", "older")

	if _, err := e.m.Open(context.Background(), e.req(keys, true)); err != nil {
		t.Fatal(err)
	}

	if len(d.Slots) != 2 {
		t.Fatalf("slots = %v", d.Slots)
	}

	if _, found := d.SlotFor("recovery slot nobody in the Secret knows"); !found {
		t.Fatal("a keyslot outside the Secret was removed")
	}
}

func TestNoRotationWithoutExclusiveAccess(t *testing.T) {
	e := newEnv(t)
	d := e.host.AddDev(testDev, "crypto_LUKS")
	d.UUID = "u-1"
	d.Slots[0] = keyOf(t, "old")
	e.store.State = luks.State{Phase: luks.PhaseReady, UUID: "u-1", KeyVersions: []string{"k1"}}

	keys := secret(t, "passphrase", "new", "key-id", "k2", "passphrase.k1", "old")

	if _, err := e.m.Open(context.Background(), e.req(keys, false)); err != nil {
		t.Fatal(err)
	}

	if e.host.Count("luksAddKey") != 0 || e.host.Count("luksKillSlot") != 0 {
		t.Fatal("header changed while another node holds the volume")
	}

	if !slices.Equal(e.store.State.KeyVersions, []string{"k1"}) {
		t.Fatalf("versions = %v", e.store.State.KeyVersions)
	}
}

func TestVersionsIncompleteWithoutExclusiveAccess(t *testing.T) {
	e := newEnv(t)
	d := e.host.AddDev(testDev, "crypto_LUKS")
	d.UUID = "u-1"
	d.Slots[0] = keyOf(t, "p")
	e.store.State = luks.State{Phase: luks.PhaseReady}

	if _, err := e.m.Open(context.Background(), e.req(secret(t, "passphrase", "p", "key-id", "k1"), false)); err != nil {
		t.Fatal(err)
	}

	if !slices.Contains(e.store.State.KeyVersions, luks.VersionUnknown) {
		t.Fatalf("versions = %v: an uninspected header must not look complete", e.store.State.KeyVersions)
	}
}

func TestKeysNeverOnCommandLine(t *testing.T) {
	e := newEnv(t)
	d := e.host.AddDev(testDev, "crypto_LUKS")
	d.UUID = "u-1"
	d.Slots[0] = keyOf(t, "old")
	e.store.State = luks.State{Phase: luks.PhaseReady}

	keys := secret(t, "passphrase", "new", "passphrase.k1", "old")
	if _, err := e.m.Open(context.Background(), e.req(keys, true)); err != nil {
		t.Fatal(err)
	}

	for _, c := range e.host.Calls {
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
	d := e.host.AddDev(testDev, "")
	e.store.State = luks.State{Phase: luks.PhaseRawRestore}

	res, err := e.m.Open(context.Background(), e.req(secret(t, "passphrase", "p"), true))
	if err != nil {
		t.Fatal(err)
	}

	if res.Encrypted || res.Path != testDev || e.host.Count("luksFormat") != 0 {
		t.Fatalf("a restore target must be staged raw: %+v", res)
	}

	// The restore wrote the source's ciphertext, header included.
	d.Sig = "crypto_LUKS"
	d.UUID = "u-src"
	d.Slots[0] = keyOf(t, "p")

	res, err = e.m.Open(context.Background(), e.req(secret(t, "passphrase", "p"), true))
	if err != nil {
		t.Fatal(err)
	}

	if !res.Encrypted || e.store.State.Phase != luks.PhaseReady || e.store.State.UUID != "u-src" {
		t.Fatalf("result = %+v state = %+v", res, e.store.State)
	}
}

func waitJob(t *testing.T, m *luks.Manager, name string) {
	t.Helper()

	done := luks.JobDone(m, name)
	if done == nil {
		t.Fatal("no job running")
	}

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("job did not finish")
	}
}

func TestEncryptInPlace(t *testing.T) {
	e := newEnv(t)
	e.host.AddDev(testDev, "ext4")
	e.store.State = luks.State{Phase: luks.PhaseEncryptPending}

	keys := secret(t, "passphrase", "p", "key-id", "k1")

	_, err := e.m.Open(context.Background(), e.req(keys, true))
	if !errors.Is(err, luks.ErrInProgress) {
		t.Fatalf("err = %v", err)
	}

	waitJob(t, e.m, testName)

	res, err := e.m.Open(context.Background(), e.req(keys, true))
	if err != nil {
		t.Fatal(err)
	}

	if !res.Encrypted || res.Phase != luks.PhaseReady {
		t.Fatalf("result = %+v", res)
	}

	if got := e.store.Phases(); got[0] != luks.PhaseEncrypting || e.store.State.UUID == "" {
		t.Fatalf("phases = %v state = %+v", got, e.store.State)
	}

	if e.host.Count("luksFormat") != 0 {
		t.Fatal("an image must be encrypted in place, not formatted")
	}
}

func TestEncryptNeedsExclusiveAccess(t *testing.T) {
	e := newEnv(t)
	e.host.AddDev(testDev, "ext4")
	e.store.State = luks.State{Phase: luks.PhaseEncryptPending}

	_, err := e.m.Open(context.Background(), e.req(secret(t, "passphrase", "p"), false))
	if !errors.Is(err, luks.ErrNotExclusive) {
		t.Fatalf("err = %v", err)
	}
}

func TestEncryptResumesAfterInterruption(t *testing.T) {
	e := newEnv(t)
	e.host.AddDev(testDev, "ext4")
	e.host.FailEncrypt = true
	e.store.State = luks.State{Phase: luks.PhaseEncryptPending}

	keys := secret(t, "passphrase", "p", "key-id", "k1")

	_, _ = e.m.Open(context.Background(), e.req(keys, true))
	waitJob(t, e.m, testName)

	_, err := e.m.Open(context.Background(), e.req(keys, true))
	if err == nil || errors.Is(err, luks.ErrInProgress) {
		t.Fatalf("the failure must be reported once: %v", err)
	}

	// Next attempt finds the header with an unfinished encryption and resumes.
	_, err = e.m.Open(context.Background(), e.req(keys, true))
	if !errors.Is(err, luks.ErrInProgress) {
		t.Fatalf("err = %v", err)
	}

	waitJob(t, e.m, testName)

	if _, err := e.m.Open(context.Background(), e.req(keys, true)); err != nil {
		t.Fatal(err)
	}

	if !slices.Contains(e.host.Subcommands(), "reencrypt") || e.store.State.Phase != luks.PhaseReady {
		t.Fatalf("calls = %v state = %+v", e.host.Subcommands(), e.store.State)
	}
}

func TestEncryptStartedWithoutHeaderIsRefused(t *testing.T) {
	e := newEnv(t)
	e.host.AddDev(testDev, "ext4")
	e.store.State = luks.State{Phase: luks.PhaseEncrypting}

	_, err := e.m.Open(context.Background(), e.req(secret(t, "passphrase", "p"), true))
	if !errors.Is(err, luks.ErrPrecondition) {
		t.Fatalf("err = %v", err)
	}
}

func TestEncryptOneAtATime(t *testing.T) {
	e := newEnv(t)
	gate := make(chan struct{})
	e.host.EncryptGate = gate

	keys := secret(t, "passphrase", "p")
	stores := map[string]*lukstest.MemStore{}

	for _, dev := range []string{"/dev/drbd1", "/dev/drbd2", "/dev/drbd3"} {
		e.host.AddDev(dev, "ext4")
		stores[dev] = &lukstest.MemStore{State: luks.State{Phase: luks.PhaseEncryptPending}}

		_, err := e.m.Open(context.Background(), luks.Request{Name: "bcsi-" + dev[5:], Device: dev, Keys: keys, Store: stores[dev], Exclusive: true})
		if !errors.Is(err, luks.ErrInProgress) {
			t.Fatal(err)
		}
	}

	time.Sleep(50 * time.Millisecond)

	pending := 0

	for _, s := range stores {
		st, _ := s.Load(context.Background())
		if st.Phase == luks.PhaseEncryptPending {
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

	if e.host.EncryptMax != 1 {
		t.Fatalf("%d encryptions ran at once, want 1", e.host.EncryptMax)
	}
}

func TestResize(t *testing.T) {
	e := newEnv(t)
	d := e.host.AddDev(testDev, "crypto_LUKS")
	d.Size = 2 << 30

	if err := e.m.Resize(context.Background(), testName, testDev, 1<<30); !errors.Is(err, luks.ErrNotStaged) {
		t.Fatalf("err = %v", err)
	}

	e.host.Mappers[testName] = testDev

	if err := e.m.Resize(context.Background(), testName, testDev, 3<<30); !errors.Is(err, luks.ErrInProgress) {
		t.Fatalf("err = %v: must wait until the backing device grew", err)
	}

	if e.host.Count("resize") != 0 {
		t.Fatal("resized before the backing device grew")
	}

	if err := e.m.Resize(context.Background(), testName, testDev, 2<<30); err != nil {
		t.Fatal(err)
	}

	if e.host.Count("resize") != 1 {
		t.Fatal("mapper not resized")
	}
}

func TestClose(t *testing.T) {
	e := newEnv(t)
	e.host.Mappers[testName] = testDev

	for range 2 {
		if err := e.m.Close(context.Background(), testName); err != nil {
			t.Fatal(err)
		}
	}

	if len(e.host.Mappers) != 0 {
		t.Fatal("mapper still open")
	}
}

func TestMapperName(t *testing.T) {
	if got := luks.MapperName("cg-1234/3"); got != "bcsi-cg-1234-3" {
		t.Fatal(got)
	}
}
