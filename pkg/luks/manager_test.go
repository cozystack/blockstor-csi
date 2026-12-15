// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Cozystack Authors.

package luks_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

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
	m := luks.NewManager(&luks.Cryptsetup{Exec: h})
	m.SameDevice = func(a, b string) (bool, error) { return a == b, nil }

	return &env{host: h, m: m, store: &lukstest.MemStore{}}
}

func kek(id, key string) *luks.KEK {
	return luks.NewKEK(id, []byte(key))
}

func (e *env) req(k *luks.KEK, exclusive bool) luks.Request {
	return luks.Request{Name: testName, Device: testDev, KEK: k, Store: e.store, Exclusive: exclusive}
}

func TestOpenFormatsNewVolume(t *testing.T) {
	e := newEnv(t)
	e.host.AddDev(testDev, "")
	e.store.State = luks.State{Phase: luks.PhaseNew}

	res, err := e.m.Open(context.Background(), e.req(kek("k1", "p1"), true))
	if err != nil {
		t.Fatal(err)
	}

	if res.Path != "/dev/mapper/"+testName || !res.Encrypted || !res.Opened || res.Phase != luks.PhaseFormatted {
		t.Fatalf("result = %+v", res)
	}

	if got := e.store.Phases(); !slices.Equal(got, []luks.Phase{luks.PhaseFormatting, luks.PhaseFormatted}) {
		t.Fatalf("phases = %v: formatting must be recorded before luksFormat", got)
	}

	if e.store.State.UUID == "" || e.store.State.KEKID != "k1" {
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

	_, err := e.m.Open(context.Background(), e.req(kek("k1", "p1"), true))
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

			_, err := e.m.Open(context.Background(), e.req(kek("k1", "p1"), true))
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

	if _, err := e.m.Open(context.Background(), e.req(kek("k1", "p1"), true)); err != nil {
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

	_, err := e.m.Open(context.Background(), e.req(kek("k1", "p1"), false))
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
	d.Key = "p1"
	e.store.State = luks.State{Phase: luks.PhaseReady, UUID: "u-1", KEKID: "k1"}

	res, err := e.m.Open(context.Background(), e.req(kek("k1", "p1"), true))
	if err != nil {
		t.Fatal(err)
	}

	if res.Phase != luks.PhaseReady || e.host.Mappers[testName] != testDev {
		t.Fatalf("result = %+v", res)
	}

	if !slices.Equal(e.host.Subcommands(), []string{"status", "luksUUID", "luksDump", "open"}) {
		t.Fatalf("unexpected cryptsetup runs: %v", e.host.Subcommands())
	}

	if len(e.store.History) != 0 {
		t.Fatalf("an unchanged state must not be written again: %v", e.store.History)
	}
}

func TestOpenRefusesForeignUUID(t *testing.T) {
	e := newEnv(t)
	d := e.host.AddDev(testDev, "crypto_LUKS")
	d.UUID = "u-other"
	d.Key = "p1"
	e.store.State = luks.State{Phase: luks.PhaseReady, UUID: "u-1"}

	_, err := e.m.Open(context.Background(), e.req(kek("k1", "p1"), true))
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
	d.Key = "something else"
	e.store.State = luks.State{Phase: luks.PhaseReady}

	_, err := e.m.Open(context.Background(), e.req(kek("k1", "p1"), true))
	if !errors.Is(err, luks.ErrNoKey) {
		t.Fatalf("err = %v", err)
	}
}

// A namespace whose key was destroyed and set again has a new KEK: a volume
// of the old key is refused with both IDs named, before cryptsetup runs.
func TestOpenRefusesAnotherKEK(t *testing.T) {
	e := newEnv(t)
	d := e.host.AddDev(testDev, "crypto_LUKS")
	d.UUID = "u-1"
	d.Key = "old"
	e.store.State = luks.State{Phase: luks.PhaseReady, UUID: "u-1", KEKID: "k-old"}

	_, err := e.m.Open(context.Background(), e.req(kek("k-new", "new"), true))
	if !errors.Is(err, luks.ErrNoKey) || !strings.Contains(err.Error(), "k-old") || !strings.Contains(err.Error(), "k-new") {
		t.Fatalf("err = %v", err)
	}

	if e.host.Count("open") != 0 {
		t.Fatal("tried to open with a KEK the volume does not record")
	}
}

// A copy whose state does not record a KEK yet learns it on first open.
func TestOpenRecordsTheKEK(t *testing.T) {
	e := newEnv(t)
	d := e.host.AddDev(testDev, "crypto_LUKS")
	d.UUID = "u-1"
	d.Key = "p1"
	e.store.State = luks.State{Phase: luks.PhaseReady}

	if _, err := e.m.Open(context.Background(), e.req(kek("k1", "p1"), false)); err != nil {
		t.Fatal(err)
	}

	if e.store.State != (luks.State{Phase: luks.PhaseReady, UUID: "u-1", KEKID: "k1"}) {
		t.Fatalf("state = %+v", e.store.State)
	}
}

func TestFormatArguments(t *testing.T) {
	e := newEnv(t)
	e.host.AddDev(testDev, "")
	e.store.State = luks.State{Phase: luks.PhaseNew}

	if _, err := e.m.Open(context.Background(), e.req(kek("k1", "p1"), true)); err != nil {
		t.Fatal(err)
	}

	format := strings.Join(e.host.Args("luksFormat")[0], " ")
	for _, want := range []string{"--type luks2", "--offset 65536", "--pbkdf pbkdf2", "--pbkdf-force-iterations 1000", "--key-file -"} {
		if !strings.Contains(format, want) {
			t.Fatalf("luksFormat %q lacks %q", format, want)
		}
	}

	if open := strings.Join(e.host.Args("open")[0], " "); !strings.Contains(open, "--allow-discards") {
		t.Fatalf("open %q must pass discards through", open)
	}

	if luks.HeaderBytes != 65536*512 || luks.ReserveBytes <= luks.HeaderBytes {
		t.Fatal("the data offset and the reserve disagree")
	}
}

func TestOpenReusesMapperOnlyForItsDevice(t *testing.T) {
	e := newEnv(t)
	e.host.AddDev(testDev, "crypto_LUKS")
	e.host.Mappers[testName] = "/dev/drbd1001"
	e.store.State = luks.State{Phase: luks.PhaseReady}

	_, err := e.m.Open(context.Background(), e.req(kek("k1", "p1"), true))
	if !errors.Is(err, luks.ErrPrecondition) {
		t.Fatalf("err = %v: a mapper over another device must be refused", err)
	}

	e.host.Mappers[testName] = testDev

	res, err := e.m.Open(context.Background(), e.req(kek("k1", "p1"), true))
	if err != nil {
		t.Fatal(err)
	}

	if res.Path != luks.MapperPath(testName) || e.host.Count("open") != 0 {
		t.Fatalf("mapper not reused: %+v %v", res, e.host.Subcommands())
	}
}

func TestKeyNeverOnCommandLine(t *testing.T) {
	e := newEnv(t)
	e.host.AddDev(testDev, "")
	e.store.State = luks.State{Phase: luks.PhaseNew}

	if _, err := e.m.Open(context.Background(), e.req(kek("k1", "KEY-MATERIAL"), true)); err != nil {
		t.Fatal(err)
	}

	for _, c := range e.host.Calls {
		for _, a := range c.Args {
			if strings.Contains(a, "KEY-MATERIAL") {
				t.Fatalf("key on the command line of %s %v", c.Name, c.Args)
			}
		}
	}
}

func TestRawRestore(t *testing.T) {
	e := newEnv(t)
	d := e.host.AddDev(testDev, "")
	e.store.State = luks.State{Phase: luks.PhaseRawRestore}

	res, err := e.m.Open(context.Background(), e.req(kek("k1", "p"), true))
	if err != nil {
		t.Fatal(err)
	}

	if res.Encrypted || res.Path != testDev || e.host.Count("luksFormat") != 0 {
		t.Fatalf("a restore target must be staged raw: %+v", res)
	}

	// The restore wrote the source's ciphertext, header included.
	d.Sig = "crypto_LUKS"
	d.UUID = "u-src"
	d.Key = "p"

	res, err = e.m.Open(context.Background(), e.req(kek("k1", "p"), true))
	if err != nil {
		t.Fatal(err)
	}

	if !res.Encrypted || e.store.State.Phase != luks.PhaseReady || e.store.State.UUID != "u-src" {
		t.Fatalf("result = %+v state = %+v", res, e.store.State)
	}
}

func TestResize(t *testing.T) {
	e := newEnv(t)
	d := e.host.AddDev(testDev, "crypto_LUKS")
	d.Size = 2 << 30

	if err := e.m.Resize(context.Background(), testName, testDev, 1<<30, 0); !errors.Is(err, luks.ErrNotStaged) {
		t.Fatalf("err = %v", err)
	}

	e.host.Mappers[testName] = testDev

	if err := e.m.Resize(context.Background(), testName, testDev, 3<<30, 0); !errors.Is(err, luks.ErrInProgress) {
		t.Fatalf("err = %v: must wait until the backing device grew", err)
	}

	if e.host.Count("resize") != 0 {
		t.Fatal("resized before the backing device grew")
	}

	if err := e.m.Resize(context.Background(), testName, testDev, 2<<30, 1<<30); err != nil {
		t.Fatal(err)
	}

	if e.host.Count("resize") != 1 {
		t.Fatal("mapper not resized")
	}
}

func TestClose(t *testing.T) {
	e := newEnv(t)
	e.host.Mappers[testName] = testDev

	for i, want := range []bool{true, false} {
		closed, err := e.m.Close(context.Background(), testName)
		if err != nil || closed != want {
			t.Fatalf("close %d: closed = %v, err = %v", i, closed, err)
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

// The mapping exposes exactly what was asked for, whatever the storage rounded
// the device up to: a copy of the volume then fits a plain volume of the same
// request.
func TestOpenExposesThePayloadSize(t *testing.T) {
	e := newEnv(t)
	e.host.AddDev(testDev, "")
	e.store.State = luks.State{Phase: luks.PhaseNew}

	req := e.req(kek("k1", "p1"), true)
	req.PayloadBytes = 1 << 30

	if _, err := e.m.Open(context.Background(), req); err != nil {
		t.Fatal(err)
	}

	if open := strings.Join(e.host.Args("open")[0], " "); !strings.Contains(open, "--size 2097152 ") {
		t.Fatalf("open %q must expose exactly 1 GiB", open)
	}

	e.host.Devs[testDev].Size = 2<<30 + luks.ReserveBytes
	if err := e.m.Resize(context.Background(), testName, testDev, 2<<30+luks.HeaderBytes, 2<<30); err != nil {
		t.Fatal(err)
	}

	if resize := strings.Join(e.host.Args("resize")[0], " "); !strings.Contains(resize, "--size 4194304 ") {
		t.Fatalf("resize %q must expose exactly 2 GiB", resize)
	}

	// An odd request is rounded up to whole 4 KiB sectors, never down.
	delete(e.host.Mappers, testName)

	req.PayloadBytes = 1<<30 + 1

	if _, err := e.m.Open(context.Background(), req); err != nil {
		t.Fatal(err)
	}

	if open := strings.Join(e.host.Args("open")[1], " "); !strings.Contains(open, "--size 2097160 ") {
		t.Fatalf("open %q", open)
	}
}

func wrapped(id, ciphertext string) *luks.KEKToken {
	return &luks.KEKToken{KEKID: id, WrappedKEK: ciphertext}
}

func TestFormatRecordsTheWrappedKEK(t *testing.T) {
	e := newEnv(t)
	e.host.AddDev(testDev, "")
	e.store.State = luks.State{Phase: luks.PhaseNew}

	req := e.req(kek("k1", "p1"), true)
	req.Token = wrapped("k1", "vault:v1:abc")

	if _, err := e.m.Open(context.Background(), req); err != nil {
		t.Fatal(err)
	}

	if got := e.host.KEKToken(testDev); got == nil || *got != *req.Token {
		t.Fatalf("token = %+v", got)
	}

	for _, c := range e.host.Calls {
		if c.Args[0] == "token" && strings.Contains(string(c.Stdin), "p1") {
			t.Fatal("the token carries the key")
		}
	}
}

func TestOpenWithoutTokenWritesNone(t *testing.T) {
	e := newEnv(t)
	e.host.AddDev(testDev, "")
	e.store.State = luks.State{Phase: luks.PhaseNew}

	if _, err := e.m.Open(context.Background(), e.req(kek("k1", "p1"), true)); err != nil {
		t.Fatal(err)
	}

	if e.host.Count("token") != 0 {
		t.Fatal("a key from the Secret as is needs no token")
	}
}

func existingKMSVolume(t *testing.T, tok *luks.KEKToken) *env {
	t.Helper()

	e := newEnv(t)
	d := e.host.AddDev(testDev, "crypto_LUKS")
	d.UUID = "u-1"
	d.Key = "p1"
	d.Tokens = map[int]string{}

	if tok != nil {
		d.Tokens[3] = `{"type":"cozystack-kek","keyslots":[],"kek-id":"` + tok.KEKID + `","wrapped-kek":"` + tok.WrappedKEK + `"}`
	}

	e.store.State = luks.State{Phase: luks.PhaseReady, UUID: "u-1", KEKID: "k1"}

	return e
}

func TestOpenRefreshesTheToken(t *testing.T) {
	for name, tc := range map[string]struct {
		old     *luks.KEKToken
		imports int
	}{
		"same ciphertext": {old: wrapped("k1", "vault:v1:abc"), imports: 0},
		"re-wrapped":      {old: wrapped("k1", "vault:v1:old"), imports: 1},
		"no token yet":    {imports: 1},
	} {
		t.Run(name, func(t *testing.T) {
			e := existingKMSVolume(t, tc.old)
			req := e.req(kek("k1", "p1"), true)
			req.Token = wrapped("k1", "vault:v1:abc")

			if _, err := e.m.Open(context.Background(), req); err != nil {
				t.Fatal(err)
			}

			if e.host.Count("token") != tc.imports {
				t.Fatalf("token imports = %d, want %d", e.host.Count("token"), tc.imports)
			}

			if got := e.host.KEKToken(testDev); *got != *req.Token {
				t.Fatalf("token = %+v", got)
			}

			if tc.old != nil && len(e.host.Devs[testDev].Tokens) != 1 {
				t.Fatalf("the token was added, not replaced: %v", e.host.Devs[testDev].Tokens)
			}
		})
	}
}

func TestOpenRefusesAHeaderOfAnotherKEK(t *testing.T) {
	e := existingKMSVolume(t, wrapped("k-other", "vault:v1:abc"))
	e.store.State.KEKID = ""

	req := e.req(kek("k1", "p1"), true)
	req.Token = wrapped("k1", "vault:v1:abc")

	_, err := e.m.Open(context.Background(), req)
	if !errors.Is(err, luks.ErrNoKey) || !strings.Contains(err.Error(), "k-other") {
		t.Fatalf("err = %v", err)
	}

	if e.host.Count("open") != 0 || e.host.Count("token") != 0 {
		t.Fatalf("cryptsetup runs: %v", e.host.Subcommands())
	}
}

func TestOpenWithTheWrongKeyLeavesTheToken(t *testing.T) {
	e := existingKMSVolume(t, wrapped("k1", "vault:v1:old"))
	e.host.Devs[testDev].Key = "another"

	req := e.req(kek("k1", "p1"), true)
	req.Token = wrapped("k1", "vault:v1:abc")

	if _, err := e.m.Open(context.Background(), req); !errors.Is(err, luks.ErrNoKey) {
		t.Fatalf("err = %v", err)
	}

	if e.host.Count("token") != 0 {
		t.Fatal("a key that opens nothing rewrote the token")
	}
}

func TestOpenClosesAgainWhenTheTokenCannotBeWritten(t *testing.T) {
	e := existingKMSVolume(t, wrapped("k1", "vault:v1:old"))
	e.host.Devs[testDev].FailTokenImport = true

	req := e.req(kek("k1", "p1"), true)
	req.Token = wrapped("k1", "vault:v1:abc")

	if _, err := e.m.Open(context.Background(), req); err == nil {
		t.Fatal("expected an error")
	}

	if _, open := e.host.Mappers[testName]; open {
		t.Fatal("the mapper stayed open, so a retry would not write the token")
	}
}
