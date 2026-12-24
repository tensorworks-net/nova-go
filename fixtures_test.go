package nova

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"testing"
)

type published struct {
	ID      Hash      `json:"id"`
	IndexID Hash      `json:"index_id"`
	Seq     uint64    `json:"seq"`
	Count   uint64    `json:"count"`
	Signer  PublicKey `json:"signer"`
}

type goldenData struct {
	Keys map[string]struct {
		PublicKey PublicKey `json:"public_key"`
	} `json:"keys"`
	Passphrase    string            `json:"passphrase"`
	V3            []published       `json:"v3"`
	V4            []published       `json:"v4"`
	Upgraded      []published       `json:"upgraded"`
	Private       published         `json:"private"`
	Invite        map[string]string `json:"invite"`
	InviteStorage map[string]string `json:"invite_storage"`
}

func golden(t testing.TB) goldenData {
	t.Helper()
	data, err := os.ReadFile("testdata/fixtures.json")
	if err != nil {
		t.Fatal(err)
	}
	var g goldenData
	if err := json.Unmarshal(data, &g); err != nil {
		t.Fatal(err)
	}
	return g
}

// lcg makes the large.bin of the fixtures.
func lcg(n int) []byte {
	out := make([]byte, n)
	x := uint32(1)
	for i := range out {
		x = (x*1103515245 + 12345) & 0x7fffffff
		out[i] = byte(x >> 16)
	}
	return out
}

func goldenStore(t testing.TB, file string, heads ...published) *MemoryStore {
	t.Helper()
	data, err := os.ReadFile("testdata/" + file)
	if err != nil {
		t.Fatal(err)
	}
	var objects map[string]string
	if err := json.Unmarshal(data, &objects); err != nil {
		t.Fatal(err)
	}
	s := &MemoryStore{}
	for name, text := range objects {
		raw, err := base64.StdEncoding.DecodeString(text)
		if err != nil {
			t.Fatal(err)
		}
		if h, err := putBytes(t.Context(), s, raw); err != nil || h.String() != name {
			t.Fatalf("%s: %v", name, err)
		}
	}
	for _, p := range heads {
		if err := s.SetHead(t.Context(), p.IndexID, Hash{}, Head{Version: p.ID}); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func must[T any](v T, err error) func(testing.TB) T {
	return func(t testing.TB) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func entryNames(t testing.TB, ix *Index) []string {
	t.Helper()
	var names []string
	for e, err := range ix.Entries(context.Background()) {
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, e.Name)
	}
	slices.Sort(names)
	return names
}

func contents(t testing.TB, ix *Index, f File) []byte {
	t.Helper()
	return must(io.ReadAll(must(ix.Open(t.Context(), f))(t)))(t)
}

func TestGoldenPublic(t *testing.T) {
	g := golden(t)
	s := goldenStore(t, "objects.json", g.V3[2])
	ctx := t.Context()
	ix := must(OpenStored(ctx, s, g.V3[0].ID, IndexKeys{}))(t)
	if ix.Name != "Fixture v3" || ix.Sequence != 2 || ix.HasPolicy() || ix.Signer != g.Keys["owner"].PublicKey {
		t.Fatalf("%+v", ix.Version)
	}
	if got := entryNames(t, ix); !slices.Equal(got, []string{"empty.bin", "folder", "large.bin"}) {
		t.Fatal(got)
	}
	if _, err := ix.Entry(ctx, 1); !errors.Is(err, ErrNotFound) {
		t.Fatal("entry 1 was removed", err)
	}
	var versions []*Version
	for v, err := range ix.History(ctx) {
		if err != nil {
			t.Fatal(err)
		}
		versions = append(versions, v)
	}
	first := must(ix.At(ctx, versions[2]))(t)
	hello := must(first.Entry(ctx, 1))(t)
	f, _ := hello.File()
	if string(contents(t, first, f)) != "hello nova" {
		t.Fatal("wrong contents")
	}
	want := map[string]any{"year": int64(2026), "topic": "Synth wave", "ratio": 1.5, "whole": 2.0, "tags": []any{"a", "b"},
		"nested": map[string]any{"bb": int64(1), "a": nil}, "big": uint64(18446744073709551615), "neg": int64(-7)}
	a, b := &bytes.Buffer{}, &bytes.Buffer{}
	writeJSON(a, want)
	writeJSON(b, hello.Fields)
	if a.String() != b.String() {
		t.Fatalf("%s\n%s", a, b)
	}
	for query, n := range map[string]int{"synth": 3, "HELLO wav": 1, "2026 large": 1, "ave": 0, "": 3} {
		got := 0
		for _, err := range first.Search(ctx, query) {
			if err != nil {
				t.Fatal(err)
			}
			got++
		}
		if got != n {
			t.Errorf("%q found %d", query, got)
		}
	}
	for e, err := range ix.Search(ctx, "sub") {
		if err != nil {
			t.Fatal(err)
		}
		files := must(ix.Files(ctx, e))(t)
		if len(files) != 2 || files[1].Path != "sub/b.txt" || string(contents(t, ix, files[1])) != "two\n" {
			t.Fatal(files)
		}
	}
	if large := must(ix.Entry(ctx, 3))(t); *large.root != Sum(lcg(1300007)) {
		t.Fatal("large.bin differs from its description")
	}
}

func TestGoldenPolicies(t *testing.T) {
	g := golden(t)
	s := goldenStore(t, "objects.json", g.V4[5], g.Upgraded[1])
	ix := must(OpenStored(t.Context(), s, g.V4[0].ID, IndexKeys{}))(t)
	key := func(name string) PublicKey { return g.Keys[name].PublicKey }
	signers := [][]PublicKey{{key("owner")}, {key("issuer")}, {key("writer")}, {key("remover")}, {key("owner")}, sortKeys([]PublicKey{key("writer"), key("second")})}
	i := 5
	for v, err := range ix.History(t.Context()) {
		if err != nil {
			t.Fatal(err)
		}
		if v.ID() != g.V4[i].ID || !slices.Equal(v.Signers(), signers[i]) || v.Signer != key("owner") {
			t.Fatalf("version %d: %+v", i, v)
		}
		// Encoding must give the same bytes, or the hashes of new versions would be wrong.
		if data := must(v.encode())(t); Sum(data) != v.ID() {
			t.Fatal("encoding changed")
		}
		i--
	}
	want := Policy{Publish: KeysOf(2, key("writer"), key("second")), Mint: KeysOf(1), Revoke: KeysOf(1), Root: KeysOf(2, key("owner"), key("second"))}
	if !ix.Policy().Equal(want) {
		t.Fatalf("%+v", ix.Policy())
	}
	up := must(OpenStored(t.Context(), s, g.Upgraded[0].ID, IndexKeys{}))(t)
	if !up.HasPolicy() || len(up.Policy().Publish.Keys) != 2 {
		t.Fatal("upgrade lost its policy")
	}
}

func TestGoldenPrivate(t *testing.T) {
	g := golden(t)
	s := goldenStore(t, "private-objects.json", g.Private)
	invite := must(ParseInvite(g.Invite["invite"]))(t)
	if invite.Text() != g.Invite["invite"] {
		t.Fatal("invite changed")
	}
	ix := must(OpenStored(t.Context(), s, invite.ID, invite.Keys))(t)
	hello := must(ix.Entry(t.Context(), 1))(t)
	f, _ := hello.File()
	if string(contents(t, ix, f)) != "hello nova" || hello.Fields["topic"] != "hidden" {
		t.Fatal("cannot read the encrypted entry")
	}
	large := must(ix.Entry(t.Context(), 2))(t)
	data := lcg(1300007)
	if *large.plain != Sum(data) {
		t.Fatal("wrong plaintext hash")
	}
	// Encrypting is deterministic, also across the boundary of a range and from any position.
	for _, at := range []uint64{0, 1<<20 - 100, 77} {
		part := bytes.Clone(data)
		ix.sealer.xor(*large.plain, 0, part)
		if Sum(part) != *large.root {
			t.Fatal("encryption differs from the reference")
		}
		ix.sealer.xor(*large.plain, at, part[at:])
		if !bytes.Equal(part[at:], data[at:]) {
			t.Fatal("decryption from the middle failed")
		}
	}
	storage := must(ParseInvite(g.InviteStorage["invite"]))(t)
	if storage.Keys.Encryption != nil {
		t.Fatal("storage invites have no encryption key")
	}
	blind := must(OpenStored(t.Context(), s, storage.ID, storage.Keys))(t)
	if _, err := blind.Entry(t.Context(), 1); blind.Readable() || !errors.Is(err, ErrNoKey) {
		t.Fatal(err)
	}
	if _, err := OpenStored(t.Context(), s, invite.ID, IndexKeys{Peering: NewSecretKey()}); !errors.Is(err, ErrNoKey) {
		t.Fatal(err)
	}
}

func TestGoldenKeys(t *testing.T) {
	g := golden(t)
	for name, want := range g.Keys {
		data := must(os.ReadFile("testdata/keys/" + name + ".json"))(t)
		if name == "locked" {
			for _, wrong := range []string{"", "wrong"} {
				if _, err := DecodeKey(data, wrong); !errors.Is(err, ErrNoKey) {
					t.Fatal(err)
				}
			}
		}
		key := must(DecodeKey(data, g.Passphrase))(t)
		if must(PublicKeyOf(key))(t) != want.PublicKey {
			t.Fatal("wrong key")
		}
	}
}
