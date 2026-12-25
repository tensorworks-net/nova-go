package nova

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/tensorworks-net/nova-go/internal/bao"
	"github.com/tensorworks-net/nova-go/internal/cbor"
)

func newKey(t testing.TB) (ed25519.PrivateKey, PublicKey) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key, must(PublicKeyOf(key))(t)
}

func startServer(t testing.TB, shares ...Share) *Server {
	t.Helper()
	s := must(Serve(context.Background(), shares, &ServerOptions{Addr: "127.0.0.1:0", UDPAddr: "127.0.0.1:0"}))(t)
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func newClient(t testing.TB, o ClientOptions) *Client {
	t.Helper()
	c := must(NewClient(t.Context(), o))(t)
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func wantErr(t testing.TB, err, target error) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("got %v, want %v", err, target)
	}
}

func TestFollowAndDownload(t *testing.T) {
	for _, private := range []bool{false, true} {
		t.Run(fmt.Sprintf("private=%v", private), func(t *testing.T) {
			ctx := t.Context()
			var keys IndexKeys
			if private {
				keys = IndexKeys{Peering: NewSecretKey(), Encryption: NewSecretKey()}
			}
			store := must(OpenDir(t.TempDir()))(t)
			d := must(NewDraft(store, "Songs", &DraftOptions{Keys: keys, Config: Config{Schema: map[string]FieldType{"year": Integer}}}))(t)
			large := lcg(3<<20 + 12345)
			song := must(d.Add(ctx, "large.bin", bytes.NewReader(large), map[string]any{"year": 1984}))(t)
			must(d.Add(ctx, "stream.txt", io.LimitReader(strings.NewReader("streamed"), 99), nil))(t)
			must(d.Add(ctx, "empty", strings.NewReader(""), nil))(t)
			must(d.AddFolder(ctx, "Notes", fstest.MapFS{"b/two.txt": {Data: []byte("2")}, "a.txt": {Data: large[:70000]}}, nil))(t)
			_, err := d.Add(ctx, "bad", strings.NewReader("x"), map[string]any{"year": "1984"})
			wantErr(t, err, ErrInvalid)
			key, pub := newKey(t)
			first := must(d.Publish(ctx, key))(t)
			_, err = d.Publish(ctx, key)
			wantErr(t, err, ErrUnchanged)

			server := startServer(t, Share{store, keys.Peering})
			c := newClient(t, ClientOptions{Peers: []string{server.Addr().String()}})
			ix := must(c.Open(ctx, first.Invite().Text(), &OpenOptions{TrustedSigner: &pub}))(t)
			if got := entryNames(t, ix); len(got) != 4 {
				t.Fatal(got)
			}
			dir := t.TempDir()
			for e, err := range ix.Entries(ctx) {
				if err != nil {
					t.Fatal(err)
				}
				must(ix.Download(ctx, e, dir))(t)
			}
			for name, want := range map[string][]byte{"large.bin": large, "stream.txt": []byte("streamed"), "empty": {}, "Notes/a.txt": large[:70000], "Notes/b/two.txt": []byte("2")} {
				if got := must(os.ReadFile(filepath.Join(dir, name)))(t); !bytes.Equal(got, want) {
					t.Fatalf("%s differs", name)
				}
			}
			f, _ := must(ix.Entry(ctx, song.ID))(t).File()
			r := must(ix.Open(ctx, f))(t)
			part := make([]byte, 200)
			if must(r.ReadAt(part, 1<<20-100))(t); !bytes.Equal(part, large[1<<20-100:1<<20+100]) {
				t.Fatal("wrong part")
			}

			// A new version is found, and removing the newest entry does not free its ID.
			added := must(d.Add(ctx, "new", strings.NewReader("new"), nil))(t)
			second := must(d.Publish(ctx, key))(t)
			if err := d.Remove(added.ID); err != nil {
				t.Fatal(err)
			}
			third := must(d.Publish(ctx, key))(t)
			again := must(must(OpenStored(ctx, store, first.ID(), keys))(t).Edit(ctx, store))(t)
			if again.nextID != added.ID+1 {
				t.Fatal("entry IDs would be used again")
			}
			time.Sleep(1100 * time.Millisecond) // the server looks for new heads once a second
			since := second.ID()
			latest := must(c.Open(ctx, first.Invite().Text(), &OpenOptions{Since: &since}))(t)
			if latest.ID() != third.ID() {
				t.Fatal("not the newest version")
			}
			if private {
				_, err = c.Open(ctx, first.ID().String(), nil)
				wantErr(t, err, ErrUnavailable)
				_, err = c.Open(ctx, first.ID().String(), &OpenOptions{Keys: IndexKeys{Peering: NewSecretKey()}})
				wantErr(t, err, ErrUnavailable)

				// Editing a copy from peers finds the unused IDs in the old versions.
				d := must(latest.Edit(ctx, &MemoryStore{}))(t)
				if d.nextID != added.ID+1 {
					t.Fatal("entry IDs would be used again")
				}
				return
			}
			_, other := newKey(t)
			_, err = c.Open(ctx, first.ID().String(), &OpenOptions{TrustedSigner: &other})
			wantErr(t, err, ErrUntrusted)
			unknown := Sum([]byte("unknown"))
			_, err = c.Open(ctx, first.ID().String(), &OpenOptions{Since: &unknown})
			wantErr(t, err, ErrConflict)
			exact := must(c.Open(ctx, URL{Version: second.ID(), Entry: added.ID}.String(), nil))(t)
			if exact.ID() != second.ID() {
				t.Fatal("a version URL must open that version")
			}
		})
	}
}

func TestSharedPublishing(t *testing.T) {
	ctx := t.Context()
	owner, ownerPub := newKey(t)
	mint, mintPub := newKey(t)
	revoke, revokePub := newKey(t)
	alice, alicePub := newKey(t)
	bob, bobPub := newKey(t)
	store := &MemoryStore{}
	d := must(NewDraft(store, "Shared", nil))(t)
	old := must(d.Publish(ctx, owner))(t)
	policy := Policy{Publish: KeysOf(1, alicePub), Mint: KeysOf(1, mintPub), Revoke: KeysOf(1, revokePub), Root: KeysOf(1, ownerPub)}
	_, err := d.ChangePolicy(ctx, old.ID(), policy, mint)
	wantErr(t, err, ErrPermission)
	v := must(d.ChangePolicy(ctx, old.ID(), policy, owner))(t)
	if v.IndexID() != old.ID() {
		t.Fatal("the index ID changed")
	}
	draft := must(d.Add(ctx, "draft", strings.NewReader("draft"), nil))(t)
	for _, s := range []crypto.Signer{owner, mint, revoke, bob} {
		_, err = d.Publish(ctx, s)
		wantErr(t, err, ErrPermission)
	}
	policy.Publish = KeysOf(1, alicePub, bobPub)
	_, err = d.ChangePolicy(ctx, old.ID(), policy, mint)
	wantErr(t, err, ErrConflict)
	_, err = d.ChangePolicy(ctx, v.ID(), policy, revoke)
	wantErr(t, err, ErrPermission)
	v = must(d.ChangePolicy(ctx, v.ID(), policy, mint))(t)
	if v.Count != 0 || !d.Changed() {
		t.Fatal("a policy change must not publish the draft")
	}
	v = must(d.Publish(ctx, alice))(t)

	// Bob continues from what the peers have, with a store of his own.
	server := startServer(t, Share{Store: store})
	c := newClient(t, ClientOptions{Peers: []string{server.Addr().String()}})
	copied := must(must(c.Open(ctx, old.ID().String(), nil))(t).Edit(ctx, &MemoryStore{}))(t)
	entry := must(copied.Add(ctx, "from bob", strings.NewReader("bob"), nil))(t)
	if entry.ID != draft.ID+1 {
		t.Fatal("entry ID", entry.ID)
	}
	if theirs := must(copied.Publish(ctx, bob))(t); *theirs.Previous != v.ID() || theirs.Signers()[0] != bobPub || theirs.Signer != ownerPub {
		t.Fatal("wrong successor")
	}
	policy.Publish = KeysOf(1, alicePub)
	_, err = d.ChangePolicy(ctx, v.ID(), policy, mint)
	wantErr(t, err, ErrPermission)
	v = must(d.ChangePolicy(ctx, v.ID(), policy, revoke))(t)
	_ = d.Rename("Renamed")
	_, err = d.Publish(ctx, bob)
	wantErr(t, err, ErrPermission)
	policy.Root = KeysOf(2, ownerPub, bobPub)
	policy.Publish = KeysOf(2, alicePub, bobPub)
	must(d.ChangePolicy(ctx, v.ID(), policy, owner))(t)
	_, err = d.Publish(ctx, alice)
	wantErr(t, err, ErrPermission)
	_, err = d.Publish(ctx, alice, alice)
	wantErr(t, err, ErrInvalid)
	must(d.Publish(ctx, bob, alice))(t)
}

func TestPolicyLimits(t *testing.T) {
	ctx := t.Context()
	a, aPub := newKey(t)
	b, bPub := newKey(t)
	for name, change := range map[string]func(*Policy){
		"zero":      func(p *Policy) { p.Root.Required = 0 },
		"too many":  func(p *Policy) { p.Root.Required = 2 },
		"repeated":  func(p *Policy) { p.Root = KeysOf(2, aPub, aPub) },
		"no root":   func(p *Policy) { p.Root = KeysOf(1) },
		"weak":      func(p *Policy) { p.Publish = KeysOf(1, PublicKey{}) },
		"weak one":  func(p *Policy) { p.Publish = KeysOf(1, PublicKey{1}) },
		"mint two":  func(p *Policy) { p.Mint = KeysOf(2) },
		"mint none": func(p *Policy) { p.Mint = KeysOf(0) },
	} {
		p := SingleKey(aPub)
		change(&p)
		d := must(NewDraft(&MemoryStore{}, "x", nil))(t)
		if _, err := d.PublishFirst(ctx, p, a); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	p := SingleKey(aPub)
	p.Root = KeysOf(2, aPub, bPub)
	d := must(NewDraft(&MemoryStore{}, "x", nil))(t)
	_, err := d.PublishFirst(ctx, p, a)
	wantErr(t, err, ErrPermission)
	ix := must(d.PublishFirst(ctx, p, b, a))(t)
	data := must(json.Marshal(ix.Policy()))(t)
	var back Policy
	if err := json.Unmarshal(data, &back); err != nil || !back.Equal(p) || !strings.Contains(string(data), `"required":2`) {
		t.Fatal(string(data), err)
	}
}

// Two publishers who were offline can both sign a next version.
func TestForksAreRefused(t *testing.T) {
	ctx := t.Context()
	alice, alicePub := newKey(t)
	bob, bobPub := newKey(t)
	policy := SingleKey(alicePub)
	policy.Publish = KeysOf(1, alicePub, bobPub)
	stores := []*MemoryStore{{}, {}}
	first := must(must(NewDraft(stores[0], "Index", nil))(t).PublishFirst(ctx, policy, alice))(t)
	a := must(first.Edit(ctx, stores[0]))(t)
	b := must(first.Edit(ctx, stores[1]))(t)
	must(a.Add(ctx, "a", strings.NewReader("a"), nil))(t)
	must(a.Publish(ctx, alice))(t)
	open := func() (*Index, error) {
		var peers []string
		for _, s := range stores {
			peers = append(peers, startServer(t, Share{Store: s}).Addr().String())
		}
		return newClient(t, ClientOptions{Peers: peers}).Open(ctx, first.ID().String(), nil)
	}
	if err := stores[1].SetHead(ctx, first.ID(), Hash{}, Head{Version: first.ID()}); err != nil {
		t.Fatal(err)
	}
	if ix := must(open())(t); ix.Sequence != 1 { // a peer that is behind is no fork
		t.Fatal(ix.Sequence)
	}
	must(b.Add(ctx, "b", strings.NewReader("b"), nil))(t)
	must(b.Publish(ctx, bob))(t)
	_, err := open()
	wantErr(t, err, ErrConflict)
	must(b.Add(ctx, "c", strings.NewReader("c"), nil))(t)
	must(b.Publish(ctx, bob))(t) // a longer history does not win
	_, err = open()
	wantErr(t, err, ErrConflict)
}

func TestWrongSequenceHidesNothing(t *testing.T) {
	ctx := t.Context()
	key, _ := newKey(t)
	store := &MemoryStore{}
	d := must(NewDraft(store, "Index", nil))(t)
	first := must(d.Publish(ctx, key))(t)
	_ = d.Rename("New")
	second := must(d.Publish(ctx, key))(t)
	good, bad := startServer(t, Share{Store: store}), startServer(t, Share{Store: store})
	lie := bad.shares[0]
	lie.mu.Lock()
	lie.checked = time.Now().Add(time.Hour) // keep the wrong head
	for topic := range lie.topics {
		lie.topics[topic] = announcedHead{announced{9, maskHead(first.ID(), 9, second.ID())}, second.ID()}
	}
	lie.mu.Unlock()
	for _, peers := range [][]*Server{{good, bad}, {bad, good}} {
		c := newClient(t, ClientOptions{Peers: []string{peers[0].Addr().String(), peers[1].Addr().String()}})
		for range 10 {
			if ix := must(c.Open(ctx, first.ID().String(), nil))(t); ix.ID() != second.ID() {
				t.Fatal("the newest version is hidden")
			}
		}
	}
}

// Valid signatures by the wrong keys must not extend an index.
func TestForgedChains(t *testing.T) {
	ctx := t.Context()
	owner, ownerPub := newKey(t)
	thief, thiefPub := newKey(t)
	store := &MemoryStore{}
	policy := SingleKey(ownerPub)
	d := must(NewDraft(store, "Index", nil))(t)
	first := must(d.PublishFirst(ctx, policy, owner))(t)
	check := func(v *Version, data []byte) error {
		if _, err := putBytes(ctx, store, data); err != nil {
			t.Fatal(err)
		}
		return verifyChain(ctx, v, storeSource{store}, nil)
	}
	sign := func(p *Policy, s crypto.Signer, edit func(*Version)) error {
		v := must(first.successor("Next", first.Directory, 0))(t)
		if edit != nil {
			edit(v)
		}
		data, done, err := v.sign(p, 1, []crypto.Signer{s})
		if err != nil {
			return err
		}
		return check(done, data)
	}
	if err := sign(&policy, owner, nil); err != nil {
		t.Fatal(err)
	}
	wantErr(t, sign(&policy, thief, nil), ErrPermission)
	stolen := SingleKey(thiefPub)
	wantErr(t, sign(&stolen, thief, func(v *Version) { v.Name = first.Name }), ErrPermission)
	wantErr(t, sign(&stolen, owner, nil), ErrPermission) // content and permissions at once
	wantErr(t, sign(nil, owner, nil), ErrPermission)     // dropping the policy
	wantErr(t, sign(&policy, owner, func(v *Version) { v.Sequence = 7 }), ErrInvalid)
	wantErr(t, sign(&policy, owner, func(v *Version) { h := Sum(nil); v.Peering = &h }), ErrInvalid)

	data := must(first.encode())(t)
	for i := range data {
		bad := bytes.Clone(data)
		bad[i] ^= 1
		if _, err := ParseVersion(bad); err == nil {
			t.Fatalf("a change at byte %d goes unnoticed", i)
		}
	}
}

func TestCBORRejectsOtherEncodings(t *testing.T) {
	for _, bad := range []string{
		"", "\x18\x01", "\x19\x00\xff", "\x1a\x00\x00\xff\xff", "\x9f\xff", "\xf7", "\xf9\x3c\x00", "\xfa\x3f\x80\x00\x00", "\xc1\x01",
		"\x01\x01", "\x61\xff", "\xa2\x61b\x01\x61a\x01", "\xa2\x61a\x01\x61a\x01", "\xa1\x01\x01", "\x9b\x7f\xff\xff\xff\xff\xff\xff\xff",
		"\xbb\x7f\xff\xff\xff\xff\xff\xff\xff", "\x5b\xff\xff\xff\xff\xff\xff\xff\xff", "\x3b\xff\xff\xff\xff\xff\xff\xff\xff",
		"\xfb\x7f\xf8\x00\x00\x00\x00\x00\x00", "\xfb\x7f\xf0\x00\x00\x00\x00\x00\x00", strings.Repeat("\x81", 40) + "\x01", "\xf8\x15",
	} {
		if v, err := cbor.Unmarshal([]byte(bad)); err == nil {
			t.Errorf("%x decodes to %v", bad, v)
		}
	}
	for _, v := range []any{int64(-1), int64(math.MinInt64), uint64(math.MaxUint64), 1.0, "ü", []any{nil, true}, map[string]any{"b": int64(24), "aa": 1e300}} {
		data := must(cbor.Marshal(v))(t)
		if again := must(cbor.Marshal(must(cbor.Unmarshal(data))(t)))(t); !bytes.Equal(data, again) {
			t.Errorf("%v changed", v)
		}
	}
}

func TestBao(t *testing.T) {
	for _, size := range []int{1, 1023, 1024, 1025, 16384, 16385, 50000, 1 << 20, 1<<20 + 1, 3<<20 + 70000} {
		data := lcg(size)
		o := must(bao.NewOutboard(bytes.NewReader(data), uint64(size)))(t)
		root := Sum(data)
		if o.Root() != root {
			t.Fatalf("size %d: wrong root", size)
		}
		for start := 0; start < size; start += rangeSize {
			n := min(size-start, rangeSize)
			enc := must(bao.Encode(bytes.NewReader(data), o, uint64(start), uint64(n)))(t)
			got := must(bao.Decode(enc, root, uint64(size), uint64(start), uint64(n)))(t)
			if !bytes.Equal(got, data[start:start+n]) {
				t.Fatal("wrong data")
			}
			for _, at := range []int{0, len(enc) / 2, len(enc) - 1} {
				bad := bytes.Clone(enc)
				bad[at] ^= 1
				if _, err := bao.Decode(bad, root, uint64(size), uint64(start), uint64(n)); err == nil {
					t.Fatal("a change goes unnoticed")
				}
			}
			if _, err := bao.Decode(append(enc, 0), root, uint64(size), uint64(start), uint64(n)); err == nil {
				t.Fatal("extra bytes go unnoticed")
			}
			if _, err := bao.Decode(enc[:len(enc)-1], root, uint64(size), uint64(start), uint64(n)); err == nil {
				t.Fatal("missing bytes go unnoticed")
			}
			// Only the last range proves the size. Entries carry a signed one.
			if start+n == size && n < rangeSize {
				if _, err := bao.Decode(enc, root, uint64(size)+1, uint64(start), uint64(n)+1); err == nil {
					t.Fatal("a wrong size goes unnoticed")
				}
			}
		}
	}
}

// A dishonest peer can only withhold data. The client then uses the next one.
func TestDamagingPeer(t *testing.T) {
	ctx := t.Context()
	store := &MemoryStore{}
	d := must(NewDraft(store, "Index", nil))(t)
	data := lcg(2 << 20)
	must(d.Add(ctx, "file", bytes.NewReader(data), nil))(t)
	key, _ := newKey(t)
	id := must(d.Publish(ctx, key))(t).ID()
	good := startServer(t, Share{Store: store})

	lies := &MemoryStore{objects: map[Hash][]byte{}, heads: map[Hash]Head{}}
	for h, b := range store.objects {
		b = bytes.Clone(b)
		b[len(b)-1] ^= 1
		lies.objects[h] = b
	}
	bad := startServer(t, Share{Store: &MemoryStore{}})
	bad.shares[0].Store = lies
	for h, b := range lies.objects { // skip the server's own check
		o := must(bao.NewOutboard(bytes.NewReader(b), uint64(len(b))))(t)
		bad.outboards[h] = o
	}
	c := newClient(t, ClientOptions{Peers: []string{bad.Addr().String(), "127.0.0.1:1", good.Addr().String()}})
	ix := must(c.Open(ctx, id.String(), nil))(t)
	f, _ := must(ix.Entry(ctx, 1))(t).File()
	if !bytes.Equal(contents(t, ix, f), data) {
		t.Fatal("wrong contents")
	}
	only := newClient(t, ClientOptions{Peers: []string{bad.Addr().String()}})
	_, err := only.Open(ctx, id.String(), nil)
	wantErr(t, err, ErrUnavailable)
}

func TestServerKeepsRealmsApart(t *testing.T) {
	ctx := t.Context()
	key, _ := newKey(t)
	peering := NewSecretKey()
	private, public := &MemoryStore{}, &MemoryStore{}
	d := must(NewDraft(private, "Private", &DraftOptions{Keys: IndexKeys{Peering: peering}}))(t)
	secret := must(d.Publish(ctx, key))(t)
	open := must(must(NewDraft(public, "Public", nil))(t).Publish(ctx, key))(t)
	_, err := must(NewDraft(private, "Public", nil))(t).Publish(ctx, key)
	wantErr(t, err, ErrInvalid)
	_, err = Serve(ctx, []Share{{Store: private}}, nil)
	wantErr(t, err, ErrInvalid)

	s := startServer(t, Share{public, nil}, Share{private, peering})
	c := newClient(t, ClientOptions{Peers: []string{s.Addr().String()}})
	must(c.Open(ctx, open.ID().String(), nil))(t)
	must(c.Open(ctx, secret.Invite().Text(), nil))(t)
	_, err = c.Open(ctx, secret.ID().String(), nil)
	wantErr(t, err, ErrUnavailable)
	_, err = c.Open(ctx, open.ID().String(), &OpenOptions{Keys: IndexKeys{Peering: peering}})
	wantErr(t, err, ErrUnavailable)
}

func TestFailedPublishKeepsDraft(t *testing.T) {
	ctx := t.Context()
	store := &MemoryStore{}
	key, _ := newKey(t)
	d := must(NewDraft(store, "Index", nil))(t)
	v := must(d.Publish(ctx, key))(t)
	must(d.Add(ctx, "file", strings.NewReader("x"), nil))(t)
	_, err := d.Publish(ctx, brokenSigner{key})
	if err == nil || !d.Changed() {
		t.Fatal("publishing should fail and keep the draft", err)
	}
	if must(store.Heads(ctx))(t)[v.ID()].Version != v.ID() {
		t.Fatal("the head moved")
	}
	// Someone else publishes to the same store in the meantime.
	other := must(must(OpenStored(ctx, store, v.ID(), IndexKeys{}))(t).Edit(ctx, store))(t)
	_ = other.Rename("Other")
	must(other.Publish(ctx, key))(t)
	_, err = d.Publish(ctx, key)
	wantErr(t, err, ErrConflict)
}

type brokenSigner struct{ ed25519.PrivateKey }

func (brokenSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return make([]byte, 64), nil
}

func TestLargeIndexAndLookup(t *testing.T) {
	ctx := t.Context()
	store := &MemoryStore{}
	d := must(NewDraft(store, "Many", nil))(t)
	for i := range 3000 {
		must(d.Add(ctx, fmt.Sprintf("file %d", i), strings.NewReader(fmt.Sprint(i)), map[string]any{"n": i}))(t)
	}
	key, _ := newKey(t)
	ix := must(d.Publish(ctx, key))(t)
	if n := len(entryNames(t, ix)); n != 3000 {
		t.Fatal(n)
	}
	for _, id := range []uint64{1, 1500, 3000} {
		if e := must(ix.Entry(ctx, id))(t); e.Name != fmt.Sprintf("file %d", id-1) {
			t.Fatal(e.Name)
		}
	}
	_, err := ix.Entry(ctx, 3001)
	wantErr(t, err, ErrNotFound)
}

func TestSeedsAndCancellation(t *testing.T) {
	ctx := t.Context()
	store := &MemoryStore{}
	key, _ := newKey(t)
	id := must(must(NewDraft(store, "Index", nil))(t).Publish(ctx, key))(t).ID()
	s := startServer(t, Share{Store: store})
	c := newClient(t, ClientOptions{Seeds: []string{s.UDPAddr().String()}})
	must(c.Open(ctx, id.String(), nil))(t)
	_, err := NewClient(ctx, ClientOptions{Seeds: []string{"127.0.0.1:9"}, DiscoveryTime: 300 * time.Millisecond})
	wantErr(t, err, ErrUnavailable)

	silent := must(net.Listen("tcp", "127.0.0.1:0"))(t)
	defer silent.Close()
	stuck := newClient(t, ClientOptions{Peers: []string{silent.Addr().String()}, Timeout: time.Minute})
	short, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	_, err = stuck.Open(short, id.String(), nil)
	wantErr(t, err, context.DeadlineExceeded)
}

func TestTextForms(t *testing.T) {
	h := Sum([]byte("x"))
	for _, u := range []URL{{Index: h}, {Index: h, Entry: 12}, {Version: h, Entry: 1}} {
		if got := must(ParseURL(u.String()))(t); got != u {
			t.Fatal(got)
		}
	}
	for _, bad := range []string{"", "0", "-1", "+1", "05", "1/2", "9223372036854775808"} {
		for _, prefix := range []string{"nova:index:", "nova:version:"} {
			if u, err := ParseURL(prefix + h.String() + "/entry/" + bad); err == nil {
				t.Error(u)
			}
		}
	}
	if _, err := ParseURL("nova:version:" + h.String()); err == nil {
		t.Error("a bare version is not a link")
	}
	eleven := &SecretKey{}
	for i := range eleven.b {
		eleven.b[i] = 0x11
	}
	invite := Invite{Keys: IndexKeys{Peering: eleven}}
	if !strings.HasSuffix(invite.Text(), "-e09d472a") {
		t.Error("checksum differs from the specification")
	}
	for _, s := range []string{fmt.Sprintf("%v %+v %#v %s %x", eleven, eleven, eleven, eleven, eleven), fmt.Sprintf("%v %+v", invite, IndexKeys{Peering: eleven})} {
		if strings.Contains(s, "1111") || strings.Contains(s, "17 17") {
			t.Error("a secret is printed: ", s)
		}
	}
	if _, err := ParseInvite(invite.Text()[:len(invite.Text())-1] + "b"); err == nil {
		t.Error("damaged invite")
	}
}

func TestSafeNames(t *testing.T) {
	for in, want := range map[string]string{"../x": ".._x", "..": "_", "con": "_con", "NUL.txt": "_NUL.txt", "a:b": "a_b", "a. ": "a", "ok.txt": "ok.txt", "": "_", "\u202egnp": "_gnp"} {
		if got := safeName(in); got != want {
			t.Errorf("%q becomes %q", in, got)
		}
	}
	for _, bad := range []string{"", "/a", "a/", "a//b", "../a", "a/./b", "a\x00"} {
		if validPath(bad) {
			t.Errorf("%q is accepted", bad)
		}
	}
}

func TestKeyFiles(t *testing.T) {
	key, _ := newKey(t)
	for _, pass := range []string{"", "secret"} {
		path := filepath.Join(t.TempDir(), "my key.json")
		if err := SaveKey(path, key, pass); err != nil {
			t.Fatal(err)
		}
		if err := SaveKey(path, key, pass); err == nil {
			t.Fatal("a key file must not be replaced")
		}
		if got := must(LoadKey(path, pass))(t); !slices.Equal(got, key) {
			t.Fatal("another key")
		}
	}
}

func FuzzParse(f *testing.F) {
	g := golden(f)
	s := goldenStore(f, "objects.json", g.V4[5])
	for _, data := range s.objects {
		f.Add(data)
	}
	f.Add(pack(text(900)))
	f.Add(pack(text(5000)))
	f.Fuzz(func(t *testing.T, data []byte) {
		if v, err := ParseVersion(data); err == nil {
			if again, _ := v.encode(); !bytes.Equal(again, data) {
				t.Fatal("two encodings of one version")
			}
		}
		_, _ = decodeNode(data, 1, "", false)
		_, _ = decodeNode(data, 1, "", true)
		_, _ = decodeConfig(data)
		if e, err := decodeEntry(data, false, false, &Config{}); err == nil {
			if again, _ := e.encode(); !bytes.Equal(again, data) {
				t.Fatal("two encodings of one entry")
			}
		}
		parseMessage(data)
		if out, _ := unpack(codecZstd, data, 1000); len(out) > 1000 {
			t.Fatal("more than the limit")
		}
		_, _ = openBatch(data, make([]Hash, 3))
	})
}
