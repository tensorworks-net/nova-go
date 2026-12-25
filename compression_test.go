package nova

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/tensorworks-net/nova-go/internal/bao"
)

func text(n int) []byte {
	var out []byte
	for i := 0; len(out) < n; i++ {
		out = fmt.Appendf(out, "line %d of %d\n", i, i*i%977)
	}
	return out[:n]
}

// meter counts what connections carry. A request with everything that is sent along takes one write.
type meter struct{ written, read atomic.Int64 }

type meteredConn struct {
	net.Conn
	m *meter
}

func (c meteredConn) Write(p []byte) (int, error) {
	c.m.written.Add(1)
	return c.Conn.Write(p)
}

func (c meteredConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.m.read.Add(int64(n))
	return n, err
}

func (m *meter) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	conn, err := new(net.Dialer).DialContext(ctx, network, addr)
	return meteredConn{conn, m}, err
}

func line(t testing.TB, s *Server) *channel {
	t.Helper()
	d := dialer{dial: new(net.Dialer).DialContext, timeout: 5 * time.Second}
	c, _, err := d.connect(t.Context(), peer{addr: s.Addr().String()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.conn.Close() })
	return c
}

// exchange sends a request as it is and returns the codec and the payload of the reply.
func (c *channel) exchange(t testing.TB, key Hash, start, length uint64, body []byte) (byte, []byte) {
	t.Helper()
	c.within(maxEncoded, 5*time.Second)
	if err := c.write(header(key, start, length), body); err != nil {
		t.Fatal(err)
	}
	var prefix [4]byte
	if err := c.read(prefix[:]); err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, binary.BigEndian.Uint32(prefix[:])&0xffffff)
	if err := c.read(payload); err != nil {
		t.Fatal(err)
	}
	return prefix[0], payload
}

func encoded(t testing.TB, data []byte) []byte {
	o := must(bao.NewOutboard(bytes.NewReader(data), uint64(len(data))))(t)
	return must(bao.Encode(bytes.NewReader(data), o, 0, uint64(len(data))))(t)
}

func TestClientsChooseWhetherAndServersChooseWhen(t *testing.T) {
	store := &MemoryStore{}
	soft, hard := text(rangeSize), lcg(rangeSize)
	softHash, hardHash := must(putBytes(t.Context(), store, soft))(t), must(putBytes(t.Context(), store, hard))(t)
	short := must(putBytes(t.Context(), store, make([]byte, 1000)))(t)
	c := line(t, startServer(t, Share{Store: store}))
	const zstdOffered = codecsAccepted << 56
	proof, whole := encoded(t, soft), uint64(rangeSize)
	raw := func(what string, wanted []byte, h Hash, length uint64) {
		t.Helper()
		if codec, got := c.exchange(t, h, 0, length, nil); codec != codecNone || !bytes.Equal(got, wanted) {
			t.Fatalf("%s: codec %d", what, codec)
		}
	}
	packed := func(what string, wanted []byte, h Hash, length uint64) {
		t.Helper()
		codec, got := c.exchange(t, h, 0, length, nil)
		if codec != codecZstd || len(got) > len(wanted)/4 {
			t.Fatalf("%s: codec %d, %d bytes", what, codec, len(got))
		}
		if !bytes.Equal(must(unpack(codec, got, 8+maxEncoded))(t), wanted) {
			t.Fatal(what)
		}
		_, err := unpack(codec, got, 1000)
		wantErr(t, err, ErrInvalid)
	}
	raw("nothing is offered", proof, softHash, whole)
	raw("other codecs are offered", proof, softHash, whole|0xfe<<56)
	packed("zstd is offered", proof, softHash, whole|zstdOffered)
	packed("so are unknown ones", proof, softHash, whole|0xff<<56)
	packed("a whole object", append(binary.BigEndian.AppendUint64(nil, whole), proof...), softHash, zstdOffered)
	raw("nothing to gain", encoded(t, hard), hardHash, whole|zstdOffered)
	raw("terabytes per second", proof, softHash, whole|zstdOffered|255<<48)
	packed("1 MB/s", proof, softHash, whole|zstdOffered|80<<48)
	raw("a short reply", make([]byte, 1000), short, 1000|zstdOffered)

	off := must(Serve(t.Context(), []Share{{Store: store}}, &ServerOptions{Addr: "127.0.0.1:0", UDPAddr: "127.0.0.1:0", NoCompression: true}))(t)
	defer off.Close()
	c = line(t, off)
	raw("the server has it off", proof, softHash, whole|zstdOffered)
}

func TestCompressionSettings(t *testing.T) {
	ctx := t.Context()
	store := &MemoryStore{}
	d := must(NewDraft(store, "Index", nil))(t)
	data := text(3<<20 + 4321)
	must(d.Add(ctx, "file", bytes.NewReader(data), nil))(t)
	key, _ := newKey(t)
	id := must(d.Publish(ctx, key))(t).ID().String()
	for _, serverOff := range []bool{false, true} {
		s := must(Serve(ctx, []Share{{Store: store}}, &ServerOptions{Addr: "127.0.0.1:0", UDPAddr: "127.0.0.1:0", NoCompression: serverOff}))(t)
		defer s.Close()
		for _, clientOff := range []bool{false, true} {
			var m meter
			ix := must(newClient(t, ClientOptions{Peers: []string{s.Addr().String()}, Dial: m.dial, NoCompression: clientOff}).Open(ctx, id, nil))(t)
			f, _ := must(ix.Entry(ctx, 1))(t).File()
			// One part is enough to see it. Later ones depend on how fast this device is.
			part := must(ix.filePart(ctx, f, 0))(t)
			if small := m.read.Load() < rangeSize/2; small == (serverOff || clientOff) {
				t.Errorf("server off: %v, client off: %v, %d bytes", serverOff, clientOff, m.read.Load())
			}
			if !bytes.Equal(part, data[:rangeSize]) || !bytes.Equal(contents(t, ix, f), data) {
				t.Fatal("wrong contents")
			}
		}
	}
}

// liar answers every request with the same bytes.
func liar(t testing.TB, reply []byte) string {
	l := must(net.Listen("tcp", "127.0.0.1:0"))(t)
	t.Cleanup(func() { _ = l.Close() })
	key, _ := newKey(t)
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				c, err := acceptChannel(conn)
				if err != nil || c.write(prove(key, 1, roleServer, c.id)) != nil || c.read(make([]byte, proofSize)) != nil {
					return
				}
				for c.read(make([]byte, 48)) == nil && c.write(reply) == nil {
				}
			}()
		}
	}()
	return l.Addr().String()
}

func pack(data []byte) []byte { return levels[0].encoder().EncodeAll(data, nil) }

func TestBadPayloadsAreRefused(t *testing.T) {
	ctx := t.Context()
	store := &MemoryStore{}
	data := text(rangeSize)
	h := must(putBytes(ctx, store, data))(t)
	good := startServer(t, Share{Store: store}).Addr().String()
	reply := func(codec byte, payload []byte) []byte {
		return append(binary.BigEndian.AppendUint32(nil, uint32(codec)<<24|uint32(len(payload))), payload...)
	}
	proof := encoded(t, data)
	whole := pack(proof)
	stated := func(size uint32) []byte { // a frame of one segment has its content size after the magic number and a byte
		out := bytes.Clone(whole)
		if binary.LittleEndian.Uint32(out[5:]) != uint32(len(proof)) {
			t.Fatal("another kind of frame")
		}
		binary.LittleEndian.PutUint32(out[5:], size)
		return out
	}
	var unstated bytes.Buffer
	w := must(zstd.NewWriter(&unstated))(t)
	_, _ = w.Write(proof)
	_ = w.Close()
	for name, c := range map[string]struct {
		reply []byte
		off   bool
	}{
		"a bomb":                  {reply: reply(1, pack(make([]byte, 64<<20)))},
		"a bomb in a second one":  {reply: reply(1, append(bytes.Clone(whole), pack(make([]byte, 64<<20))...))},
		"a smaller content size":  {reply: reply(1, stated(uint32(len(proof)-1)))},
		"a larger content size":   {reply: reply(1, stated(uint32(len(proof)+1)))},
		"a huge content size":     {reply: reply(1, stated(math.MaxUint32))},
		"no content size":         {reply: reply(1, unstated.Bytes())},
		"a cut frame":             {reply: reply(1, whole[:len(whole)/2])},
		"no frame":                {reply: reply(1, []byte("plain"))},
		"an empty frame":          {reply: reply(1, nil)},
		"an unknown codec":        {reply: reply(9, whole)},
		"another unknown codec":   {reply: reply(2, whole)},
		"a codec without request": {reply: reply(1, whole), off: true},
		"too long":                {reply: []byte{0, 255, 255, 255}},
	} {
		bad := liar(t, c.reply)
		client := newClient(t, ClientOptions{Peers: []string{bad, good}, NoCompression: c.off})
		_, err := client.ask(ctx, client.peers[0], nil, maxEncoded, header(h, 0, rangeSize))
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
		if len(client.idle) != 0 {
			t.Errorf("%s: the connection is kept", name)
		}
		f := newFetcher(client)
		if got, err := f.part(ctx, h, rangeSize, 0); err != nil || !bytes.Equal(got, data) {
			t.Errorf("%s: the other peer is not asked: %v", name, err)
		}
	}
	// What unpacks well still has to match its hash.
	client := newClient(t, ClientOptions{Peers: []string{liar(t, reply(1, pack(encoded(t, text(rangeSize-1)))))}})
	_, err := newFetcher(client).part(ctx, h, rangeSize, 0)
	wantErr(t, err, ErrUnavailable)
}

func TestPaceSurvivesItsByte(t *testing.T) {
	seconds := func(s float64) time.Duration { return time.Duration(s * float64(time.Second)) }
	for _, wire := range []float64{1e-4, 1e-6, 2e-8} {
		var k taker
		k.received(1000, 9*time.Second)
		if k.pace() != 0 {
			t.Error("1,000 bytes say nothing")
		}
		k.received(1<<20, seconds(wire*(1<<20)))
		if named := 1e-3 / math.Exp2(float64(k.pace())/8); math.Abs(named/wire-1) > 0.05 {
			t.Errorf("%g for %g", named, wire)
		}
	}
	slow := taker{unpack: unpackTime}
	slow.received(1<<20, 9*time.Millisecond)
	slow.unpacked(1<<20, 60*time.Millisecond)
	if slow.pace() != 255 {
		t.Error("unpacking takes longer than the line does", slow.pace())
	}
	// The example of the specification: codec 1 at 6.3 MB/s
	example := taker{}
	example.received(1<<20, seconds((1<<20)/6.3e6))
	if example.pace() != 0x65 {
		t.Error(example.pace())
	}
}

func TestChooser(t *testing.T) {
	c := chooser{time: packTime, saving: hopedSaving}
	file := Hash{1}
	if c.choose(file, 1000, 0) != nil {
		t.Error("one packet either way")
	}
	for _, step := range []struct {
		speed float64
		level *level
	}{{1e5, &levels[0]}, {5e6, &levels[0]}, {4e7, &levels[1]}, {1e9, nil}} {
		c.packed(&levels[0], 1<<20, 1<<19, 8*time.Millisecond)
		if got := c.choose(file, 1<<20, byte(8*math.Log2(step.speed/1000))); got != step.level {
			t.Errorf("%g bytes per second", step.speed)
		}
	}
	// Files that do not shrink are left alone and looked at again.
	c, tried := chooser{time: packTime, saving: hopedSaving}, 0
	for range 170 {
		if l := c.choose(file, 1<<20, 80); l != nil {
			tried++
			if c.packed(l, 1<<20, 1<<20-100, 3*time.Millisecond) {
				t.Fatal("100 bytes less are not worth it")
			}
		}
	}
	if tried < 10 || tried > 25 {
		t.Error("tried", tried)
	}
	if c.choose(Hash{2}, 1<<20, 80) != &levels[0] {
		t.Error("another file may be different")
	}
}

func putAll(t testing.TB, s Store, n int, of func(int) []byte) (hashes []Hash, all [][]byte) {
	for i := range n {
		all = append(all, of(i))
		hashes = append(hashes, must(putBytes(t.Context(), s, all[i]))(t))
	}
	return
}

func sample(i int) []byte {
	return fmt.Appendf(nil, "record %d %s", i, strings.Repeat("some words ", i%40))
}

func newFetcher(c *Client) *fetcher {
	return &fetcher{client: c, order: slices.Clone(c.peers), amount: firstAmount}
}

func list(hashes []Hash, size uint64) []wanted {
	out := make([]wanted, len(hashes))
	for i, h := range hashes {
		out[i] = wanted{h, size}
	}
	return out
}

func TestSmallObjectsTravelTogether(t *testing.T) {
	ctx := t.Context()
	some, all := &MemoryStore{}, &MemoryStore{}
	hashes, data := putAll(t, all, 3000, sample)
	for i := 0; i < len(data); i += 3 {
		must(putBytes(ctx, some, data[i]))(t)
	}
	var m meter
	client := newClient(t, ClientOptions{Dial: m.dial, Peers: []string{
		startServer(t, Share{Store: some}).Addr().String(), startServer(t, Share{Store: all}).Addr().String()}})
	f := newFetcher(client)
	i := 0
	for got, err := range objects(ctx, f, append(list(hashes, 500), wanted{hash: Sum([]byte("nobody has this"))})) {
		if i == len(data) {
			wantErr(t, err, ErrUnavailable)
		} else if err != nil || !bytes.Equal(got, data[i]) {
			t.Fatal(i, err)
		}
		i++
	}
	if i != 3001 {
		t.Fatal(i, "objects")
	}
	if n := m.written.Load(); n > 20 {
		t.Errorf("%d messages for 3,000 objects at two peers", n)
	}
	if f.order[0] != client.peers[1] {
		t.Error("the peer that has everything should be asked first")
	}
}

func TestBatchesStayWithinTheirBounds(t *testing.T) {
	ctx := t.Context()
	store := &MemoryStore{}
	hashes, data := putAll(t, store, 6, func(i int) []byte { return bytes.Repeat([]byte{byte(i)}, 400_000) })
	empty := must(putBytes(ctx, store, nil))(t)
	large := must(putBytes(ctx, store, make([]byte, rangeSize+1)))(t)
	s := startServer(t, Share{Store: store})
	c := line(t, s)
	body := func(hashes ...Hash) (out []byte) {
		for _, h := range hashes {
			out = append(out, h[:]...)
		}
		return
	}
	batch := func(body []byte) []byte {
		t.Helper()
		_, reply := c.exchange(t, Hash{}, requestBatch, uint64(len(body)), body)
		return reply
	}
	if _, reply := c.exchange(t, Hash{7}, 0, 0, nil); len(reply) != 0 {
		t.Error("an unknown object is refused, and the next request answered")
	}
	if n := len(batch(body(hashes...))); n != 2*400_004 {
		t.Error("as many as fit, not", n)
	}
	reply := batch(body(Hash{7}, empty, large, hashes[2], hashes[0]))
	if want := append([]byte("\xff\xff\xff\xff\x00\x00\x00\x00\xff\xff\xff\xff\x00\x06\x1a\x80"), data[2]...); !bytes.HasPrefix(reply, want) {
		t.Error("wrong order", reply[:20])
	}
	if n := len(batch(bytes.Repeat(body(empty), maxBatch))); n != 4*maxBatch {
		t.Error("512 objects are allowed", n)
	}
	for _, size := range []int{0, 31, 33, 16416} {
		c := line(t, s)
		_ = c.write(header(Hash{}, requestBatch, uint64(size)), make([]byte, size))
		if err := c.read(make([]byte, 4)); err == nil {
			t.Error("a length of", size)
		}
	}

	// A client asks again for what did not fit, also if it expected smaller objects.
	client := newClient(t, ClientOptions{Peers: []string{s.Addr().String()}})
	f := newFetcher(client)
	hashes, data = append(hashes, empty), append(data, []byte{})
	i := 0
	for got, err := range objects(ctx, f, list(hashes, 10)) {
		if err != nil || !bytes.Equal(got, data[i]) {
			t.Fatal(i, err)
		}
		i++
	}
	got := map[Hash][]byte{}
	if err := f.gather(ctx, client.peers[0], list(append(hashes, Hash{7}), 10), got); err != nil || len(got) != 7 {
		t.Error(len(got), err)
	}
}

func TestFalseObjectsInABatch(t *testing.T) {
	ctx := t.Context()
	store := &MemoryStore{}
	hashes, data := putAll(t, store, 5, sample)
	var body []byte
	for _, b := range data {
		body = append(binary.BigEndian.AppendUint32(body, uint32(len(b))), b...)
	}
	if got := must(openBatch(body, hashes))(t); !slices.EqualFunc(got, data, bytes.Equal) {
		t.Fatal("a good reply is refused")
	}
	damaged := bytes.Clone(body)
	damaged[len(body)-1] ^= 1
	swapped := slices.Clone(hashes)
	swapped[0], swapped[1] = swapped[1], swapped[0]
	for name, c := range map[string]struct {
		body   []byte
		hashes []Hash
	}{
		"damaged":     {damaged, hashes},
		"swapped":     {body, swapped},
		"cut":         {body[:len(body)-1], hashes},
		"a cut size":  {body[:2], hashes},
		"one too few": {body, hashes[:4]},
	} {
		got, err := openBatch(c.body, c.hashes)
		if wantErr(t, err, ErrInvalid); got != nil {
			t.Error(name, "leaves objects")
		}
	}

	bad := liar(t, append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), damaged...))
	for _, good := range []bool{true, false} {
		client := newClient(t, ClientOptions{Peers: []string{bad}})
		if good {
			client.peers = append(client.peers, peer{addr: startServer(t, Share{Store: store}).Addr().String()})
		}
		f := newFetcher(client)
		i := 0
		for got, err := range objects(ctx, f, list(hashes, 100)) {
			if !good {
				wantErr(t, err, ErrUnavailable)
			} else if err != nil || !bytes.Equal(got, data[i]) {
				t.Fatal(i, err)
			}
			i++
		}
		if good && (i != 5 || f.order[0].addr == bad) {
			t.Error("the bad peer should be asked last from now on")
		}
	}
}

func TestWalksAndFoldersTakeFewRoundTrips(t *testing.T) {
	for _, private := range []bool{false, true} {
		ctx := t.Context()
		var keys IndexKeys
		if private {
			keys = IndexKeys{Peering: NewSecretKey(), Encryption: NewSecretKey()}
		}
		store := &MemoryStore{}
		d := must(NewDraft(store, "Index", &DraftOptions{Keys: keys}))(t)
		for i := range 1000 {
			must(d.Add(ctx, fmt.Sprintf("file %d", i), strings.NewReader(fmt.Sprint(i)), map[string]any{"n": i}))(t)
		}
		files := fstest.MapFS{"large": {Data: text(smallFile + 1)}, "empty": {}}
		for i := range 100 {
			files[fmt.Sprintf("%d/%d", i%7, i)] = &fstest.MapFile{Data: sample(i % 70)} // some are equal
		}
		folder := must(d.AddFolder(ctx, "folder", files, nil))(t)
		key, _ := newKey(t)
		ref := must(d.Publish(ctx, key))(t).Invite().Text()
		var m meter
		client := newClient(t, ClientOptions{Dial: m.dial, Peers: []string{startServer(t, Share{store, keys.Peering}).Addr().String()}})
		ix := must(client.Open(ctx, ref, nil))(t)
		before := m.written.Load()
		if n := len(entryNames(t, ix)); n != 1001 {
			t.Fatal(n)
		}
		if n := m.written.Load() - before; n > 8 {
			t.Errorf("%d round trips for 1,001 records", n)
		}
		e := must(ix.Entry(ctx, folder.ID))(t)
		before = m.written.Load()
		dir := must(ix.Download(ctx, e, t.TempDir()))(t)
		if n := m.written.Load() - before; n > 5 {
			t.Errorf("%d round trips for 102 files", n)
		}
		for name, f := range files {
			if got := must(os.ReadFile(filepath.Join(dir, filepath.FromSlash(name))))(t); !bytes.Equal(got, f.Data) {
				t.Errorf("%s differs", name)
			}
		}
		// A copy to edit has all records and lists, so it can be served.
		copied := &MemoryStore{}
		if n := len(must(ix.Edit(ctx, copied))(t).Entries()); n != 1001 {
			t.Fatal(n)
		}
		if err := copied.SetHead(ctx, ix.IndexID(), Hash{}, Head{Version: ix.ID()}); err != nil {
			t.Fatal(err)
		}
		if n := len(entryNames(t, must(OpenStored(ctx, copied, ix.IndexID(), keys))(t))); n != 1001 {
			t.Fatal(n)
		}
	}
}
