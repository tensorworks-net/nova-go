package nova

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/ipv4"

	"github.com/tensorworks-net/nova-go/internal/bao"
	"github.com/tensorworks-net/nova-go/internal/cbor"
	"github.com/tensorworks-net/nova-go/internal/noise"
)

const (
	maxClients    = 64
	maxPerHost    = 16
	idleTimeout   = time.Minute
	outboardLimit = 1 << 21 // 64 MiB of hashes, for 32 GiB of files
)

// Share is a store to serve.
type Share struct {
	Store Store
	// Peering is the key of the indexes in the store. Nil shares it with everyone.
	Peering *SecretKey
}

// ServerOptions configures a Server.
type ServerOptions struct {
	// Addr is the TCP address to listen on. The default is ":0", a free port on all interfaces.
	Addr string
	// UDPAddr is the address for discovery. Set a fixed port to act as a seed,
	// which others pass to ClientOptions.Seeds or to nova-cli --bootstrap. The default is ":0".
	UDPAddr string
	// LAN announces the server on the local network.
	LAN bool
	// Identity is the key behind the peer ID. By default the server uses a new one.
	Identity ed25519.PrivateKey
	// NoCompression sends everything as it is. By default replies are compressed for clients that then get them sooner.
	NoCompression bool
	// Logger receives problems with single connections. By default they are not logged.
	Logger *slog.Logger
}

// Server shares stores with other Nova nodes. It serves new versions as soon as
// they are published to a store.
type Server struct {
	options  ServerOptions
	shares   []*share
	identity ed25519.PrivateKey
	session  uint64
	secret   Hash // all ticket keys derive from it
	listener net.Listener
	udp      *net.UDPConn
	lan      net.PacketConn
	log      *slog.Logger

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu         sync.Mutex
	clients    map[net.Conn]string
	outboards  map[Hash]*bao.Outboard
	hashes     uint64
	registered map[netip.AddrPort]*registration
}

type share struct {
	Share
	mu       sync.Mutex
	checked  time.Time
	topics   map[Hash]announcedHead // by head topic
	versions map[Hash]*Version      // by partition token
}

type announcedHead struct {
	announced
	version Hash
}

// registration is a peer that asked this server for introductions.
type registration struct {
	session, nonce, challenge uint64
	port                      uint16
	joined, answered          time.Time
	replied, verified         bool
}

// Serve starts a server. It runs until Close, or until ctx is done.
func Serve(ctx context.Context, shares []Share, o *ServerOptions) (*Server, error) {
	if o == nil {
		o = &ServerOptions{}
	}
	s := &Server{
		options: *o, identity: o.Identity, session: randomUint(), secret: randomHash(), log: o.Logger,
		clients: map[net.Conn]string{}, outboards: map[Hash]*bao.Outboard{}, registered: map[netip.AddrPort]*registration{},
	}
	if s.identity == nil {
		var err error
		if _, s.identity, err = ed25519.GenerateKey(rand.Reader); err != nil {
			return nil, err
		}
	}
	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}
	if len(shares) == 0 {
		return nil, fmt.Errorf("%w: nothing to share", ErrInvalid)
	}
	for i, sh := range shares {
		if slices.ContainsFunc(shares[:i], func(t Share) bool { return sameHash(t.Peering.mark("peering"), sh.Peering.mark("peering")) }) {
			return nil, fmt.Errorf("%w: use one store for each peering key and one for public indexes", ErrInvalid)
		}
		t := &share{Share: sh}
		if err := t.refresh(ctx); err != nil {
			return nil, err
		}
		s.shares = append(s.shares, t)
	}
	var err error
	if s.listener, err = net.Listen("tcp", cmp.Or(o.Addr, ":0")); err != nil {
		return nil, err
	}
	addr, err := net.ResolveUDPAddr("udp4", cmp.Or(o.UDPAddr, ":0"))
	if err == nil {
		s.udp, err = net.ListenUDP("udp4", addr)
	}
	if err == nil && o.LAN {
		s.lan, err = openLAN(ctx)
	}
	if err != nil {
		_ = s.listener.Close()
		if s.udp != nil {
			_ = s.udp.Close()
		}
		return nil, err
	}
	s.ctx, s.cancel = context.WithCancel(ctx)
	context.AfterFunc(s.ctx, s.stop)
	s.wg.Add(3)
	go s.accept()
	go s.listen(s.udp)
	go s.tick()
	if s.lan != nil {
		s.wg.Add(1)
		go s.listen(s.lan)
	}
	return s, nil
}

// Addr is the TCP address of the server.
func (s *Server) Addr() net.Addr { return s.listener.Addr() }

// UDPAddr is the discovery address of the server.
func (s *Server) UDPAddr() net.Addr { return s.udp.LocalAddr() }

// PeerID identifies the server to other nodes.
func (s *Server) PeerID() Hash { return Sum(s.identity.Public().(ed25519.PublicKey)) }

func (s *Server) port() int { return s.listener.Addr().(*net.TCPAddr).Port }

func (s *Server) stop() {
	_ = s.listener.Close()
	_ = s.udp.Close()
	if s.lan != nil {
		_ = s.lan.Close()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for c := range s.clients {
		_ = c.Close()
	}
}

// Close ends all connections and waits for them.
func (s *Server) Close() error {
	s.cancel()
	s.stop()
	s.wg.Wait()
	return nil
}

// refresh reads the heads of the store, at most once a second.
func (t *share) refresh(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if time.Since(t.checked) < time.Second {
		return nil
	}
	heads, err := t.Store.Heads(ctx)
	if err != nil {
		return err
	}
	if err := checkRealm(ctx, t.Store, heads, t.Peering); err != nil {
		return err
	}
	topics, versions := map[Hash]announcedHead{}, map[Hash]*Version{}
	for id, h := range heads {
		data, err := storeSource{t.Store}.object(ctx, h.Version)
		if err != nil {
			return err
		}
		v, err := ParseVersion(data)
		if err != nil {
			return err
		}
		alias := t.Peering.alias(id)
		topics[headTopic(alias)] = announcedHead{announced{v.Sequence, maskHead(alias, v.Sequence, v.hash)}, v.hash}
		versions[partitionToken(t.Peering.alias(v.hash))] = v
	}
	t.topics, t.versions, t.checked = topics, versions, time.Now()
	return nil
}

func (t *share) head(topic Hash) (announcedHead, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	h, ok := t.topics[topic]
	return h, ok
}

func (s *Server) accept() {
	defer s.wg.Done()
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			if s.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		if !s.admit(conn) {
			_ = conn.Close()
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer s.release(conn)
			if err := s.serve(conn); !errors.Is(err, io.EOF) && s.ctx.Err() == nil {
				s.log.Debug("connection ended", "peer", conn.RemoteAddr(), "error", err)
			}
		}()
	}
}

func (s *Server) admit(conn net.Conn) bool {
	host, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
	s.mu.Lock()
	defer s.mu.Unlock()
	same := 0
	for _, h := range s.clients {
		if h == host {
			same++
		}
	}
	ip := net.ParseIP(host)
	if s.ctx.Err() != nil || len(s.clients) >= maxClients || same >= maxPerHost && (ip == nil || !ip.IsLoopback()) {
		return false
	}
	s.clients[conn] = host
	return true
}

func (s *Server) release(conn net.Conn) {
	_ = conn.Close()
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.clients, conn)
}

func (s *Server) public() *share {
	i := slices.IndexFunc(s.shares, func(t *share) bool { return t.Peering == nil })
	if i < 0 {
		return nil
	}
	return s.shares[i]
}

func (s *Server) serve(conn net.Conn) error {
	_ = conn.SetDeadline(time.Now().Add(2 * ioTimeout))
	c, err := acceptChannel(conn)
	if err != nil {
		return err
	}
	if err := c.write(prove(s.identity, s.session, roleServer, c.id)); err != nil {
		return err
	}
	proof := make([]byte, proofSize)
	if err := c.read(proof); err != nil {
		return err
	}
	if _, _, err := checkProof(proof, roleReader, c.id); err != nil {
		return err
	}
	scope := s.public()
	packer := chooser{time: packTime, saving: hopedSaving}
	for first := true; ; first = false {
		_ = conn.SetDeadline(time.Now().Add(idleTimeout))
		request := make([]byte, 48)
		if err := c.read(request); err != nil {
			return err
		}
		_ = conn.SetDeadline(time.Now().Add(2 * ioTimeout))
		key, start, length := Hash(request[:32]), bigEndian(request[32:]), bigEndian(request[40:])&(1<<48-1)
		codecs, pace := request[40], request[41]
		if start == requestPrivate {
			if !first {
				return fmt.Errorf("%w: late private session", ErrInvalid)
			}
			if scope, err = s.private(c, key); err != nil {
				return err
			}
			continue
		}
		var reply []byte
		var err error
		switch {
		case start == requestCall || start == requestBatch:
			if length < 1 || length > 16384 || start == requestBatch && length%32 != 0 {
				return fmt.Errorf("%w: bad request size", ErrInvalid)
			}
			body := make([]byte, length)
			if err := c.read(body); err != nil {
				return err
			}
			if start == requestBatch {
				reply = s.batch(scope, body)
			} else {
				reply, err = s.call(scope, key, body)
			}
		case start == requestTicket:
			name := randomHash()
			ticket := s.ticket(name[:16])
			reply = concat(name[:16], ticket[:])
		case start == requestCall-1: // fragments of outside blocks
		default:
			reply, err = s.read(scope, key, start, length)
		}
		if err != nil {
			s.log.Debug("request refused", "peer", conn.RemoteAddr(), "error", err)
			reply = nil
		}
		codec := byte(codecNone)
		if codecs&codecsAccepted != 0 && !s.options.NoCompression {
			codec, reply = packer.pack(key, reply, pace)
		}
		c.within(len(reply), 2*ioTimeout)
		if err := c.write(binary.BigEndian.AppendUint32(nil, uint32(codec)<<24|uint32(len(reply))), reply); err != nil {
			return err
		}
	}
}

func (s *Server) private(c *channel, theirs Hash) (*share, error) {
	mine := randomHash() // sent in any case, so that nobody learns whether there are private stores
	if err := c.write(mine[:]); err != nil {
		return nil, err
	}
	opening := make([]byte, 32+32+1+noise.Tag)
	if err := c.read(opening); err != nil {
		return nil, err
	}
	prologue := privatePrologue(c.id, theirs, mine)
	for _, t := range s.shares {
		if t.Peering == nil || privateHint(t.Peering, prologue) != Hash(opening[:32]) {
			continue
		}
		hs := noise.New(false, prologue, t.Peering.b[:])
		scope, err := hs.Read(opening[32:])
		if err != nil || len(scope) != 1 || scope[0] > 1 {
			return nil, fmt.Errorf("%w: bad private session", ErrInvalid)
		}
		answer, err := hs.Write(nil)
		if err != nil {
			return nil, err
		}
		if err := c.write(answer); err != nil {
			return nil, err
		}
		var id [32]byte
		c.send, c.receive, id = hs.Split()
		c.id, c.inbox = id, nil
		if scope[0] == 1 {
			return s.public(), nil
		}
		return t, nil
	}
	return nil, fmt.Errorf("%w: unknown peering key", ErrNoKey)
}

func (s *Server) ticket(name []byte) Hash {
	return keyed(s.secret, []byte("nova ping ticket v3"), name)
}

// outboard returns the hashes of a file, and keeps them for the next request.
func (s *Server) outboard(h Hash, o Object) (*bao.Outboard, error) {
	s.mu.Lock()
	known := s.outboards[h]
	s.mu.Unlock()
	if known != nil {
		return known, nil
	}
	size := uint64(o.Size())
	out, err := bao.NewOutboard(contextReader{s.ctx, io.NewSectionReader(o, 0, o.Size())}, size)
	if err != nil {
		return nil, err
	}
	if out.Root() != h {
		return nil, fmt.Errorf("%w: stored object %s is damaged", ErrInvalid, h)
	}
	if cost := size / bao.Group; cost > 0 && cost < outboardLimit {
		s.mu.Lock()
		if s.hashes += cost; s.hashes > outboardLimit {
			clear(s.outboards)
			s.hashes = cost
		}
		s.outboards[h] = out
		s.mu.Unlock()
	}
	return out, nil
}

func (s *Server) read(t *share, h Hash, start, length uint64) ([]byte, error) {
	if t == nil {
		return nil, ErrUnavailable
	}
	o, err := t.Store.Open(s.ctx, h)
	if err != nil {
		return nil, err
	}
	defer o.Close()
	size := uint64(o.Size())
	var out []byte
	if length == 0 {
		if size > rangeSize {
			return nil, ErrUnavailable
		}
		out = binary.BigEndian.AppendUint64(nil, size)
		if size == 0 {
			return out, nil
		}
		start, length = 0, size
	}
	if start%bao.Chunk != 0 || length > rangeSize || start >= size || length > size-start {
		return nil, fmt.Errorf("%w: bad range", ErrInvalid)
	}
	board, err := s.outboard(h, o)
	if err != nil {
		return nil, err
	}
	data, err := bao.Encode(o, board, start, length)
	return append(out, data...), err
}

// call answers Head and Have. Everything else is optional in the protocol.
func (s *Server) call(t *share, key Hash, body []byte) ([]byte, error) {
	if t == nil {
		return nil, ErrUnavailable
	}
	if err := t.refresh(s.ctx); err != nil {
		return nil, err
	}
	v, err := cbor.Unmarshal(body)
	if err != nil {
		return nil, err
	}
	if v == "Head" {
		h, ok := t.head(key)
		if !ok {
			return nil, ErrUnavailable
		}
		return cbor.Marshal(map[string]any{"seq": h.sequence, "sealed": h.masked.String()})
	}
	m, _ := v.(map[string]any)
	t.mu.Lock()
	version := t.versions[key]
	t.mu.Unlock()
	if len(m) != 1 || m["Have"] == nil || version == nil {
		return nil, ErrUnavailable
	}
	r := newRecord("Have", m["Have"])
	nonce, prefix, content := r.bytes("nonce"), r.text("prefix"), r.bool("content")
	if err := r.done(); err != nil {
		return nil, err
	}
	if len(nonce) != 16 || len(prefix) > maxTreeDepth || strings.Trim(prefix, digits) != "" {
		return nil, fmt.Errorf("%w: bad inventory request", ErrInvalid)
	}
	positions, err := s.have(t, version, prefix, content)
	if err != nil {
		return nil, err
	}
	proof := keyed(version.hash, body)
	return cbor.Marshal(map[string]any{"positions": positions, "proof": proof[:]})
}

func (s *Server) have(t *share, v *Version, prefix string, content bool) ([]byte, error) {
	src := storeSource{t.Store}
	data, err := src.object(s.ctx, v.Directory)
	if err != nil {
		return nil, err
	}
	d, err := decodeDirectory(data, v)
	if err != nil {
		return nil, err
	}
	tree := d.metadata
	if content {
		tree = d.content
	}
	items, err := locate(s.ctx, src, tree, prefix, content)
	if err != nil {
		return nil, err
	}
	if items == nil && prefix != "" {
		return nil, ErrNotFound
	}
	positions := []byte{}
	for i, it := range items {
		h := it.manifest
		if content {
			h = it.root
		}
		if it.block {
			continue
		}
		if o, err := t.Store.Open(s.ctx, h); err == nil {
			if !content || uint64(o.Size()) == it.size {
				positions = append(positions, byte(i))
			}
			_ = o.Close()
		}
	}
	return positions, nil
}

// listen answers discovery messages from one socket. All answers leave from the unicast socket.
func (s *Server) listen(conn net.PacketConn) {
	defer s.wg.Done()
	buf := make([]byte, 2048)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			if s.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if m, ok := parseMessage(buf[:n]); ok && m.session != s.session {
			addr := from.(*net.UDPAddr).AddrPort()
			s.handle(m, netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port()), conn == net.PacketConn(s.udp))
		}
	}
}

func (s *Server) send(to netip.AddrPort, kind string, args ...any) {
	_, _ = s.udp.WriteToUDPAddrPort(datagram(kind, s.session, args...), to)
}

func (s *Server) handle(m message, from netip.AddrPort, unicast bool) {
	switch m.kind {
	case "PING":
		challenge, ok := m.number(0)
		if !ok || !unicast || len(m.args) > 2 {
			return
		}
		if len(m.args) == 2 {
			name, ok := hex16(m.args[1])
			if !ok {
				return
			}
			numbers := binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, s.session), challenge)
			seal := keyed(s.ticket(name), numbers)
			s.send(from, "PONG", challenge, hex.EncodeToString(seal[:16]))
			return
		}
		s.send(from, "PONG", challenge)
	case "JOIN":
		port, ok1 := m.port(0)
		nonce, ok2 := m.number(1)
		if ok1 && ok2 && unicast && len(m.args) == 2 {
			s.join(from, m.session, port, nonce)
		}
	case "PONG":
		if challenge, ok := m.number(0); ok && unicast {
			s.pong(from, m.session, challenge)
		}
	case "WANT":
		s.want(m, from)
	}
}

func (s *Server) join(from netip.AddrPort, session uint64, port uint16, nonce uint64) {
	s.mu.Lock()
	r := s.registered[from]
	if r == nil || r.session != session || r.port != port {
		if r == nil && len(s.registered) >= 1024 {
			s.mu.Unlock()
			return
		}
		r = &registration{session: session, port: port}
		s.registered[from] = r
	}
	r.nonce, r.joined, r.replied, r.challenge = nonce, time.Now(), false, randomUint()
	challenge := r.challenge
	s.mu.Unlock()
	s.send(from, "PING", challenge)
}

func (s *Server) pong(from netip.AddrPort, session, challenge uint64) {
	s.mu.Lock()
	r := s.registered[from]
	if r == nil || r.session != session || r.challenge != challenge || time.Since(r.joined) > 8*time.Second {
		s.mu.Unlock()
		return
	}
	r.answered = time.Now()
	reply := !r.replied
	r.replied = true
	args := []any{s.port(), r.nonce}
	for addr, other := range s.registered {
		if len(args) < 2+maxContacts && addr != from && other.verified && time.Since(other.joined) < 8*time.Second && time.Since(other.answered) < 8*time.Second {
			args = append(args, fmt.Sprintf("%s/%016x/%d", addr, other.session, other.port))
		}
	}
	probe := !r.verified
	s.mu.Unlock()
	if reply {
		s.send(from, "PEERS", args...)
	}
	if !probe {
		return
	}
	// Only a peer that proves its identity is introduced to others.
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		d := dialer{dial: new(net.Dialer).DialContext, timeout: ioTimeout}
		c, _, err := d.connect(s.ctx, contactPeer(from.Addr(), r.port, session), nil)
		if err != nil {
			return
		}
		_ = c.conn.Close()
		s.mu.Lock()
		r.verified = true
		s.mu.Unlock()
	}()
}

// want answers a node that has an older version.
func (s *Server) want(m message, from netip.AddrPort) {
	if len(m.args) != 3 {
		return
	}
	topic, err := ParseHash(m.args[0])
	sequence, ok := m.number(1)
	if err != nil || !ok {
		return
	}
	for _, t := range s.shares {
		if h, ok := t.head(topic); ok && h.sequence > sequence {
			s.send(from, "HAVE", topic, h.sequence, h.masked)
		}
	}
}

// tick announces the server and its heads.
func (s *Server) tick() {
	defer s.wg.Done()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	told := map[Hash]Hash{}
	for round := 0; ; round++ {
		if s.lan != nil {
			s.shout(datagram("HELLO", s.session, s.port()), round)
		}
		s.gossip(told, round)
		s.mu.Lock()
		for addr, r := range s.registered {
			if time.Since(r.joined) > 8*time.Second {
				delete(s.registered, addr)
			}
		}
		s.mu.Unlock()
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// gossip announces heads that changed at once, and the others about every two minutes.
func (s *Server) gossip(told map[Hash]Hash, round int) {
	for _, t := range s.shares {
		if err := t.refresh(s.ctx); err != nil {
			s.log.Warn("cannot read a store", "error", err)
			continue
		}
		t.mu.Lock()
		heads := make(map[Hash]announcedHead, len(t.topics))
		for topic, h := range t.topics {
			heads[topic] = h
		}
		t.mu.Unlock()
		for topic, h := range heads {
			changed := told[topic] != h.version
			if !changed && round%60 != 0 {
				continue
			}
			told[topic] = h.version
			text := datagram("WANT", s.session, topic, h.sequence, h.masked)
			if s.lan != nil {
				s.shout(text, 0)
			}
			s.mu.Lock()
			for addr, r := range s.registered {
				if r.verified {
					_, _ = s.udp.WriteToUDPAddrPort(text, addr)
				}
			}
			s.mu.Unlock()
		}
	}
}

// shout sends by turns to multicast and to broadcast, and to both in round zero.
func (s *Server) shout(text []byte, round int) {
	p := ipv4.NewPacketConn(s.udp)
	_ = p.SetMulticastTTL(1)
	_ = p.SetMulticastLoopback(true)
	for _, i := range lanInterfaces() {
		if round == 0 || round%2 == 1 {
			if p.SetMulticastInterface(&i) == nil {
				_, _ = s.udp.WriteToUDP(text, &net.UDPAddr{IP: lanGroup, Port: lanPort})
			}
		}
		if round%2 != 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok || n.IP.To4() == nil {
				continue
			}
			ip, mask := binary.BigEndian.Uint32(n.IP.To4()), uint32(math.MaxUint32)
			if len(n.Mask) == 4 {
				mask = binary.BigEndian.Uint32(n.Mask)
			}
			to := binary.BigEndian.AppendUint32(nil, ip|^mask)
			_, _ = s.udp.WriteToUDP(text, &net.UDPAddr{IP: to, Port: lanPort})
		}
	}
}
