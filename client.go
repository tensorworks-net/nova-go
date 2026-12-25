package nova

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/tensorworks-net/nova-go/internal/bao"
)

// ClientOptions says where a Client looks for data. At least one of Peers,
// Seeds and LAN is needed. The public internet discovery of the Nova apps is not
// available in this package.
type ClientOptions struct {
	// Peers are TCP addresses of Nova nodes, as host:port.
	Peers []string
	// Seeds are UDP addresses of nodes that introduce others, as host:port.
	Seeds []string
	// LAN listens for nodes on the local network.
	LAN bool
	// DiscoveryTime is how long NewClient waits for seeds and the LAN. The default is 5 seconds.
	DiscoveryTime time.Duration
	// Timeout limits connecting to a peer, and how long it may be silent. The default is 5 seconds.
	Timeout time.Duration
	// Identity is the key behind the peer ID that servers see. By default every connection uses a new one.
	Identity ed25519.PrivateKey
	// Dial replaces the default dialer, for example to use a proxy.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// NoCompression asks peers to send everything as it is. By default they compress what then arrives sooner.
	NoCompression bool
}

// Client reads indexes from peers. It is safe for concurrent use.
type Client struct {
	dialer dialer
	peers  []peer

	mu     sync.Mutex
	closed bool
	idle   map[connKey][]*channel
}

type connKey struct {
	addr  string
	realm Hash
}

const maxIdle = 4

// NewClient finds the peers. It fails if there are none.
func NewClient(ctx context.Context, o ClientOptions) (*Client, error) {
	c := &Client{
		dialer: dialer{dial: o.Dial, identity: o.Identity, timeout: cmp.Or(o.Timeout, 5*time.Second), compress: !o.NoCompression},
		idle:   map[connKey][]*channel{},
	}
	if c.dialer.dial == nil {
		c.dialer.dial = new(net.Dialer).DialContext
	}
	for _, addr := range o.Peers {
		c.peers = append(c.peers, peer{addr: addr})
	}
	if len(o.Seeds) > 0 || o.LAN {
		found, err := discover(ctx, o.Seeds, o.LAN, cmp.Or(o.DiscoveryTime, 5*time.Second))
		if err != nil && len(c.peers)+len(found) == 0 {
			return nil, err
		}
		for _, p := range found {
			if !slices.ContainsFunc(c.peers, func(q peer) bool { return p.addr == q.addr }) {
				c.peers = append(c.peers, p)
			}
		}
	}
	if len(c.peers) == 0 {
		return nil, fmt.Errorf("%w: no Nova peers found", ErrUnavailable)
	}
	return c, nil
}

// Peers returns the addresses that the client uses.
func (c *Client) Peers() []string {
	out := make([]string, len(c.peers))
	for i, p := range c.peers {
		out[i] = p.addr
	}
	return out
}

// Close ends all idle connections.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	for _, list := range c.idle {
		for _, ch := range list {
			_ = ch.conn.Close()
		}
	}
	c.idle = nil
	return nil
}

// ask sends one request to a peer.
func (c *Client) ask(ctx context.Context, p peer, key *SecretKey, limit int, request []byte) ([]byte, error) {
	replies, err := c.call(ctx, p, key, limit, request)
	if err != nil {
		return nil, err
	}
	return replies[0], nil
}

// call sends some requests at once to a peer, over a connection that is kept for the next ones.
func (c *Client) call(ctx context.Context, p peer, key *SecretKey, limit int, requests ...[]byte) ([][]byte, error) {
	k := connKey{addr: p.addr}
	if key != nil {
		k.realm = *key.mark("peering")
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, net.ErrClosed
	}
	var ch *channel
	if list := c.idle[k]; len(list) > 0 {
		ch, c.idle[k] = list[len(list)-1], list[:len(list)-1]
	}
	c.mu.Unlock()
	if ch != nil {
		// The peer may have closed an idle connection. Requests only read, so they can be repeated.
		if replies, err := ch.request(ctx, limit, c.dialer.timeout, requests...); err == nil {
			c.keep(k, ch)
			return replies, nil
		}
		_ = ch.conn.Close()
	}
	ch, _, err := c.dialer.connect(ctx, p, key)
	if err != nil {
		return nil, err
	}
	replies, err := ch.request(ctx, limit, c.dialer.timeout, requests...)
	if err != nil {
		_ = ch.conn.Close()
		return nil, err
	}
	c.keep(k, ch)
	return replies, nil
}

func (c *Client) keep(k connKey, ch *channel) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || len(c.idle[k]) >= maxIdle {
		_ = ch.conn.Close()
		return
	}
	c.idle[k] = append(c.idle[k], ch)
}

// fetcher reads the objects of one index from all peers.
type fetcher struct {
	client *Client
	key    *SecretKey
	mu     sync.Mutex
	order  []peer // those that delivered last come first
	amount uint64 // how many bytes of small objects to ask for at once
}

func (f *fetcher) peers() []peer {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.order)
}

func (f *fetcher) prefer(p peer) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if i := slices.IndexFunc(f.order, func(q peer) bool { return q.addr == p.addr }); i > 0 {
		f.order = slices.Insert(slices.Delete(f.order, i, i+1), 0, p)
	}
}

// each asks the peers in turn until one gives a valid reply.
func (f *fetcher) each(ctx context.Context, what Hash, peers []peer, ask func(peer) ([]byte, error)) ([]byte, error) {
	var problems []error
	for _, p := range peers {
		data, err := ask(p)
		if err == nil {
			return data, nil
		}
		if e := ctx.Err(); e != nil {
			return nil, e
		}
		problems = append(problems, fmt.Errorf("%s: %w", p.addr, err))
	}
	return nil, &unavailable{what, problems}
}

type unavailable struct {
	what     Hash
	problems []error
}

func (u *unavailable) Error() string {
	return fmt.Sprintf("nova: no peer supplied %s: %v", u.what, errors.Join(u.problems...))
}

func (u *unavailable) Is(target error) bool { return target == ErrUnavailable }

var errMissing = errors.New("does not have it")

func (f *fetcher) object(ctx context.Context, h Hash) ([]byte, error) {
	if emptyHash(h) {
		return []byte{}, nil
	}
	return f.each(ctx, h, f.peers(), func(p peer) ([]byte, error) {
		reply, err := f.client.ask(ctx, p, f.key, 8+maxEncoded, header(h, 0, 0))
		if err != nil {
			return nil, err
		}
		if len(reply) == 0 {
			return nil, errMissing
		}
		if len(reply) < 8 {
			return nil, ErrInvalid
		}
		size := bigEndian(reply)
		if size == 0 || size > rangeSize {
			return nil, ErrInvalid
		}
		data, err := bao.Decode(reply[8:], h, size, 0, size)
		if err != nil {
			return nil, err
		}
		f.prefer(p)
		return data, nil
	})
}

func (f *fetcher) part(ctx context.Context, h Hash, size, start uint64) ([]byte, error) {
	peers := f.peers()
	// Successive ranges go to different peers.
	turn := int(start / rangeSize % uint64(len(peers)))
	peers = append(peers[turn:], peers[:turn]...)
	n := min(size-start, rangeSize)
	return f.each(ctx, h, peers, func(p peer) ([]byte, error) {
		reply, err := f.client.ask(ctx, p, f.key, maxEncoded, header(h, start, n))
		if err != nil {
			return nil, err
		}
		if len(reply) == 0 {
			return nil, errMissing
		}
		return bao.Decode(reply, h, size, start, n)
	})
}

// OpenOptions controls which index Client.Open accepts.
type OpenOptions struct {
	// TrustedSigner is the key that must have founded the index. Get it from the
	// publisher over another channel. Without it any publisher is accepted.
	TrustedSigner *PublicKey
	// Since is the last version that you accepted. Open then fails with
	// ErrConflict unless the version that it finds is the same or continues it.
	Since *Hash
	// Keys opens a private index, if ref is not an invite that has them.
	Keys IndexKeys
}

// Open finds the newest version of an index that the peers have and checks its
// whole history. ref is an index ID, a version, a nova: URL or an invite. The
// URL of a version opens exactly that one.
func (c *Client) Open(ctx context.Context, ref string, o *OpenOptions) (*Index, error) {
	if o == nil {
		o = &OpenOptions{}
	}
	id, keys, exact, err := parseRef(ref, o.Keys)
	if err != nil {
		return nil, err
	}
	f := &fetcher{client: c, key: keys.Peering, order: slices.Clone(c.peers), amount: firstAmount}
	data, err := f.object(ctx, id)
	if err != nil {
		return nil, err
	}
	v, err := ParseVersion(data)
	if err != nil {
		return nil, err
	}
	if err := keys.check(v); err != nil {
		return nil, err
	}
	if o.TrustedSigner != nil && v.Signer != *o.TrustedSigner {
		return nil, fmt.Errorf("%w: the index was founded by %s", ErrUntrusted, v.Signer)
	}
	if !exact {
		newer, err := c.newest(ctx, f, v)
		if err != nil {
			return nil, err
		}
		if newer != nil {
			return openIndex(ctx, f, newer, keys, o.Since)
		}
	}
	return openIndex(ctx, f, v, keys, o.Since)
}

func parseRef(ref string, keys IndexKeys) (Hash, IndexKeys, bool, error) {
	if u, err := ParseURL(ref); err == nil {
		if !u.Version.IsZero() {
			return u.Version, keys, true, nil
		}
		return u.Index, keys, false, nil
	}
	if h, err := ParseHash(ref); err == nil {
		return h, keys, false, nil
	}
	invite, err := ParseInvite(ref)
	if err != nil {
		return Hash{}, keys, false, fmt.Errorf("%w: use an index ID, a Nova URL or an invite", ErrInvalid)
	}
	return invite.ID, invite.Keys, false, nil
}

// newest asks all peers for their head and returns the newest that continues v,
// or nil. Two valid heads that do not continue each other are a fork, which only
// the publishers can resolve.
func (c *Client) newest(ctx context.Context, f *fetcher, v *Version) (*Version, error) {
	alias := f.key.alias(v.IndexID())
	topic := headTopic(alias)
	question := header(topic, requestCall, uint64(len(headRequest)))
	var mu sync.Mutex
	// A dishonest peer can announce a real version with a wrong sequence number, so both are the key.
	type head struct {
		sequence uint64
		version  Hash
	}
	heads := map[head]bool{}
	var g errgroup.Group
	g.SetLimit(8)
	for _, p := range c.peers {
		g.Go(func() error {
			reply, err := c.ask(ctx, p, f.key, 16384, concat(question, headRequest))
			if err != nil || len(reply) == 0 {
				return nil // other peers may know more
			}
			if a, err := decodeHead(reply); err == nil && a.sequence >= v.Sequence {
				mu.Lock()
				heads[head{a.sequence, maskHead(alias, a.sequence, a.masked)}] = true
				mu.Unlock()
			}
			return nil
		})
	}
	_ = g.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	list := make([]head, 0, len(heads))
	for h := range heads {
		list = append(list, h)
	}
	slices.SortFunc(list, func(a, b head) int {
		return cmp.Or(cmp.Compare(b.sequence, a.sequence), slices.Compare(a.version[:], b.version[:]))
	})
	var newest *Version
	known := map[Hash]bool{v.hash: true} // the newest version and all before it
	for _, h := range list {
		if known[h.version] {
			continue
		}
		// Announcements are only hints, so one that does not hold up is skipped.
		data, err := f.object(ctx, h.version)
		if err != nil {
			continue
		}
		next, err := ParseVersion(data)
		if err != nil || next.Sequence != h.sequence || next.IndexID() != v.IndexID() {
			continue
		}
		chain := map[Hash]bool{}
		err = verifyChain(ctx, next, f, func(old *Version) error {
			chain[old.hash] = true
			return nil
		})
		if err != nil {
			continue
		}
		if newest != nil || !chain[v.hash] {
			return nil, fmt.Errorf("%w: peers have two signed histories of this index. Its publishers must agree on one", ErrConflict)
		}
		newest, known = next, chain
	}
	return newest, ctx.Err()
}
