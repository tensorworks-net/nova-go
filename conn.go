package nova

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"time"

	"github.com/tensorworks-net/nova-go/internal/cbor"
	"github.com/tensorworks-net/nova-go/internal/noise"
)

// Special values in the start field of a request.
const (
	requestCall    = math.MaxUint64
	requestPrivate = math.MaxUint64 - 2
	requestTicket  = math.MaxUint64 - 3
	requestBatch   = math.MaxUint64 - 4
)

const (
	hello       = "NOVAID03"
	maxFrame    = 65535
	proofSize   = 104
	maxEncoded  = rangeSize + 65536
	ioTimeout   = 4 * time.Second
	slowestRate = 8 * 1024
	roleServer  = "nova server v2"
	roleReader  = "nova reader v2"
)

// channel is an encrypted connection.
type channel struct {
	conn          net.Conn
	send, receive *noise.CipherState
	id            Hash // the same on both sides, and different in each session
	inbox         []byte
	taker         *taker // nil if this client wants no compression
}

func (c *channel) read(p []byte) error {
	for len(c.inbox) < len(p) {
		var size [2]byte
		if _, err := io.ReadFull(c.conn, size[:]); err != nil {
			return err
		}
		n := int(binary.BigEndian.Uint16(size[:]))
		if n <= noise.Tag {
			return fmt.Errorf("%w: empty frame", ErrInvalid)
		}
		frame := make([]byte, n)
		if _, err := io.ReadFull(c.conn, frame); err != nil {
			return err
		}
		var err error
		if c.inbox, err = c.receive.Open(c.inbox, nil, frame); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalid, err)
		}
	}
	copy(p, c.inbox)
	c.inbox = append(c.inbox[:0], c.inbox[len(p):]...)
	return nil
}

// write starts a new frame for each part, so that a reader can time a reply from its prefix on.
func (c *channel) write(parts ...[]byte) error {
	var out []byte
	for _, data := range parts {
		for len(data) > 0 {
			n := min(len(data), maxFrame-noise.Tag)
			out = binary.BigEndian.AppendUint16(out, uint16(n+noise.Tag))
			var err error
			if out, err = c.send.Seal(out, nil, data[:n]); err != nil {
				return err
			}
			data = data[n:]
		}
	}
	_, err := c.conn.Write(out)
	return err
}

// within gives both directions a deadline that allows for slow lines.
func (c *channel) within(bytes int, timeout time.Duration) {
	_ = c.conn.SetDeadline(time.Now().Add(timeout + time.Duration(bytes)*time.Second/slowestRate))
}

func startChannel(conn net.Conn) (*channel, error) {
	hs := noise.New(true, []byte(hello), nil)
	first, err := hs.Write(nil)
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(append([]byte(hello), first...)); err != nil {
		return nil, err
	}
	answer := make([]byte, 32+noise.Tag)
	if _, err := io.ReadFull(conn, answer); err != nil {
		return nil, err
	}
	if _, err := hs.Read(answer); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	c := &channel{conn: conn}
	var id [32]byte
	c.send, c.receive, id = hs.Split()
	c.id = id
	return c, nil
}

func acceptChannel(conn net.Conn) (*channel, error) {
	first := make([]byte, len(hello)+32)
	if _, err := io.ReadFull(conn, first); err != nil {
		return nil, err
	}
	if string(first[:len(hello)]) != hello {
		return nil, fmt.Errorf("%w: not a Nova connection", ErrInvalid)
	}
	hs := noise.New(false, []byte(hello), nil)
	if _, err := hs.Read(first[len(hello):]); err != nil {
		return nil, err
	}
	answer, err := hs.Write(nil)
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(answer); err != nil {
		return nil, err
	}
	c := &channel{conn: conn}
	var id [32]byte
	c.send, c.receive, id = hs.Split()
	c.id = id
	return c, nil
}

func prove(key ed25519.PrivateKey, session uint64, role string, id Hash) []byte {
	proof := binary.BigEndian.AppendUint64(nil, session)
	proof = append(proof, key.Public().(ed25519.PublicKey)...)
	return append(proof, ed25519.Sign(key, concat([]byte(role), id[:], proof))...)
}

func checkProof(proof []byte, role string, id Hash) (session uint64, peer Hash, err error) {
	key := PublicKey(proof[8:40])
	if !verifyStrict(key, concat([]byte(role), id[:], proof[:40]), proof[40:]) {
		return 0, Hash{}, fmt.Errorf("%w: bad peer signature", ErrInvalid)
	}
	return binary.BigEndian.Uint64(proof), Sum(key[:]), nil
}

func privatePrologue(id, client, server Hash) []byte {
	return concat([]byte("nova private session v2"), id[:], client[:], server[:])
}

func privateHint(key *SecretKey, prologue []byte) Hash {
	return keyed(derive("nova private session hint v2", key.b[:]), prologue)
}

func header(key Hash, start, length uint64) []byte {
	out := binary.BigEndian.AppendUint64(key[:], start)
	return binary.BigEndian.AppendUint64(out, length)
}

func randomHash() (h Hash) {
	_, _ = rand.Read(h[:])
	return
}

// join replaces the session by one that proves knowledge of the peering key.
func (c *channel) join(key *SecretKey) error {
	mine := randomHash()
	if err := c.write(header(mine, requestPrivate, 0)); err != nil {
		return err
	}
	var theirs Hash
	if err := c.read(theirs[:]); err != nil {
		return err
	}
	prologue := privatePrologue(c.id, mine, theirs)
	hs := noise.New(true, prologue, key.b[:])
	open, err := hs.Write([]byte{0})
	if err != nil {
		return err
	}
	hint := privateHint(key, prologue)
	if err := c.write(hint[:], open); err != nil {
		return err
	}
	answer := make([]byte, 32+noise.Tag)
	if err := c.read(answer); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return fmt.Errorf("%w: the peer does not hold the peering key", ErrNoKey)
		}
		return err
	}
	if _, err := hs.Read(answer); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	var id [32]byte
	c.send, c.receive, id = hs.Split()
	c.id, c.inbox = id, nil
	return nil
}

// peer is one address of a node.
type peer struct {
	addr    string
	id      *Hash   // checked if set, and set by the first connection
	session *uint64 // the session that discovery announced
}

type dialer struct {
	dial     func(ctx context.Context, network, addr string) (net.Conn, error)
	identity ed25519.PrivateKey
	timeout  time.Duration
	compress bool
}

// connect opens a connection for the data of one key, or for public data.
func (d dialer) connect(ctx context.Context, p peer, key *SecretKey) (*channel, Hash, error) {
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	conn, err := d.dial(ctx, "tcp", p.addr)
	if err != nil {
		return nil, Hash{}, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	c, id, err := d.greet(conn, p, key)
	if err != nil {
		_ = conn.Close()
		if e := ctx.Err(); e != nil {
			err = e
		}
		return nil, Hash{}, err
	}
	if d.compress {
		c.taker = &taker{unpack: unpackTime}
	}
	return c, id, nil
}

func (d dialer) greet(conn net.Conn, p peer, key *SecretKey) (*channel, Hash, error) {
	c, err := startChannel(conn)
	if err != nil {
		return nil, Hash{}, err
	}
	proof := make([]byte, proofSize)
	if err := c.read(proof); err != nil {
		return nil, Hash{}, err
	}
	session, id, err := checkProof(proof, roleServer, c.id)
	if err != nil {
		return nil, Hash{}, err
	}
	if p.id != nil && *p.id != id || p.session != nil && *p.session != session {
		return nil, Hash{}, fmt.Errorf("%w: another peer answers at %s", ErrInvalid, p.addr)
	}
	me := d.identity
	if me == nil {
		if _, me, err = ed25519.GenerateKey(rand.Reader); err != nil {
			return nil, Hash{}, err
		}
	}
	if err := c.write(prove(me, 0, roleReader, c.id)); err != nil {
		return nil, Hash{}, err
	}
	if key != nil {
		if err := c.join(key); err != nil {
			return nil, Hash{}, err
		}
	}
	return c, id, nil
}

// request sends some requests at once and returns their replies. An empty reply means that the peer has nothing.
func (c *channel) request(ctx context.Context, limit int, timeout time.Duration, requests ...[]byte) ([][]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = c.conn.Close() })
	defer stop()
	c.within(limit, timeout)
	fail := func(err error) ([][]byte, error) {
		if e := ctx.Err(); e != nil {
			err = e
		}
		return nil, err
	}
	if c.taker != nil {
		for _, r := range requests {
			r[40], r[41] = codecsAccepted, c.taker.pace()
		}
	}
	if err := c.write(requests...); err != nil {
		return fail(err)
	}
	codecs, replies := make([]byte, len(requests)), make([][]byte, len(requests))
	total, begun := 0, time.Time{}
	for i := range requests {
		c.within(limit, timeout)
		var prefix [4]byte
		if err := c.read(prefix[:]); err != nil {
			return fail(err)
		}
		if i == 0 {
			begun, total = time.Now(), -len(c.inbox) // a part can be here already
		}
		n := int(binary.BigEndian.Uint32(prefix[:]) & 0xffffff)
		if n > limit {
			return nil, fmt.Errorf("%w: reply is too long", ErrInvalid)
		}
		codecs[i], replies[i] = prefix[0], make([]byte, n)
		if err := c.read(replies[i]); err != nil {
			return fail(err)
		}
		total += n
	}
	if c.taker != nil {
		c.taker.received(total, time.Since(begun))
	}
	for i, codec := range codecs {
		if codec == codecNone {
			continue
		}
		if c.taker == nil {
			return nil, fmt.Errorf("%w: reply is compressed without being asked", ErrInvalid)
		}
		begun := time.Now()
		var err error
		if replies[i], err = unpack(codec, replies[i], limit); err != nil {
			return nil, err
		}
		c.taker.unpacked(len(replies[i]), time.Since(begun))
	}
	return replies, nil
}

func headTopic(alias Hash) Hash      { return derive("nova gossip topic v1", alias[:]) }
func partitionToken(alias Hash) Hash { return derive("nova partitions v3", alias[:]) }

// maskHead hides a version from those who do not know the index. Applying it twice gives the version.
func maskHead(alias Hash, sequence uint64, version Hash) Hash {
	pad := keyed(derive("nova gossip head v1", alias[:]), binary.LittleEndian.AppendUint64(nil, sequence))
	for i := range pad {
		pad[i] ^= version[i]
	}
	return pad
}

var headRequest, _ = cbor.Marshal("Head")

type announced struct {
	sequence uint64
	masked   Hash
}

func decodeHead(data []byte) (a announced, err error) {
	r, err := decodeObject("head", data)
	if err != nil {
		return a, err
	}
	a.sequence = r.uint("seq")
	text := r.text("sealed")
	if err := r.done(); err != nil {
		return a, err
	}
	a.masked, err = ParseHash(text)
	if a.sequence > maxSequence {
		err = fmt.Errorf("%w: bad sequence number", ErrInvalid)
	}
	return a, err
}

func emptyHash(h Hash) bool { return h == Sum(nil) }

func bigEndian(data []byte) uint64 { return binary.BigEndian.Uint64(data) }
