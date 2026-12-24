package nova

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/ipv4"
)

const (
	udpMagic    = "NOVA3"
	lanPort     = 47474
	maxContacts = 8
)

var lanGroup = net.IPv4(239, 255, 42, 99)

func randomUint() uint64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint64(b[:])
}

// message is a discovery datagram, split at spaces.
type message struct {
	kind    string
	session uint64
	args    []string
}

func parseMessage(data []byte) (m message, ok bool) {
	f := strings.Fields(string(data))
	if len(f) < 4 || f[0] != udpMagic || len(f[2]) != 16 {
		return m, false
	}
	session, err := strconv.ParseUint(f[2], 16, 64)
	return message{f[1], session, f[3:]}, err == nil
}

func (m message) number(i int) (uint64, bool) {
	if i >= len(m.args) {
		return 0, false
	}
	n, err := strconv.ParseUint(m.args[i], 10, 64)
	return n, err == nil
}

func (m message) port(i int) (uint16, bool) {
	n, ok := m.number(i)
	return uint16(n), ok && n > 0 && n <= 65535
}

func datagram(kind string, session uint64, args ...any) []byte {
	s := fmt.Sprintf("%s %s %016x", udpMagic, kind, session)
	for _, a := range args {
		s += fmt.Sprintf(" %v", a)
	}
	return []byte(s)
}

func contactPeer(ip netip.Addr, port uint16, session uint64) peer {
	return peer{addr: netip.AddrPortFrom(ip.Unmap(), port).String(), session: &session}
}

// discover asks seeds for peers and listens on the local network.
func discover(ctx context.Context, seeds []string, lan bool, wait time.Duration) ([]peer, error) {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	type result struct {
		peers []peer
		err   error
	}
	results := make(chan result)
	jobs := 0
	run := func(f func() ([]peer, error)) {
		jobs++
		go func() {
			p, err := f()
			results <- result{p, err}
		}()
	}
	for _, seed := range seeds {
		run(func() ([]peer, error) { return askSeed(ctx, seed) })
	}
	if lan {
		run(func() ([]peer, error) { return listenLAN(ctx) })
	}
	var out []peer
	var problems []error
	seen := map[string]bool{}
	for range jobs {
		r := <-results
		if r.err != nil {
			problems = append(problems, r.err)
		}
		for _, p := range r.peers {
			if !seen[p.addr] {
				seen[p.addr] = true
				out = append(out, p)
			}
		}
	}
	return out, errors.Join(problems...)
}

// askSeed registers with a seed, which returns itself and up to eight others.
func askSeed(ctx context.Context, seed string) ([]peer, error) {
	target, err := net.ResolveUDPAddr("udp4", seed)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Now()) })()
	session := randomUint()
	port := conn.LocalAddr().(*net.UDPAddr).Port // nothing listens there: this client does not serve
	nonces := map[uint64]time.Time{}
	buf := make([]byte, 2048)
	for ctx.Err() == nil {
		nonce := randomUint()
		nonces[nonce] = time.Now()
		if _, err := conn.WriteToUDP(datagram("JOIN", session, port, nonce), target); err != nil {
			return nil, err
		}
		again := time.Now().Add(1100 * time.Millisecond)
		for {
			_ = conn.SetReadDeadline(again)
			if ctx.Err() != nil {
				break
			}
			n, from, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				if ne := net.Error(nil); errors.As(err, &ne) && ne.Timeout() {
					break
				}
				continue // such as "port unreachable" from a seed that is just starting
			}
			if from.Port() != uint16(target.Port) || !net.IP(from.Addr().Unmap().AsSlice()).Equal(target.IP) {
				continue
			}
			m, ok := parseMessage(buf[:n])
			if !ok {
				continue
			}
			if m.kind == "PING" {
				if c, ok := m.number(0); ok {
					_, _ = conn.WriteToUDP(datagram("PONG", session, c), target)
				}
			}
			if m.kind != "PEERS" || len(m.args) > 2+maxContacts {
				continue
			}
			tcp, ok1 := m.port(0)
			got, ok2 := m.number(1)
			if !ok1 || !ok2 || time.Since(nonces[got]) > 2*time.Second {
				continue
			}
			peers := []peer{contactPeer(from.Addr(), tcp, m.session)}
			for _, text := range m.args[2:] {
				if p, ok := parseContact(text, from.Addr()); ok {
					peers = append(peers, p)
				}
			}
			return peers, nil
		}
	}
	return nil, fmt.Errorf("%w: seed %s did not answer", ErrUnavailable, seed)
}

func parseContact(text string, seed netip.Addr) (peer, bool) {
	parts := strings.Split(text, "/")
	if len(parts) != 3 || len(parts[1]) != 16 {
		return peer{}, false
	}
	addr, err1 := netip.ParseAddrPort(parts[0])
	session, err2 := strconv.ParseUint(parts[1], 16, 64)
	port, err3 := strconv.ParseUint(parts[2], 10, 16)
	ip := addr.Addr()
	if err1 != nil || err2 != nil || err3 != nil || port == 0 || !ip.Is4() || ip.IsMulticast() || ip.IsUnspecified() ||
		ip.IsLoopback() && !seed.Unmap().IsLoopback() || ip.IsLinkLocalUnicast() && !seed.Unmap().IsLinkLocalUnicast() {
		return peer{}, false
	}
	return contactPeer(ip, uint16(port), session), true
}

func lanInterfaces() []net.Interface {
	all, _ := net.Interfaces()
	var out []net.Interface
	for _, i := range all {
		if i.Flags&net.FlagUp != 0 && i.Flags&(net.FlagLoopback|net.FlagPointToPoint) == 0 {
			out = append(out, i)
		}
	}
	return out
}

// openLAN shares the port with other Nova nodes on this device.
func openLAN(ctx context.Context) (net.PacketConn, error) {
	lc := net.ListenConfig{Control: reuseAddress}
	conn, err := lc.ListenPacket(ctx, "udp4", fmt.Sprintf(":%d", lanPort))
	if err != nil {
		return nil, err
	}
	p := ipv4.NewPacketConn(conn)
	for _, i := range lanInterfaces() {
		_ = p.JoinGroup(&i, &net.UDPAddr{IP: lanGroup})
	}
	return conn, nil
}

func listenLAN(ctx context.Context) ([]peer, error) {
	conn, err := openLAN(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Now()) })()
	seen := map[string]bool{}
	var out []peer
	buf := make([]byte, 2048)
	for ctx.Err() == nil && len(out) < 256 {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			continue
		}
		m, ok := parseMessage(buf[:n])
		port, valid := m.port(0)
		if !ok || !valid || m.kind != "HELLO" || len(m.args) != 1 {
			continue
		}
		p := contactPeer(from.(*net.UDPAddr).AddrPort().Addr(), port, m.session)
		if !seen[p.addr] {
			seen[p.addr] = true
			out = append(out, p)
		}
	}
	return out, nil
}

func hex16(s string) ([]byte, bool) {
	b, err := hex.DecodeString(s)
	return b, err == nil && len(b) == 16
}
