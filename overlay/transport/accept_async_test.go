// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"testing"
	"time"

	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/enrollment"
	"github.com/ndx-au/ndx-ip/internal/testview"
	"github.com/ndx-au/ndx-ip/overlay/service"
	"golang.zx2c4.com/wireguard/conn"
)

// hubPacket is an in-memory WireGuard datagram routed between hubBind peers.
type hubPacket struct {
	from netip.AddrPort
	data []byte
}

// hub routes WireGuard datagrams in memory across N overlay engines so multi-peer
// concurrency tests remain deterministic, fast, and socket-free.
type hub struct {
	mu    sync.RWMutex
	peers map[netip.AddrPort]*hubBind
}

func newHub() *hub {
	return &hub{peers: map[netip.AddrPort]*hubBind{}}
}

type hubBind struct {
	hub  *hub
	addr netip.AddrPort
	mu   sync.Mutex
	open bool
	rx   chan hubPacket
	done chan struct{}
}

func (h *hub) bind(port uint16) *hubBind {
	b := &hubBind{hub: h, addr: netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), port)}
	h.mu.Lock()
	h.peers[b.addr] = b
	h.mu.Unlock()
	return b
}

func (b *hubBind) Endpoint() netip.AddrPort { return b.addr }

func (b *hubBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.open {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	b.rx = make(chan hubPacket, 256)
	b.done = make(chan struct{})
	b.open = true
	rx, done := b.rx, b.done
	recv := func(p [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		select {
		case <-done:
			return 0, net.ErrClosed
		case pkt := <-rx:
			n := copy(p[0], pkt.data)
			sizes[0] = n
			eps[0] = &conn.StdNetEndpoint{AddrPort: pkt.from}
			return 1, nil
		}
	}
	return []conn.ReceiveFunc{recv}, b.addr.Port(), nil
}

func (b *hubBind) Close() error {
	b.mu.Lock()
	if !b.open {
		b.mu.Unlock()
		return nil
	}
	b.open = false
	close(b.done)
	b.mu.Unlock()
	return nil
}

func (b *hubBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	dst, ok := ep.(*conn.StdNetEndpoint)
	if !ok {
		return net.InvalidAddrError("std endpoint required")
	}
	b.hub.mu.RLock()
	target := b.hub.peers[dst.AddrPort]
	b.hub.mu.RUnlock()
	if target == nil {
		return nil
	}
	target.mu.Lock()
	open, rx := target.open, target.rx
	target.mu.Unlock()
	if !open {
		return nil
	}
	for _, p := range bufs {
		cp := bytes.Clone(p)
		select {
		case rx <- hubPacket{from: b.addr, data: cp}:
		default:
		}
	}
	return nil
}

func (*hubBind) BatchSize() int       { return 1 }
func (*hubBind) SetMark(uint32) error { return nil }
func (*hubBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ep, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &conn.StdNetEndpoint{AddrPort: ep}, nil
}

type asyncFixture struct {
	n        *enrollment.Network
	peerA    *Engine
	peerB    *Engine
	server   *Engine
	outsider *Engine
	idA      w.ID
	idB      w.ID
	idSrv    w.ID
	idOut    w.ID
	ref      service.ServiceRef
	start    uint64
}

func newAsyncFixture(t *testing.T) *asyncFixture {
	t.Helper()
	start := now() - 10
	n, err := enrollment.Init(start)
	check(t, err)
	var ids []w.ID
	for _, label := range []w.Token{"peera", "peerb", "provider", "outsider"} {
		id, err := n.Enroll("default", label, start)
		check(t, err)
		ids = append(ids, w.ID(id))
	}
	check(t, n.Grant("peera", "provider", start))
	check(t, n.Grant("peerb", "provider", start))
	bundle, err := n.Build(start)
	check(t, err)

	h := newHub()
	bA, bB, bSrv, bOut := h.bind(51001), h.bind(51002), h.bind(51003), h.bind(51004)
	open := func(i int, b *hubBind, eps map[w.ID]netip.AddrPort) *Engine {
		node := n.Nodes[i]
		e, err := Open(Config{
			Device:    ids[i],
			WG:        node.WG,
			TLS:       node.TLS,
			Pin:       n.Pin,
			Bind:      b,
			Endpoints: eps,
		}, bundle)
		check(t, err)
		t.Cleanup(func() { e.Close() })
		return e
	}
	peerA := open(0, bA, map[w.ID]netip.AddrPort{ids[2]: bSrv.Endpoint()})
	peerB := open(1, bB, map[w.ID]netip.AddrPort{ids[2]: bSrv.Endpoint()})
	server := open(2, bSrv, map[w.ID]netip.AddrPort{ids[0]: bA.Endpoint(), ids[1]: bB.Endpoint()})
	outsider := open(3, bOut, map[w.ID]netip.AddrPort{ids[2]: bSrv.Endpoint()})

	return &asyncFixture{
		n:        n,
		peerA:    peerA,
		peerB:    peerB,
		server:   server,
		outsider: outsider,
		idA:      ids[0],
		idB:      ids[1],
		idSrv:    ids[2],
		idOut:    ids[3],
		ref:      service.ServiceRef{Provider: ids[2], Name: "inventory", Action: "read", Protocol: 6, Port: 443, Class: 1},
		start:    start,
	}
}

func waitForSessions(t *testing.T, e *Engine, want int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		e.mu.Lock()
		n := len(e.sessions)
		e.mu.Unlock()
		if n == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	e.mu.Lock()
	got := len(e.sessions)
	e.mu.Unlock()
	t.Fatalf("timed out waiting for %d sessions, have %d", want, got)
}

func TestAcceptVerifiedAsyncNonBlocking(t *testing.T) {
	t.Run("async-accept-bypasses-stalled-peer", func(t *testing.T) {
		f := newAsyncFixture(t)
		l, err := f.server.Listen(f.ref)
		check(t, err)
		defer l.Close()

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		// Peer A opens a raw overlay TCP connection and intentionally stalls before TLS ClientHello.
		stalled, err := f.peerA.stack.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(f.server.local.Address, uint16(f.ref.Port)))
		check(t, err)
		defer stalled.Close()

		// Confirm the server accepted Peer A's raw TCP socket and entered Engine.secure().
		waitForSessions(t, f.server, 1, 2*time.Second)

		// Concurrently, independent Peer B dials and must complete AcceptVerified well under 2s.
		type accepted struct {
			conn net.Conn
			v    service.VerifiedService
			err  error
		}
		acceptCh := make(chan accepted, 1)
		start := time.Now()
		go func() {
			c, v, err := l.AcceptVerified()
			acceptCh <- accepted{c, v, err}
		}()

		dialCtx, dialCancel := context.WithTimeout(ctx, 2*time.Second)
		defer dialCancel()
		cliConn, cliV, err := f.peerB.Dial(dialCtx, f.ref)
		check(t, err)
		defer cliConn.Close()

		var srvRes accepted
		select {
		case srvRes = <-acceptCh:
			check(t, srvRes.err)
		case <-time.After(2 * time.Second):
			t.Fatal("AcceptVerified stalled behind peer A")
		}
		defer srvRes.conn.Close()

		elapsed := time.Since(start)
		t.Logf("async AcceptVerified with stalled peer A completed for peer B in %v", elapsed)
		if elapsed >= 2*time.Second {
			t.Fatalf("AcceptVerified latency %v exceeded 2s bound", elapsed)
		}
		if cliV.Peer.Device != f.idSrv || srvRes.v.Peer.Device != f.idB {
			t.Fatalf("unexpected peer identity binding: client=%x server=%x", cliV.Peer.Device, srvRes.v.Peer.Device)
		}

		// Verify live bidirectional traffic on Peer B while Peer A remains stalled.
		msg := []byte("healthy-peer-b")
		_, err = cliConn.Write(msg)
		check(t, err)
		got := make([]byte, len(msg))
		_, err = io.ReadFull(srvRes.conn, got)
		check(t, err)
		if !bytes.Equal(got, msg) {
			t.Fatalf("unexpected payload %q", got)
		}
	})

	// Known-bad control: prove that running Engine.secure() synchronously on the accept loop
	// blocks Peer B past the bounded deadline while Peer A stalls before TLS ClientHello.
	t.Run("known-bad-synchronous-control", func(t *testing.T) {
		f := newAsyncFixture(t)
		rawL, err := f.server.stack.ListenTCPAddrPort(netip.AddrPortFrom(f.server.local.Address, uint16(f.ref.Port)))
		check(t, err)
		defer rawL.Close()

		syncDone := make(chan struct{})
		go func() {
			defer close(syncDone)
			for {
				raw, err := rawL.Accept()
				if err != nil {
					return
				}
				tab, life := f.server.SnapshotWithLifetime()
				if tab == nil {
					raw.Close()
					continue
				}
				v, err := tab.Incoming(raw.RemoteAddr().(*net.TCPAddr).AddrPort().Addr(), f.ref, now())
				if err != nil {
					raw.Close()
					continue
				}
				c, err := f.server.secure(context.Background(), raw, life, &v, true, http2ALPN)
				if err == nil {
					c.Close()
				}
			}
		}()

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		stalled, err := f.peerA.stack.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(f.server.local.Address, uint16(f.ref.Port)))
		check(t, err)
		waitForSessions(t, f.server, 1, 2*time.Second)

		// Peer B tries to dial with a 600ms bound; synchronous secure() on Peer A must block it.
		bound := 600 * time.Millisecond
		dialCtx, dialCancel := context.WithTimeout(ctx, bound)
		defer dialCancel()
		start := time.Now()
		conn, _, err := f.peerB.Dial(dialCtx, f.ref)
		elapsed := time.Since(start)
		if err == nil {
			conn.Close()
			t.Fatalf("known-bad synchronous control unexpectedly succeeded in %v", elapsed)
		}
		if elapsed < bound-50*time.Millisecond {
			t.Fatalf("known-bad synchronous control failed early (%v) instead of blocking past %v: %v", elapsed, bound, err)
		}
		t.Logf("known-bad synchronous control blocked peer B for %v as expected (%v)", elapsed, err)

		// Release stalled connection and close raw listener cleanly.
		stalled.Close()
		rawL.Close()
		<-syncDone
	})
}

func TestAcceptVerifiedBoundedConcurrencyAndTimeout(t *testing.T) {
	f := newAsyncFixture(t)
	f.server.handshakeTimeout = 300 * time.Millisecond

	rawL, err := f.server.stack.ListenTCPAddrPort(netip.AddrPortFrom(f.server.local.Address, uint16(f.ref.Port)))
	check(t, err)
	l := newListener(rawL, f.server, f.ref, http2ALPN, 2, 2)
	defer l.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	// Fill both handshake worker slots with stalled connections from Peer A.
	var stalled []net.Conn
	for range 2 {
		c, err := f.peerA.stack.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(f.server.local.Address, uint16(f.ref.Port)))
		check(t, err)
		stalled = append(stalled, c)
	}
	defer func() {
		for _, c := range stalled {
			c.Close()
		}
	}()
	waitForSessions(t, f.server, 2, 2*time.Second)

	// Flood 4 additional connections while slots are saturated; excess must be rejected/closed
	// cleanly and never exceed maxHandshakes=2 sessions.
	for range 4 {
		extra, err := f.peerB.stack.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(f.server.local.Address, uint16(f.ref.Port)))
		check(t, err)
		_ = extra.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		var b [1]byte
		_, rerr := extra.Read(b[:])
		extra.Close()
		if rerr == nil {
			t.Fatal("expected excess connection to be closed under saturation")
		}
		f.server.mu.Lock()
		n := len(f.server.sessions)
		f.server.mu.Unlock()
		if n > 2 {
			t.Fatalf("active handshake sessions %d exceeded cap 2", n)
		}
	}

	// Wait for the 300ms handshake timeout to clean up the stalled handshakes.
	waitForSessions(t, f.server, 0, 2*time.Second)

	// After timeout cleanup, Peer B must succeed cleanly.
	done := make(chan error, 1)
	go func() {
		c, _, err := l.AcceptVerified()
		if c != nil {
			c.Close()
		}
		done <- err
	}()
	cli, _, err := f.peerB.Dial(ctx, f.ref)
	check(t, err)
	cli.Close()
	check(t, <-done)
}

func TestAcceptVerifiedCloseCleanup(t *testing.T) {
	t.Run("in-flight-and-waiting-acceptors", func(t *testing.T) {
		f := newAsyncFixture(t)
		baseGoroutines := runtime.NumGoroutine()

		l, err := f.server.Listen(f.ref)
		check(t, err)

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		var stalled []net.Conn
		for range 2 {
			c, err := f.peerA.stack.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(f.server.local.Address, uint16(f.ref.Port)))
			check(t, err)
			stalled = append(stalled, c)
		}
		defer func() {
			for _, c := range stalled {
				c.Close()
			}
		}()
		waitForSessions(t, f.server, 2, 2*time.Second)

		acceptErrs := make(chan error, 2)
		go func() {
			c, err := l.Accept()
			if c != nil {
				c.Close()
			}
			acceptErrs <- err
		}()
		go func() {
			c, _, err := l.AcceptVerified()
			if c != nil {
				c.Close()
			}
			acceptErrs <- err
		}()
		time.Sleep(50 * time.Millisecond)

		closeDone := make(chan error, 1)
		go func() { closeDone <- l.Close() }()
		select {
		case err := <-closeDone:
			check(t, err)
		case <-time.After(2 * time.Second):
			t.Fatal("listener.Close hung with in-flight handshakes")
		}

		for range 2 {
			select {
			case err := <-acceptErrs:
				if err == nil {
					t.Fatal("expected error from Accept/AcceptVerified after Close")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("Accept/AcceptVerified did not unblock after Close")
			}
		}

		waitForSessions(t, f.server, 0, 2*time.Second)

		// Verify goroutines settle back near baseline (allowing for WireGuard/runtime jitter).
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) && runtime.NumGoroutine() > baseGoroutines+4 {
			time.Sleep(20 * time.Millisecond)
		}
		if got := runtime.NumGoroutine(); got > baseGoroutines+4 {
			t.Fatalf("possible goroutine leak: before=%d after=%d", baseGoroutines, got)
		}
	})

	t.Run("unconsumed-queued-streams-closed", func(t *testing.T) {
		f := newAsyncFixture(t)
		l, err := f.server.Listen(f.ref)
		check(t, err)
		ll := l.(*listener)

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		// Complete two handshakes without calling AcceptVerified so both sit queued in l.ready.
		c1, _, err := f.peerA.Dial(ctx, f.ref)
		check(t, err)
		defer c1.Close()
		c2, _, err := f.peerB.Dial(ctx, f.ref)
		check(t, err)
		defer c2.Close()

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && len(ll.ready) < 2 {
			time.Sleep(10 * time.Millisecond)
		}
		if len(ll.ready) != 2 {
			t.Fatalf("expected 2 queued streams, got %d", len(ll.ready))
		}

		check(t, l.Close())
		waitForSessions(t, f.server, 0, 2*time.Second)

		for i, c := range []net.Conn{c1, c2} {
			_ = c.SetReadDeadline(time.Now().Add(time.Second))
			var b [1]byte
			if _, err := c.Read(b[:]); err == nil {
				t.Fatalf("queued stream %d remained open after listener.Close", i)
			}
		}
	})
}

func TestAcceptVerifiedQueuedRevocationAndExpiry(t *testing.T) {
	t.Run("revocation-before-dequeue", func(t *testing.T) {
		f := newAsyncFixture(t)
		l, err := f.server.Listen(f.ref)
		check(t, err)
		defer l.Close()
		ll := l.(*listener)

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		// Peer A finishes handshake and waits unconsumed in ready queue.
		connA, _, err := f.peerA.Dial(ctx, f.ref)
		check(t, err)
		defer connA.Close()

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && len(ll.ready) < 1 {
			time.Sleep(10 * time.Millisecond)
		}
		if len(ll.ready) != 1 {
			t.Fatalf("expected 1 queued stream, got %d", len(ll.ready))
		}

		// Revoke Peer A before AcceptVerified is called.
		check(t, f.n.Revoke(f.idA))
		next, err := f.n.Build(f.start + 1)
		check(t, err)
		check(t, f.server.ApplyBundle(next))
		check(t, f.peerB.ApplyBundle(next))

		// Peer A's queued stream must be torn down.
		_ = connA.SetReadDeadline(time.Now().Add(time.Second))
		var b [1]byte
		if _, err := connA.Read(b[:]); err == nil {
			t.Fatal("revoked queued stream stayed readable")
		}

		// Next AcceptVerified must discard Peer A's revoked queued stream and return Peer B.
		acceptCh := make(chan struct {
			conn net.Conn
			v    service.VerifiedService
			err  error
		}, 1)
		go func() {
			c, v, err := l.AcceptVerified()
			acceptCh <- struct {
				conn net.Conn
				v    service.VerifiedService
				err  error
			}{c, v, err}
		}()

		connB, _, err := f.peerB.Dial(ctx, f.ref)
		check(t, err)
		defer connB.Close()

		res := <-acceptCh
		check(t, res.err)
		defer res.conn.Close()
		if res.v.Peer.Device != f.idB {
			t.Fatalf("AcceptVerified returned revoked peer %x instead of peer B %x", res.v.Peer.Device, f.idB)
		}
	})

	t.Run("expiry-before-dequeue", func(t *testing.T) {
		p := testview.New(t)
		at := now()
		// View expires in 2 seconds (view validity window is 60s).
		shortServerView := p.View(t, p.Ref.Provider, at-58)
		shortClientView := p.View(t, p.Reader, at-58)

		h := newHub()
		bCli, bSrv := h.bind(51101), h.bind(51102)
		cliNode, srvNode := p.Network.Nodes[0], p.Network.Nodes[1]
		client, err := OpenView(Config{
			Device:    p.Reader,
			WG:        cliNode.WG,
			TLS:       cliNode.TLS,
			Pin:       p.Network.Pin,
			Bind:      bCli,
			Endpoints: map[w.ID]netip.AddrPort{p.Ref.Provider: bSrv.Endpoint()},
		}, shortClientView)
		check(t, err)
		defer client.Close()
		server, err := OpenView(Config{
			Device:    p.Ref.Provider,
			WG:        srvNode.WG,
			TLS:       srvNode.TLS,
			Pin:       p.Network.Pin,
			Bind:      bSrv,
			Endpoints: map[w.ID]netip.AddrPort{p.Reader: bCli.Endpoint()},
		}, shortServerView)
		check(t, err)
		defer server.Close()

		l, err := server.Listen(p.Ref)
		check(t, err)
		defer l.Close()
		ll := l.(*listener)

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		// Complete handshake while view is still current, leaving stream queued in l.ready.
		cliConn, _, err := client.Dial(ctx, p.Ref)
		check(t, err)
		defer cliConn.Close()

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && len(ll.ready) < 1 {
			time.Sleep(10 * time.Millisecond)
		}
		if len(ll.ready) != 1 {
			t.Fatalf("expected 1 queued stream before expiry, got %d", len(ll.ready))
		}

		// Wait until the view expires.
		for now() < server.Snapshot().Expires() {
			time.Sleep(50 * time.Millisecond)
		}
		time.Sleep(100 * time.Millisecond)

		// AcceptVerified must NOT return the expired queued stream; closing l should unblock it with error.
		acceptDone := make(chan error, 1)
		go func() {
			c, _, err := l.AcceptVerified()
			if c != nil {
				c.Close()
			}
			acceptDone <- err
		}()
		time.Sleep(100 * time.Millisecond)
		check(t, l.Close())
		if err := <-acceptDone; err == nil {
			t.Fatal("AcceptVerified returned an expired queued stream")
		}
	})
}

type fakeAddrConn struct {
	net.Conn
	remote net.Addr
	closed chan struct{}
	once   sync.Once
}

func (c *fakeAddrConn) RemoteAddr() net.Addr { return c.remote }
func (c *fakeAddrConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

type fakeListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func (f *fakeListener) Accept() (net.Conn, error) {
	select {
	case c := <-f.conns:
		return c, nil
	case <-f.closed:
		return nil, net.ErrClosed
	}
}
func (f *fakeListener) Close() error {
	f.once.Do(func() { close(f.closed) })
	return nil
}
func (f *fakeListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv6loopback, Port: 443} }

func TestAcceptVerifiedUnauthorizedDoesNotConsumeSlots(t *testing.T) {
	f := newAsyncFixture(t)
	fl := &fakeListener{conns: make(chan net.Conn, 8), closed: make(chan struct{})}
	l := newListener(fl, f.server, f.ref, http2ALPN, 1, 1)
	defer l.Close()

	// Inject 5 unauthorized connections from outsider's IP.
	// They must be closed immediately by t.Incoming without consuming l.sem or e.sessions.
	outAddr := &net.TCPAddr{IP: f.outsider.local.Address.AsSlice(), Port: 40000}
	for i := range 5 {
		a, b := net.Pipe()
		fc := &fakeAddrConn{Conn: a, remote: outAddr, closed: make(chan struct{})}
		fl.conns <- fc
		select {
		case <-fc.closed:
		case <-time.After(time.Second):
			t.Fatalf("unauthorized conn %d was not closed immediately", i)
		}
		b.Close()
		if len(l.sem) != 0 {
			t.Fatalf("unauthorized conn %d consumed handshake slot", i)
		}
	}
	f.server.mu.Lock()
	sessions := len(f.server.sessions)
	f.server.mu.Unlock()
	if sessions != 0 {
		t.Fatalf("unauthorized connections created %d sessions", sessions)
	}
	// Verify errors.Is(net.ErrClosed) after Close.
	check(t, l.Close())
	_, _, err := l.AcceptVerified()
	if !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected net.ErrClosed after Close, got %v", err)
	}
}
