// SPDX-License-Identifier: Apache-2.0

package relay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/coder/websocket"
	crypto "github.com/ndx-au/ndx-ip/core/crypto"
	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/enrollment"
	"github.com/ndx-au/ndx-ip/overlay/service"
	"github.com/ndx-au/ndx-ip/overlay/transport"
	"golang.zx2c4.com/wireguard/conn"
)

func must(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}

type pipeListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{conns: make(chan net.Conn), done: make(chan struct{})}
}
func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *pipeListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *pipeListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443} }
func (l *pipeListener) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	a, b := net.Pipe()
	select {
	case l.conns <- b:
		return a, nil
	case <-ctx.Done():
		a.Close()
		b.Close()
		return nil, ctx.Err()
	case <-l.done:
		a.Close()
		b.Close()
		return nil, net.ErrClosed
	}
}

type fixture struct {
	n      *enrollment.Network
	ids    []w.ID
	keys   []crypto.KeyPair
	grants []w.Record
	trust  Trust
	srv    *Server
	url    string
	dial   func(context.Context, string, string) (net.Conn, error)
	cert   tls.Certificate
	pin    w.ID
}

func sign(t *testing.T, key crypto.KeyPair, kind w.Kind, start, end uint64, fields any) w.Record {
	t.Helper()
	r, e := key.Sign(w.Body{Kind: kind, Suite: 1, Sequence: 1, Start: start, End: end, Fields: fields})
	must(t, e)
	return r
}
func encoded(t *testing.T, r w.Record) []byte { t.Helper(); b, e := r.Marshal(); must(t, e); return b }
func setup(t *testing.T, tcp bool) *fixture {
	t.Helper()
	now := unix() - 120
	n, e := enrollment.Init(now)
	must(t, e)
	f := &fixture{n: n}
	for _, label := range []w.Token{"reader", "provider", "other"} {
		id, e := n.Enroll("default", label, now)
		must(t, e)
		f.ids = append(f.ids, w.ID(id))
		key, e := crypto.FromSeed(1, n.Nodes[len(f.ids)-1].Seed)
		must(t, e)
		f.keys = append(f.keys, key)
	}
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	must(t, e)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, e := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	must(t, e)
	leaf, e := x509.ParseCertificate(der)
	must(t, e)
	f.cert = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}
	f.pin = sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	root, e := crypto.FromSeed(4, n.Seed)
	must(t, e)
	op, e := crypto.FromSeed(1, n.Sites[0].Seed)
	must(t, e)
	cert, e := w.Parse(n.Sites[0].Cert)
	must(t, e)
	cf := cert.Body.Fields.(w.SiteAuthorityCert)
	lease := sign(t, root, 6, now, n.End, w.AuthorityLease{Cert: cert.Body.ID(), Rights: w.Rights{33, 39}, Ceiling: cf.Ceiling})
	f.trust = Trust{Pin: n.Pin.Authority, Root: n.Root, Operators: []Operator{{Key: n.Sites[0].Operator, Cert: n.Sites[0].Cert, Lease: encoded(t, lease)}}}
	for i, node := range n.Nodes {
		f.trust.Devices = append(f.trust.Devices, Enrollment{Genesis: node.Genesis, Node: node.Node})
		peers := w.IDs{f.ids[1-i%2]}
		if i == 2 {
			peers = w.IDs{f.ids[0]}
		}
		grantNow := unix() - 1
		g := sign(t, op, 39, grantNow, grantNow+60, w.RelayGrant{Network: n.Pin.Network, Server: f.pin, Device: f.ids[i], PoP: f.keys[i].Public()[0], Peers: peers, Rate: 2000})
		f.grants = append(f.grants, g)
	}
	f.srv, e = NewServer(ServerConfig{Network: n.Pin.Network, Pin: f.pin, Trust: f.trust})
	must(t, e)
	var l net.Listener
	if tcp {
		l, e = net.Listen("tcp", "127.0.0.1:0")
		if errors.Is(e, syscall.EPERM) || errors.Is(e, syscall.EACCES) {
			t.Skip("TCP loopback unavailable")
		}
		must(t, e)
		f.url = "wss://" + l.Addr().String() + "/v1/relay"
	} else {
		p := newPipeListener()
		l = p
		f.dial = p.dial
		f.url = "wss://relay.example/v1/relay"
	}
	done := make(chan struct{})
	go func() { defer close(done); _ = f.srv.Serve(l, f.cert) }()
	t.Cleanup(func() { f.srv.Close(); l.Close(); <-done })
	return f
}
func (f *fixture) client(t *testing.T, i int) *Client {
	t.Helper()
	return f.connect(t, i, func(context.Context) (w.Record, error) { return f.grants[i], nil })
}

func (f *fixture) renewing(t *testing.T, i int) *Client {
	t.Helper()
	op, err := crypto.FromSeed(1, f.n.Sites[0].Seed)
	must(t, err)
	return f.connect(t, i, func(context.Context) (w.Record, error) {
		now := unix()
		return op.Sign(w.Body{Kind: 39, Suite: 1, Sequence: 1, Start: now, End: now + 3, Fields: f.grants[i].Body.Fields})
	})
}

func (f *fixture) connect(t *testing.T, i int, grant func(context.Context) (w.Record, error)) *Client {
	t.Helper()
	c, e := NewClient(ClientConfig{URL: f.url, Pin: f.pin, Key: f.keys[i], Grant: grant, DialContext: f.dial})
	must(t, e)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	must(t, c.Connect(ctx))
	if c.TLSState().CurveID != tls.X25519MLKEM768 {
		t.Fatal("relay TLS group")
	}
	t.Cleanup(func() { c.Close() })
	return c
}
func rawConnect(t *testing.T, f *fixture, curves []tls.CurveID) (*websocket.Conn, *http.Response, w.RelayFrame) {
	t.Helper()
	cfg := TLSConfig()
	cfg.InsecureSkipVerify = true
	if curves != nil {
		cfg.CurvePreferences = curves
		cfg.VerifyConnection = nil
	}
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg, DialContext: f.dial}}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, r, e := websocket.Dial(ctx, f.url, &websocket.DialOptions{HTTPClient: hc, Subprotocols: []string{Subprotocol}})
	if curves != nil {
		if e == nil {
			c.CloseNow()
			t.Fatal("classical TLS accepted")
		}
		return nil, nil, w.RelayFrame{}
	}
	must(t, e)
	t.Cleanup(func() { c.CloseNow() })
	c.SetReadLimit(4116)
	h, e := read(ctx, c)
	must(t, e)
	return c, r, h
}
func TestRelayAuthentication(t *testing.T) {
	for _, mode := range []string{"expired-grant", "wrong-exporter", "replayed-proof", "wrong-pop", "expired-proof", "overlong-proof", "classical-only"} {
		t.Run(mode, func(t *testing.T) {
			f := setup(t, false)
			if mode == "classical-only" {
				rawConnect(t, f, []tls.CurveID{tls.X25519})
				return
			}
			c, resp, h := rawConnect(t, f, nil)
			var parts []wRaw
			must(t, w.Decode(h.Payload, &parts))
			var challenge w.ID
			must(t, w.Decode(parts[0], &challenge))
			exp, e := exporter(resp.TLS)
			must(t, e)
			grant := f.grants[0]
			if mode == "expired-grant" {
				key, e := crypto.FromSeed(1, f.n.Sites[0].Seed)
				must(t, e)
				grant = sign(t, key, 39, unix()-20, unix()-1, grant.Body.Fields)
			}
			if mode == "wrong-exporter" {
				exp[0] ^= 1
			}
			key := f.keys[0]
			if mode == "wrong-pop" {
				key = f.keys[1]
			}
			proofStart, proofEnd := unix(), unix()+30
			if mode == "expired-proof" {
				proofStart, proofEnd = unix()-10, unix()-1
			}
			if mode == "overlong-proof" {
				proofEnd = unix() + 31
			}
			proof := sign(t, key, 44, proofStart, proofEnd, w.RelayProof{Challenge: challenge, Grant: grant.Body.ID(), Exporter: exp})
			if mode == "replayed-proof" {
				must(t, write(context.Background(), c, control(2, grant, proof)))
				ready, e := read(context.Background(), c)
				must(t, e)
				if ready.Type != 3 {
					t.Fatal("positive proof failed")
				}
				c.CloseNow()
				c, _, _ = rawConnect(t, f, nil)
			}
			must(t, write(context.Background(), c, control(2, grant, proof)))
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			r, e := read(ctx, c)
			if e == nil && r.Type != 5 {
				t.Fatal("bad auth accepted")
			}
		})
	}
}
func TestRelayForwarding(t *testing.T) {
	f := setup(t, false)
	a, b := f.client(t, 0), f.client(t, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	payload := []byte("opaque encrypted datagram")
	must(t, a.Send(ctx, b.Handle(), payload))
	got, e := read(ctx, b.ws)
	must(t, e)
	if got.Handle != a.Handle() || got.Handle == b.Handle() || !bytes.Equal(got.Payload, payload) {
		t.Fatal("sender handle was not rewritten")
	}
	t.Run("unauthorized", func(t *testing.T) {
		other := f.client(t, 2)
		must(t, other.Send(ctx, b.Handle(), payload))
		must(t, a.Send(ctx, b.Handle(), []byte("authorized-marker")))
		got, e := read(ctx, b.ws)
		must(t, e)
		if string(got.Payload) != "authorized-marker" || got.Handle != a.Handle() {
			t.Fatal("unauthorized forwarding")
		}
	})
	t.Run("oversized", func(t *testing.T) {
		handle := b.Handle()
		raw := append([]byte{1, 4, 0, 0}, handle[:]...)
		raw = append(raw, make([]byte, 2049)...)
		must(t, a.ws.Write(ctx, websocket.MessageBinary, raw))
		_, e := read(ctx, a.ws)
		if e == nil {
			t.Fatal("oversized data accepted")
		}
	})
}
func TestRelayOverlayEndToEnd(t *testing.T) {
	for _, name := range []string{"pipe", "tcp", "failover", "renewal"} {
		tcp := name == "tcp" || name == "renewal"
		t.Run(name, func(t *testing.T) {
			f := setup(t, tcp)
			connect := f.client
			if name == "renewal" {
				connect = f.renewing
			}
			a, b := connect(t, 0), connect(t, 1)
			must(t, f.n.Grant("reader", "provider", unix()-1))
			bundle, e := f.n.Build(unix() - 1)
			must(t, e)
			addresses := []netip.AddrPort{netip.MustParseAddrPort("[fd00::1]:51820"), netip.MustParseAddrPort("[fd00::2]:51820")}
			clients := []*Client{a, b}
			engines := make([]*transport.Engine, 2)
			binds := make([]*HybridBind, 2)
			var direct [2]*memoryBind
			if name == "failover" {
				direct = newMemoryPair()
			}
			for i := range engines {
				j := 1 - i
				var udp conn.Bind
				path := PeerPath{Address: addresses[j], Handle: clients[j].Handle()}
				if direct[i] != nil {
					udp = direct[i]
					path.Direct = direct[j].address.String()
				}
				bind, e := NewHybridBind(clients[i], udp, []PeerPath{path})
				binds[i] = bind
				must(t, e)
				node := f.n.Nodes[i]
				engines[i], e = transport.Open(transport.Config{Device: f.ids[i], WG: node.WG, TLS: node.TLS, Pin: f.n.Pin, Bind: bind, Endpoints: map[w.ID]netip.AddrPort{f.ids[j]: addresses[j]}}, bundle)
				must(t, e)
				defer engines[i].Close()
			}
			ref := service.ServiceRef{Provider: f.ids[1], Name: "inventory", Action: "read", Protocol: 6, Port: 443, Class: 1}
			listener, e := engines[1].Listen(ref)
			must(t, e)
			defer listener.Close()

			httpServer := &http.Server{Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				if r.ProtoMajor != 2 || r.TLS == nil || r.TLS.CurveID != tls.X25519MLKEM768 {
					http.Error(rw, "protocol mismatch", 500)
					return
				}
				_, _ = rw.Write([]byte("overlay HTTP/2 OK"))
			})}
			serverDone := make(chan struct{})
			go func() { defer close(serverDone); _ = httpServer.Serve(listener) }()
			defer func() { httpServer.Close(); <-serverDone }()
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			var dials atomic.Int32
			ht := &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{NextProtos: []string{"h2"}}, DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				dials.Add(1)
				c, _, e := engines[0].Dial(ctx, ref)
				if e == nil {
					state := c.(*tls.Conn).ConnectionState()
					if state.CurveID != tls.X25519MLKEM768 || state.NegotiatedProtocol != "h2" {
						c.Close()
						return nil, denied
					}
				}
				return c, e
			}}
			defer ht.CloseIdleConnections()
			req, e := http.NewRequestWithContext(ctx, "GET", "https://service.example/status", nil)
			must(t, e)
			resp, e := (&http.Client{Transport: ht}).Do(req)
			must(t, e)
			body, e := io.ReadAll(resp.Body)
			resp.Body.Close()
			must(t, e)
			if resp.ProtoMajor != 2 || resp.StatusCode != 200 || string(body) != "overlay HTTP/2 OK" {
				t.Fatalf("HTTP/2 response: %s %d %q", resp.Proto, resp.StatusCode, body)
			}

			if name == "renewal" {
				// Count overlay dials. The original h2 session must survive.
				deadline := time.Now().Add(5 * time.Second)
				for time.Now().Before(deadline) {
					time.Sleep(150 * time.Millisecond)
					res, err := (&http.Client{Transport: ht}).Do(req.Clone(ctx))
					must(t, err)
					data, err := io.ReadAll(res.Body)
					res.Body.Close()
					must(t, err)
					if string(data) != "overlay HTTP/2 OK" {
						t.Fatal("renewal interrupted traffic")
					}
				}
				if a.Diagnostics().Renewals < 2 || b.Diagnostics().Renewals < 2 || dials.Load() != 1 {
					t.Fatal(a.Diagnostics(), b.Diagnostics(), dials.Load())
				}
			}
			if name == "failover" {
				request := func() {
					r, e := (&http.Client{Transport: ht}).Do(req.Clone(ctx))
					must(t, e)
					b, e := io.ReadAll(r.Body)
					r.Body.Close()
					must(t, e)
					if r.StatusCode != 200 || string(b) != "overlay HTTP/2 OK" {
						t.Fatal("failover HTTP response")
					}
				}
				for _, d := range direct {
					d.mu.Lock()
					d.fail = true
					d.mu.Unlock()
				}
				request()
				f.srv.mu.Lock()
				packets := f.srv.sessions[a.Handle()].packets + f.srv.sessions[b.Handle()].packets
				f.srv.mu.Unlock()
				if packets == 0 {
					t.Fatal("direct failure never used relay")
				}
				// Forged/unauthenticated UDP datagrams (types 1, 2, 3, and 4 from both
				// the peer's known direct address and a spoofed/unknown UDP source)
				// must be received/processed by HybridBind yet NEVER promote direct
				// progress or hijack p.direct even while relayed traffic flows.
				forgedTypes := []byte{1, 2, 3, 4}
				spoofedSource := netip.MustParseAddrPort("198.51.100.99:59999")
				sameIPRebindSpoof := netip.MustParseAddrPort("127.0.0.1:59998")
				for i, d := range direct {
					before := binds[i].directRxCount.Load()
					for _, msgType := range forgedTypes {
						pkt := bytes.Repeat([]byte{msgType, 0, 0, 0}, 37) // 148 B (valid WG handshake/transport size range)
						d.inject(d.other.address, pkt)
						d.inject(sameIPRebindSpoof, pkt)
						d.inject(spoofedSource, pkt)
					}
					wantCount := before + uint64(len(forgedTypes)*3)
					deadline := time.Now().Add(2 * time.Second)
					for binds[i].directRxCount.Load() < wantCount && time.Now().Before(deadline) {
						time.Sleep(5 * time.Millisecond)
					}
					if got := binds[i].directRxCount.Load(); got < wantCount {
						t.Fatalf("direct receive did not observe forged packets: got %d want >= %d", got, wantCount)
					}
				}
				request()
				for i, bind := range binds {
					bind.mu.Lock()
					p := bind.peers[addresses[1-i]]
					progress := p.progress
					directStr := p.direct.DstToString()
					bind.mu.Unlock()
					if !progress.IsZero() && time.Since(progress) <= 5*time.Second {
						t.Fatal("unauthenticated direct packet promoted direct progress")
					}
					if directStr != direct[1-i].address.String() {
						t.Fatalf("forged UDP packet hijacked p.direct: got %s want %s", directStr, direct[1-i].address.String())
					}
				}
				for i, d := range direct {
					d.mu.Lock()
					d.fail = false
					d.mu.Unlock()
					binds[i].mu.Lock()
					for _, p := range binds[i].peers {
						p.probe = time.Now().Add(-31 * time.Second)
						p.relayYield = time.Time{}
					}
					binds[i].mu.Unlock()
				}
				request()
				request()
				for i, bind := range binds {
					bind.mu.Lock()
					progress := bind.peers[addresses[1-i]].progress
					bind.mu.Unlock()
					if time.Since(progress) > 5*time.Second {
						t.Fatal("authenticated direct recovery failed")
					}
				}
			}
			t.Log("IPv6 ULA WireGuard / WSS X25519MLKEM768 / overlay TLS X25519MLKEM768 h2 round trip")
		})
	}
}

// Compile-time assertions keep the test transport independent of host sockets.
var _ net.Listener = (*pipeListener)(nil)
var _ conn.Bind = (*HybridBind)(nil)

type testDirect struct {
	mu     sync.Mutex
	fail   bool
	sends  int
	closed chan struct{}
}

func (d *testDirect) Open(p uint16) ([]conn.ReceiveFunc, uint16, error) {
	d.closed = make(chan struct{})
	return []conn.ReceiveFunc{func([][]byte, []int, []conn.Endpoint) (int, error) { <-d.closed; return 0, net.ErrClosed }}, p, nil
}
func (d *testDirect) Close() error         { close(d.closed); return nil }
func (d *testDirect) SetMark(uint32) error { return nil }
func (d *testDirect) BatchSize() int       { return 1 }
func (d *testDirect) ParseEndpoint(s string) (conn.Endpoint, error) {
	a, e := netip.ParseAddrPort(s)
	return &conn.StdNetEndpoint{AddrPort: a}, e
}
func (d *testDirect) Send([][]byte, conn.Endpoint) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.sends++
	if d.fail {
		return net.ErrClosed
	}
	return nil
}
func TestHybridBindPaths(t *testing.T) {
	f := setup(t, false)
	a, b := f.client(t, 0), f.client(t, 1)
	direct := &testDirect{}
	addr := netip.MustParseAddrPort("[fd00::2]:51820")
	addr2 := netip.MustParseAddrPort("[fd00::3]:51820")
	bind, e := NewHybridBind(a, direct, []PeerPath{{Address: addr, Handle: b.Handle(), Direct: "127.0.0.1:51820"}, {Address: addr2, Handle: w.Nonce{3}}})
	must(t, e)
	_, _, e = bind.Open(0)
	must(t, e)
	defer bind.Close()
	ep, e := bind.ParseEndpoint(addr.String())
	must(t, e)
	ep2, e := bind.ParseEndpoint(addr2.String())
	must(t, e)
	if ep.DstIP() == ep2.DstIP() || bytes.Equal(ep.DstToBytes(), ep2.DstToBytes()) {
		t.Fatal("relay peer endpoint identities collapsed")
	}
	data := [][]byte{[]byte("opaque")}
	must(t, bind.Send(data, ep))
	if direct.sends != 1 {
		t.Fatal("direct primary")
	}
	direct.fail = true
	must(t, bind.Send(data, ep))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	got, e := read(ctx, b.ws)
	must(t, e)
	if got.Handle != a.Handle() {
		t.Fatal("fallback did not reach relay")
	}
	// A direct probe alone cannot promote an unauthenticated path.
	direct.fail = false
	must(t, bind.Send(data, ep))
	must(t, bind.Send(data, ep))
	_, e = read(ctx, b.ws)
	must(t, e)
	// Cookie responses (type 3) and stale pre-failure observations never confirm direct.
	cookie := [][]byte{{3, 0, 0, 0, 1, 2, 3, 4}}
	must(t, bind.Send(cookie, &endpoint{AddrPort: addr, observed: time.Now()}))
	_, e = read(ctx, b.ws)
	must(t, e)
	transportMsg := [][]byte{{4, 0, 0, 0, 1, 2, 3, 4}}
	must(t, bind.Send(transportMsg, &endpoint{AddrPort: addr, observed: time.Now().Add(-time.Second)}))
	_, e = read(ctx, b.ws)
	must(t, e)
	// The owner signals authenticated progress after a successful direct exchange.
	bind.ConfirmDirect(addr)
	must(t, bind.Send(data, ep))
	bind.mu.Lock()
	if time.Since(bind.peers[addr].progress) > time.Second {
		t.Fatal("direct recovery")
	}
	bind.peers[addr].progress = time.Now().Add(-6 * time.Second)
	bind.mu.Unlock()
	must(t, bind.Send(data, ep))
	_, e = read(ctx, b.ws)
	must(t, e)
}
func TestRelayQueueRateAndRevocation(t *testing.T) {
	f := setup(t, false)
	a, b := f.client(t, 0), f.client(t, 1)
	f.srv.mu.Lock()
	src, dst := f.srv.sessions[a.Handle()], f.srv.sessions[b.Handle()]
	f.srv.mu.Unlock()
	// No writer consumes this detached destination, making queue overflow deterministic.
	detached := &session{grant: dst.grant, fields: dst.fields, handle: w.Nonce{9}, queue: make(chan w.RelayFrame, 64)}
	f.srv.mu.Lock()
	f.srv.sessions[detached.handle] = detached
	f.srv.mu.Unlock()
	defer func() { f.srv.mu.Lock(); delete(f.srv.sessions, detached.handle); f.srv.mu.Unlock() }()
	frame := w.RelayFrame{Type: 4, Handle: detached.handle, Payload: []byte{1}}
	for i := 0; i < 100; i++ {
		f.srv.forward(src, frame)
	}
	if len(detached.queue) != 64 {
		t.Fatal("queue not bounded at 64")
	}
	for len(detached.queue) > 0 {
		<-detached.queue
	}
	f.srv.mu.Lock()
	src.fields.Rate = 1
	src.second = unix()
	src.packets = 0
	f.srv.mu.Unlock()
	f.srv.forward(src, frame)
	f.srv.forward(src, frame)
	if len(detached.queue) != 1 {
		t.Fatal("grant rate limit")
	}
	f.srv.mu.Lock()
	delete(f.srv.sessions, detached.handle)
	f.srv.mu.Unlock()
	f.trust.Denied = w.IDs{f.ids[0]}
	f.srv.SetTrust(f.trust)
	f.srv.mu.Lock()
	_, exists := f.srv.sessions[a.Handle()]
	f.srv.mu.Unlock()
	if exists {
		t.Fatal("revoked session retained")
	}
}
func TestRelayReconnect(t *testing.T) {
	for _, drain := range []bool{false, true} {
		name := "drop"
		if drain {
			name = "drain"
		}
		t.Run(name, func(t *testing.T) {
			f := setup(t, false)
			a, b := f.client(t, 0), f.client(t, 1)
			old := a.Handle()
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			received := make(chan error, 1)
			go func() { _, _, e := a.Receive(ctx); received <- e }()
			if drain {
				f.srv.Drain(1)
			} else {
				a.mu.Lock()
				ws := a.ws
				a.mu.Unlock()
				ws.CloseNow()
			}
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				h := a.Handle()
				if h != (w.Nonce{}) && h != old {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if a.Handle() == old || a.Handle() == (w.Nonce{}) {
				t.Fatal("did not reconnect with a new handle")
			}
			if !drain {
				must(t, b.Send(ctx, a.Handle(), []byte("reconnected")))
			}
			cancel()
			<-received
		})
	}
}

type memoryPacket struct {
	data []byte
	from netip.AddrPort
}

type memoryBind struct {
	mu      sync.Mutex
	address netip.AddrPort
	other   *memoryBind
	rx      chan memoryPacket
	done    chan struct{}
	fail    bool
}

func newMemoryPair() [2]*memoryBind {
	var pair [2]*memoryBind
	for i := range pair {
		pair[i] = &memoryBind{address: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(50001+i)), rx: make(chan memoryPacket, 128), done: make(chan struct{})}
	}
	pair[0].other = pair[1]
	pair[1].other = pair[0]
	return pair
}
func (m *memoryBind) inject(from netip.AddrPort, data []byte) {
	m.rx <- memoryPacket{data: bytes.Clone(data), from: from}
}
func (m *memoryBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	return []conn.ReceiveFunc{func(p [][]byte, s []int, ep []conn.Endpoint) (int, error) {
		select {
		case <-m.done:
			return 0, net.ErrClosed
		case pkt := <-m.rx:
			s[0] = copy(p[0], pkt.data)
			from := pkt.from
			if !from.IsValid() {
				m.other.mu.Lock()
				from = m.other.address
				m.other.mu.Unlock()
			}
			ep[0] = &conn.StdNetEndpoint{AddrPort: from}
			return 1, nil
		}
	}}, m.address.Port(), nil
}
func (m *memoryBind) Close() error {
	select {
	case <-m.done:
	default:
		close(m.done)
	}
	return nil
}
func (m *memoryBind) Send(p [][]byte, ep conn.Endpoint) error {
	m.mu.Lock()
	fail := m.fail
	src := m.address
	m.mu.Unlock()
	if fail {
		return net.ErrClosed
	}
	for _, b := range p {
		select {
		case m.other.rx <- memoryPacket{data: bytes.Clone(b), from: src}:
		default:
		}
	}
	return nil
}
func (m *memoryBind) BatchSize() int       { return 1 }
func (m *memoryBind) SetMark(uint32) error { return nil }
func (m *memoryBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	a, e := netip.ParseAddrPort(s)
	return &conn.StdNetEndpoint{AddrPort: a}, e
}

func TestRelayMalformedFrames(t *testing.T) {
	for _, mode := range []string{"oversized-control", "text", "wrong-state", "zero-handle"} {
		t.Run(mode, func(t *testing.T) {
			f := setup(t, false)
			c := f.client(t, 0)
			typ := websocket.MessageBinary
			var raw []byte
			switch mode {
			case "oversized-control":
				raw = append(make([]byte, 20), make([]byte, 4097)...)
				raw[0] = 1
				raw[1] = 2
			case "text":
				typ = websocket.MessageText
				raw = []byte("text")
			case "wrong-state":
				raw, _ = control(1, w.ID{1}, uint64(2048), uint64(4096)).Marshal()
			case "zero-handle":
				raw = append([]byte{1, 4, 0, 0}, make([]byte, 17)...)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			must(t, c.ws.Write(ctx, typ, raw))
			frame, e := read(ctx, c.ws)
			if e == nil && frame.Type != 5 {
				t.Fatal("malformed input accepted")
			}
			if e == nil {
				_, _ = read(ctx, c.ws)
			}
		})
	}
}
func TestRelayTrustControls(t *testing.T) {
	f := setup(t, false)
	r := f.grants[0]
	must(t, f.trust.Check(r, f.n.Pin.Network, f.pin, unix()))
	for _, mode := range []string{"unknown-authority", "unenrolled", "wrong-server", "wrong-network", "no-lease", "overlong", "expired"} {
		t.Run(mode, func(t *testing.T) {
			trust := f.trust
			g := r
			network, pin := f.n.Pin.Network, f.pin
			switch mode {
			case "unknown-authority":
				trust.Pin.Root = w.ID{9}
			case "unenrolled":
				trust.Devices = nil
			case "wrong-server":
				pin = w.ID{9}
			case "wrong-network":
				network = w.ID{9}
			case "no-lease":
				trust.Operators = nil
			case "overlong":
				key, e := crypto.FromSeed(1, f.n.Sites[0].Seed)
				must(t, e)
				g = sign(t, key, 39, unix()-1, unix()+61, r.Body.Fields)
			case "expired":
				key, e := crypto.FromSeed(1, f.n.Sites[0].Seed)
				must(t, e)
				g = sign(t, key, 39, unix()-20, unix()-1, r.Body.Fields)
			}
			if trust.Check(g, network, pin, unix()) == nil {
				t.Fatal("invalid trust accepted")
			}
		})
	}
}

func TestRelaySeparateEnrollmentLease(t *testing.T) {
	f := setup(t, false)
	root, e := crypto.FromSeed(4, f.n.Seed)
	must(t, e)
	cert, e := w.Parse(f.n.Sites[0].Cert)
	must(t, e)
	cf := cert.Body.Fields.(w.SiteAuthorityCert)
	lease := sign(t, root, 6, cert.Body.Start, f.n.End, w.AuthorityLease{Cert: cert.Body.ID(), Rights: w.Rights{39}, Ceiling: cf.Ceiling})
	f.trust.Operators = []Operator{{Key: f.n.Sites[0].Operator, Cert: f.n.Sites[0].Cert, Lease: f.n.Sites[0].Lease}, {Key: f.n.Sites[0].Operator, Cert: f.n.Sites[0].Cert, Lease: encoded(t, lease)}}
	must(t, f.trust.Check(f.grants[0], f.n.Pin.Network, f.pin, unix()))
}

func TestRotatedRelay(t *testing.T) {
	f := setup(t, false)
	now := unix()
	op, err := crypto.FromSeed(1, f.n.Sites[0].Seed)
	must(t, err)
	node := f.n.Nodes[0]
	original := f.grants[0]
	en := f.trust.Devices[0]
	parse := func(raw []byte) w.Record { r, err := w.Parse(raw); must(t, err); return r }
	n := parse(en.Node).Body.Fields.(w.IPNodeRecord)
	binding := parse(node.Binding).Body.Fields.(w.TransportKeyBinding)
	prev := f.ids[0]
	for seq := uint64(1); seq <= 2; seq++ {
		key, err := crypto.GenerateEd25519()
		must(t, err)
		rot, err := f.keys[0].Sign(w.Body{Kind: 2, Suite: 1, Sequence: seq, Start: now - 1, End: f.n.End, Fields: w.KeyRotation{Device: f.ids[0], Epoch: w.Positive(seq), Previous: prev, Replacement: key.Public()}})
		must(t, err)
		binding.Instance = w.Nonce{byte(seq)}
		b := sign(t, key, 34, now-1, f.n.End, binding)
		inc, err := key.Sign(w.Body{Kind: 3, Suite: 1, Sequence: seq + 1, Start: now - 1, End: f.n.End, Fields: w.DeviceIncarnation{Device: f.ids[0], Instance: binding.Instance, Epoch: seq, Binding: b.Body.ID()}})
		must(t, err)
		en.Rotations = append(en.Rotations, Rotation{encoded(t, rot), encoded(t, inc), encoded(t, b)})
		n.Incarnation = inc.Body.ID()
		prev = rot.Body.ID()
		f.keys[0] = key
	}
	en.Node = encoded(t, sign(t, op, 33, now-1, f.n.End, n))
	f.trust.Devices = []Enrollment{en}
	grant := original.Body.Fields.(w.RelayGrant)
	grant.PoP = f.keys[0].Public()[0]
	f.grants[0] = sign(t, op, 39, now-1, now+59, grant)
	verify := func(tr Trust, r w.Record) error { return tr.Check(r, f.n.Pin.Network, f.pin, now) }
	must(t, verify(f.trust, f.grants[0]))
	if verify(f.trust, original) != denied {
		t.Fatal("retired key accepted")
	}
	for _, raw := range [][]byte{en.Rotations[0].Record, en.Rotations[0].Binding, en.Rotations[0].Incarnation} {
		tr := f.trust
		tr.Denied = w.IDs{parse(raw).Body.ID()}
		if verify(tr, f.grants[0]) != denied {
			t.Fatal("denied chain accepted")
		}
	}
	for _, bad := range []Enrollment{
		{Genesis: en.Genesis, Node: node.Node, Rotations: en.Rotations},
		{Genesis: en.Genesis, Node: en.Node, Rotations: []Rotation{en.Rotations[1], en.Rotations[0]}},
		{Genesis: en.Genesis, Node: en.Node, Rotations: append(en.Rotations, en.Rotations[1])},
	} {
		tr := f.trust
		tr.Devices = []Enrollment{bad}
		if verify(tr, f.grants[0]) != denied {
			t.Fatal("invalid rotation accepted")
		}
	}
	f.srv.SetTrust(f.trust)
	f.client(t, 0)
}

func TestManagedRenewal(t *testing.T) {
	f := setup(t, true)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	c := f.renewing(t, 0)
	peer := f.client(t, 1)
	handle := c.Handle()
	first := c.Diagnostics().GrantExpiresUnix
	for c.Diagnostics().Renewals < 2 || unix() <= first {
		select {
		case <-ctx.Done():
			t.Fatal(c.Diagnostics())
		case <-time.After(50 * time.Millisecond):
		}
	}
	d := (&HybridBind{Client: c}).Diagnostics()
	if !d.Connected || d.GrantExpiresUnix <= first || handle != c.Handle() || d.LastError != "" {
		t.Fatal(d)
	}
	must(t, peer.Send(ctx, handle, []byte("continued")))
	h, p, err := c.Receive(ctx)
	must(t, err)
	if h != peer.Handle() || string(p) != "continued" {
		t.Fatal("lost mapping")
	}
	f.trust.Denied = w.IDs{f.ids[0]}
	f.srv.SetTrust(f.trust)
	must(t, c.Close())
	if c.Connect(ctx) == nil || c.Diagnostics().Connected {
		t.Fatal("revoked reconnect")
	}
}

func TestMismatchedRenewalExpires(t *testing.T) {
	f := setup(t, false)
	op, err := crypto.FromSeed(1, f.n.Sites[0].Seed)
	must(t, err)
	now := unix()
	grant := sign(t, op, 39, now, now+2, f.grants[0].Body.Fields)
	first := true
	c, err := NewClient(ClientConfig{URL: f.url, Pin: f.pin, Key: f.keys[0], DialContext: f.dial, Grant: func(context.Context) (w.Record, error) {
		if first {
			first = false
			return grant, nil
		}
		return f.grants[1], nil
	}})
	must(t, err)
	must(t, c.Connect(t.Context()))
	defer c.Close()
	time.Sleep(time.Until(time.Unix(int64(grant.Body.End), 0)) + 100*time.Millisecond)
	if d := c.Diagnostics(); d.Connected || d.Renewals != 0 || d.LastError == "" {
		t.Fatal(d)
	}
	if c.Send(t.Context(), w.Nonce{1}, []byte("expired")) == nil {
		t.Fatal("sent past expiry")
	}
}
