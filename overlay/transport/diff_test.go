// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ndx-au/ndx-ip/core/crypto"
	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/enrollment"
	"github.com/ndx-au/ndx-ip/overlay/service"
	"golang.zx2c4.com/wireguard/device"
)

// dynamicPQProvider supports adding/removing peers and emitting PSKs across
// Watch restarts on generation bumps.
type dynamicPQProvider struct {
	mu       sync.Mutex
	keys     map[w.ID][32]byte
	epochs   map[w.ID]uint64
	watchers []chan PQPSKUpdate
	watchCnt atomic.Int32
}

func newDynamicPQProvider() *dynamicPQProvider {
	return &dynamicPQProvider{
		keys:   map[w.ID][32]byte{},
		epochs: map[w.ID]uint64{},
	}
}

func (p *dynamicPQProvider) setKey(peer w.ID, key [32]byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.keys[peer] = key
	p.epochs[peer]++
	upd := PQPSKUpdate{
		Peer:      peer,
		Key:       key,
		ExpiresAt: time.Now().Add(2 * time.Minute),
		Epoch:     p.epochs[peer],
		Active:    true,
	}
	for _, ch := range p.watchers {
		select {
		case ch <- upd:
		default:
		}
	}
}

func (p *dynamicPQProvider) Watch(ctx context.Context, peers []PQPSKPeer) (<-chan PQPSKUpdate, error) {
	p.watchCnt.Add(1)
	ch := make(chan PQPSKUpdate, 32)
	p.mu.Lock()
	p.watchers = append(p.watchers, ch)
	for _, peer := range peers {
		if k, ok := p.keys[peer.Device]; ok {
			ch <- PQPSKUpdate{
				Peer:      peer.Device,
				Key:       k,
				ExpiresAt: time.Now().Add(2 * time.Minute),
				Epoch:     p.epochs[peer.Device],
				Active:    true,
			}
		}
	}
	p.mu.Unlock()
	go func() {
		<-ctx.Done()
		p.mu.Lock()
		p.watchers = slices.DeleteFunc(p.watchers, func(c chan PQPSKUpdate) bool { return c == ch })
		p.mu.Unlock()
		close(ch)
	}()
	return ch, nil
}

func waitPQReady(t *testing.T, e *Engine, peer w.ID) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if e.pqPeerReady(peer) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("peer %x did not become PQ-PSK ready", peer[:4])
}

func TestEngineSetEndpointsValidationAndRuntimeUpdate(t *testing.T) {
	start := now() - 10
	n, err := enrollment.Init(start)
	check(t, err)
	initPin := n.Pin
	srvID, err := n.Enroll("default", "provider", start)
	check(t, err)
	aID, err := n.Enroll("default", "alpha", start)
	check(t, err)
	check(t, n.Grant("alpha", "provider", start))

	bundle1, err := n.Build(start)
	check(t, err)

	sw := newHub()
	bSrv := sw.bind(51001)
	bA := sw.bind(51002)

	srvNode, aNode := n.Nodes[0], n.Nodes[1]
	srvEng, err := Open(Config{
		Device: w.ID(srvID), WG: srvNode.WG, TLS: srvNode.TLS, Pin: initPin, Bind: bSrv,
		Endpoints: map[w.ID]netip.AddrPort{w.ID(aID): bA.addr},
	}, bundle1)
	check(t, err)
	t.Cleanup(func() { srvEng.Close() })

	aEng, err := Open(Config{
		Device: w.ID(aID), WG: aNode.WG, TLS: aNode.TLS, Pin: initPin, Bind: bA,
		Endpoints: map[w.ID]netip.AddrPort{w.ID(srvID): bSrv.addr},
	}, bundle1)
	check(t, err)
	t.Cleanup(func() { aEng.Close() })
	srvEng.mu.Lock()
	pinAfterB1 := srvEng.pin
	srvEng.mu.Unlock()

	// Invalid endpoints must be rejected fail-closed.
	for _, bad := range []netip.AddrPort{
		{},
		netip.MustParseAddrPort("127.0.0.1:0"),
		netip.MustParseAddrPort("[fe80::1%eth0]:51820"),
	} {
		if err := srvEng.SetEndpoints(map[w.ID]netip.AddrPort{w.ID(aID): bad}); err == nil {
			t.Fatalf("invalid endpoint %v accepted", bad)
		}
	}

	// Open active TCP stream A -> server before enrolling Peer C.
	ref := service.ServiceRef{Provider: w.ID(srvID), Name: "inventory", Action: "read", Protocol: 6, Port: 443, Class: 1}
	streamL, err := srvEng.ListenStream(ref)
	check(t, err)
	t.Cleanup(func() { streamL.Close() })

	srvConnCh := make(chan net.Conn, 1)
	go func() {
		for {
			c, _, err := streamL.AcceptVerified()
			if err != nil {
				return
			}
			srvConnCh <- c
		}
	}()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	aClientConn, _, err := aEng.DialStream(ctx, ref)
	check(t, err)
	defer aClientConn.Close()
	aServerConn := <-srvConnCh
	defer aServerConn.Close()
	exchangeStreamFrame(t, aClientConn, aServerConn, []byte("peerA-before-peerC"))

	// Dynamically enroll Peer C in generation 2 without restarting srvEng or aEng.
	cID, err := n.Enroll("default", "charlie", start+1)
	check(t, err)
	check(t, n.Grant("charlie", "provider", start+1))
	bundle2, err := n.Build(start + 1)
	check(t, err)

	bC := sw.bind(51003)
	cNode := n.Nodes[2]
	cEng, err := Open(Config{
		Device: w.ID(cID), WG: cNode.WG, TLS: cNode.TLS, Pin: pinAfterB1, Bind: bC,
		Endpoints: map[w.ID]netip.AddrPort{w.ID(srvID): bSrv.addr},
	}, bundle2)
	check(t, err)
	t.Cleanup(func() { cEng.Close() })

	// Apply generation 2 and update srvEng endpoints live via SetEndpoints!
	check(t, srvEng.ApplyBundle(bundle2))
	check(t, srvEng.SetEndpoints(map[w.ID]netip.AddrPort{
		w.ID(aID): bA.addr,
		w.ID(cID): bC.addr,
	}))
	check(t, aEng.ApplyBundle(bundle2))

	// Peer A's already-established stream MUST still work uninterrupted!
	exchangeStreamFrame(t, aClientConn, aServerConn, []byte("peerA-after-peerC-and-SetEndpoints"))

	// Newly enrolled Peer C can now dial srvEng cleanly with zero restart!
	cClientConn, _, err := cEng.DialStream(ctx, ref)
	check(t, err)
	defer cClientConn.Close()
	cServerConn := <-srvConnCh
	defer cServerConn.Close()
	exchangeStreamFrame(t, cClientConn, cServerConn, []byte("peerC-live-enrolled"))
}

func TestEngineLiveDiffPreservesPeerAAndRevokesPeerB(t *testing.T) {
	for _, pqStrict := range []bool{false, true} {
		mode := "standard"
		if pqStrict {
			mode = "pq-strict"
		}
		t.Run(mode, func(t *testing.T) {
			start := now() - 10
			n, err := enrollment.Init(start)
			check(t, err)
			if pqStrict {
				check(t, n.SetProfile(w.ProfilePQStrict, start))
			}
			initPin := n.Pin
			srvID, err := n.Enroll("default", "provider", start)
			check(t, err)
			aID, err := n.Enroll("default", "alpha", start)
			check(t, err)
			bID, err := n.Enroll("default", "beta", start)
			check(t, err)
			check(t, n.AddService("provider", "stream", 8443, start))
			check(t, n.Grant("alpha", "provider", start))
			check(t, n.GrantService("alpha", "provider", "stream", start))
			check(t, n.Grant("beta", "provider", start))
			check(t, n.GrantService("beta", "provider", "stream", start))

			bundle1, err := n.Build(start)
			check(t, err)

			sw := newHub()
			bSrv, bA, bB := sw.bind(52001), sw.bind(52002), sw.bind(52003)

			var pqSrv, pqA, pqB *dynamicPQProvider
			if pqStrict {
				pqSrv, pqA, pqB = newDynamicPQProvider(), newDynamicPQProvider(), newDynamicPQProvider()
				pskA := randomNonZeroPSK(t)
				pskB := randomNonZeroPSK(t)
				pqSrv.setKey(w.ID(aID), pskA)
				pqA.setKey(w.ID(srvID), pskA)
				pqSrv.setKey(w.ID(bID), pskB)
				pqB.setKey(w.ID(srvID), pskB)
			}

			openNode := func(idx int, dev w.ID, bind *hubBind, eps map[w.ID]netip.AddrPort, pq PQPSKProvider, b []byte) *Engine {
				node := n.Nodes[idx]
				e, err := Open(Config{
					Device: dev, WG: node.WG, TLS: node.TLS, Pin: initPin, Bind: bind,
					Endpoints: eps, PQStrict: pqStrict, PQPSK: pq,
				}, b)
				check(t, err)
				t.Cleanup(func() { e.Close() })
				return e
			}
			srvEng := openNode(0, w.ID(srvID), bSrv, map[w.ID]netip.AddrPort{w.ID(aID): bA.addr, w.ID(bID): bB.addr}, pqSrv, bundle1)
			srvEng.mu.Lock()
			pinAfterB1 := srvEng.pin
			srvEng.mu.Unlock()
			aEng := openNode(1, w.ID(aID), bA, map[w.ID]netip.AddrPort{w.ID(srvID): bSrv.addr}, pqA, bundle1)
			bEng := openNode(2, w.ID(bID), bB, map[w.ID]netip.AddrPort{w.ID(srvID): bSrv.addr}, pqB, bundle1)

			if pqStrict {
				waitPQReady(t, srvEng, w.ID(aID))
				waitPQReady(t, aEng, w.ID(srvID))
				waitPQReady(t, srvEng, w.ID(bID))
				waitPQReady(t, bEng, w.ID(srvID))
			}

			h2Ref := service.ServiceRef{Provider: w.ID(srvID), Name: "inventory", Action: "read", Protocol: 6, Port: 443, Class: 1}
			tcpRef := service.ServiceRef{Provider: w.ID(srvID), Name: "stream", Action: "read", Protocol: 6, Port: 8443, Class: 1}

			// Start HTTP/2 server on h2Ref.
			h2L, err := srvEng.Listen(h2Ref)
			check(t, err)
			t.Cleanup(func() { h2L.Close() })
			h2Srv := &http.Server{Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				rw.Write([]byte("ok:" + r.URL.Path))
			})}
			go h2Srv.Serve(h2L)
			t.Cleanup(func() { h2Srv.Close() })

			// Start raw TCP stream listener on tcpRef.
			tcpL, err := srvEng.ListenStream(tcpRef)
			check(t, err)
			t.Cleanup(func() { tcpL.Close() })
			tcpAccepts := make(chan struct {
				peer w.ID
				conn net.Conn
			}, 4)
			go func() {
				for {
					c, v, err := tcpL.AcceptVerified()
					if err != nil {
						return
					}
					tcpAccepts <- struct {
						peer w.ID
						conn net.Conn
					}{v.Peer.Device, c}
				}
			}()

			// Establish persistent HTTP/2 transports (counting dials to prove SAME HTTP/2 stream survives!).
			var aDials, bDials atomic.Int32
			newH2Client := func(eng *Engine, counter *atomic.Int32) (*http.Client, *http.Transport) {
				tr := &http.Transport{
					ForceAttemptHTTP2: true,
					DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
						counter.Add(1)
						c, _, err := eng.Dial(ctx, h2Ref)
						return c, err
					},
				}
				t.Cleanup(tr.CloseIdleConnections)
				return &http.Client{Transport: tr}, tr
			}
			aHTTP, _ := newH2Client(aEng, &aDials)
			bHTTP, _ := newH2Client(bEng, &bDials)

			doGet := func(hc *http.Client, path string) (string, error) {
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://overlay.ndx.internal"+path, nil)
				if err != nil {
					return "", err
				}
				resp, err := hc.Do(req)
				if err != nil {
					return "", err
				}
				defer resp.Body.Close()
				body, err := io.ReadAll(resp.Body)
				return string(body), err
			}

			body, err := doGet(aHTTP, "/before-a")
			check(t, err)
			if body != "ok:/before-a" || aDials.Load() != 1 {
				t.Fatalf("Peer A baseline HTTP/2 failed: body=%q dials=%d", body, aDials.Load())
			}
			body, err = doGet(bHTTP, "/before-b")
			check(t, err)
			if body != "ok:/before-b" || bDials.Load() != 1 {
				t.Fatalf("Peer B baseline HTTP/2 failed: body=%q dials=%d", body, bDials.Load())
			}

			// Open raw TCP streams for both Peer A and Peer B.
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			aTCPClient, _, err := aEng.DialStream(ctx, tcpRef)
			check(t, err)
			defer aTCPClient.Close()
			aTCPServer := (<-tcpAccepts).conn
			defer aTCPServer.Close()
			exchangeStreamFrame(t, aTCPClient, aTCPServer, []byte("a-tcp-before"))

			bTCPClient, _, err := bEng.DialStream(ctx, tcpRef)
			check(t, err)
			defer bTCPClient.Close()
			bTCPServer := (<-tcpAccepts).conn
			defer bTCPServer.Close()
			exchangeStreamFrame(t, bTCPClient, bTCPServer, []byte("b-tcp-before"))

			// Record server's old lifetime before generation bump.
			_, oldLife := srvEng.SnapshotWithLifetime()

			// Generation bump: revoke Peer B AND enroll new Peer C!
			check(t, n.Revoke(w.ID(bID)))
			cID, err := n.Enroll("default", "charlie", start+1)
			check(t, err)
			check(t, n.Grant("charlie", "provider", start+1))
			bundle2, err := n.Build(start + 1)
			check(t, err)

			bC := sw.bind(52004)
			var pqC *dynamicPQProvider
			if pqStrict {
				pqC = newDynamicPQProvider()
			}
			cNode := n.Nodes[len(n.Nodes)-1]
			cEng, err := Open(Config{
				Device: w.ID(cID), WG: cNode.WG, TLS: cNode.TLS, Pin: pinAfterB1, Bind: bC,
				Endpoints: map[w.ID]netip.AddrPort{w.ID(srvID): bSrv.addr},
				PQStrict:  pqStrict, PQPSK: pqC,
			}, bundle2)
			check(t, err)
			t.Cleanup(func() { cEng.Close() })

			// Apply generation bump on srvEng and aEng!
			check(t, srvEng.ApplyBundle(bundle2))
			check(t, srvEng.SetEndpoints(map[w.ID]netip.AddrPort{
				w.ID(aID): bA.addr,
				w.ID(cID): bC.addr,
			}))
			check(t, aEng.ApplyBundle(bundle2))

			// Old lifetime MUST be canceled (preserving SnapshotWithLifetime contract).
			if oldLife.Err() == nil {
				t.Fatal("generation bump did not cancel previous lifetime context")
			}

			// 1. Peer A's ALREADY-ESTABLISHED HTTP/2 connection (still dials == 1!) AND TCP stream MUST survive uninterrupted!
			body, err = doGet(aHTTP, "/after-a")
			check(t, err)
			if body != "ok:/after-a" {
				t.Fatalf("Peer A HTTP/2 failed after Peer B revocation: %q", body)
			}
			if aDials.Load() != 1 {
				t.Fatalf("Peer A HTTP/2 connection was dropped and re-dialed: dials=%d want 1", aDials.Load())
			}
			exchangeStreamFrame(t, aTCPClient, aTCPServer, []byte("a-tcp-after-peerB-revoked"))

			// 2. Known-bad control: Peer B's active TCP stream AND HTTP/2 session MUST be terminated IMMEDIATELY!
			assertStreamClosed(t, bTCPServer, "revoked Peer B server TCP stream")
			if srvEng.dev.LookupPeer(device.NoisePublicKey(bEng.local.Key)) != nil {
				t.Fatal("revoked Peer B remained in server WireGuard peer table")
			}
			bFailCtx, bFailCancel := context.WithTimeout(t.Context(), 1500*time.Millisecond)
			defer bFailCancel()
			req, _ := http.NewRequestWithContext(bFailCtx, http.MethodGet, "https://overlay.ndx.internal/should-fail", nil)
			if resp, err := bHTTP.Do(req); err == nil {
				resp.Body.Close()
				t.Fatal("revoked Peer B HTTP/2 request succeeded after revocation")
			}

			// 3. Under PQ_STRICT, newly added Peer C MUST remain blocked fail-closed until a valid PQ-PSK arrives!
			if pqStrict {
				if srvEng.pqPeerReady(w.ID(cID)) || srvEng.dev.LookupPeer(device.NoisePublicKey(cEng.local.Key)) != nil {
					t.Fatal("PQ_STRICT installed newly added Peer C before valid PQ-PSK arrived")
				}
				if _, _, err := cEng.Dial(ctx, h2Ref); err == nil {
					t.Fatal("PQ_STRICT allowed Peer C Dial before PSK")
				}
				// Now deliver a matching valid PQ-PSK for Peer C <-> Server -> Peer C connects!
				pskC := randomNonZeroPSK(t)
				pqSrv.setKey(w.ID(cID), pskC)
				pqC.setKey(w.ID(srvID), pskC)
				waitPQReady(t, srvEng, w.ID(cID))
				waitPQReady(t, cEng, w.ID(srvID))
			}
			var cDials atomic.Int32
			cHTTP, _ := newH2Client(cEng, &cDials)
			body, err = doGet(cHTTP, "/hello-c")
			check(t, err)
			if body != "ok:/hello-c" {
				t.Fatalf("Peer C HTTP/2 failed: %q", body)
			}
			// Peer A STILL on its original dial!
			body, err = doGet(aHTTP, "/still-alive-a")
			check(t, err)
			if body != "ok:/still-alive-a" || aDials.Load() != 1 {
				t.Fatalf("Peer A lost original HTTP/2 stream: body=%q dials=%d", body, aDials.Load())
			}
		})
	}
}

func TestEngineCapabilityScopedRevocation(t *testing.T) {
	start := now() - 10
	n, err := enrollment.Init(start)
	check(t, err)
	initPin := n.Pin
	srvID, err := n.Enroll("default", "provider", start)
	check(t, err)
	aID, err := n.Enroll("default", "alpha", start)
	check(t, err)
	check(t, n.AddService("provider", "metrics", 8443, start))
	check(t, n.Grant("alpha", "provider", start))                   // grant[0]: inventory:443
	check(t, n.GrantService("alpha", "provider", "metrics", start)) // grant[1]: metrics:8443

	bundle1, err := n.Build(start)
	check(t, err)

	sw := newHub()
	bSrv, bA := sw.bind(53001), sw.bind(53002)
	srvEng, err := Open(Config{
		Device: w.ID(srvID), WG: n.Nodes[0].WG, TLS: n.Nodes[0].TLS, Pin: initPin, Bind: bSrv,
		Endpoints: map[w.ID]netip.AddrPort{w.ID(aID): bA.addr},
	}, bundle1)
	check(t, err)
	t.Cleanup(func() { srvEng.Close() })
	aEng, err := Open(Config{
		Device: w.ID(aID), WG: n.Nodes[1].WG, TLS: n.Nodes[1].TLS, Pin: initPin, Bind: bA,
		Endpoints: map[w.ID]netip.AddrPort{w.ID(srvID): bSrv.addr},
	}, bundle1)
	check(t, err)
	t.Cleanup(func() { aEng.Close() })

	invRef := service.ServiceRef{Provider: w.ID(srvID), Name: "inventory", Action: "read", Protocol: 6, Port: 443, Class: 1}
	metRef := service.ServiceRef{Provider: w.ID(srvID), Name: "metrics", Action: "read", Protocol: 6, Port: 8443, Class: 1}

	invClient, invServer, closeInv := openStreamPair(t, aEng, srvEng, invRef)
	defer closeInv()
	metClient, metServer, closeMet := openStreamPair(t, aEng, srvEng, metRef)
	defer closeMet()

	exchangeStreamFrame(t, invClient, invServer, []byte("inv-before"))
	exchangeStreamFrame(t, metClient, metServer, []byte("met-before"))

	// Revoke ONLY the metrics capability/grant (n.Grants[1]) while keeping inventory (n.Grants[0]) intact!
	metCapRec, err := w.Parse(n.Grants[1].Capability)
	check(t, err)
	n.Grants = n.Grants[:1]
	n.Pin.Denied = append(slices.Clone(n.Pin.Denied), metCapRec.Body.ID())
	slices.SortFunc(n.Pin.Denied, func(a, b w.ID) int { return bytes.Compare(a[:], b[:]) })

	bundle2, err := n.Build(start + 1)
	check(t, err)
	check(t, srvEng.ApplyBundle(bundle2))
	check(t, aEng.ApplyBundle(bundle2))

	// Metrics stream MUST be closed immediately on both sides!
	assertStreamClosed(t, metServer, "revoked metrics capability server stream")
	assertStreamClosed(t, metClient, "revoked metrics capability client stream")

	// Inventory stream MUST survive uninterrupted!
	exchangeStreamFrame(t, invClient, invServer, []byte("inv-survives-metrics-revoke"))

	// New dial to revoked metrics MUST fail closed!
	if _, _, err := aEng.DialStream(t.Context(), metRef); err == nil {
		t.Fatal("revoked metrics service still dialable")
	}
}

func TestEngineCloseConcurrentTeardown(t *testing.T) {
	start := now() - 10
	n, err := enrollment.Init(start)
	check(t, err)
	initPin := n.Pin
	srvID, err := n.Enroll("default", "provider", start)
	check(t, err)
	aID, err := n.Enroll("default", "alpha", start)
	check(t, err)
	check(t, n.Grant("alpha", "provider", start))
	bundle, err := n.Build(start)
	check(t, err)
	ref := service.ServiceRef{Provider: w.ID(srvID), Name: "inventory", Action: "read", Protocol: 6, Port: 443, Class: 1}

	for iter := range 15 {
		sw := newHub()
		bSrv, bA := sw.bind(uint16(54000+iter*2)), sw.bind(uint16(54001+iter*2))
		srvEng, err := Open(Config{
			Device: w.ID(srvID), WG: n.Nodes[0].WG, TLS: n.Nodes[0].TLS, Pin: initPin, Bind: bSrv,
			Endpoints: map[w.ID]netip.AddrPort{w.ID(aID): bA.addr},
		}, bundle)
		check(t, err)
		aEng, err := Open(Config{
			Device: w.ID(aID), WG: n.Nodes[1].WG, TLS: n.Nodes[1].TLS, Pin: initPin, Bind: bA,
			Endpoints: map[w.ID]netip.AddrPort{w.ID(srvID): bSrv.addr},
		}, bundle)
		check(t, err)

		l, err := srvEng.ListenStream(ref)
		check(t, err)
		srvConns := make(chan net.Conn, 4)
		go func() {
			for {
				c, _, err := l.AcceptVerified()
				if err != nil {
					return
				}
				srvConns <- c
			}
		}()

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		cc, _, err := aEng.DialStream(ctx, ref)
		cancel()
		check(t, err)
		sc := <-srvConns

		// Hammer reads, writes, and concurrent closes on both streams AND both engines simultaneously.
		var wg sync.WaitGroup
		payload := []byte(fmt.Sprintf("teardown-stress-%d", iter))
		for _, c := range []net.Conn{cc, sc} {
			wg.Add(2)
			go func(conn net.Conn) {
				defer wg.Done()
				for range 20 {
					if _, err := conn.Write(payload); err != nil {
						return
					}
				}
			}(c)
			go func(conn net.Conn) {
				defer wg.Done()
				buf := make([]byte, 64)
				for range 20 {
					if _, err := conn.Read(buf); err != nil {
						return
					}
				}
			}(c)
		}
		wg.Add(4)
		go func() { defer wg.Done(); _ = srvEng.Close() }()
		go func() { defer wg.Done(); _ = aEng.Close() }()
		go func() { defer wg.Done(); _ = cc.Close() }()
		go func() { defer wg.Done(); _ = sc.Close() }()
		wg.Wait()
		_ = l.Close()
		_ = srvEng.Close()
		_ = aEng.Close()
	}
}

func TestEngineApplyViewGenerationBumpPreservesUnaffectedStream(t *testing.T) {
	at := now() - 5
	n, err := enrollment.Init(at - 120)
	check(t, err)
	aID, err := n.Enroll("default", "alpha", at-120)
	check(t, err)
	srvID, err := n.Enroll("default", "provider", at-120)
	check(t, err)
	bID, err := n.Enroll("default", "beta", at-120)
	check(t, err)
	check(t, n.Grant("alpha", "provider", at-120))
	check(t, n.Grant("beta", "provider", at-120))
	n.Pin.OnlineMode = 1
	initPin := n.Pin
	dirKey, err := crypto.NewEd25519FromSeed(n.Offline)
	check(t, err)
	cursors := map[w.ID]enrollment.Cursor{}

	raw1, err := n.OnlineRecords(1, 1, w.ID{}, nil, at)
	check(t, err)
	zone1, err := enrollment.VerifyZone(raw1, initPin, at)
	check(t, err)
	publish := func(z *enrollment.Zone, dev w.ID, ts uint64) [][]byte {
		view, cur, err := z.Publish(dirKey, dev, ts, cursors[dev])
		check(t, err)
		cursors[dev] = cur
		return view
	}

	ref := service.ServiceRef{Provider: w.ID(srvID), Name: "inventory", Action: "read", Class: 1, Protocol: 6, Port: 443}
	sw := newHub()
	bSrv, bA, bB := sw.bind(55001), sw.bind(55002), sw.bind(55003)

	srvEng, err := OpenView(Config{
		Device: w.ID(srvID), WG: n.Nodes[1].WG, TLS: n.Nodes[1].TLS, Pin: initPin, Bind: bSrv,
		Endpoints: map[w.ID]netip.AddrPort{w.ID(aID): bA.addr, w.ID(bID): bB.addr},
	}, publish(zone1, w.ID(srvID), at))
	check(t, err)
	t.Cleanup(func() { srvEng.Close() })

	aEng, err := OpenView(Config{
		Device: w.ID(aID), WG: n.Nodes[0].WG, TLS: n.Nodes[0].TLS, Pin: initPin, Bind: bA,
		Endpoints: map[w.ID]netip.AddrPort{w.ID(srvID): bSrv.addr},
	}, publish(zone1, w.ID(aID), at))
	check(t, err)
	t.Cleanup(func() { aEng.Close() })

	bEng, err := OpenView(Config{
		Device: w.ID(bID), WG: n.Nodes[2].WG, TLS: n.Nodes[2].TLS, Pin: initPin, Bind: bB,
		Endpoints: map[w.ID]netip.AddrPort{w.ID(srvID): bSrv.addr},
	}, publish(zone1, w.ID(bID), at))
	check(t, err)
	t.Cleanup(func() { bEng.Close() })

	l, err := srvEng.ListenStream(ref)
	check(t, err)
	t.Cleanup(func() { l.Close() })
	srvConns := make(chan net.Conn, 4)
	go func() {
		for {
			c, _, err := l.AcceptVerified()
			if err != nil {
				return
			}
			srvConns <- c
		}
	}()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	aCC, _, err := aEng.DialStream(ctx, ref)
	check(t, err)
	defer aCC.Close()
	aSC := <-srvConns
	defer aSC.Close()
	exchangeStreamFrame(t, aCC, aSC, []byte("view-a-before"))

	bCC, _, err := bEng.DialStream(ctx, ref)
	check(t, err)
	defer bCC.Close()
	bSC := <-srvConns
	defer bSC.Close()
	exchangeStreamFrame(t, bCC, bSC, []byte("view-b-before"))

	// Revoke Peer B and advance online generation to 2!
	check(t, n.Revoke(w.ID(bID)))
	raw2, err := n.OnlineRecords(1, 2, zone1.Pin.Checkpoint, nil, at+1)
	check(t, err)
	zone2, err := enrollment.VerifyZone(raw2, zone1.Pin, at+1)
	check(t, err)
	check(t, srvEng.ApplyView(publish(zone2, w.ID(srvID), at+1)))
	check(t, aEng.ApplyView(publish(zone2, w.ID(aID), at+1)))

	// Peer B's stream must be terminated immediately while Peer A's stream survives!
	assertStreamClosed(t, bSC, "revoked Peer B ApplyView server stream")
	exchangeStreamFrame(t, aCC, aSC, []byte("view-a-survives-generation-bump"))
}

func pqPeerEpoch(e *Engine, peer w.ID) (uint64, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	ps, ok := e.pqPeers[peer]
	if !ok {
		return 0, false
	}
	return ps.epoch, ps.installed
}

func TestEnginePQStrictLiveDiffWithRosenpassFileProvider(t *testing.T) {
	start := now() - 10
	n, err := enrollment.InitProfile(start, w.ProfilePQStrict)
	check(t, err)
	initPin := n.Pin
	srvID, err := n.Enroll("default", "provider", start)
	check(t, err)
	aID, err := n.Enroll("default", "alpha", start)
	check(t, err)
	bID, err := n.Enroll("default", "beta", start)
	check(t, err)
	check(t, n.AddService("provider", "stream", 8443, start))
	check(t, n.Grant("alpha", "provider", start))
	check(t, n.GrantService("alpha", "provider", "stream", start))
	check(t, n.Grant("beta", "provider", start))
	check(t, n.GrantService("beta", "provider", "stream", start))

	bundle1, err := n.Build(start)
	check(t, err)

	dir := t.TempDir()
	pathSrvA := filepath.Join(dir, "srv-a.psk")
	pathASrv := filepath.Join(dir, "a-srv.psk")
	pathSrvB := filepath.Join(dir, "srv-b.psk")
	pathBSrv := filepath.Join(dir, "b-srv.psk")
	pathSrvC := filepath.Join(dir, "srv-c.psk")
	pathCSrv := filepath.Join(dir, "c-srv.psk")

	writePSKPair := func(p1, p2 string) [32]byte {
		psk := randomNonZeroPSK(t)
		data := []byte(base64.StdEncoding.EncodeToString(psk[:]) + "\n")
		writeAtomicKeyFile(t, dir, p1, data, 0600)
		writeAtomicKeyFile(t, dir, p2, data, 0600)
		return psk
	}

	pskA1 := writePSKPair(pathSrvA, pathASrv)
	pskB1 := writePSKPair(pathSrvB, pathBSrv)

	provSrv := &RosenpassFileProvider{
		Files: map[w.ID]string{
			w.ID(aID): pathSrvA,
			w.ID(bID): pathSrvB,
		},
		PollInterval: 20 * time.Millisecond,
		MaxAge:       2 * time.Minute,
	}
	provA := &RosenpassFileProvider{
		Files:        map[w.ID]string{w.ID(srvID): pathASrv},
		PollInterval: 20 * time.Millisecond,
		MaxAge:       2 * time.Minute,
	}
	provB := &RosenpassFileProvider{
		Files:        map[w.ID]string{w.ID(srvID): pathBSrv},
		PollInterval: 20 * time.Millisecond,
		MaxAge:       2 * time.Minute,
	}

	sw := newHub()
	bSrv, bA, bB := sw.bind(56001), sw.bind(56002), sw.bind(56003)

	srvEng, err := Open(Config{
		Device: w.ID(srvID), WG: n.Nodes[0].WG, TLS: n.Nodes[0].TLS, Pin: initPin, Bind: bSrv,
		Endpoints: map[w.ID]netip.AddrPort{w.ID(aID): bA.addr, w.ID(bID): bB.addr},
		PQPSK:     provSrv,
	}, bundle1)
	check(t, err)
	t.Cleanup(func() { srvEng.Close() })

	aEng, err := Open(Config{
		Device: w.ID(aID), WG: n.Nodes[1].WG, TLS: n.Nodes[1].TLS, Pin: initPin, Bind: bA,
		Endpoints: map[w.ID]netip.AddrPort{w.ID(srvID): bSrv.addr},
		PQPSK:     provA,
	}, bundle1)
	check(t, err)
	t.Cleanup(func() { aEng.Close() })

	bEng, err := Open(Config{
		Device: w.ID(bID), WG: n.Nodes[2].WG, TLS: n.Nodes[2].TLS, Pin: initPin, Bind: bB,
		Endpoints: map[w.ID]netip.AddrPort{w.ID(srvID): bSrv.addr},
		PQPSK:     provB,
	}, bundle1)
	check(t, err)
	t.Cleanup(func() { bEng.Close() })

	waitPeerEpochAndKey := func(e *Engine, peerID, peerWGKey w.ID, wantEpoch uint64, wantPSK [32]byte, desc string) {
		t.Helper()
		wantHex := hex.EncodeToString(wantPSK[:])
		waitCondition(t, 3*time.Second, desc, func() bool {
			ep, installed := pqPeerEpoch(e, peerID)
			if !installed || ep != wantEpoch {
				return false
			}
			got, ok := ipcPeerPSK(t, e, peerWGKey)
			return ok && got == wantHex
		})
	}

	waitPeerEpochAndKey(srvEng, w.ID(aID), aEng.local.Key, 1, pskA1, "srv Peer A epoch 1")
	waitPeerEpochAndKey(aEng, w.ID(srvID), srvEng.local.Key, 1, pskA1, "Peer A srv epoch 1")
	waitPeerEpochAndKey(srvEng, w.ID(bID), bEng.local.Key, 1, pskB1, "srv Peer B epoch 1")
	waitPeerEpochAndKey(bEng, w.ID(srvID), srvEng.local.Key, 1, pskB1, "Peer B srv epoch 1")

	h2Ref := service.ServiceRef{Provider: w.ID(srvID), Name: "inventory", Action: "read", Protocol: 6, Port: 443, Class: 1}
	tcpRef := service.ServiceRef{Provider: w.ID(srvID), Name: "stream", Action: "read", Protocol: 6, Port: 8443, Class: 1}

	h2L, err := srvEng.Listen(h2Ref)
	check(t, err)
	t.Cleanup(func() { h2L.Close() })
	h2Srv := &http.Server{Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		_, _ = rw.Write([]byte("rp:" + r.URL.Path))
	})}
	go h2Srv.Serve(h2L)
	t.Cleanup(func() { h2Srv.Close() })

	tcpL, err := srvEng.ListenStream(tcpRef)
	check(t, err)
	t.Cleanup(func() { tcpL.Close() })
	tcpAccepts := make(chan net.Conn, 4)
	go func() {
		for {
			c, _, err := tcpL.AcceptVerified()
			if err != nil {
				return
			}
			tcpAccepts <- c
		}
	}()

	var aDials atomic.Int32
	aTr := &http.Transport{
		ForceAttemptHTTP2: true,
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			aDials.Add(1)
			c, _, err := aEng.Dial(ctx, h2Ref)
			return c, err
		},
	}
	t.Cleanup(aTr.CloseIdleConnections)
	aHTTP := &http.Client{Transport: aTr}
	doGet := func(hc *http.Client, path string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://overlay.ndx.internal"+path, nil)
		check(t, err)
		resp, err := hc.Do(req)
		check(t, err)
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		check(t, err)
		return string(body)
	}

	if got := doGet(aHTTP, "/epoch1"); got != "rp:/epoch1" || aDials.Load() != 1 {
		t.Fatalf("Peer A baseline HTTP/2 failed: got=%q dials=%d", got, aDials.Load())
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	aTCPClient, _, err := aEng.DialStream(ctx, tcpRef)
	check(t, err)
	defer aTCPClient.Close()
	aTCPServer := <-tcpAccepts
	defer aTCPServer.Close()
	exchangeStreamFrame(t, aTCPClient, aTCPServer, []byte("rp-a-epoch1"))

	bTCPClient, _, err := bEng.DialStream(ctx, tcpRef)
	check(t, err)
	defer bTCPClient.Close()
	bTCPServer := <-tcpAccepts
	defer bTCPServer.Close()
	exchangeStreamFrame(t, bTCPClient, bTCPServer, []byte("rp-b-epoch1"))

	// Rotate Peer A's Rosenpass key_out file on disk so both sides reach epoch == 2.
	pskA2 := writePSKPair(pathSrvA, pathASrv)
	waitPeerEpochAndKey(srvEng, w.ID(aID), aEng.local.Key, 2, pskA2, "srv Peer A epoch 2")
	waitPeerEpochAndKey(aEng, w.ID(srvID), srvEng.local.Key, 2, pskA2, "Peer A srv epoch 2")
	exchangeStreamFrame(t, aTCPClient, aTCPServer, []byte("rp-a-epoch2-before-diff"))
	if got := doGet(aHTTP, "/epoch2-before-diff"); got != "rp:/epoch2-before-diff" || aDials.Load() != 1 {
		t.Fatalf("Peer A HTTP/2 failed after PSK rotation: got=%q dials=%d", got, aDials.Load())
	}

	// Generation bump 1: revoke Peer B (wgSetChanged == true -> restarts RosenpassFileProvider.Watch).
	check(t, n.Revoke(w.ID(bID)))
	bundle2, err := n.Build(start + 1)
	check(t, err)
	check(t, srvEng.ApplyBundle(bundle2))
	check(t, aEng.ApplyBundle(bundle2))
	srvEng.mu.Lock()
	pinAfterB2 := srvEng.pin
	srvEng.mu.Unlock()

	// Allow multiple Watch poll cycles to run after restart so any epoch regression triggers immediately.
	time.Sleep(150 * time.Millisecond)

	assertStreamClosed(t, bTCPServer, "revoked Peer B Rosenpass PQ_STRICT stream")
	if srvEng.dev.LookupPeer(device.NoisePublicKey(bEng.local.Key)) != nil {
		t.Fatal("revoked Peer B remained in WireGuard after PQ_STRICT diff")
	}
	if !srvEng.pqPeerReady(w.ID(aID)) {
		t.Fatal("unaffected Peer A lost pqPeerReady after Peer B revocation (Rosenpass epoch regression)")
	}
	if ep, installed := pqPeerEpoch(srvEng, w.ID(aID)); !installed || ep != 2 {
		t.Fatalf("Peer A PQ state changed unexpectedly after Peer B revocation: installed=%v epoch=%d want 2", installed, ep)
	}
	exchangeStreamFrame(t, aTCPClient, aTCPServer, []byte("rp-a-after-peerB-revoked"))
	if got := doGet(aHTTP, "/after-peerB-revoked"); got != "rp:/after-peerB-revoked" || aDials.Load() != 1 {
		t.Fatalf("Peer A HTTP/2 broke after Peer B revocation: got=%q dials=%d", got, aDials.Load())
	}

	// Generation bump 2: enroll Peer C (second Watch restart) while Peer C's key file does not exist yet.
	cID, err := n.Enroll("default", "charlie", start+2)
	check(t, err)
	check(t, n.Grant("charlie", "provider", start+2))
	check(t, n.GrantService("charlie", "provider", "stream", start+2))
	bundle3, err := n.Build(start + 2)
	check(t, err)

	bC := sw.bind(56004)
	provC := &RosenpassFileProvider{
		Files:        map[w.ID]string{w.ID(srvID): pathCSrv},
		PollInterval: 20 * time.Millisecond,
		MaxAge:       2 * time.Minute,
	}
	cNode := n.Nodes[len(n.Nodes)-1]
	cEng, err := Open(Config{
		Device: w.ID(cID), WG: cNode.WG, TLS: cNode.TLS, Pin: pinAfterB2, Bind: bC,
		Endpoints: map[w.ID]netip.AddrPort{w.ID(srvID): bSrv.addr},
		PQPSK:     provC,
	}, bundle3)
	check(t, err)
	t.Cleanup(func() { cEng.Close() })

	provSrv.Files[w.ID(cID)] = pathSrvC
	check(t, srvEng.ApplyBundle(bundle3))
	check(t, srvEng.SetEndpoints(map[w.ID]netip.AddrPort{
		w.ID(aID): bA.addr,
		w.ID(cID): bC.addr,
	}))
	check(t, aEng.ApplyBundle(bundle3))

	time.Sleep(150 * time.Millisecond)

	// Peer C must remain blocked fail-closed until its Rosenpass key_out file appears.
	if srvEng.pqPeerReady(w.ID(cID)) {
		t.Fatal("newly enrolled Peer C became ready before its Rosenpass key file existed")
	}
	if _, _, err := cEng.DialStream(ctx, tcpRef); err == nil {
		t.Fatal("Peer C dialed before its Rosenpass key file existed")
	}
	// Peer A must remain ready at epoch 2 with its original HTTP/2 and TCP streams intact.
	if !srvEng.pqPeerReady(w.ID(aID)) {
		t.Fatal("unaffected Peer A lost pqPeerReady after Peer C enrollment")
	}
	exchangeStreamFrame(t, aTCPClient, aTCPServer, []byte("rp-a-after-peerC-added"))
	if got := doGet(aHTTP, "/after-peerC-added"); got != "rp:/after-peerC-added" || aDials.Load() != 1 {
		t.Fatalf("Peer A HTTP/2 broke after Peer C enrollment: got=%q dials=%d", got, aDials.Load())
	}

	// Deliver Peer C's key files -> Peer C activates and communicates cleanly.
	pskC1 := writePSKPair(pathSrvC, pathCSrv)
	waitPeerEpochAndKey(srvEng, w.ID(cID), cEng.local.Key, 1, pskC1, "srv Peer C epoch 1")
	waitPeerEpochAndKey(cEng, w.ID(srvID), srvEng.local.Key, 1, pskC1, "Peer C srv epoch 1")
	cTCPClient, _, err := cEng.DialStream(ctx, tcpRef)
	check(t, err)
	defer cTCPClient.Close()
	cTCPServer := <-tcpAccepts
	defer cTCPServer.Close()
	exchangeStreamFrame(t, cTCPClient, cTCPServer, []byte("rp-c-active"))

	// Subsequent PSK rotation for Peer A must advance monotonically to epoch 3 without interrupting Peer A's streams!
	pskA3 := writePSKPair(pathSrvA, pathASrv)
	waitPeerEpochAndKey(srvEng, w.ID(aID), aEng.local.Key, 3, pskA3, "srv Peer A epoch 3")
	waitPeerEpochAndKey(aEng, w.ID(srvID), srvEng.local.Key, 3, pskA3, "Peer A srv epoch 3")
	exchangeStreamFrame(t, aTCPClient, aTCPServer, []byte("rp-a-epoch3-survives"))
	if got := doGet(aHTTP, "/epoch3-survives"); got != "rp:/epoch3-survives" || aDials.Load() != 1 {
		t.Fatalf("Peer A HTTP/2 broke after epoch 3 rotation: got=%q dials=%d", got, aDials.Load())
	}
}

func TestRosenpassWatchRestartInvalidationAndGenuineRollback(t *testing.T) {
	t.Run("stale-or-invalid-key-across-watch-restart-invalidates-fail-closed", func(t *testing.T) {
		dir := t.TempDir()
		peerA := w.ID{0xaa, 0x01}
		pathA := filepath.Join(dir, "peer-a.psk")
		nowTime := time.Now()
		var clockMu sync.Mutex
		curNow := nowTime
		prov := &RosenpassFileProvider{
			Files:        map[w.ID]string{peerA: pathA},
			PollInterval: 10 * time.Millisecond,
			MaxAge:       30 * time.Second,
			Clock: func() time.Time {
				clockMu.Lock()
				defer clockMu.Unlock()
				return curNow
			},
		}

		// Watch 1: activate at epoch 1, rotate to epoch 2.
		psk1 := randomNonZeroPSK(t)
		writeAtomicKeyFile(t, dir, pathA, psk1[:], 0600)
		ctx1, cancel1 := context.WithCancel(t.Context())
		ch1, err := prov.Watch(ctx1, []PQPSKPeer{{Device: peerA}})
		check(t, err)
		u1 := <-ch1
		if !u1.Active || u1.Epoch != 1 || u1.Key != psk1 {
			t.Fatalf("watch 1 initial update = %+v, want active epoch 1", u1)
		}

		psk2 := randomNonZeroPSK(t)
		writeAtomicKeyFile(t, dir, pathA, psk2[:], 0600)
		u2 := <-ch1
		if !u2.Active || u2.Epoch != 2 || u2.Key != psk2 {
			t.Fatalf("watch 1 rotation update = %+v, want active epoch 2", u2)
		}
		cancel1()

		// Watch 2: unchanged key must re-emit epoch 2 (not 1).
		ctx2, cancel2 := context.WithCancel(t.Context())
		ch2, err := prov.Watch(ctx2, []PQPSKPeer{{Device: peerA}})
		check(t, err)
		u3 := <-ch2
		if !u3.Active || u3.Epoch != 2 || u3.Key != psk2 {
			t.Fatalf("watch 2 unchanged update = %+v, want active epoch 2", u3)
		}
		cancel2()

		// Advance clock past MaxAge before Watch 3 starts -> Watch 3 must immediately emit Active:false (STALE).
		clockMu.Lock()
		curNow = nowTime.Add(2 * time.Minute)
		clockMu.Unlock()
		ctx3, cancel3 := context.WithCancel(t.Context())
		defer cancel3()
		ch3, err := prov.Watch(ctx3, []PQPSKPeer{{Device: peerA}})
		check(t, err)
		u4 := <-ch3
		if u4.Active || u4.Err == nil {
			t.Fatalf("watch 3 stale key update = %+v, want Active:false error", u4)
		}
		requireCode(t, u4.Err, w.STALE)

		// Recover with fresh key file -> epoch must advance monotonically to 3!
		psk3 := randomNonZeroPSK(t)
		writeAtomicKeyFile(t, dir, pathA, psk3[:], 0600)
		check(t, os.Chtimes(pathA, nowTime.Add(2*time.Minute), nowTime.Add(2*time.Minute)))
		u5 := <-ch3
		if !u5.Active || u5.Epoch != 3 || u5.Key != psk3 {
			t.Fatalf("watch 3 recovery update = %+v, want active epoch 3", u5)
		}
	})

	t.Run("genuine-epoch-rollback-still-revokes-peer-fail-closed", func(t *testing.T) {
		start := now() - 10
		n, err := enrollment.InitProfile(start, w.ProfilePQStrict)
		check(t, err)
		aID, err := n.Enroll("default", "alpha", start)
		check(t, err)
		srvID, err := n.Enroll("default", "provider", start)
		check(t, err)
		check(t, n.AddService("provider", "stream", 8443, start))
		check(t, n.GrantService("alpha", "provider", "stream", start))
		bundle, err := n.Build(start)
		check(t, err)

		pA, pSrv := newMemPQPSKProvider(), newMemPQPSKProvider()
		sw := newHub()
		bA, bSrv := sw.bind(56101), sw.bind(56102)
		aEng, err := Open(Config{
			Device: w.ID(aID), WG: n.Nodes[0].WG, TLS: n.Nodes[0].TLS, Pin: n.Pin, Bind: bA,
			Endpoints: map[w.ID]netip.AddrPort{w.ID(srvID): bSrv.addr}, PQPSK: pA,
		}, bundle)
		check(t, err)
		t.Cleanup(func() { aEng.Close() })
		srvEng, err := Open(Config{
			Device: w.ID(srvID), WG: n.Nodes[1].WG, TLS: n.Nodes[1].TLS, Pin: n.Pin, Bind: bSrv,
			Endpoints: map[w.ID]netip.AddrPort{w.ID(aID): bA.addr}, PQPSK: pSrv,
		}, bundle)
		check(t, err)
		t.Cleanup(func() { srvEng.Close() })
		<-pA.started
		<-pSrv.started

		// Activate at epoch 2 on both sides and open an active stream.
		psk2 := randomNonZeroPSK(t)
		exp := time.Now().Add(2 * time.Minute)
		pA.send(PQPSKUpdate{Peer: w.ID(srvID), Key: psk2, ExpiresAt: exp, Epoch: 2, Active: true})
		pSrv.send(PQPSKUpdate{Peer: w.ID(aID), Key: psk2, ExpiresAt: exp, Epoch: 2, Active: true})
		waitPQReady(t, aEng, w.ID(srvID))
		waitPQReady(t, srvEng, w.ID(aID))

		ref := service.ServiceRef{Provider: w.ID(srvID), Name: "stream", Action: "read", Protocol: 6, Port: 8443, Class: 1}
		cc, sc, closePair := openStreamPair(t, aEng, srvEng, ref)
		defer closePair()
		exchangeStreamFrame(t, cc, sc, []byte("before-rollback"))

		// Inject genuine regressive epoch (1 < 2) -> must fail validation with ROLLBACK and revoke peer!
		rollbackUpd := PQPSKUpdate{Peer: w.ID(aID), Key: randomNonZeroPSK(t), ExpiresAt: exp, Epoch: 1, Active: true}
		requireCode(t, validatePQPSKUpdate(rollbackUpd, true, 2, time.Now()), w.ROLLBACK)
		pSrv.send(rollbackUpd)

		assertStreamClosed(t, sc, "genuine PQ-PSK epoch rollback")
		waitCondition(t, 2*time.Second, "Peer A revoked on epoch rollback", func() bool {
			return !srvEng.pqPeerReady(w.ID(aID)) && srvEng.dev.LookupPeer(device.NoisePublicKey(aEng.local.Key)) == nil
		})
	})
}
