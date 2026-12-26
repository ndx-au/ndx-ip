// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ndx-au/ndx-ip/core/crypto"
	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/directory/snapshot"
	dirstate "github.com/ndx-au/ndx-ip/directory/state"
	"github.com/ndx-au/ndx-ip/enrollment"
	"github.com/ndx-au/ndx-ip/overlay/admission"
	"github.com/ndx-au/ndx-ip/overlay/service"
	"github.com/ndx-au/ndx-ip/overlay/transport"
	"github.com/ndx-au/ndx-ip/relay"
)

func exchangeStream(t *testing.T, a, b net.Conn, msg []byte) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	check(t, a.SetDeadline(deadline))
	check(t, b.SetDeadline(deadline))
	errCh := make(chan error, 1)
	go func() {
		_, err := a.Write(msg)
		errCh <- err
	}()
	buf := make([]byte, len(msg))
	_, err := io.ReadFull(b, buf)
	check(t, err)
	check(t, <-errCh)
	if !bytes.Equal(buf, msg) {
		t.Fatalf("stream mismatch: got %q want %q", buf, msg)
	}
}

func TestDynamicMode12RelayEnrollmentAndRevocation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	now := uint64(time.Now().Unix()) - 5

	// Initialize network with local viewer alpha + Peer A (providerA) + Peer B (providerB) + unadmitted outsider.
	n, err := enrollment.Init(now)
	check(t, err)
	alphaID, err := n.Enroll("default", "alpha", now)
	check(t, err)
	aID, err := n.Enroll("default", "provider-a", now)
	check(t, err)
	bID, err := n.Enroll("default", "provider-b", now)
	check(t, err)
	outsiderID, err := n.Enroll("default", "outsider", now)
	check(t, err)
	check(t, n.Grant("alpha", "provider-a", now))
	check(t, n.Grant("alpha", "provider-b", now))

	// Provision relay server and include its pin (plus a secondary relay pin2) in NetworkManifest.Relays.
	relayCert := testCert(t)
	pin := w.ID(sha256.Sum256(relayCert.Leaf.RawSubjectPublicKeyInfo))
	pin2 := pin
	pin2[0] ^= 0xff
	relays := w.IDs{pin, pin2}
	slices.SortFunc(relays, func(x, y w.ID) int { return bytes.Compare(x[:], y[:]) })
	root, err := crypto.FromSeed(4, n.Seed)
	check(t, err)
	manifest, err := w.Parse(n.Manifest)
	check(t, err)
	mf := manifest.Body.Fields.(w.NetworkManifest)
	mf.Relays = relays
	manifest.Body.Fields = mf
	manifest, err = root.Sign(manifest.Body)
	check(t, err)
	n.Manifest, err = manifest.Marshal()
	check(t, err)

	site := n.Sites[0]
	op, err := crypto.NewEd25519FromSeed(site.Seed)
	check(t, err)
	auth, err := w.Parse(site.Cert)
	check(t, err)
	lease, err := root.Sign(w.Body{
		Kind: 6, Suite: 1, Sequence: 1, Start: auth.Body.Start, End: n.End,
		Fields: w.AuthorityLease{Cert: auth.Body.ID(), Rights: w.Rights{33, 39}, Ceiling: auth.Body.Fields.(w.SiteAuthorityCert).Ceiling},
	})
	check(t, err)
	leaseRaw, err := lease.Marshal()
	check(t, err)

	baseTrust := relay.Trust{
		Pin:       n.Pin.Authority,
		Root:      n.Root,
		Operators: []relay.Operator{{Key: site.Operator, Cert: site.Cert, Lease: leaseRaw}},
	}
	devKeys := map[w.ID]crypto.KeyPair{}
	devIDs := []w.ID{w.ID(alphaID), w.ID(aID), w.ID(bID), w.ID(outsiderID)}
	for i, node := range n.Nodes {
		baseTrust.Devices = append(baseTrust.Devices, relay.Enrollment{Genesis: node.Genesis, Node: node.Node})
		k, err := crypto.NewEd25519FromSeed(node.Seed)
		check(t, err)
		devKeys[devIDs[i]] = k
	}
	makeGrant := func(dev w.ID, peers ...w.ID) w.Record {
		sorted := append([]w.ID(nil), peers...)
		slices.SortFunc(sorted, func(x, y w.ID) int { return bytes.Compare(x[:], y[:]) })
		g, err := op.Sign(w.Body{
			Kind: 39, Suite: 1, Sequence: 1, Start: now, End: now + 60,
			Fields: w.RelayGrant{Network: n.Pin.Network, Device: dev, Server: pin, PoP: devKeys[dev].Public()[0], Peers: sorted, Rate: 2000},
		})
		check(t, err)
		return g
	}

	relayPipe := newPipes(t)
	relaySrv, err := relay.NewServer(relay.ServerConfig{Network: n.Pin.Network, Pin: pin, Trust: baseTrust})
	check(t, err)
	go relaySrv.Serve(relayPipe, relayCert)
	t.Cleanup(func() { relaySrv.Close() })

	// Connect Peer A and Peer B to the relay server.
	dialRelay := func(dev w.ID, peers ...w.ID) *relay.Client {
		g := makeGrant(dev, peers...)
		c, err := relay.NewClient(relay.ClientConfig{
			URL: "wss://relay.example/v1/relay", Pin: pin, Key: devKeys[dev],
			DialContext: relayPipe.dial,
			Grant:       func(context.Context) (w.Record, error) { return g, nil },
		})
		check(t, err)
		check(t, c.Connect(ctx))
		t.Cleanup(func() { c.Close() })
		return c
	}
	rcA := dialRelay(w.ID(aID), w.ID(alphaID))
	rcB := dialRelay(w.ID(bID), w.ID(alphaID))
	bHandle := rcB.Handle()

	// Configure ndx-netd state for alpha with EMPTY static RelayPeers!
	dir := t.TempDir()
	grantFile := filepath.Join(dir, "alpha.grant")
	// Initially grant alpha access to A and B (later renewed to include C via atomic grant rotation).
	var grantMu sync.Mutex
	writeAlphaGrant := func(peers ...w.ID) {
		grantMu.Lock()
		defer grantMu.Unlock()
		g := makeGrant(w.ID(alphaID), peers...)
		raw, err := g.Marshal()
		check(t, err)
		tmp := grantFile + ".tmp"
		check(t, os.WriteFile(tmp, raw, 0600))
		check(t, os.Rename(tmp, grantFile))
	}
	writeAlphaGrant(w.ID(aID), w.ID(bID))

	s := state{
		DeviceID:       alphaID.String(),
		Pin:            n.Pin,
		WG:             n.Nodes[0].WG,
		TLS:            n.Nodes[0].TLS,
		RelayURL:       "wss://relay.example/v1/relay",
		RelayPin:       hex.EncodeToString(pin[:]),
		RelaySeed:      n.Nodes[0].Seed,
		RelayGrantFile: grantFile,
		// RelayPeers intentionally EMPTY to prove dynamic cold-start discovery!
	}
	s.Pin.OnlineMode = 1
	cfg := transport.Config{Device: w.ID(alphaID), Pin: s.Pin, WG: s.WG, TLS: s.TLS}
	hbAlpha, err := configureRelay(ctx, s, &cfg, relayPipe.dial)
	check(t, err)
	t.Cleanup(func() { hbAlpha.Client.Close() })
	alphaHandle := hbAlpha.Client.Handle()

	// Set up Mode 1 directory store with initial gen-1 handles for Peer A and Peer B.
	dirKey, err := crypto.NewEd25519FromSeed(n.Offline)
	check(t, err)
	initPin := s.Pin
	store, err := dirstate.Open(filepath.Join(dir, "zone"), initPin, dirKey,
		enrollment.Mapping{Viewer: w.ID(alphaID), Expires: now + 60, Handle: w.Handle{Device: w.ID(aID), Server: pin, Value: rcA.Handle()}},
		enrollment.Mapping{Viewer: w.ID(alphaID), Expires: now + 60, Handle: w.Handle{Device: w.ID(bID), Server: pin, Value: rcB.Handle()}},
		enrollment.Mapping{Viewer: w.ID(aID), Expires: now + 60, Handle: w.Handle{Device: w.ID(alphaID), Server: pin, Value: alphaHandle}},
		enrollment.Mapping{Viewer: w.ID(bID), Expires: now + 60, Handle: w.Handle{Device: w.ID(alphaID), Server: pin, Value: alphaHandle}},
	)
	check(t, err)
	t.Cleanup(func() { store.Close() })

	rec1, err := n.OnlineRecords(1, 1, w.ID{}, nil, now)
	check(t, err)
	check(t, store.Commit(dirstate.Mutation{At: now, Records: rec1}))
	zone1, err := enrollment.VerifyZone(rec1, initPin, now)
	check(t, err)

	// Start overlay engines for Peer A and Peer B backed by HybridBind over the same relay.
	openPeerEngine := func(nodeIdx int, dev w.ID, rc *relay.Client, peerView [][]byte, peerPin enrollment.Pin) (*transport.Engine, *relay.HybridBind) {
		synth := netip.MustParseAddrPort("[fc00:0:ffff::10]:51820")
		hb, err := relay.NewHybridBind(rc, nil, []relay.PeerPath{{Address: synth, Handle: alphaHandle}})
		check(t, err)
		node := n.Nodes[nodeIdx]
		eng, err := transport.OpenView(transport.Config{
			Device: dev, WG: node.WG, TLS: node.TLS, Pin: peerPin,
			Bind: hb, Endpoints: map[w.ID]netip.AddrPort{w.ID(alphaID): synth},
		}, peerView)
		check(t, err)
		t.Cleanup(func() { eng.Close() })
		return eng, hb
	}
	viewA1, _, _, err := store.View(w.ID(aID), 1, now, enrollment.Cursor{})
	check(t, err)
	viewB1, _, _, err := store.View(w.ID(bID), 1, now, enrollment.Cursor{})
	check(t, err)
	engA, hbA := openPeerEngine(1, w.ID(aID), rcA, viewA1, initPin)
	engB, _ := openPeerEngine(2, w.ID(bID), rcB, viewB1, initPin)

	refA := service.ServiceRef{Provider: w.ID(aID), Name: "inventory", Action: "read", Protocol: 6, Port: 443, Class: 1}
	refB := service.ServiceRef{Provider: w.ID(bID), Name: "inventory", Action: "read", Protocol: 6, Port: 443, Class: 1}
	listenStream := func(eng *transport.Engine, ref service.ServiceRef) chan net.Conn {
		l, err := eng.ListenStream(ref)
		check(t, err)
		t.Cleanup(func() { l.Close() })
		ch := make(chan net.Conn, 4)
		go func() {
			for {
				c, _, err := l.AcceptVerified()
				if err != nil {
					return
				}
				ch <- c
			}
		}()
		return ch
	}
	acceptA := listenStream(engA, refA)
	acceptB := listenStream(engB, refB)

	// Streaming directory handler controlled by a test signal channel.
	pushGen2 := make(chan struct{})
	var cursorAlpha enrollment.Cursor
	var streamMu sync.Mutex
	streamDial := directoryStream(t, &s, func(dst http.ResponseWriter, r *http.Request) {
		streamMu.Lock()
		view1, cur1, _, err := store.View(w.ID(alphaID), 1, now, cursorAlpha)
		cursorAlpha = cur1
		streamMu.Unlock()
		if err != nil {
			t.Error(err)
			return
		}
		if err := snapshot.Write(dst, view1); err != nil {
			t.Error(err)
			return
		}
		dst.(http.Flusher).Flush()
		select {
		case <-pushGen2:
		case <-r.Context().Done():
			return
		}
		streamMu.Lock()
		view2, cur2, _, err := store.View(w.ID(alphaID), 2, now+1, cursorAlpha)
		cursorAlpha = cur2
		streamMu.Unlock()
		if err != nil {
			t.Error(err)
			return
		}
		if err := snapshot.Write(dst, view2); err != nil {
			t.Error(err)
			return
		}
		dst.(http.Flusher).Flush()
		<-r.Context().Done()
	})

	readyEng := make(chan *transport.Engine, 1)
	serve := func(sctx context.Context, e *transport.Engine) error {
		readyEng <- e
		<-sctx.Done()
		return sctx.Err()
	}
	m := &managed{relay: hbAlpha}
	followDone := make(chan error, 1)
	go func() {
		followDone <- m.followStream(ctx, s, cfg, serve, streamDial, time.After)
	}()

	var alphaEng *transport.Engine
	select {
	case alphaEng = <-readyEng:
	case err := <-followDone:
		t.Fatalf("followStream exited early: %v", err)
	case <-ctx.Done():
		t.Fatal("timed out waiting for alpha engine")
	}

	// Verify alpha (started with ZERO static RelayPeers!) communicates with BOTH Peer A and Peer B over ndx-relay!
	connAClient, _, err := alphaEng.DialStream(ctx, refA)
	check(t, err)
	defer connAClient.Close()
	connAServer := <-acceptA
	defer connAServer.Close()
	exchangeStream(t, connAClient, connAServer, []byte("alpha-to-A-gen1"))

	connBClient, _, err := alphaEng.DialStream(ctx, refB)
	check(t, err)
	defer connBClient.Close()
	connBServer := <-acceptB
	defer connBServer.Close()
	exchangeStream(t, connBClient, connBServer, []byte("alpha-to-B-gen1"))

	// Now advance to generation 2:
	// - Enroll Peer C (charlie) and grant alpha -> charlie
	// - Revoke Peer B (provider-b)
	// - Include known-bad handles (mismatched server pin, zero handle, revoked Peer B, unadmitted outsider)
	cID, err := n.Enroll("default", "provider-c", now+1)
	check(t, err)
	check(t, n.Grant("alpha", "provider-c", now+1))
	check(t, n.Revoke(w.ID(bID)))
	cNode := n.Nodes[len(n.Nodes)-1]
	ck, err := crypto.NewEd25519FromSeed(cNode.Seed)
	check(t, err)
	devKeys[w.ID(cID)] = ck

	// Update relay server trust live to admit C and revoke B, and rotate alpha's grant file to include C.
	nextTrust := baseTrust
	nextTrust.Devices = append(append([]relay.Enrollment(nil), baseTrust.Devices...), relay.Enrollment{Genesis: cNode.Genesis, Node: cNode.Node})
	nextTrust.Denied = w.IDs{w.ID(bID)}
	check(t, relaySrv.ReloadTrust(nextTrust))
	writeAlphaGrant(w.ID(aID), w.ID(cID))
	// Reconnect alpha's relay client with updated grant including Peer C (same handle transfer or new handle).
	// Wait: let's reconnect alpha's client via a fresh grant by letting C connect with alpha's current handle,
	// AND note relay server checks BOTH grants' Peers slices, so renew alpha's grant onto relay right away!
	check(t, hbAlpha.Client.Close())
	check(t, hbAlpha.Client.Connect(ctx))
	alphaHandle2 := hbAlpha.Client.Handle()

	rcC := dialRelay(w.ID(cID), w.ID(alphaID))

	// Commit gen-2 first so store knows about Peer C before SetMappings validates devices,
	// then update directory mappings live (P11-S04 dynamic SetMappings!) including handles for
	// another relay server (pin2), outsider, and revoked Peer B!
	check(t, store.Commit(dirstate.Mutation{At: now + 1, Expected: 1, Records: func() [][]byte {
		r, err := n.OnlineRecords(1, 2, zone1.Pin.Checkpoint, nil, now+1)
		check(t, err)
		return r
	}()}))
	check(t, store.SetMappings([]enrollment.Mapping{
		{Viewer: w.ID(alphaID), Expires: now + 60, Handle: w.Handle{Device: w.ID(aID), Server: pin, Value: rcA.Handle()}},
		{Viewer: w.ID(alphaID), Expires: now + 60, Handle: w.Handle{Device: w.ID(cID), Server: pin, Value: rcC.Handle()}},
		// Known-bad / mismatched handles that MUST be ignored by alpha's reconcileRelay:
		{Viewer: w.ID(alphaID), Expires: now + 60, Handle: w.Handle{Device: w.ID(outsiderID), Server: pin, Value: w.Nonce{9, 9}}},
		{Viewer: w.ID(alphaID), Expires: now + 60, Handle: w.Handle{Device: w.ID(bID), Server: pin2, Value: bHandle}},
		{Viewer: w.ID(aID), Expires: now + 60, Handle: w.Handle{Device: w.ID(alphaID), Server: pin, Value: alphaHandle2}},
		{Viewer: w.ID(cID), Expires: now + 60, Handle: w.Handle{Device: w.ID(alphaID), Server: pin, Value: alphaHandle2}},
	}, now+1))

	// Open Peer C engine and update Peer A to gen 2.
	viewC2, _, _, err := store.View(w.ID(cID), 2, now+1, enrollment.Cursor{})
	check(t, err)
	cPin := zone1.Pin
	cPin.ViewSequence = 0
	cPin.Last = zone1.Pin.Checkpoint
	synthAlpha := netip.MustParseAddrPort("[fc00:0:ffff::10]:51820")
	hbC, err := relay.NewHybridBind(rcC, nil, []relay.PeerPath{{Address: synthAlpha, Handle: alphaHandle2}})
	check(t, err)
	engC, err := transport.OpenView(transport.Config{
		Device: w.ID(cID), WG: cNode.WG, TLS: cNode.TLS, Pin: cPin,
		Bind: hbC, Endpoints: map[w.ID]netip.AddrPort{w.ID(alphaID): synthAlpha},
	}, viewC2)
	check(t, err)
	t.Cleanup(func() { engC.Close() })
	refC := service.ServiceRef{Provider: w.ID(cID), Name: "inventory", Action: "read", Protocol: 6, Port: 443, Class: 1}
	acceptC := listenStream(engC, refC)

	viewA2, _, _, err := store.View(w.ID(aID), 2, now+1, enrollment.Cursor{})
	check(t, err)
	check(t, engA.ApplyView(viewA2))
	check(t, hbA.UpdateHandle(synthAlpha, alphaHandle2))

	// Push generation 2 to alpha's running ndx-netd without restarting!
	close(pushGen2)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if alphaEng.Snapshot() != nil && alphaEng.Snapshot().Generation() == 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if alphaEng.Snapshot().Generation() != 2 {
		t.Fatal("alpha ndx-netd did not apply generation 2")
	}

	// Verify Peer B's active stream was terminated immediately and Peer B is no longer dialable!
	_ = connBClient.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 16)
	if _, err := connBClient.Read(buf); err == nil {
		t.Fatal("revoked Peer B stream remained open after gen-2 view")
	}
	if _, _, err := alphaEng.DialStream(ctx, refB); err == nil {
		t.Fatal("revoked Peer B still dialable")
	}

	// Verify newly enrolled Peer C is dialable over ndx-relay with ZERO restart of ndx-netd!
	connCClient, _, err := alphaEng.DialStream(ctx, refC)
	check(t, err)
	defer connCClient.Close()
	connCServer := <-acceptC
	defer connCServer.Close()
	exchangeStream(t, connCClient, connCServer, []byte("alpha-to-C-gen2-dynamic-no-restart"))

	// Verify unaffected Peer A's already-established stream survived generation 2 without interruption!
	exchangeStream(t, connAClient, connAServer, []byte("alpha-to-A-survives-gen2"))

	// Verify known-bad handles (outsider, revoked B) were NEVER installed into alpha's HybridBind!
	usedOut := map[netip.Addr]bool{}
	outSynth := deriveRelayAddr(pin, w.ID(outsiderID), usedOut)
	if hbAlpha.RemovePeer(outSynth) {
		t.Fatal("unadmitted outsider handle was erroneously installed in HybridBind")
	}
	usedB := map[netip.Addr]bool{}
	bSynth := deriveRelayAddr(pin, w.ID(bID), usedB)
	if hbAlpha.RemovePeer(bSynth) {
		t.Fatal("revoked Peer B remained in HybridBind after gen-2 view")
	}

	cancel()
	<-followDone
}

func TestStaticAndDynamicRelayPeersNoCollision(t *testing.T) {
	pin := w.ID{1, 2, 3}
	devA := w.ID{0xaa}
	devB := w.ID{0xbb}
	// Pre-populate used with the exact first hash output for devB to force collision avoidance!
	first := deriveRelayAddr(pin, devB, map[netip.Addr]bool{})
	used := map[netip.Addr]bool{first.Addr(): true}
	second := deriveRelayAddr(pin, devB, used)
	if !second.IsValid() || !second.Addr().Is6() || second.Addr().Is4In6() || second.Addr().Zone() != "" || second.Port() == 0 {
		t.Fatalf("invalid derived synthetic addr: %v", second)
	}
	if second.Addr() == first.Addr() {
		t.Fatalf("deriveRelayAddr collided with occupied static address %v", first)
	}
	addrA := deriveRelayAddr(pin, devA, used)
	if addrA.Addr() == second.Addr() {
		t.Fatal("distinct devices collided on synthetic relay address")
	}
}

func TestFilterRelayHandlesKnownBadControls(t *testing.T) {
	local := w.ID{1}
	pin := w.ID{2}
	wrongPin := w.ID{3}
	peerA := w.ID{4}
	peerB := w.ID{5}
	unadmitted := w.ID{6}
	admitted := map[w.ID]admission.Peer{
		peerA: {},
		peerB: {},
	}
	got := filterRelayHandles(w.Handles{
		{Device: peerA, Server: pin, Value: w.Nonce{1, 2, 3}},      // valid
		{Device: peerB, Server: wrongPin, Value: w.Nonce{4, 5, 6}}, // wrong server pin
		{Device: peerB, Server: pin, Value: w.Nonce{}},             // zero handle
		{Device: local, Server: pin, Value: w.Nonce{7, 8, 9}},      // self device
		{Device: unadmitted, Server: pin, Value: w.Nonce{9, 9, 9}}, // unadmitted/revoked device
	}, local, pin, admitted)
	if len(got) != 1 || got[peerA] != (w.Nonce{1, 2, 3}) {
		t.Fatalf("filterRelayHandles leaked known-bad handles: %+v", got)
	}
}
