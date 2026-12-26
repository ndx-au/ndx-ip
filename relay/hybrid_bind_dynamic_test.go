// SPDX-License-Identifier: Apache-2.0

package relay

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"sync"
	"testing"
	"time"

	w "github.com/ndx-au/ndx-ip/core/wire"
	"golang.zx2c4.com/wireguard/conn"
)

func wgPacket(typ uint32, size int) []byte {
	b := make([]byte, size)
	binary.LittleEndian.PutUint32(b[:4], typ)
	return b
}

func TestHybridBindUpsertRemoveAndValidation(t *testing.T) {
	f := setup(t, false)
	a, b := f.client(t, 0), f.client(t, 1)
	direct := &testDirect{}

	// Start with empty peer list on an open bind.
	bind, err := NewHybridBind(a, direct, nil)
	must(t, err)
	_, _, err = bind.Open(0)
	must(t, err)
	defer bind.Close()

	// Invalid PeerPath inputs must fail closed.
	invalidCases := []struct {
		name string
		path PeerPath
	}{
		{"invalid-addr", PeerPath{Handle: b.Handle()}},
		{"ipv4-addr", PeerPath{Address: netip.MustParseAddrPort("127.0.0.1:51820"), Handle: b.Handle()}},
		{"ipv4-in-ipv6", PeerPath{Address: netip.MustParseAddrPort("[::ffff:127.0.0.1]:51820"), Handle: b.Handle()}},
		{"zoned-ipv6", PeerPath{Address: netip.MustParseAddrPort("[fe80::1%eth0]:51820"), Handle: b.Handle()}},
		{"zero-port", PeerPath{Address: netip.MustParseAddrPort("[fd00::10]:0"), Handle: b.Handle()}},
		{"zero-handle", PeerPath{Address: netip.MustParseAddrPort("[fd00::10]:51820")}},
		{"bad-direct", PeerPath{Address: netip.MustParseAddrPort("[fd00::10]:51820"), Handle: b.Handle(), Direct: "not-an-addr"}},
		{"zero-direct-port", PeerPath{Address: netip.MustParseAddrPort("[fd00::10]:51820"), Handle: b.Handle(), Direct: "127.0.0.1:0"}},
	}
	for _, tc := range invalidCases {
		if err := bind.UpsertPeer(tc.path); err == nil {
			t.Fatalf("invalid PeerPath %s unexpectedly accepted", tc.name)
		}
	}

	// Direct address without a Direct bind must fail closed.
	noDirectBind, err := NewHybridBind(a, nil, nil)
	must(t, err)
	if err := noDirectBind.UpsertPeer(PeerPath{Address: netip.MustParseAddrPort("[fd00::10]:51820"), Handle: b.Handle(), Direct: "127.0.0.1:51820"}); err == nil {
		t.Fatal("Direct endpoint accepted without Direct bind")
	}

	// Dynamically upsert Peer 1 (WSS only) and Peer 2 (with Direct) on open bind.
	addr1 := netip.MustParseAddrPort("[fd00::11]:51820")
	addr2 := netip.MustParseAddrPort("[fd00::12]:51820")
	must(t, bind.UpsertPeer(PeerPath{Address: addr1, Handle: b.Handle()}))
	must(t, bind.UpsertPeer(PeerPath{Address: addr2, Handle: w.Nonce{9}, Direct: "127.0.0.1:51821"}))

	ep1, err := bind.ParseEndpoint(addr1.String())
	must(t, err)
	ep2, err := bind.ParseEndpoint(addr2.String())
	must(t, err)

	// Peer 1 forwards over WSS to client b.
	payload := wgPacket(4, 140)
	must(t, bind.Send([][]byte{payload}, ep1))
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	from, got, err := b.Receive(ctx)
	must(t, err)
	if from != a.Handle() || !bytes.Equal(got, payload) {
		t.Fatalf("unexpected WSS delivery after UpsertPeer: from=%x len=%d", from, len(got))
	}

	// Peer 2 uses Direct initially.
	must(t, bind.Send([][]byte{wgPacket(4, 140)}, ep2))
	direct.mu.Lock()
	sendsBefore := direct.sends
	direct.mu.Unlock()
	if sendsBefore != 1 {
		t.Fatalf("expected direct send for Peer 2, got %d", sendsBefore)
	}

	// Remove Peer 2 with a pending wake channel; Peer 1 must remain unaffected.
	wakeCh := make(chan struct{})
	bind.mu.Lock()
	bind.peers[addr2].wake = wakeCh
	bind.mu.Unlock()
	if !bind.RemovePeer(addr2) {
		t.Fatal("RemovePeer returned false for existing peer")
	}
	if bind.RemovePeer(addr2) {
		t.Fatal("RemovePeer returned true for already-removed peer")
	}
	select {
	case <-wakeCh:
	default:
		t.Fatal("RemovePeer did not close pending wake channel")
	}
	if err := bind.Send([][]byte{wgPacket(4, 140)}, ep2); err == nil {
		t.Fatal("removed peer accepted Send")
	}

	// Peer 1 still forwards cleanly after Peer 2 removal.
	payload2 := wgPacket(4, 144)
	must(t, bind.Send([][]byte{payload2}, ep1))
	from, got, err = b.Receive(ctx)
	must(t, err)
	if from != a.Handle() || !bytes.Equal(got, payload2) {
		t.Fatalf("Peer 1 disrupted by Peer 2 removal")
	}
}

func TestHybridBindAuthenticatedDirectRefreshAndNATRebind(t *testing.T) {
	f := setup(t, false)
	a, b := f.client(t, 0), f.client(t, 1)
	pair := newMemoryPair()
	addr := netip.MustParseAddrPort("[fd00::21]:51820")

	bind, err := NewHybridBind(a, pair[0], []PeerPath{{Address: addr, Handle: b.Handle(), Direct: pair[1].address.String()}})
	must(t, err)
	fns, _, err := bind.Open(0)
	must(t, err)
	defer bind.Close()
	directRecv := fns[0]

	// 1. UpdateDirect rotates the peer's Direct address, resets stale progress/probe
	// backoff, and sends a probe immediately on the new Direct address while
	// keeping WSS carrying remaining datagrams.
	newDirect := "127.0.0.1:52002"
	must(t, bind.UpsertPeer(PeerPath{Address: addr, Handle: b.Handle(), Direct: newDirect}))
	bind.mu.Lock()
	p := bind.peers[addr]
	if p.cfg.Direct != newDirect || !p.progress.IsZero() || !p.probe.IsZero() {
		bind.mu.Unlock()
		t.Fatalf("UpsertPeer direct change did not reset progress/probe: %+v", p)
	}
	genAfterUpsert := p.directGen
	bind.mu.Unlock()

	// Next Send with 2 packets: packet 0 probes Direct, packet 1 goes via WSS.
	ep, err := bind.ParseEndpoint(addr.String())
	must(t, err)
	p0, p1 := wgPacket(4, 160), wgPacket(4, 164)
	must(t, bind.Send([][]byte{p0, p1}, ep))
	select {
	case pkt := <-pair[1].rx:
		if !bytes.Equal(pkt.data, p0) {
			t.Fatal("unexpected direct probe packet")
		}
	case <-time.After(time.Second):
		t.Fatal("expected immediate direct probe after UpsertPeer direct change")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	_, gotWSS, err := b.Receive(ctx)
	must(t, err)
	if !bytes.Equal(gotWSS, p1) {
		t.Fatal("second packet did not continue seamlessly over WSS")
	}

	// 2. Simulate NAT port rebind on the same IP (127.0.0.1:52002 -> 127.0.0.1:53003).
	reboundAddr := netip.MustParseAddrPort("127.0.0.1:53003")
	pair[0].inject(reboundAddr, wgPacket(4, 160))
	bufs := [][]byte{make([]byte, 2048)}
	sizes := []int{0}
	eps := make([]conn.Endpoint, 1)
	n, err := directRecv(bufs, sizes, eps)
	must(t, err)
	if n != 1 || sizes[0] != 160 {
		t.Fatalf("expected rebound packet to pass candidate check, n=%d size=%d", n, sizes[0])
	}

	// Receiving the candidate packet MUST NOT mutate p.direct or p.progress yet!
	bind.mu.Lock()
	if bind.peers[addr].cfg.Direct != newDirect || !bind.peers[addr].progress.IsZero() {
		bind.mu.Unlock()
		t.Fatal("direct receive prematurely mutated p.direct or p.progress before WireGuard auth")
	}
	bind.mu.Unlock()

	// Known-bad control: WireGuard cookie reply (type 3) MUST NOT confirm progress or adopt reboundAddr!
	must(t, bind.Send([][]byte{wgPacket(3, 64)}, eps[0]))
	bind.mu.Lock()
	if bind.peers[addr].cfg.Direct != newDirect || !bind.peers[addr].progress.IsZero() {
		bind.mu.Unlock()
		t.Fatal("cookie response (type 3) erroneously adopted direct endpoint or promoted progress")
	}
	bind.mu.Unlock()

	// Known-bad control: a stale pre-UpsertPeer endpoint (older directGen) MUST NOT revert p.direct!
	staleEp := &endpoint{
		AddrPort:  addr,
		observed:  time.Now().Add(time.Second),
		directSrc: &conn.StdNetEndpoint{AddrPort: netip.MustParseAddrPort("127.0.0.1:49999")},
		directGen: genAfterUpsert - 1,
	}
	must(t, bind.Send([][]byte{wgPacket(4, 160)}, staleEp))
	bind.mu.Lock()
	if bind.peers[addr].cfg.Direct != newDirect || !bind.peers[addr].progress.IsZero() {
		bind.mu.Unlock()
		t.Fatal("stale pre-update endpoint reverted p.direct or promoted progress")
	}
	bind.mu.Unlock()

	// Authenticated WireGuard handshake response (type 2) or transport (type 4) adopts reboundAddr and advances progress!
	must(t, bind.Send([][]byte{wgPacket(2, 92)}, eps[0]))
	bind.mu.Lock()
	if bind.peers[addr].cfg.Direct != reboundAddr.String() || bind.peers[addr].progress.IsZero() {
		bind.mu.Unlock()
		t.Fatalf("authenticated type-2 Send did not adopt NAT-rebound direct endpoint: direct=%s progress=%v", bind.peers[addr].cfg.Direct, bind.peers[addr].progress)
	}
	bind.mu.Unlock()

	// Unknown-IP UDP packet must be dropped (size=0) without touching p.direct or p.progress.
	pair[0].inject(netip.MustParseAddrPort("203.0.113.7:55555"), wgPacket(4, 160))
	sizes[0] = 0
	eps[0] = nil
	n, err = directRecv(bufs, sizes, eps)
	must(t, err)
	if n != 1 || sizes[0] != 0 {
		t.Fatalf("unknown-IP UDP packet was not dropped: n=%d size=%d", n, sizes[0])
	}

	// Concurrent UpsertPeer / RemovePeer / Send under -race.
	var wg sync.WaitGroup
	dynAddr := netip.MustParseAddrPort("[fd00::22]:51820")
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 20 {
				_ = bind.UpsertPeer(PeerPath{Address: dynAddr, Handle: b.Handle()})
				if ep, err := bind.ParseEndpoint(dynAddr.String()); err == nil {
					_ = bind.Send([][]byte{wgPacket(4, 64)}, ep)
				}
				if i%5 == 0 {
					bind.RemovePeer(dynAddr)
				}
			}
		}()
	}
	wg.Wait()
}
