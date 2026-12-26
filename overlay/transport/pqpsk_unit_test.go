// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ndx-au/ndx-ip/core/crypto"
	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/enrollment"
	"github.com/ndx-au/ndx-ip/overlay/service"
	"golang.zx2c4.com/wireguard/device"
)

type memPQPSKProvider struct {
	mu      sync.Mutex
	watchCh chan PQPSKUpdate
	watchFn func(ctx context.Context, peers []PQPSKPeer) (<-chan PQPSKUpdate, error)
	watched []PQPSKPeer
	started chan struct{}
}

func newMemPQPSKProvider() *memPQPSKProvider {
	return &memPQPSKProvider{
		watchCh: make(chan PQPSKUpdate, 16),
		started: make(chan struct{}),
	}
}

func (m *memPQPSKProvider) Watch(ctx context.Context, peers []PQPSKPeer) (<-chan PQPSKUpdate, error) {
	if m.watchFn != nil {
		return m.watchFn(ctx, peers)
	}
	m.mu.Lock()
	m.watched = append([]PQPSKPeer(nil), peers...)
	ch := m.watchCh
	started := m.started
	m.mu.Unlock()
	select {
	case <-started:
	default:
		close(started)
	}
	return ch, nil
}

func (m *memPQPSKProvider) send(upd PQPSKUpdate) {
	m.mu.Lock()
	ch := m.watchCh
	m.mu.Unlock()
	ch <- upd
}

func (m *memPQPSKProvider) closeCh() {
	m.mu.Lock()
	ch := m.watchCh
	m.mu.Unlock()
	close(ch)
}

func makeTCP6Packet(src, dst netip.AddrPort, flags byte) []byte {
	p := make([]byte, 60)
	p[0], p[5], p[6], p[52], p[53] = 0x60, 20, 6, 0x50, flags
	copy(p[8:], src.Addr().AsSlice())
	copy(p[24:], dst.Addr().AsSlice())
	binary.BigEndian.PutUint16(p[40:], src.Port())
	binary.BigEndian.PutUint16(p[42:], dst.Port())
	return p
}

func waitCondition(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func ipcPeerPSK(t *testing.T, e *Engine, pubKey w.ID) (string, bool) {
	t.Helper()
	state, err := e.dev.IpcGet()
	check(t, err)
	wantPub := hex.EncodeToString(pubKey[:])
	inPeer := false
	for _, line := range strings.Split(state, "\n") {
		if strings.HasPrefix(line, "public_key=") {
			inPeer = strings.TrimPrefix(line, "public_key=") == wantPub
			continue
		}
		if inPeer && strings.HasPrefix(line, "preshared_key=") {
			return strings.TrimPrefix(line, "preshared_key="), true
		}
	}
	return "", false
}

func TestValidatePQPSKUpdate(t *testing.T) {
	peer := w.ID{1, 2, 3}
	key := [32]byte{9, 8, 7}
	nowTime := time.Unix(1800000000, 0)
	future := nowTime.Add(time.Minute)

	if err := validatePQPSKUpdate(PQPSKUpdate{Peer: peer, Key: key, ExpiresAt: future, Epoch: 1, Active: true}, true, 0, nowTime); err != nil {
		t.Fatalf("valid update rejected: %v", err)
	}
	requireCode(t, validatePQPSKUpdate(PQPSKUpdate{Peer: peer, Key: key, ExpiresAt: future, Epoch: 1, Active: true}, false, 0, nowTime), w.DENIED)
	requireCode(t, validatePQPSKUpdate(PQPSKUpdate{Peer: w.ID{}, Key: key, ExpiresAt: future, Epoch: 1, Active: true}, true, 0, nowTime), w.DENIED)
	requireCode(t, validatePQPSKUpdate(PQPSKUpdate{Peer: peer, Key: key, ExpiresAt: future, Epoch: 1, Active: false}, true, 0, nowTime), w.UNAVAILABLE)
	requireCode(t, validatePQPSKUpdate(PQPSKUpdate{Peer: peer, Key: key, ExpiresAt: future, Epoch: 1, Active: true, Err: errors.New("boom")}, true, 0, nowTime), w.UNAVAILABLE)
	requireCode(t, validatePQPSKUpdate(PQPSKUpdate{Peer: peer, Key: [32]byte{}, ExpiresAt: future, Epoch: 1, Active: true}, true, 0, nowTime), w.POLICY)
	requireCode(t, validatePQPSKUpdate(PQPSKUpdate{Peer: peer, Key: key, ExpiresAt: time.Time{}, Epoch: 1, Active: true}, true, 0, nowTime), w.STALE)
	requireCode(t, validatePQPSKUpdate(PQPSKUpdate{Peer: peer, Key: key, ExpiresAt: nowTime, Epoch: 1, Active: true}, true, 0, nowTime), w.STALE)
	requireCode(t, validatePQPSKUpdate(PQPSKUpdate{Peer: peer, Key: key, ExpiresAt: future, Epoch: 1, Active: true}, true, 2, nowTime), w.ROLLBACK)
}

func TestPQStrictEngineAndFilterStateMachine(t *testing.T) {
	start := now() - 10
	n, err := enrollment.InitProfile(start, w.ProfilePQStrict)
	check(t, err)
	aID, err := n.Enroll("default", "reader", start)
	check(t, err)
	bID, err := n.Enroll("default", "provider", start)
	check(t, err)
	check(t, n.Grant("reader", "provider", start))
	bundle, err := n.Build(start)
	check(t, err)
	ref := service.ServiceRef{Provider: w.ID(bID), Name: "inventory", Action: "read", Protocol: 6, Port: 443, Class: 1}

	t.Run("missing-provider-fails-closed", func(t *testing.T) {
		r, wr, err := os.Pipe()
		check(t, err)
		defer r.Close()
		defer wr.Close()
		// ProfilePQStrict with nil provider.
		_, err = Open(Config{Device: w.ID(aID), WG: n.Nodes[0].WG, TLS: n.Nodes[0].TLS, Pin: n.Pin, Bind: PipeBind(r, wr)}, bundle)
		requireCode(t, err, w.POLICY)

		// ProfileStandard with Config.PQStrict == true and nil provider.
		stdNet, err := enrollment.Init(start)
		check(t, err)
		sa, err := stdNet.Enroll("default", "reader", start)
		check(t, err)
		_, err = stdNet.Enroll("default", "provider", start)
		check(t, err)
		check(t, stdNet.Grant("reader", "provider", start))
		stdBundle, err := stdNet.Build(start)
		check(t, err)
		r2, wr2, err := os.Pipe()
		check(t, err)
		defer r2.Close()
		defer wr2.Close()
		_, err = Open(Config{Device: w.ID(sa), WG: stdNet.Nodes[0].WG, TLS: stdNet.Nodes[0].TLS, Pin: stdNet.Pin, Bind: PipeBind(r2, wr2), PQStrict: true}, stdBundle)
		requireCode(t, err, w.POLICY)

		// Runtime upgrade from ProfileStandard to ProfilePQStrict without PQPSK provider fails closed.
		r3, wr3, err := os.Pipe()
		check(t, err)
		eng, err := Open(Config{Device: w.ID(sa), WG: stdNet.Nodes[0].WG, TLS: stdNet.Nodes[0].TLS, Pin: stdNet.Pin, Bind: PipeBind(r3, wr3)}, stdBundle)
		check(t, err)
		defer eng.Close()
		check(t, stdNet.SetProfile(w.ProfilePQStrict, start+1))
		upBundle, err := stdNet.Build(start + 1)
		check(t, err)
		requireCode(t, eng.ApplyBundle(upBundle), w.POLICY)
		if eng.Snapshot() != nil {
			t.Fatal("engine retained active table after failed PQ_STRICT upgrade without provider")
		}
		state, err := eng.dev.IpcGet()
		check(t, err)
		if strings.Contains(state, "public_key=") {
			t.Fatalf("WireGuard retained peers after failed PQ_STRICT upgrade:\n%s", state)
		}
	})

	t.Run("gating-installation-rotation-and-invalidation", func(t *testing.T) {
		prov := newMemPQPSKProvider()
		r, wr, err := os.Pipe()
		check(t, err)
		eng, err := Open(Config{
			Device: w.ID(aID),
			WG:     n.Nodes[0].WG,
			TLS:    n.Nodes[0].TLS,
			Pin:    n.Pin,
			Bind:   PipeBind(r, wr),
			PQPSK:  prov,
		}, bundle)
		check(t, err)
		defer eng.Close()
		<-prov.started

		peer := eng.Snapshot().Peers()[0]
		if peer.Device != w.ID(bID) {
			t.Fatalf("unexpected peer %x", peer.Device)
		}

		// Before PSK delivery: zero WireGuard peers, filter drops SYN, Dial/DialStream fail closed.
		if _, found := ipcPeerPSK(t, eng, peer.Key); found {
			t.Fatal("WireGuard peer installed before PQ-PSK activation")
		}
		if eng.dev.LookupPeer(device.NoisePublicKey(peer.Key)) != nil {
			t.Fatal("LookupPeer non-nil before PQ-PSK activation")
		}
		src := netip.AddrPortFrom(eng.local.Address, 51000)
		dst := netip.AddrPortFrom(peer.Address, 443)
		if eng.gate.allow(makeTCP6Packet(src, dst, 2), false) {
			t.Fatal("filter allowed outbound SYN before PQ-PSK activation")
		}
		_, _, err = eng.Dial(context.Background(), ref)
		requireCode(t, err, w.UNAVAILABLE)
		_, _, err = eng.DialStream(context.Background(), ref)
		requireCode(t, err, w.UNAVAILABLE)

		// Unknown peer update must be ignored without installing peers.
		unknownPeer := w.ID{0xde, 0xad}
		prov.send(PQPSKUpdate{Peer: unknownPeer, Key: [32]byte{1}, ExpiresAt: time.Now().Add(time.Minute), Epoch: 1, Active: true})

		// Deliver valid non-zero PSK #1.
		psk1 := [32]byte{0x11, 0x22, 0x33, 0x44}
		prov.send(PQPSKUpdate{Peer: peer.Device, Key: psk1, ExpiresAt: time.Now().Add(time.Minute), Epoch: 1, Active: true})
		waitCondition(t, 2*time.Second, "PSK #1 installation", func() bool {
			got, ok := ipcPeerPSK(t, eng, peer.Key)
			return ok && got == hex.EncodeToString(psk1[:])
		})
		// Filter now allows SYN -> SYN-ACK -> ACK.
		if !eng.gate.allow(makeTCP6Packet(src, dst, 2), false) ||
			!eng.gate.allow(makeTCP6Packet(dst, src, 18), true) ||
			!eng.gate.allow(makeTCP6Packet(src, dst, 16), false) {
			t.Fatal("filter rejected authorized TCP handshake after PQ-PSK activation")
		}

		// Track a dummy session to verify rotation preserves it while invalidation closes it.
		s1, s2 := net.Pipe()
		defer s2.Close()
		tr := &tracked{Conn: s1, engine: eng}
		eng.mu.Lock()
		eng.sessions[tr] = peer.Device
		eng.mu.Unlock()

		// Live PSK rotation #2 must update WireGuard PSK without tearing down tracked session or flows.
		psk2 := [32]byte{0xaa, 0xbb, 0xcc, 0xdd}
		prov.send(PQPSKUpdate{Peer: peer.Device, Key: psk2, ExpiresAt: time.Now().Add(2 * time.Minute), Epoch: 2, Active: true})
		waitCondition(t, 2*time.Second, "PSK #2 rotation", func() bool {
			got, ok := ipcPeerPSK(t, eng, peer.Key)
			return ok && got == hex.EncodeToString(psk2[:])
		})
		eng.mu.Lock()
		_, stillTracked := eng.sessions[tr]
		eng.mu.Unlock()
		if !stillTracked {
			t.Fatal("live PSK rotation dropped healthy tracked session")
		}
		if !eng.gate.allow(makeTCP6Packet(src, dst, 16), false) {
			t.Fatal("live PSK rotation purged established flow")
		}

		// Poisoned all-zero PSK must immediately revoke peer, close session, purge flow, and remove WG peer.
		prov.send(PQPSKUpdate{Peer: peer.Device, Key: [32]byte{}, ExpiresAt: time.Now().Add(time.Minute), Epoch: 3, Active: true})
		waitCondition(t, 2*time.Second, "peer removal on zero PSK", func() bool {
			_, found := ipcPeerPSK(t, eng, peer.Key)
			return !found
		})
		eng.mu.Lock()
		_, stillTracked = eng.sessions[tr]
		eng.mu.Unlock()
		if stillTracked {
			t.Fatal("tracked session survived zero-PSK invalidation")
		}
		if eng.gate.allow(makeTCP6Packet(src, dst, 16), false) || eng.gate.allow(makeTCP6Packet(src, dst, 2), false) {
			t.Fatal("filter allowed packet after zero-PSK invalidation")
		}

		// Re-activate with fresh PSK #3, then verify TTL expiry tears down automatically.
		psk3 := [32]byte{0x55, 0x66, 0x77, 0x88}
		prov.send(PQPSKUpdate{Peer: peer.Device, Key: psk3, ExpiresAt: time.Now().Add(150 * time.Millisecond), Epoch: 3, Active: true})
		waitCondition(t, 2*time.Second, "PSK #3 re-activation", func() bool {
			got, ok := ipcPeerPSK(t, eng, peer.Key)
			return ok && got == hex.EncodeToString(psk3[:])
		})
		waitCondition(t, 2*time.Second, "peer removal on TTL expiry", func() bool {
			_, found := ipcPeerPSK(t, eng, peer.Key)
			return !found
		})
		if eng.gate.allow(makeTCP6Packet(src, dst, 2), false) {
			t.Fatal("filter allowed SYN after PSK TTL expiry")
		}

		// Re-activate with PSK #4, then close provider channel -> immediate invalidation.
		psk4 := [32]byte{0x99, 0x10, 0x20, 0x30}
		prov.send(PQPSKUpdate{Peer: peer.Device, Key: psk4, ExpiresAt: time.Now().Add(time.Minute), Epoch: 4, Active: true})
		waitCondition(t, 2*time.Second, "PSK #4 activation", func() bool {
			got, ok := ipcPeerPSK(t, eng, peer.Key)
			return ok && got == hex.EncodeToString(psk4[:])
		})
		prov.closeCh()
		waitCondition(t, 2*time.Second, "peer removal on provider channel close", func() bool {
			_, found := ipcPeerPSK(t, eng, peer.Key)
			return !found
		})
	})

	t.Run("same-generation-online-renewal-preserves-pqpsk", func(t *testing.T) {
		on, err := enrollment.InitProfile(start, w.ProfilePQStrict)
		check(t, err)
		ra, err := on.Enroll("default", "reader", start)
		check(t, err)
		rb, err := on.Enroll("default", "provider", start)
		check(t, err)
		check(t, on.Grant("reader", "provider", start))
		on.Pin.OnlineMode = 1
		dirKey, err := crypto.NewEd25519FromSeed(on.Offline)
		check(t, err)
		raw, err := on.OnlineRecords(1, 1, w.ID{}, nil, start)
		check(t, err)
		z, err := enrollment.VerifyZone(raw, on.Pin, start)
		check(t, err)
		v1, cur, err := z.Publish(dirKey, w.ID(ra), start, enrollment.Cursor{})
		check(t, err)
		v2, _, err := z.Publish(dirKey, w.ID(ra), start+5, cur)
		check(t, err)

		// OpenView with nil provider fails closed.
		r0, w0, err := os.Pipe()
		check(t, err)
		defer r0.Close()
		defer w0.Close()
		_, err = OpenView(Config{Device: w.ID(ra), WG: on.Nodes[0].WG, TLS: on.Nodes[0].TLS, Pin: on.Pin, Bind: PipeBind(r0, w0)}, v1)
		requireCode(t, err, w.POLICY)

		prov := newMemPQPSKProvider()
		r1, w1, err := os.Pipe()
		check(t, err)
		eng, err := OpenView(Config{Device: w.ID(ra), WG: on.Nodes[0].WG, TLS: on.Nodes[0].TLS, Pin: on.Pin, Bind: PipeBind(r1, w1), PQPSK: prov}, v1)
		check(t, err)
		defer eng.Close()
		<-prov.started

		peer := eng.Snapshot().Peers()[0]
		psk := [32]byte{0x71, 0x72, 0x73}
		prov.send(PQPSKUpdate{Peer: w.ID(rb), Key: psk, ExpiresAt: time.Now().Add(time.Minute), Epoch: 1, Active: true})
		waitCondition(t, 2*time.Second, "online PSK activation", func() bool {
			got, ok := ipcPeerPSK(t, eng, peer.Key)
			return ok && got == hex.EncodeToString(psk[:])
		})

		// Same-generation view renewal must preserve the installed PSK and peer.
		check(t, eng.ApplyView(v2))
		got, ok := ipcPeerPSK(t, eng, peer.Key)
		if !ok || got != hex.EncodeToString(psk[:]) {
			t.Fatalf("same-generation ApplyView dropped PQ-PSK state: ok=%v got=%q", ok, got)
		}
	})
}
