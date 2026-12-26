// SPDX-License-Identifier: Apache-2.0

package relay

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"math/big"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	crypto "github.com/ndx-au/ndx-ip/core/crypto"
	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/enrollment"
)

func TestCompiledTrustRevocationVectors(t *testing.T) {
	cases := []struct {
		name string
		deny func(f *fixture) w.ID
	}{
		{"device-id", func(f *fixture) w.ID { return f.ids[0] }},
		{"grant-id", func(f *fixture) w.ID { return f.grants[0].Body.ID() }},
		{"operator-lease-id", func(f *fixture) w.ID {
			r, err := w.Parse(f.trust.Operators[0].Lease)
			must(t, err)
			return r.Body.ID()
		}},
		{"node-record-id", func(f *fixture) w.ID {
			r, err := w.Parse(f.trust.Devices[0].Node)
			must(t, err)
			return r.Body.ID()
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t, false)
			a, b := f.client(t, 0), f.client(t, 1)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()

			// Confirm active forwarding works and zero crypto occurred in valid().
			must(t, a.Send(ctx, b.Handle(), []byte("before-revoke")))
			got, err := read(ctx, b.ws)
			must(t, err)
			if string(got.Payload) != "before-revoke" {
				t.Fatalf("unexpected payload %q", got.Payload)
			}
			if got := f.srv.validCrypto.Load(); got != 0 {
				t.Fatalf("expected 0 crypto checks inside valid(), got %d", got)
			}

			// Publish trust snapshot denying the target ID.
			next := f.trust
			next.Denied = append(slices.Clone(f.trust.Denied), tc.deny(f))
			f.srv.SetTrust(next)

			f.srv.mu.Lock()
			_, aAlive := f.srv.sessions[a.Handle()]
			f.srv.mu.Unlock()
			if aAlive {
				t.Fatalf("session remained registered after %s revocation", tc.name)
			}

			// Client socket must be closed immediately by SetTrust.
			short, stop := context.WithTimeout(ctx, time.Second)
			_, err = read(short, a.ws)
			stop()
			if err == nil {
				t.Fatalf("revoked client socket remained open after %s revocation", tc.name)
			}

			// Reconnecting with the revoked grant must fail closed.
			must(t, a.Close())
			if err := a.Connect(ctx); err == nil {
				t.Fatalf("revoked client reconnected after %s revocation", tc.name)
			}
		})
	}

	t.Run("ambiguous-device-evicts-session", func(t *testing.T) {
		f := setup(t, false)
		a := f.client(t, 0)
		next := f.trust
		next.Devices = append(slices.Clone(f.trust.Devices), f.trust.Devices[0])
		f.srv.SetTrust(next)
		f.srv.mu.Lock()
		_, alive := f.srv.sessions[a.Handle()]
		f.srv.mu.Unlock()
		if alive {
			t.Fatal("ambiguous device session remained active")
		}
	})
}

func setupTB(t testing.TB, start uint64, extraSites, extraDevices int) *fixture {
	t.Helper()
	var f *fixture
	if tt, ok := t.(*testing.T); ok {
		f = setup(tt, false)
	} else {
		f = setupForBench(t, start)
	}
	root, err := crypto.FromSeed(4, f.n.Seed)
	if err != nil {
		t.Fatal(err)
	}
	for s := 1; s <= extraSites; s++ {
		label := w.Token(fmt.Sprintf("site%d", s))
		if err := f.n.CreateSite(label, uint16(s), start); err != nil {
			t.Fatal(err)
		}
		site := f.n.Sites[len(f.n.Sites)-1]
		cert, err := w.Parse(site.Cert)
		if err != nil {
			t.Fatal(err)
		}
		cf := cert.Body.Fields.(w.SiteAuthorityCert)
		leaseRec, err := root.Sign(w.Body{
			Kind: 6, Suite: 1, Sequence: 1, Start: start, End: f.n.End,
			Fields: w.AuthorityLease{Cert: cert.Body.ID(), Rights: w.Rights{33, 39}, Ceiling: cf.Ceiling},
		})
		if err != nil {
			t.Fatal(err)
		}
		leaseRaw, err := leaseRec.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		f.trust.Operators = append(f.trust.Operators, Operator{Key: site.Operator, Cert: site.Cert, Lease: leaseRaw})
	}
	for d := 0; d < extraDevices; d++ {
		siteLabel := f.n.Sites[d%len(f.n.Sites)].Label
		devLabel := w.Token(fmt.Sprintf("node%d", d))
		if _, err := f.n.Enroll(siteLabel, devLabel, start); err != nil {
			t.Fatal(err)
		}
		node := f.n.Nodes[len(f.n.Nodes)-1]
		f.trust.Devices = append(f.trust.Devices, Enrollment{Genesis: node.Genesis, Node: node.Node})
	}
	f.srv.SetTrust(f.trust)
	return f
}

func setupForBench(b testing.TB, start uint64) *fixture {
	b.Helper()
	n, err := enrollment.Init(start)
	if err != nil {
		b.Fatal(err)
	}
	f := &fixture{n: n}
	for _, label := range []w.Token{"reader", "provider", "other"} {
		id, err := n.Enroll("default", label, start)
		if err != nil {
			b.Fatal(err)
		}
		f.ids = append(f.ids, w.ID(id))
		key, err := crypto.FromSeed(1, n.Nodes[len(f.ids)-1].Seed)
		if err != nil {
			b.Fatal(err)
		}
		f.keys = append(f.keys, key)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		b.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		b.Fatal(err)
	}
	f.cert = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}
	f.pin = sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	root, err := crypto.FromSeed(4, n.Seed)
	if err != nil {
		b.Fatal(err)
	}
	op, err := crypto.FromSeed(1, n.Sites[0].Seed)
	if err != nil {
		b.Fatal(err)
	}
	cert, err := w.Parse(n.Sites[0].Cert)
	if err != nil {
		b.Fatal(err)
	}
	cf := cert.Body.Fields.(w.SiteAuthorityCert)
	leaseRec, err := root.Sign(w.Body{Kind: 6, Suite: 1, Sequence: 1, Start: start, End: n.End, Fields: w.AuthorityLease{Cert: cert.Body.ID(), Rights: w.Rights{33, 39}, Ceiling: cf.Ceiling}})
	if err != nil {
		b.Fatal(err)
	}
	leaseRaw, err := leaseRec.Marshal()
	if err != nil {
		b.Fatal(err)
	}
	f.trust = Trust{Pin: n.Pin.Authority, Root: n.Root, Operators: []Operator{{Key: n.Sites[0].Operator, Cert: n.Sites[0].Cert, Lease: leaseRaw}}}
	for i, node := range n.Nodes {
		f.trust.Devices = append(f.trust.Devices, Enrollment{Genesis: node.Genesis, Node: node.Node})
		peers := w.IDs{f.ids[1-i%2]}
		if i == 2 {
			peers = w.IDs{f.ids[0]}
		}
		grantNow := unix() - 1
		g, err := op.Sign(w.Body{Kind: 39, Suite: 1, Sequence: 1, Start: grantNow, End: grantNow + 60, Fields: w.RelayGrant{Network: n.Pin.Network, Server: f.pin, Device: f.ids[i], PoP: f.keys[i].Public()[0], Peers: peers, Rate: 2000}})
		if err != nil {
			b.Fatal(err)
		}
		f.grants = append(f.grants, g)
	}
	f.srv, err = NewServer(ServerConfig{Network: n.Pin.Network, Pin: f.pin, Trust: f.trust})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { f.srv.Close() })
	return f
}

func TestRelayForwardingUnderConcurrentSetTrust(t *testing.T) {
	// Multi-operator (4 sites), multi-device (12 enrolled devices) Trust snapshot.
	f := setupTB(t, unix()-120, 3, 9)
	a, b := f.client(t, 0), f.client(t, 1)

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	// Drain b's incoming frames concurrently so its 64-frame queue never blocks.
	var received atomic.Uint64
	rxDone := make(chan struct{})
	go func() {
		defer close(rxDone)
		for {
			_, _, err := b.Receive(ctx)
			if err != nil {
				return
			}
			received.Add(1)
		}
	}()

	// Repeatedly call SetTrust in parallel while forwarding across >2s (multiple 1s validity ticks).
	var trustUpdates atomic.Uint64
	stopTrust := make(chan struct{})
	trustDone := make(chan struct{})
	go func() {
		defer close(trustDone)
		for {
			select {
			case <-stopTrust:
				return
			default:
				f.srv.SetTrust(f.trust)
				trustUpdates.Add(1)
				time.Sleep(150 * time.Millisecond)
			}
		}
	}()

	f.srv.mu.Lock()
	src := f.srv.sessions[a.Handle()]
	f.srv.mu.Unlock()
	frame := w.RelayFrame{Type: 4, Handle: b.Handle(), Payload: make([]byte, 128)}

	// Measure direct Server.forward latency across >2.1s (spanning >=2 integer-second validity ticks)
	// while concurrent SetTrust calls compile ML-DSA-87 + Ed25519 trust snapshots outside s.mu.
	const samples = 220
	latencies := make([]time.Duration, 0, samples)
	for range samples {
		t0 := time.Now()
		f.srv.forward(src, frame)
		latencies = append(latencies, time.Since(t0))
		time.Sleep(10 * time.Millisecond)
	}

	close(stopTrust)
	<-trustDone
	cancel()
	<-rxDone

	slices.Sort(latencies)
	p50 := latencies[len(latencies)/2]
	p99 := latencies[(len(latencies)*99)/100]
	maxLat := latencies[len(latencies)-1]

	if got := f.srv.validCrypto.Load(); got != 0 {
		t.Fatalf("expected 0 crypto verifications inside valid() under s.mu, got %d", got)
	}
	if trustUpdates.Load() < 3 {
		t.Fatalf("expected >= 3 concurrent SetTrust updates, got %d", trustUpdates.Load())
	}
	t.Logf("operators=%d devices=%d trust_updates=%d samples=%d received=%d valid_crypto=%d forward_p50=%v forward_p99=%v forward_max=%v",
		len(f.trust.Operators), len(f.trust.Devices), trustUpdates.Load(), samples, received.Load(), f.srv.validCrypto.Load(), p50, p99, maxLat)
}

func BenchmarkRelayValidSteadyState(b *testing.B) {
	f := setupTB(b, unix()-120, 3, 12)
	s := f.srv
	now := unix()
	vg, err := s.trust.authenticate(f.grants[0], now)
	if err != nil {
		b.Fatal(err)
	}
	p := &session{
		grant:      f.grants[0],
		fields:     f.grants[0].Body.Fields.(w.RelayGrant),
		verified:   true,
		revision:   s.revision,
		validStart: vg.start,
		validEnd:   vg.end,
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		tick := now + uint64(i%30)
		s.mu.Lock()
		err := s.valid(p, tick)
		s.mu.Unlock()
		if err != nil {
			b.Fatal(err)
		}
	}
	if s.validCrypto.Load() != 0 {
		b.Fatalf("expected 0 crypto checks in steady-state valid(), got %d", s.validCrypto.Load())
	}
}

func BenchmarkRelayForwardSteadyState(b *testing.B) {
	f := setupTB(b, unix()-120, 3, 12)
	s := f.srv
	now := unix()
	vg0, err := s.trust.authenticate(f.grants[0], now)
	if err != nil {
		b.Fatal(err)
	}
	vg1, err := s.trust.authenticate(f.grants[1], now)
	if err != nil {
		b.Fatal(err)
	}
	src := &session{
		grant:      f.grants[0],
		fields:     f.grants[0].Body.Fields.(w.RelayGrant),
		handle:     w.Nonce{1},
		verified:   true,
		revision:   s.revision,
		validStart: vg0.start,
		validEnd:   vg0.end,
		queue:      make(chan w.RelayFrame, 64),
	}
	src.fields.Rate = 65535
	dst := &session{
		grant:      f.grants[1],
		fields:     f.grants[1].Body.Fields.(w.RelayGrant),
		handle:     w.Nonce{2},
		verified:   true,
		revision:   s.revision,
		validStart: vg1.start,
		validEnd:   vg1.end,
		queue:      make(chan w.RelayFrame, 64),
	}
	s.mu.Lock()
	s.sessions[src.handle] = src
	s.sessions[dst.handle] = dst
	s.mu.Unlock()
	frame := w.RelayFrame{Type: 4, Handle: dst.handle, Payload: make([]byte, 128)}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if i&1023 == 0 {
			src.packets = 0
		}
		s.forward(src, frame)
		select {
		case <-dst.queue:
		default:
		}
	}
	if s.validCrypto.Load() != 0 {
		b.Fatalf("expected 0 crypto checks in steady-state forward(), got %d", s.validCrypto.Load())
	}
}
