// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/overlay/service"
)

func requireCode(t *testing.T, err error, code w.Code) {
	t.Helper()
	var e *w.Error
	if !errors.As(err, &e) || e.Code != code {
		t.Fatalf("want %v, got %v", code, err)
	}
}

func TestHybridOnly(t *testing.T) {
	for _, curve := range []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384} {
		requireCode(t, hybrid(tls.ConnectionState{Version: tls.VersionTLS13, CurveID: curve}), w.POLICY)
	}
	a, client := makeCert(t, 1, time.Now)
	b, server := makeCert(t, 2, time.Now)
	for _, test := range []string{"classical", "wrong-pin", "wrong-device", "p384-hybrid"} {
		t.Run(test, func(t *testing.T) {
			// Buffer simultaneous TLS alerts and handshake writes in both directions.
			left, aRelay := net.Pipe()
			right, bRelay := net.Pipe()
			defer aRelay.Close()
			defer bRelay.Close()
			go io.Copy(aRelay, bRelay)
			go io.Copy(bRelay, aRelay)
			defer left.Close()
			defer right.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			expected := server
			switch test {
			case "wrong-pin":
				expected.SPKI = client.SPKI
			case "wrong-device":
				expected.Device = client.Device
			}
			cc := config(a, expected, false, http2ALPN)
			if test == "classical" {
				cc.CurvePreferences = []tls.CurveID{tls.X25519}
			}
			if test == "p384-hybrid" {
				cc.CurvePreferences = []tls.CurveID{tls.SecP384r1MLKEM1024}
			}
			done := make(chan error, 1)
			go func() { _, err := handshake(ctx, left, config(b, client, true, http2ALPN), true); done <- err }()
			stream, err := handshake(ctx, right, cc, false)
			other := <-done
			if test == "p384-hybrid" {
				if err != nil || other != nil || stream.ConnectionState().CurveID != tls.SecP384r1MLKEM1024 {
					t.Fatal(err, other)
				}
			} else {
				requireCode(t, err, w.POLICY)
				requireCode(t, other, w.POLICY)
				if ctx.Err() != nil {
					t.Fatal("handshake timed out")
				}
			}
		})
	}
}
func makeCert(t *testing.T, id byte, clock func() time.Time) (*certificateProvider, service.PeerIdentity) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	p := service.PeerIdentity{Device: w.ID{id}, SPKI: sha256.Sum256(spki)}
	cert, err := newCertificateProvider(key.Seed(), p, clock)
	if err != nil {
		t.Fatal(err)
	}
	return cert, p
}

func TestCertificateLifetime(t *testing.T) {
	start := time.Now().Truncate(time.Second)
	at := start
	clock := func() time.Time { return at }
	a, client := makeCert(t, 1, clock)
	b, server := makeCert(t, 2, clock)
	cc, sc := config(a, server, false, http2ALPN), config(b, client, true, http2ALPN)
	// Reuse configs to ensure selection takes place during each handshake.
	connect := func() error {
		// Buffer simultaneous TLS alerts and handshake writes.
		left, aRelay := net.Pipe()
		right, bRelay := net.Pipe()
		defer aRelay.Close()
		defer bRelay.Close()
		go io.Copy(aRelay, bRelay)
		go io.Copy(bRelay, aRelay)
		defer left.Close()
		defer right.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() {
			_, err := handshake(ctx, left, sc, true)
			if err != nil {
				right.Close()
			}
			done <- err
		}()
		_, err := handshake(ctx, right, cc, false)
		if err != nil {
			left.Close()
		}
		other := <-done
		if ctx.Err() != nil {
			t.Fatal("handshake timeout")
		}
		return errors.Join(err, other)
	}
	for _, hour := range []int{0, 18, 20, 26, 49, 75} {
		at = start.Add(time.Duration(hour) * time.Hour)
		for _, p := range []*certificateProvider{a, b} {
			prev := p.cached
			var wg sync.WaitGroup
			results := make(chan *tls.Certificate, 64)
			for range cap(results) {
				wg.Go(func() {
					c, err := p.get()
					if err != nil {
						t.Error(err)
					}
					results <- c
				})
			}
			wg.Wait()
			close(results)
			for c := range results {
				if c == nil || c != p.cached || sha256.Sum256(c.Leaf.RawSubjectPublicKeyInfo) != p.local.SPKI || !at.Before(c.Leaf.NotAfter) {
					t.Fatal("inconsistent certificate", hour)
				}
				if (prev == c) != (prev.Leaf.NotAfter.Sub(at) > 6*time.Hour) {
					t.Fatal("incorrect cache lifetime", hour)
				}
			}
		}
		check(t, connect())
	}
	// Cross expiry with no prefetch. Both TLS callbacks must refresh.
	at = at.Add(26 * time.Hour)
	check(t, connect())
	for _, p := range []*certificateProvider{a, b} {
		at = at.Add(20 * time.Hour)
		old := p.cached
		p.local.SPKI[0] ^= 1
		if err := connect(); err == nil || p.cached != old {
			t.Fatal("refresh failure accepted or published")
		}
		p.local.SPKI[0] ^= 1
		check(t, connect())
	}
}
