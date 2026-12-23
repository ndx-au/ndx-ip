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
	makeCert := func(id byte) (tls.Certificate, service.PeerIdentity) {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		spki, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		p := service.PeerIdentity{Device: w.ID{id}, SPKI: sha256.Sum256(spki)}
		cert, err := certificate(key.Seed(), p)
		if err != nil {
			t.Fatal(err)
		}
		return cert, p
	}
	a, client := makeCert(1)
	b, server := makeCert(2)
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
