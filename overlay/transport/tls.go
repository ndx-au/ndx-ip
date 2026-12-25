// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"net"
	"sync"
	"time"

	"github.com/ndx-au/ndx-ip/core/identity"
	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/overlay/service"
)

const (
	http2ALPN = "h2"
	// StreamALPN identifies byte-transparent TCP services over mutual TLS.
	StreamALPN = "ndx-stream-v1"
)

// certificateProvider publishes immutable certificates. Both sides of mutual
// TLS share a cache and the same enrolled key for the lifetime of the engine.
type certificateProvider struct {
	mu     sync.Mutex
	key    ed25519.PrivateKey
	local  service.PeerIdentity
	clock  func() time.Time
	cached *tls.Certificate
}

func newCertificateProvider(seed []byte, local service.PeerIdentity, clock func() time.Time) (*certificateProvider, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, w.Fail(w.TRUST, "TLS seed")
	}
	p := &certificateProvider{key: ed25519.NewKeyFromSeed(seed), local: local, clock: clock}
	// Reject mismatched enrollment before opening the device.
	if _, err := p.get(); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *certificateProvider) get() (*tls.Certificate, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.clock()
	if c := p.cached; c != nil && !now.Before(c.Leaf.NotBefore) && c.Leaf.NotAfter.Sub(now) > 6*time.Hour {
		return c, nil
	}
	template := &x509.Certificate{
		Subject:   pkix.Name{CommonName: identity.DeviceID(p.local.Device).String()},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(25 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, p.key.Public(), p.key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	if err = match(leaf, p.local, now); err != nil {
		return nil, err
	}
	p.cached = &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: p.key, Leaf: leaf}
	return p.cached, nil
}

func match(c *x509.Certificate, p service.PeerIdentity, now time.Time) error {
	if now.Before(c.NotBefore) || !now.Before(c.NotAfter) || c.Subject.CommonName != identity.DeviceID(p.Device).String() || sha256.Sum256(c.RawSubjectPublicKeyInfo) != p.SPKI {
		return w.Fail(w.TRUST, "peer certificate")
	}
	return nil
}

func hybrid(cs tls.ConnectionState) error {
	if cs.Version != tls.VersionTLS13 || cs.DidResume || cs.CurveID != tls.X25519MLKEM768 && cs.CurveID != tls.SecP384r1MLKEM1024 {
		return w.Fail(w.POLICY, "hybrid TLS 1.3 required")
	}
	return nil
}

func config(cert *certificateProvider, peer service.PeerIdentity, server bool, alpn string) *tls.Config {
	c := &tls.Config{
		Time: cert.clock, MinVersion: tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024},
		SessionTicketsDisabled: true, NextProtos: []string{alpn},
		// The signed device record is the trust anchor for both directions.
		InsecureSkipVerify: !server,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if err := hybrid(cs); err != nil {
				return err
			}
			if len(cs.PeerCertificates) != 1 || cs.NegotiatedProtocol != alpn {
				return w.Fail(w.POLICY, "mutual TLS and ALPN "+alpn+" required")
			}
			return match(cs.PeerCertificates[0], peer, cert.clock())
		},
	}
	if server {
		c.ClientAuth = tls.RequireAnyClientCert
		c.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return cert.get() }
	} else {
		c.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return cert.get() }
	}
	return c
}

const defaultHandshakeTimeout = 10 * time.Second

func handshake(ctx context.Context, raw net.Conn, c *tls.Config, server bool) (*tls.Conn, error) {
	return handshakeWithTimeout(ctx, raw, c, server, defaultHandshakeTimeout)
}

func handshakeWithTimeout(ctx context.Context, raw net.Conn, c *tls.Config, server bool, timeout time.Duration) (*tls.Conn, error) {
	if timeout <= 0 {
		timeout = defaultHandshakeTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var stream *tls.Conn
	if server {
		stream = tls.Server(raw, c)
	} else {
		stream = tls.Client(raw, c)
	}
	if err := stream.HandshakeContext(ctx); err != nil {
		return nil, w.Fail(w.POLICY, "TLS handshake: "+err.Error())
	}
	if err := hybrid(stream.ConnectionState()); err != nil {
		return nil, err
	}
	return stream, nil
}
