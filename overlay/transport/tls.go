// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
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

func certificate(seed []byte, local service.PeerIdentity) (tls.Certificate, error) {
	if len(seed) != ed25519.SeedSize {
		return tls.Certificate{}, w.Fail(w.TRUST, "TLS seed")
	}
	key := ed25519.NewKeyFromSeed(seed)
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: identity.DeviceID(local.Device).String()}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(25 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(nil, template, template, key.Public(), key)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	if err = match(leaf, local); err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}

func match(c *x509.Certificate, p service.PeerIdentity) error {
	now := time.Now()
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

func config(cert tls.Certificate, peer service.PeerIdentity, server bool, alpn string) *tls.Config {
	c := &tls.Config{
		Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13,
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
			return match(cs.PeerCertificates[0], peer)
		},
	}
	if server {
		c.ClientAuth = tls.RequireAnyClientCert
	}
	return c
}

func handshake(ctx context.Context, raw net.Conn, c *tls.Config, server bool) (*tls.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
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
