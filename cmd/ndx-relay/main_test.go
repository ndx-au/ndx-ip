// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ndx-au/ndx-ip/core/crypto"
	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/enrollment"
	"github.com/ndx-au/ndx-ip/internal/version"
	"github.com/ndx-au/ndx-ip/relay"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type relayFixture struct {
	dir      string
	certPath string
	keyPath  string
	trust    relay.Trust
	trustBin []byte
	pin      w.ID
	network  w.ID
	ids      [2]w.ID
	keys     [2]crypto.KeyPair
	grants   [2]w.Record
}

func newRelayFixture(t *testing.T) *relayFixture {
	t.Helper()
	dir := t.TempDir()
	pub, priv, err := ed25519.GenerateKey(nil)
	check(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(nil, tmpl, tmpl, pub, priv)
	check(t, err)
	leaf, err := x509.ParseCertificate(der)
	check(t, err)
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	check(t, err)
	certPath := filepath.Join(dir, "relay.pem")
	keyPath := filepath.Join(dir, "relay.key")
	check(t, os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
	check(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), 0600))
	pin := w.ID(sha256.Sum256(leaf.RawSubjectPublicKeyInfo))

	now := uint64(time.Now().Unix()) - 5
	n, err := enrollment.Init(now)
	check(t, err)
	a, err := n.Enroll("default", "alpha", now)
	check(t, err)
	b, err := n.Enroll("default", "beta", now)
	check(t, err)
	check(t, n.Grant("alpha", "beta", now))

	root, err := crypto.FromSeed(4, n.Seed)
	check(t, err)
	site := n.Sites[0]
	op, err := crypto.NewEd25519FromSeed(site.Seed)
	check(t, err)
	auth, err := w.Parse(site.Cert)
	check(t, err)
	lease, err := root.Sign(w.Body{
		Kind: 6, Suite: 1, Sequence: 1, Start: auth.Body.Start, End: n.End,
		Fields: w.AuthorityLease{
			Cert:    auth.Body.ID(),
			Rights:  w.Rights{33, 39},
			Ceiling: auth.Body.Fields.(w.SiteAuthorityCert).Ceiling,
		},
	})
	check(t, err)
	leaseRaw, err := lease.Marshal()
	check(t, err)

	trust := relay.Trust{
		Pin:       n.Pin.Authority,
		Root:      n.Root,
		Operators: []relay.Operator{{Key: site.Operator, Cert: site.Cert, Lease: leaseRaw}},
	}
	f := &relayFixture{
		dir:      dir,
		certPath: certPath,
		keyPath:  keyPath,
		pin:      pin,
		network:  n.Pin.Network,
		ids:      [2]w.ID{w.ID(a), w.ID(b)},
	}
	for i, node := range n.Nodes {
		trust.Devices = append(trust.Devices, relay.Enrollment{Genesis: node.Genesis, Node: node.Node})
		k, err := crypto.NewEd25519FromSeed(node.Seed)
		check(t, err)
		g, err := op.Sign(w.Body{
			Kind: 39, Suite: 1, Sequence: 1, Start: now, End: now + 60,
			Fields: w.RelayGrant{
				Network: n.Pin.Network,
				Device:  f.ids[i],
				Server:  pin,
				PoP:     k.Public()[0],
				Peers:   w.IDs{f.ids[1-i]},
				Rate:    2000,
			},
		})
		check(t, err)
		f.keys[i] = k
		f.grants[i] = g
	}
	f.trust = trust
	f.trustBin, err = json.Marshal(trust)
	check(t, err)
	return f
}

func TestVersionAndArgumentValidation(t *testing.T) {
	t.Run("version", func(t *testing.T) {
		var buf bytes.Buffer
		check(t, runWith(t.Context(), []string{"--version"}, &buf, nil))
		want := "ndx-relay " + version.Version + "\n"
		if buf.String() != want {
			t.Fatalf("got %q, want %q", buf.String(), want)
		}
	})

	f := newRelayFixture(t)
	trustPath := filepath.Join(f.dir, "trust.json")
	check(t, os.WriteFile(trustPath, f.trustBin, 0600))
	pinHex := hex.EncodeToString(f.pin[:])
	netHex := hex.EncodeToString(f.network[:])

	for _, tc := range []struct {
		name string
		args []string
	}{
		{"no-args", nil},
		{"unknown-subcommand", []string{"status"}},
		{"unknown-flag", []string{"serve", "--bogus"}},
		{"unexpected-positional", []string{"serve", "--pin", pinHex, "--network", netHex, "extra"}},
		{"bad-pin-hex", []string{"serve", "--pin", "zz", "--network", netHex, "--tls-cert", f.certPath, "--tls-key", f.keyPath, "--trust", trustPath}},
		{"short-pin", []string{"serve", "--pin", "0011", "--network", netHex, "--tls-cert", f.certPath, "--tls-key", f.keyPath, "--trust", trustPath}},
		{"bad-network-hex", []string{"serve", "--pin", pinHex, "--network", "not-hex", "--tls-cert", f.certPath, "--tls-key", f.keyPath, "--trust", trustPath}},
		{"missing-cert", []string{"serve", "--pin", pinHex, "--network", netHex, "--tls-cert", filepath.Join(f.dir, "missing.pem"), "--tls-key", f.keyPath, "--trust", trustPath}},
		{"missing-trust", []string{"serve", "--pin", pinHex, "--network", netHex, "--tls-cert", f.certPath, "--tls-key", f.keyPath, "--trust", filepath.Join(f.dir, "missing.json")}},
		{"zero-network", []string{"serve", "--pin", pinHex, "--network", strings.Repeat("00", 32), "--tls-cert", f.certPath, "--tls-key", f.keyPath, "--trust", trustPath}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := runWith(t.Context(), tc.args, &buf, nil); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestPinMismatchAndTrustValidation(t *testing.T) {
	f := newRelayFixture(t)
	trustPath := filepath.Join(f.dir, "trust.json")
	check(t, os.WriteFile(trustPath, f.trustBin, 0600))
	pinHex := hex.EncodeToString(f.pin[:])
	netHex := hex.EncodeToString(f.network[:])

	t.Run("spki-pin-mismatch-rejected", func(t *testing.T) {
		wrongPin := f.pin
		wrongPin[0] ^= 0xff
		var buf bytes.Buffer
		err := runWith(t.Context(), []string{
			"serve",
			"--listen", "127.0.0.1:0",
			"--tls-cert", f.certPath,
			"--tls-key", f.keyPath,
			"--pin", hex.EncodeToString(wrongPin[:]),
			"--network", netHex,
			"--trust", trustPath,
		}, &buf, nil)
		if err == nil || !strings.Contains(err.Error(), "pin mismatch") {
			t.Fatalf("expected certificate pin mismatch error, got %v", err)
		}
	})

	t.Run("malformed-trust-json-rejected", func(t *testing.T) {
		badTrust := filepath.Join(f.dir, "bad.json")
		check(t, os.WriteFile(badTrust, []byte("{bad"), 0600))
		var buf bytes.Buffer
		err := runWith(t.Context(), []string{
			"serve",
			"--listen", "127.0.0.1:0",
			"--tls-cert", f.certPath,
			"--tls-key", f.keyPath,
			"--pin", pinHex,
			"--network", netHex,
			"--trust", badTrust,
		}, &buf, nil)
		if err == nil {
			t.Fatal("accepted malformed trust JSON")
		}
	})

	t.Run("unknown-field-trust-json-rejected", func(t *testing.T) {
		var m map[string]any
		check(t, json.Unmarshal(f.trustBin, &m))
		m["unknown_extra_field"] = true
		raw, err := json.Marshal(m)
		check(t, err)
		badTrust := filepath.Join(f.dir, "unknown.json")
		check(t, os.WriteFile(badTrust, raw, 0600))
		var buf bytes.Buffer
		err = runWith(t.Context(), []string{
			"serve",
			"--listen", "127.0.0.1:0",
			"--tls-cert", f.certPath,
			"--tls-key", f.keyPath,
			"--pin", pinHex,
			"--network", netHex,
			"--trust", badTrust,
		}, &buf, nil)
		if err == nil {
			t.Fatal("accepted trust JSON with unknown field")
		}
	})

	t.Run("trailing-token-trust-json-rejected", func(t *testing.T) {
		badTrust := filepath.Join(f.dir, "trailing.json")
		check(t, os.WriteFile(badTrust, append(bytes.Clone(f.trustBin), []byte(" {}")...), 0600))
		var buf bytes.Buffer
		err := runWith(t.Context(), []string{
			"serve",
			"--listen", "127.0.0.1:0",
			"--tls-cert", f.certPath,
			"--tls-key", f.keyPath,
			"--pin", pinHex,
			"--network", netHex,
			"--trust", badTrust,
		}, &buf, nil)
		if err == nil {
			t.Fatal("accepted trust JSON with trailing tokens")
		}
	})
}

func TestServeEndToEndLoopbackAndShutdown(t *testing.T) {
	f := newRelayFixture(t)
	trustPath := filepath.Join(f.dir, "trust.json")
	check(t, os.WriteFile(trustPath, f.trustBin, 0600))

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	addrCh := make(chan net.Addr, 1)
	errCh := make(chan error, 1)
	go func() {
		var buf bytes.Buffer
		errCh <- runWith(ctx, []string{
			"serve",
			"--listen", "127.0.0.1:0",
			"--tls-cert", f.certPath,
			"--tls-key", f.keyPath,
			"--pin", hex.EncodeToString(f.pin[:]),
			"--network", hex.EncodeToString(f.network[:]),
			"--trust", trustPath,
			"--max-connections", "16",
		}, &buf, func(addr net.Addr) {
			addrCh <- addr
		})
	}()

	var addr net.Addr
	select {
	case addr = <-addrCh:
	case err := <-errCh:
		t.Fatalf("ndx-relay exited before listening: %v", err)
	case <-ctx.Done():
		t.Fatal("timed out waiting for ndx-relay listener")
	}

	relayURL := "wss://" + addr.String() + "/v1/relay"
	var clients [2]*relay.Client
	for i := range 2 {
		g := f.grants[i]
		c, err := relay.NewClient(relay.ClientConfig{
			URL:   relayURL,
			Pin:   f.pin,
			Key:   f.keys[i],
			Grant: func(context.Context) (w.Record, error) { return g, nil },
		})
		check(t, err)
		check(t, c.Connect(ctx))
		t.Cleanup(func() { c.Close() })
		clients[i] = c
	}

	payload := []byte("encrypted-wireguard-datagram-via-ndx-relay")
	check(t, clients[0].Send(ctx, clients[1].Handle(), payload))
	from, got, err := clients[1].Receive(ctx)
	check(t, err)
	if from != clients[0].Handle() || !bytes.Equal(got, payload) {
		t.Fatalf("unexpected forwarded datagram: from=%x payload=%q", from, got)
	}

	// Trigger clean shutdown via context cancellation.
	cancel()
	select {
	case err := <-errCh:
		check(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("ndx-relay did not shut down cleanly on context cancel")
	}
}
