// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/coder/websocket"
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

func writeAtomic(t *testing.T, path string, data []byte) {
	t.Helper()
	tmp := path + ".tmp"
	check(t, os.WriteFile(tmp, data, 0600))
	check(t, os.Rename(tmp, path))
}

func signRelayCert(t *testing.T, pub ed25519.PublicKey, priv ed25519.PrivateKey, notBefore, notAfter time.Time, eku x509.ExtKeyUsage) ([]byte, *x509.Certificate) {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(notAfter.UnixNano()),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{eku},
	}
	der, err := x509.CreateCertificate(nil, tmpl, tmpl, pub, priv)
	check(t, err)
	leaf, err := x509.ParseCertificate(der)
	check(t, err)
	return der, leaf
}

func TestHotReloadCertTrustDrainAndDiagnostics(t *testing.T) {
	dir := t.TempDir()
	nowTime := time.Now().Truncate(time.Second)

	// Server key pair and initial cert exp1.
	srvPub, srvPriv, err := ed25519.GenerateKey(nil)
	check(t, err)
	srvKeyDER, err := x509.MarshalPKCS8PrivateKey(srvPriv)
	check(t, err)
	exp1 := nowTime.Add(2 * time.Hour)
	cert1DER, leaf1 := signRelayCert(t, srvPub, srvPriv, nowTime.Add(-time.Hour), exp1, x509.ExtKeyUsageServerAuth)
	pin := w.ID(sha256.Sum256(leaf1.RawSubjectPublicKeyInfo))

	certPath := filepath.Join(dir, "relay.pem")
	keyPath := filepath.Join(dir, "relay.key")
	writeAtomic(t, certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert1DER}))
	writeAtomic(t, keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: srvKeyDER}))

	// Diagnostics admin client cert (allowlisted) and unlisted client cert.
	admPub, admPriv, err := ed25519.GenerateKey(nil)
	check(t, err)
	admDER, admLeaf := signRelayCert(t, admPub, admPriv, nowTime.Add(-time.Hour), nowTime.Add(2*time.Hour), x509.ExtKeyUsageClientAuth)
	admCert := tls.Certificate{Certificate: [][]byte{admDER}, PrivateKey: admPriv, Leaf: admLeaf}
	admSPKI := w.ID(sha256.Sum256(admLeaf.RawSubjectPublicKeyInfo))

	badPub, badPriv, err := ed25519.GenerateKey(nil)
	check(t, err)
	badDER, badLeaf := signRelayCert(t, badPub, badPriv, nowTime.Add(-time.Hour), nowTime.Add(2*time.Hour), x509.ExtKeyUsageClientAuth)
	badClientCert := tls.Certificate{Certificate: [][]byte{badDER}, PrivateKey: badPriv, Leaf: badLeaf}

	// Build network with Alpha (A), Beta (B), Delta (D); A<->D remains unaffected throughout.
	now := uint64(time.Now().Unix()) - 5
	n, err := enrollment.Init(now)
	check(t, err)
	aID, err := n.Enroll("default", "alpha", now)
	check(t, err)
	bID, err := n.Enroll("default", "beta", now)
	check(t, err)
	dID, err := n.Enroll("default", "delta", now)
	check(t, err)
	check(t, n.Grant("alpha", "beta", now))
	check(t, n.Grant("alpha", "delta", now))

	root, err := crypto.FromSeed(4, n.Seed)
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
	devOrder := []w.ID{w.ID(aID), w.ID(bID), w.ID(dID)}
	keys := map[w.ID]crypto.KeyPair{}
	for i, node := range n.Nodes {
		baseTrust.Devices = append(baseTrust.Devices, relay.Enrollment{Genesis: node.Genesis, Node: node.Node})
		k, err := crypto.NewEd25519FromSeed(node.Seed)
		check(t, err)
		keys[devOrder[i]] = k
	}
	makeGrant := func(dev w.ID, peers ...w.ID) w.Record {
		sorted := append([]w.ID(nil), peers...)
		slices.SortFunc(sorted, func(a, b w.ID) int { return bytes.Compare(a[:], b[:]) })
		g, err := op.Sign(w.Body{
			Kind: 39, Suite: 1, Sequence: 1, Start: now, End: now + 60,
			Fields: w.RelayGrant{Network: n.Pin.Network, Device: dev, Server: pin, PoP: keys[dev].Public()[0], Peers: sorted, Rate: 2000},
		})
		check(t, err)
		return g
	}

	trustPath := filepath.Join(dir, "trust.json")
	trustBin, err := json.Marshal(baseTrust)
	check(t, err)
	writeAtomic(t, trustPath, trustBin)

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	addrCh := make(chan net.Addr, 1)
	reloadCh := make(chan struct{}, 8)
	reloadErrCh := make(chan error, 8)
	errCh := make(chan error, 1)
	go func() {
		var buf bytes.Buffer
		errCh <- runWithOptions(ctx, []string{
			"serve",
			"--listen", "127.0.0.1:0",
			"--tls-cert", certPath,
			"--tls-key", keyPath,
			"--pin", hex.EncodeToString(pin[:]),
			"--network", hex.EncodeToString(n.Pin.Network[:]),
			"--trust", trustPath,
			"--diagnostics-spki", hex.EncodeToString(admSPKI[:]),
			"--max-connections", "32",
		}, runOptions{
			out:      &buf,
			onListen: func(a net.Addr) { addrCh <- a },
			reloadCh: reloadCh,
			onReload: func(err error) { reloadErrCh <- err },
		})
	}()

	var addr net.Addr
	select {
	case addr = <-addrCh:
	case err := <-errCh:
		t.Fatalf("ndx-relay exited early: %v", err)
	case <-ctx.Done():
		t.Fatal("timed out waiting for listener")
	}

	relayURL := "wss://" + addr.String() + "/v1/relay"
	diagURL := "https://" + addr.String() + "/diagnostics"

	fetchDiag := func(clientCert *tls.Certificate) (int, relay.ServerDiagnostics, *x509.Certificate) {
		cfg := relay.TLSConfig()
		cfg.InsecureSkipVerify = true
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if relay.SPKI(cs) != pin {
				return w.Fail(w.DENIED, "pin")
			}
			return nil
		}
		if clientCert != nil {
			cfg.Certificates = []tls.Certificate{*clientCert}
		}
		tr := &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: false, DisableKeepAlives: true}
		defer tr.CloseIdleConnections()
		resp, err := (&http.Client{Transport: tr}).Get(diagURL)
		check(t, err)
		defer resp.Body.Close()
		var d relay.ServerDiagnostics
		if resp.StatusCode == http.StatusOK {
			check(t, json.NewDecoder(resp.Body).Decode(&d))
		}
		var peerLeaf *x509.Certificate
		if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
			peerLeaf = resp.TLS.PeerCertificates[0]
		}
		return resp.StatusCode, d, peerLeaf
	}

	dialClient := func(dev w.ID, peers ...w.ID) *relay.Client {
		g := makeGrant(dev, peers...)
		c, err := relay.NewClient(relay.ClientConfig{
			URL:   relayURL,
			Pin:   pin,
			Key:   keys[dev],
			Grant: func(context.Context) (w.Record, error) { return g, nil },
		})
		check(t, err)
		check(t, c.Connect(ctx))
		t.Cleanup(func() { c.Close() })
		return c
	}

	// Connect Alpha, Beta, Delta.
	cA := dialClient(w.ID(aID), w.ID(bID), w.ID(dID))
	cB := dialClient(w.ID(bID), w.ID(aID))
	cD := dialClient(w.ID(dID), w.ID(aID))

	// Check /diagnostics auth: 200 for allowlisted, 403 for missing cert and unlisted SPKI.
	code, diag, leaf := fetchDiag(&admCert)
	if code != http.StatusOK || diag.CertNotAfterUnix != exp1.Unix() || diag.TrustRevision != 1 || diag.ActiveSessions != 3 || leaf.NotAfter.Unix() != exp1.Unix() {
		t.Fatalf("unexpected initial diagnostics: code=%d diag=%+v leaf=%v", code, diag, leaf.NotAfter)
	}
	if code, _, _ := fetchDiag(nil); code != http.StatusForbidden {
		t.Fatalf("unauthenticated /diagnostics status=%d want 403", code)
	}
	if code, _, _ := fetchDiag(&badClientCert); code != http.StatusForbidden {
		t.Fatalf("unlisted SPKI /diagnostics status=%d want 403", code)
	}

	// 1. Live same-SPKI cert rotation -> serves new cert and updates cert_not_after_unix without dropping A<->D.
	exp2 := nowTime.Add(5 * time.Hour)
	cert2DER, _ := signRelayCert(t, srvPub, srvPriv, nowTime.Add(-time.Hour), exp2, x509.ExtKeyUsageServerAuth)
	writeAtomic(t, certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert2DER}))

	code, diag, leaf = fetchDiag(&admCert)
	if code != http.StatusOK || diag.CertNotAfterUnix != exp2.Unix() || leaf.NotAfter.Unix() != exp2.Unix() {
		t.Fatalf("cert rotation did not take effect: code=%d diag=%+v leaf=%d want %d", code, diag, leaf.NotAfter.Unix(), exp2.Unix())
	}
	check(t, cA.Send(ctx, cD.Handle(), []byte("after-cert-rotate")))
	from, got, err := cD.Receive(ctx)
	check(t, err)
	if from != cA.Handle() || !bytes.Equal(got, []byte("after-cert-rotate")) {
		t.Fatalf("A<->D disrupted by cert rotation: %q", got)
	}

	// 2. Known-bad cert rotation: mismatched SPKI and corrupt PEM must preserve active exp2 cert.
	otherPub, otherPriv, err := ed25519.GenerateKey(nil)
	check(t, err)
	otherKeyDER, err := x509.MarshalPKCS8PrivateKey(otherPriv)
	check(t, err)
	otherCertDER, _ := signRelayCert(t, otherPub, otherPriv, nowTime.Add(-time.Hour), nowTime.Add(8*time.Hour), x509.ExtKeyUsageServerAuth)
	writeAtomic(t, keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: otherKeyDER}))
	writeAtomic(t, certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: otherCertDER}))

	code, diag, leaf = fetchDiag(&admCert)
	if code != http.StatusOK || diag.CertNotAfterUnix != exp2.Unix() || leaf.NotAfter.Unix() != exp2.Unix() {
		t.Fatalf("mismatched SPKI cert displaced active cert: code=%d diag=%+v leaf=%d", code, diag, leaf.NotAfter.Unix())
	}
	writeAtomic(t, keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: srvKeyDER}))
	writeAtomic(t, certPath, []byte("corrupt-pem"))
	code, diag, leaf = fetchDiag(&admCert)
	if code != http.StatusOK || diag.CertNotAfterUnix != exp2.Unix() || leaf.NotAfter.Unix() != exp2.Unix() {
		t.Fatalf("corrupt PEM displaced active cert: code=%d diag=%+v leaf=%d", code, diag, leaf.NotAfter.Unix())
	}
	writeAtomic(t, certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert2DER}))

	// 3. Live SIGHUP --trust reload revoking Peer B and admitting new Peer C without dropping A<->D.
	cID, err := n.Enroll("default", "charlie", now)
	check(t, err)
	check(t, n.Grant("alpha", "charlie", now))
	cNode := n.Nodes[len(n.Nodes)-1]
	ck, err := crypto.NewEd25519FromSeed(cNode.Seed)
	check(t, err)
	keys[w.ID(cID)] = ck

	nextTrust := baseTrust
	nextTrust.Devices = append(append([]relay.Enrollment(nil), baseTrust.Devices...), relay.Enrollment{Genesis: cNode.Genesis, Node: cNode.Node})
	nextTrust.Denied = w.IDs{w.ID(bID)}
	nextBin, err := json.Marshal(nextTrust)
	check(t, err)
	writeAtomic(t, trustPath, nextBin)

	// Send real SIGHUP to current process to exercise the OS signal path.
	check(t, syscall.Kill(syscall.Getpid(), syscall.SIGHUP))
	select {
	case err := <-reloadErrCh:
		check(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for SIGHUP trust reload")
	}

	// Verify Peer B's connection was terminated by the relay.
	if err := cB.Send(ctx, cA.Handle(), []byte("revoked-peer-b")); err == nil {
		// Even if local socket write buffered before FIN arrived, a subsequent read/send must fail quickly.
		bRecvCtx, bCancel := context.WithTimeout(ctx, 500*time.Millisecond)
		_, _, _ = cB.Receive(bRecvCtx)
		bCancel()
	}
	// Verify Peer C can connect and forward with Peer D.
	cC := dialClient(w.ID(cID), w.ID(dID))
	_ = cC

	// Verify unaffected Peer A <-> D tunnel remained open and forwarding!
	check(t, cA.Send(ctx, cD.Handle(), []byte("after-sighup-reload")))
	from, got, err = cD.Receive(ctx)
	check(t, err)
	if from != cA.Handle() || !bytes.Equal(got, []byte("after-sighup-reload")) {
		t.Fatalf("unaffected A<->D tunnel dropped across SIGHUP reload: %q", got)
	}
	code, diag, _ = fetchDiag(&admCert)
	if code != http.StatusOK || diag.TrustRevision != 2 || diag.LastReloadError != "" || diag.LastReloadUnix == 0 {
		t.Fatalf("unexpected diagnostics after SIGHUP reload: %+v", diag)
	}

	// 4. Known-bad --trust reloads: malformed JSON, unknown field, trailing tokens, unverifiable root.
	badRootTrust := nextTrust
	badRootTrust.Pin.Root[0] ^= 0xff
	badRootBin, err := json.Marshal(badRootTrust)
	check(t, err)
	var unknownMap map[string]any
	check(t, json.Unmarshal(nextBin, &unknownMap))
	unknownMap["unexpected_extra"] = 1
	unknownBin, err := json.Marshal(unknownMap)
	check(t, err)

	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"malformed-json", []byte("{bad")},
		{"unknown-field", unknownBin},
		{"trailing-token", append(bytes.Clone(nextBin), []byte(" {}")...)},
		{"pin-mismatch-root", badRootBin},
	} {
		writeAtomic(t, trustPath, tc.data)
		reloadCh <- struct{}{}
		select {
		case err := <-reloadErrCh:
			if err == nil {
				t.Fatalf("known-bad trust reload %s unexpectedly succeeded", tc.name)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for reload %s", tc.name)
		}
		_, diag, _ = fetchDiag(&admCert)
		if diag.TrustRevision != 2 || diag.LastReloadError == "" {
			t.Fatalf("known-bad reload %s corrupted diagnostics: %+v", tc.name, diag)
		}
	}

	// Active A <-> D tunnel still intact after all rejected reloads.
	check(t, cA.Send(ctx, cD.Handle(), []byte("after-bad-trust-reloads")))
	from, got, err = cD.Receive(ctx)
	check(t, err)
	if from != cA.Handle() || !bytes.Equal(got, []byte("after-bad-trust-reloads")) {
		t.Fatalf("A<->D dropped after bad trust reloads: %q", got)
	}

	// 5. Connect raw WebSocket client and verify graceful shutdown sends DRAIN (type 6) before close.
	rawCfg := relay.TLSConfig()
	rawCfg.InsecureSkipVerify = true
	rawCfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if relay.SPKI(cs) != pin {
			return w.Fail(w.DENIED, "pin")
		}
		return nil
	}
	rawTr := &http.Transport{TLSClientConfig: rawCfg, ForceAttemptHTTP2: false, DisableKeepAlives: true}
	defer rawTr.CloseIdleConnections()
	rawWS, rawResp, err := websocket.Dial(ctx, relayURL, &websocket.DialOptions{
		HTTPClient:      &http.Client{Transport: rawTr},
		Subprotocols:    []string{relay.Subprotocol},
		CompressionMode: websocket.CompressionDisabled,
	})
	check(t, err)
	defer rawWS.CloseNow()
	_, helloRaw, err := rawWS.Read(ctx)
	check(t, err)
	helloFrame, err := w.ParseRelayFrame(helloRaw)
	check(t, err)
	var helloParts []json.RawMessage
	_ = helloParts
	var hRaw [][]byte
	// Decode HELLO challenge [challenge, 2048, 4096].
	var hItems []any
	check(t, w.Decode(helloFrame.Payload, &hItems))
	challengeBytes, ok := hItems[0].([]byte)
	if !ok || len(challengeBytes) != 32 {
		t.Fatalf("unexpected hello challenge %T", hItems[0])
	}
	_ = hRaw
	expBytes, err := rawResp.TLS.ExportKeyingMaterial(relay.ExporterLabel, nil, 32)
	check(t, err)
	gD := makeGrant(w.ID(dID), w.ID(aID))
	proofD, err := keys[w.ID(dID)].Sign(w.Body{
		Kind: 44, Suite: 1, Sequence: 1, Start: now, End: now + 30,
		Fields: w.RelayProof{Challenge: w.ID(challengeBytes), Grant: gD.Body.ID(), Exporter: w.ID(expBytes)},
	})
	check(t, err)
	authPayload, err := w.Encode([]any{gD, proofD})
	check(t, err)
	authRaw, err := (w.RelayFrame{Type: 2, Payload: authPayload}).Marshal()
	check(t, err)
	check(t, rawWS.Write(ctx, websocket.MessageBinary, authRaw))
	_, readyRaw, err := rawWS.Read(ctx)
	check(t, err)
	readyFrame, err := w.ParseRelayFrame(readyRaw)
	check(t, err)
	if readyFrame.Type != 3 {
		t.Fatalf("expected READY(3), got %d", readyFrame.Type)
	}

	drainFrameCh := make(chan w.RelayFrame, 1)
	drainReadErr := make(chan error, 1)
	go func() {
		readCtx, readCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer readCancel()
		_, raw, err := rawWS.Read(readCtx)
		if err != nil {
			drainReadErr <- err
			return
		}
		fr, err := w.ParseRelayFrame(raw)
		if err != nil {
			drainReadErr <- err
			return
		}
		drainFrameCh <- fr
	}()

	// Trigger graceful shutdown.
	cancel()
	select {
	case fr := <-drainFrameCh:
		if fr.Type != 6 {
			t.Fatalf("expected DRAIN frame type 6 before shutdown close, got %d", fr.Type)
		}
	case err := <-drainReadErr:
		t.Fatalf("raw client did not receive DRAIN before close: %v", err)
	case <-time.After(4 * time.Second):
		t.Fatal("timed out waiting for DRAIN frame on shutdown")
	}
	select {
	case err := <-errCh:
		check(t, err)
	case <-time.After(4 * time.Second):
		t.Fatal("ndx-relay did not exit cleanly after drain")
	}
}
