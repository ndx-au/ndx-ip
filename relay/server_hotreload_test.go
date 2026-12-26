// SPDX-License-Identifier: Apache-2.0

package relay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/ndx-au/ndx-ip/core/crypto"
	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/enrollment"
)

func selfSignedClientCert(t *testing.T, notBefore, notAfter time.Time) (tls.Certificate, w.ID, *x509.Certificate) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	must(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(notAfter.UnixNano()),
		DNSNames:     []string{"diag-client.example"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(nil, tmpl, tmpl, pub, priv)
	must(t, err)
	leaf, err := x509.ParseCertificate(der)
	must(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, sha256.Sum256(leaf.RawSubjectPublicKeyInfo), leaf
}

func selfSignedServerCert(t *testing.T) (tls.Certificate, w.ID) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	must(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"relay.invalid"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(nil, tmpl, tmpl, pub, priv)
	must(t, err)
	leaf, err := x509.ParseCertificate(der)
	must(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
}

func TestServerReloadTrustAndKnownBadControls(t *testing.T) {
	now := unix() - 5
	n, err := enrollment.Init(now)
	must(t, err)
	aID, err := n.Enroll("default", "alpha", now)
	must(t, err)
	bID, err := n.Enroll("default", "beta", now)
	must(t, err)
	dID, err := n.Enroll("default", "delta", now)
	must(t, err)
	must(t, n.Grant("alpha", "beta", now))
	must(t, n.Grant("alpha", "delta", now))

	cert, pin := selfSignedServerCert(t)
	root, err := crypto.FromSeed(4, n.Seed)
	must(t, err)
	site := n.Sites[0]
	op, err := crypto.NewEd25519FromSeed(site.Seed)
	must(t, err)
	auth, err := w.Parse(site.Cert)
	must(t, err)
	lease, err := root.Sign(w.Body{
		Kind: 6, Suite: 1, Sequence: 1, Start: auth.Body.Start, End: n.End,
		Fields: w.AuthorityLease{Cert: auth.Body.ID(), Rights: w.Rights{33, 39}, Ceiling: auth.Body.Fields.(w.SiteAuthorityCert).Ceiling},
	})
	must(t, err)
	leaseRaw, err := lease.Marshal()
	must(t, err)

	baseTrust := Trust{
		Pin:       n.Pin.Authority,
		Root:      n.Root,
		Operators: []Operator{{Key: site.Operator, Cert: site.Cert, Lease: leaseRaw}},
	}
	devOrder := []w.ID{w.ID(aID), w.ID(bID), w.ID(dID)}
	keys := map[w.ID]crypto.KeyPair{}
	for i, node := range n.Nodes {
		baseTrust.Devices = append(baseTrust.Devices, Enrollment{Genesis: node.Genesis, Node: node.Node})
		k, err := crypto.NewEd25519FromSeed(node.Seed)
		must(t, err)
		keys[devOrder[i]] = k
	}
	makeGrant := func(dev w.ID, peers ...w.ID) w.Record {
		sorted := append([]w.ID(nil), peers...)
		slices.SortFunc(sorted, func(a, b w.ID) int { return bytes.Compare(a[:], b[:]) })
		g, err := op.Sign(w.Body{
			Kind: 39, Suite: 1, Sequence: 1, Start: now, End: now + 60,
			Fields: w.RelayGrant{Network: n.Pin.Network, Device: dev, Server: pin, PoP: keys[dev].Public()[0], Peers: sorted, Rate: 2000},
		})
		must(t, err)
		return g
	}

	srv, err := NewServer(ServerConfig{Network: n.Pin.Network, Pin: pin, Trust: baseTrust})
	must(t, err)
	l := newPipeListener()
	go srv.Serve(l, cert)
	t.Cleanup(func() { srv.Close(); l.Close() })

	dialClient := func(dev w.ID, peers ...w.ID) *Client {
		g := makeGrant(dev, peers...)
		c, err := NewClient(ClientConfig{
			URL:         "wss://relay.invalid/v1/relay",
			Pin:         pin,
			Key:         keys[dev],
			Grant:       func(context.Context) (w.Record, error) { return g, nil },
			DialContext: l.dial,
		})
		must(t, err)
		must(t, c.Connect(t.Context()))
		t.Cleanup(func() { c.Close() })
		return c
	}

	a := dialClient(w.ID(aID), w.ID(bID), w.ID(dID))
	b := dialClient(w.ID(bID), w.ID(aID))
	d := dialClient(w.ID(dID), w.ID(aID))

	// Baseline A <-> D forwarding works.
	must(t, a.Send(t.Context(), d.Handle(), []byte("before-reload")))
	from, got, err := d.Receive(t.Context())
	must(t, err)
	if from != a.Handle() || !bytes.Equal(got, []byte("before-reload")) {
		t.Fatalf("unexpected payload %q", got)
	}

	// Known-bad controls: invalid/unparseable/pin-mismatched trust must fail closed and preserve revision & live sessions.
	beforeRev := srv.Diagnostics().TrustRevision
	badCases := []Trust{
		{},
		{Pin: baseTrust.Pin, Root: []byte("corrupt")},
		func() Trust {
			bad := baseTrust
			bad.Pin.Root[0] ^= 0xff
			return bad
		}(),
	}
	for i, bad := range badCases {
		if err := srv.ReloadTrust(bad); err == nil {
			t.Fatalf("known-bad trust case %d unexpectedly succeeded", i)
		}
		diag := srv.Diagnostics()
		if diag.TrustRevision != beforeRev {
			t.Fatalf("known-bad trust bumped revision: got %d want %d", diag.TrustRevision, beforeRev)
		}
		if diag.LastReloadError == "" {
			t.Fatalf("known-bad trust did not record LastReloadError")
		}
	}

	// Active A <-> D and B sessions must still work after rejected reloads.
	must(t, a.Send(t.Context(), d.Handle(), []byte("after-bad-reload")))
	_, got, err = d.Receive(t.Context())
	must(t, err)
	if !bytes.Equal(got, []byte("after-bad-reload")) {
		t.Fatalf("unexpected payload after bad reload: %q", got)
	}

	// Now enroll Peer C, revoke Peer B, and reload trust.
	cID, err := n.Enroll("default", "charlie", now)
	must(t, err)
	must(t, n.Grant("alpha", "charlie", now))
	cNode := n.Nodes[len(n.Nodes)-1]
	ck, err := crypto.NewEd25519FromSeed(cNode.Seed)
	must(t, err)
	keys[w.ID(cID)] = ck

	nextTrust := baseTrust
	nextTrust.Devices = append(append([]Enrollment(nil), baseTrust.Devices...), Enrollment{Genesis: cNode.Genesis, Node: cNode.Node})
	nextTrust.Denied = w.IDs{w.ID(bID)}
	must(t, srv.ReloadTrust(nextTrust))

	diag := srv.Diagnostics()
	if diag.TrustRevision != beforeRev+1 || diag.LastReloadError != "" || diag.LastReloadUnix == 0 {
		t.Fatalf("unexpected diagnostics after valid reload: %+v", diag)
	}

	// Peer B must be disconnected immediately.
	srv.mu.Lock()
	_, bStillActive := srv.sessions[b.Handle()]
	srv.mu.Unlock()
	if bStillActive {
		t.Fatal("revoked Peer B remained active after ReloadTrust")
	}

	// Peer C can now connect and forward to Peer D (or via new grant to A).
	c := dialClient(w.ID(cID), w.ID(dID))
	_ = c

	// Unaffected Peer A <-> D tunnel must still be alive with zero interruption!
	must(t, a.Send(t.Context(), d.Handle(), []byte("after-good-reload")))
	from, got, err = d.Receive(t.Context())
	must(t, err)
	if from != a.Handle() || !bytes.Equal(got, []byte("after-good-reload")) {
		t.Fatalf("unaffected A<->D tunnel disrupted: from=%x payload=%q", from, got)
	}
}

func TestServerDrainAndWaitDeliversDrainFrameAndRejectsNew503(t *testing.T) {
	f := setup(t, false)
	// Connect a raw websocket client that authenticates and waits for frames.
	cfg := TLSConfig()
	cfg.InsecureSkipVerify = true
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if e := hybrid(cs); e != nil {
			return e
		}
		if SPKI(cs) != f.pin {
			return denied
		}
		return nil
	}
	tr := &http.Transport{TLSClientConfig: cfg, DialContext: f.dial, ForceAttemptHTTP2: false, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	hc := &http.Client{Transport: tr}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	ws, resp, err := websocket.Dial(ctx, "wss://relay.invalid/v1/relay", &websocket.DialOptions{
		HTTPClient:      hc,
		Subprotocols:    []string{Subprotocol},
		CompressionMode: websocket.CompressionDisabled,
	})
	must(t, err)
	defer ws.CloseNow()
	hello, err := read(ctx, ws)
	must(t, err)
	challenge, err := parseHello(hello.Payload)
	must(t, err)
	exp, err := exporter(resp.TLS)
	must(t, err)
	now := unix()
	proof, err := f.keys[0].Sign(w.Body{
		Kind: 44, Suite: 1, Sequence: 1, Start: now, End: now + 30,
		Fields: w.RelayProof{Challenge: challenge, Grant: f.grants[0].Body.ID(), Exporter: exp},
	})
	must(t, err)
	must(t, write(ctx, ws, control(2, f.grants[0], proof)))
	ready, err := read(ctx, ws)
	must(t, err)
	if ready.Type != 3 {
		t.Fatalf("expected READY(3), got %d", ready.Type)
	}

	// Start reading the next frame concurrently before DrainAndWait runs.
	frameCh := make(chan w.RelayFrame, 1)
	errCh := make(chan error, 1)
	go func() {
		fr, err := read(ctx, ws)
		if err != nil {
			errCh <- err
			return
		}
		frameCh <- fr
	}()

	drainCtx, drainCancel := context.WithTimeout(ctx, 2*time.Second)
	defer drainCancel()
	f.srv.DrainAndWait(drainCtx, 5)

	select {
	case fr := <-frameCh:
		if fr.Type != 6 {
			t.Fatalf("expected DRAIN frame type 6, got %d", fr.Type)
		}
		delay, err := parseDrain(fr.Payload)
		must(t, err)
		if delay != 5 {
			t.Fatalf("expected DRAIN delay 5, got %d", delay)
		}
	case err := <-errCh:
		t.Fatalf("client did not receive DRAIN before close: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for DRAIN frame")
	}

	if !f.srv.Diagnostics().Draining {
		t.Fatal("expected Diagnostics().Draining == true")
	}

	// New /v1/relay requests while draining must be rejected with HTTP 503.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://relay.invalid/v1/relay", nil)
	must(t, err)
	req.Header.Set("Sec-WebSocket-Protocol", Subprotocol)
	httpResp, err := hc.Do(req)
	must(t, err)
	httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected HTTP 503 while draining, got %d", httpResp.StatusCode)
	}
}

func TestServerDiagnosticsAuthAndKnownBadControls(t *testing.T) {
	now := time.Now()
	allowedCert, allowedSPKI, _ := selfSignedClientCert(t, now.Add(-time.Hour), now.Add(time.Hour))
	unlistedCert, _, _ := selfSignedClientCert(t, now.Add(-time.Hour), now.Add(time.Hour))
	expiredCert, expiredSPKI, _ := selfSignedClientCert(t, now.Add(-2*time.Hour), now.Add(-time.Minute))

	cert, pin := selfSignedServerCert(t)
	n, err := enrollment.Init(unix() - 5)
	must(t, err)
	srv, err := NewServer(ServerConfig{
		Network:          n.Pin.Network,
		Pin:              pin,
		Trust:            Trust{Pin: n.Pin.Authority, Root: n.Root},
		DiagnosticsSPKIs: []w.ID{allowedSPKI, expiredSPKI},
		CertNotAfter:     func() int64 { return 1893456000 },
	})
	must(t, err)
	l := newPipeListener()
	go srv.Serve(l, cert)
	t.Cleanup(func() { srv.Close(); l.Close() })

	doDiag := func(path string, clientCert *tls.Certificate) (*http.Response, error) {
		cfg := TLSConfig()
		cfg.InsecureSkipVerify = true
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if e := hybrid(cs); e != nil {
				return e
			}
			if SPKI(cs) != pin {
				return denied
			}
			return nil
		}
		if clientCert != nil {
			cfg.Certificates = []tls.Certificate{*clientCert}
		}
		tr := &http.Transport{TLSClientConfig: cfg, DialContext: l.dial, ForceAttemptHTTP2: false, DisableKeepAlives: true}
		defer tr.CloseIdleConnections()
		hc := &http.Client{Transport: tr}
		return hc.Get("https://relay.invalid" + path)
	}

	// Authorized client SPKI succeeds on both /diagnostics and /v1/diagnostics.
	for _, path := range []string{"/diagnostics", "/v1/diagnostics"} {
		resp, err := doDiag(path, &allowedCert)
		must(t, err)
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			t.Fatalf("%s: status=%d want 200", path, resp.StatusCode)
		}
		var d ServerDiagnostics
		must(t, json.NewDecoder(resp.Body).Decode(&d))
		resp.Body.Close()
		if d.CertNotAfterUnix != 1893456000 || d.TrustRevision != 1 || d.Draining {
			t.Fatalf("%s: unexpected diagnostics %+v", path, d)
		}
	}

	// Unauthenticated (no client cert), unlisted SPKI, and expired client cert must all fail closed with 403.
	for _, tc := range []struct {
		name string
		cert *tls.Certificate
	}{
		{"missing-cert", nil},
		{"unlisted-spki", &unlistedCert},
		{"expired-client-cert", &expiredCert},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := doDiag("/diagnostics", tc.cert)
			must(t, err)
			resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("%s: status=%d want 403", tc.name, resp.StatusCode)
			}
		})
	}

	// Disabled diagnostics (no DiagnosticsSPKIs configured) must fail closed with 403 even with a client cert.
	disabledSrv, err := NewServer(ServerConfig{Network: n.Pin.Network, Pin: pin, Trust: Trust{Pin: n.Pin.Authority, Root: n.Root}})
	must(t, err)
	dl := newPipeListener()
	go disabledSrv.Serve(dl, cert)
	t.Cleanup(func() { disabledSrv.Close(); dl.Close() })
	cfg := TLSConfig()
	cfg.InsecureSkipVerify = true
	cfg.Certificates = []tls.Certificate{allowedCert}
	tr := &http.Transport{TLSClientConfig: cfg, DialContext: dl.dial, ForceAttemptHTTP2: false, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr}).Get("https://relay.invalid/diagnostics")
	must(t, err)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("disabled diagnostics: status=%d want 403", resp.StatusCode)
	}
}
