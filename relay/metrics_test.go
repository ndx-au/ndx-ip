// SPDX-License-Identifier: Apache-2.0

package relay

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ndx-au/ndx-ip/core/crypto"
	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/enrollment"
	"github.com/ndx-au/ndx-ip/internal/telemetry"
)

func parseRelayProm(t *testing.T, body string) map[string]string {
	t.Helper()
	out := make(map[string]string)
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			t.Fatalf("malformed prometheus line: %q", line)
		}
		out[fields[0]] = fields[1]
	}
	return out
}

func TestServerMetricsAuthAndCounters(t *testing.T) {
	now := unix() - 5
	n, err := enrollment.Init(now)
	must(t, err)
	aID, err := n.Enroll("default", "alpha", now)
	must(t, err)
	bID, err := n.Enroll("default", "beta", now)
	must(t, err)
	cID, err := n.Enroll("default", "gamma", now)
	must(t, err)
	must(t, n.Grant("alpha", "beta", now))

	cert, pin := selfSignedServerCert(t)
	diagCert, diagSPKI, _ := selfSignedClientCert(t, time.Now().Add(-time.Minute), time.Now().Add(time.Hour))
	outsiderCert, _, _ := selfSignedClientCert(t, time.Now().Add(-time.Minute), time.Now().Add(time.Hour))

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

	trust := Trust{
		Pin:       n.Pin.Authority,
		Root:      n.Root,
		Operators: []Operator{{Key: site.Operator, Cert: site.Cert, Lease: leaseRaw}},
	}
	devOrder := []w.ID{w.ID(aID), w.ID(bID), w.ID(cID)}
	keys := map[w.ID]crypto.KeyPair{}
	for i, node := range n.Nodes {
		trust.Devices = append(trust.Devices, Enrollment{Genesis: node.Genesis, Node: node.Node})
		k, err := crypto.NewEd25519FromSeed(node.Seed)
		must(t, err)
		keys[devOrder[i]] = k
	}
	makeGrant := func(dev w.ID, rate w.Port, peers ...w.ID) w.Record {
		sorted := append([]w.ID(nil), peers...)
		slices.SortFunc(sorted, func(a, b w.ID) int { return bytes.Compare(a[:], b[:]) })
		g, err := op.Sign(w.Body{
			Kind: 39, Suite: 1, Sequence: 1, Start: now, End: now + 60,
			Fields: w.RelayGrant{Network: n.Pin.Network, Device: dev, Server: pin, PoP: keys[dev].Public()[0], Peers: sorted, Rate: rate},
		})
		must(t, err)
		return g
	}

	// Known-bad control: server with no DiagnosticsSPKIs rejects GET /metrics with 403.
	t.Run("unconfigured-spki-rejected", func(t *testing.T) {
		srv, err := NewServer(ServerConfig{Network: n.Pin.Network, Pin: pin, Trust: trust})
		must(t, err)
		l := newPipeListener()
		go srv.Serve(l, cert)
		t.Cleanup(func() { srv.Close(); l.Close() })

		hc := &http.Client{
			Transport: &http.Transport{
				DialContext: l.dial,
				TLSClientConfig: &tls.Config{
					MinVersion:         tls.VersionTLS13,
					CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768},
					InsecureSkipVerify: true,
					Certificates:       []tls.Certificate{diagCert},
				},
			},
			Timeout: 3 * time.Second,
		}
		resp, err := hc.Get("https://relay.invalid/metrics")
		must(t, err)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("unconfigured /metrics status = %d, want 403", resp.StatusCode)
		}
	})

	srv, err := NewServer(ServerConfig{
		Network:          n.Pin.Network,
		Pin:              pin,
		Trust:            trust,
		DiagnosticsSPKIs: []w.ID{diagSPKI},
	})
	must(t, err)
	l := newPipeListener()
	go srv.Serve(l, cert)
	t.Cleanup(func() { srv.Close(); l.Close() })

	makeDiagHTTP := func(clientCert tls.Certificate) *http.Client {
		return &http.Client{
			Transport: &http.Transport{
				DialContext: l.dial,
				TLSClientConfig: &tls.Config{
					MinVersion:         tls.VersionTLS13,
					CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768},
					InsecureSkipVerify: true,
					Certificates:       []tls.Certificate{clientCert},
				},
			},
			Timeout: 3 * time.Second,
		}
	}

	// Known-bad control: unauthorized SPKI fails closed with HTTP 403.
	unauthResp, err := makeDiagHTTP(outsiderCert).Get("https://relay.invalid/metrics")
	must(t, err)
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusForbidden {
		t.Fatalf("unauthorized /metrics status = %d, want 403", unauthResp.StatusCode)
	}

	// Trigger a handshake failure (missing subprotocol on /v1/relay).
	badHS, err := makeDiagHTTP(diagCert).Get("https://relay.invalid/v1/relay")
	must(t, err)
	badHS.Body.Close()
	if badHS.StatusCode != http.StatusForbidden {
		t.Fatalf("bad /v1/relay status = %d, want 403", badHS.StatusCode)
	}

	// Trigger a reload error.
	if err := srv.ReloadTrust(Trust{}); err == nil {
		t.Fatal("expected empty Trust reload to fail")
	}

	// Connect alpha (rate=1/s, peer beta) and gamma (peer beta, NOT alpha) to trigger drops.
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cA, err := NewClient(ClientConfig{
		URL: "wss://relay.invalid/v1/relay", Pin: pin, Key: keys[w.ID(aID)],
		Grant:       func(context.Context) (w.Record, error) { return makeGrant(w.ID(aID), 1, w.ID(bID)), nil },
		DialContext: l.dial,
	})
	must(t, err)
	must(t, cA.Connect(ctx))
	t.Cleanup(func() { _ = cA.Close() })

	cC, err := NewClient(ClientConfig{
		URL: "wss://relay.invalid/v1/relay", Pin: pin, Key: keys[w.ID(cID)],
		Grant:       func(context.Context) (w.Record, error) { return makeGrant(w.ID(cID), 10, w.ID(bID)), nil },
		DialContext: l.dial,
	})
	must(t, err)
	must(t, cC.Connect(ctx))
	t.Cleanup(func() { _ = cC.Close() })

	// 1. Send from alpha to unknown handle -> unknown_dest drop (also uses alpha's 1/s rate budget).
	must(t, cA.Send(ctx, w.Nonce{9, 9, 9}, []byte("unknown")))
	// 2. Immediately send again from alpha in same second -> rate_limit drop.
	must(t, cA.Send(ctx, cC.Handle(), []byte("rate-limited")))
	// 3. Send from gamma to alpha -> unauthorized drop (alpha & gamma are not mutually authorized).
	must(t, cC.Send(ctx, cA.Handle(), []byte("unauth")))

	// Poll metrics briefly until the server read loops process the three frames.
	diagHTTP := makeDiagHTTP(diagCert)
	deadline := time.Now().Add(3 * time.Second)
	var samples map[string]string
	var rawText string
	for time.Now().Before(deadline) {
		resp, err := diagHTTP.Get("https://relay.invalid/metrics")
		must(t, err)
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			t.Fatalf("/metrics status = %d, want 200", resp.StatusCode)
		}
		if ct := resp.Header.Get("Content-Type"); ct != telemetry.ContentType {
			resp.Body.Close()
			t.Fatalf("Content-Type = %q, want %q", ct, telemetry.ContentType)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		must(t, err)
		rawText = string(body)
		samples = parseRelayProm(t, rawText)
		u, _ := strconv.Atoi(samples[`ndx_relay_forwarding_drops_total{reason="unknown_dest"}`])
		r, _ := strconv.Atoi(samples[`ndx_relay_forwarding_drops_total{reason="rate_limit"}`])
		un, _ := strconv.Atoi(samples[`ndx_relay_forwarding_drops_total{reason="unauthorized"}`])
		if u >= 1 && r >= 1 && un >= 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	required := []string{
		"ndx_relay_active_sessions",
		"ndx_relay_active_connections",
		"ndx_relay_trust_revision",
		"ndx_relay_draining",
		"ndx_relay_cert_not_after_unix",
		"ndx_relay_last_reload_unix",
		"ndx_relay_reload_errors_total",
		"ndx_relay_handshake_failures_total",
		`ndx_relay_forwarding_drops_total{reason="invalid_session"}`,
		`ndx_relay_forwarding_drops_total{reason="queue_full"}`,
		`ndx_relay_forwarding_drops_total{reason="rate_limit"}`,
		`ndx_relay_forwarding_drops_total{reason="unauthorized"}`,
		`ndx_relay_forwarding_drops_total{reason="unknown_dest"}`,
	}
	for _, k := range required {
		if _, ok := samples[k]; !ok {
			t.Fatalf("missing metric %q in:\n%s", k, rawText)
		}
	}
	if samples["ndx_relay_active_sessions"] != "2" {
		t.Fatalf("active_sessions = %s, want 2", samples["ndx_relay_active_sessions"])
	}
	if samples["ndx_relay_reload_errors_total"] != "1" {
		t.Fatalf("reload_errors_total = %s, want 1", samples["ndx_relay_reload_errors_total"])
	}
	if samples["ndx_relay_handshake_failures_total"] != "1" {
		t.Fatalf("handshake_failures_total = %s, want 1", samples["ndx_relay_handshake_failures_total"])
	}
	if samples[`ndx_relay_forwarding_drops_total{reason="unknown_dest"}`] != "1" ||
		samples[`ndx_relay_forwarding_drops_total{reason="rate_limit"}`] != "1" ||
		samples[`ndx_relay_forwarding_drops_total{reason="unauthorized"}`] != "1" {
		t.Fatalf("unexpected drop counters:\n%s", rawText)
	}
}
