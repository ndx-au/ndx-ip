// SPDX-License-Identifier: Apache-2.0

package snapshot_test

import (
	"context"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ndx-au/ndx-ip/directory/consensus"
	"github.com/ndx-au/ndx-ip/directory/snapshot"
	"github.com/ndx-au/ndx-ip/directory/state"
	"github.com/ndx-au/ndx-ip/internal/telemetry"
)

func parsePromSamples(t *testing.T, body string) map[string]string {
	t.Helper()
	out := make(map[string]string)
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			t.Fatalf("malformed prometheus sample line: %q", line)
		}
		out[fields[0]] = fields[1]
	}
	return out
}

type metricsRaftBus struct {
	mu    sync.RWMutex
	nodes map[uint64]*consensus.Node
}

type metricsRaftLink struct {
	bus *metricsRaftBus
	id  uint64
}

func (l *metricsRaftLink) Send(to uint64, raw []byte) {
	cp := append([]byte(nil), raw...)
	go func() {
		l.bus.mu.RLock()
		target := l.bus.nodes[to]
		l.bus.mu.RUnlock()
		if target != nil {
			_ = target.Receive(context.Background(), l.id, cp)
		}
	}()
}

func TestDirectoryMetricsMode2AndKnownBadControl(t *testing.T) {
	f := setup(t, 2)
	serverCert, adminID := cert(t)
	outsiderCert, _ := cert(t)
	roots := x509.NewCertPool()
	roots.AddCert(serverCert.Leaf)
	roots.AddCert(outsiderCert.Leaf)

	// Start a 3-node Mode 2 Raft cluster on in-memory transport.
	bus := &metricsRaftBus{nodes: map[uint64]*consensus.Node{}}
	nodes := make([]*consensus.Node, 3)
	stores := make([]*state.Store, 3)
	apis := make([]*snapshot.API, 3)
	ids := []uint64{1, 2, 3}
	for i, id := range ids {
		st := f.open(t)
		stores[i] = st
		link := &metricsRaftLink{bus: bus, id: id}
		node, err := consensus.Start(filepath.Join(t.TempDir(), "raft.db"), id, ids, st, link)
		check(t, err)
		t.Cleanup(func() { _ = node.Close() })
		bus.mu.Lock()
		bus.nodes[id] = node
		bus.mu.Unlock()
		nodes[i] = node
		apis[i] = &snapshot.API{
			Mode:         2,
			RaftID:       id,
			Leader:       node.Leader,
			AppliedIndex: node.AppliedIndex,
			CertExpiry:   func() int64 { return serverCert.Leaf.NotAfter.Unix() },
			Store:        st,
			Writer:       node,
			Admins:       map[[32]byte]bool{adminID: true},
		}
	}

	// Wait for leader election.
	deadline := time.Now().Add(5 * time.Second)
	leaderIdx := -1
	for time.Now().Before(deadline) {
		for i, n := range nodes {
			if n.Leader() == uint64(i+1) {
				leaderIdx = i
				break
			}
		}
		if leaderIdx >= 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if leaderIdx < 0 {
		t.Fatal("raft cluster failed to elect leader")
	}

	// Commit one mutation so generation and applied index advance.
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	check(t, nodes[leaderIdx].Submit(ctx, f.mutation(t)))

	// Serve leader API over in-memory hybrid mTLS pipe.
	p := &pipes{ch: make(chan net.Conn), done: make(chan struct{})}
	srv := &http.Server{Handler: apis[leaderIdx], TLSConfig: consensus.TLS(serverCert, roots)}
	go srv.ServeTLS(p, "", "")
	t.Cleanup(func() { _ = srv.Close() })

	adminClient := &http.Client{
		Transport: &http.Transport{DialContext: p.dial, TLSClientConfig: consensus.TLS(serverCert, roots), ForceAttemptHTTP2: true},
		Timeout:   3 * time.Second,
	}
	defer adminClient.CloseIdleConnections()

	outsiderClient := &http.Client{
		Transport: &http.Transport{DialContext: p.dial, TLSClientConfig: consensus.TLS(outsiderCert, roots), ForceAttemptHTTP2: true},
		Timeout:   3 * time.Second,
	}
	defer outsiderClient.CloseIdleConnections()

	// Known-bad control: unauthorized SPKI must fail closed with HTTP 403.
	resp, err := outsiderClient.Get("https://directory.example/v3/metrics")
	check(t, err)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unauthorized /v3/metrics status = %d, want 403", resp.StatusCode)
	}

	// Trigger a failed submission (bad expected_generation query) to verify submissions_failed counter.
	badReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://directory.example/v3/records?expected_generation=bad", strings.NewReader(""))
	check(t, err)
	badResp, err := adminClient.Do(badReq)
	check(t, err)
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad submission status = %d, want 400", badResp.StatusCode)
	}

	// Authorized scrape must return 200 and Prometheus 0.0.4 text exposition.
	okResp, err := adminClient.Get("https://directory.example/v3/metrics")
	check(t, err)
	defer okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("authorized /v3/metrics status = %d, want 200", okResp.StatusCode)
	}
	if ct := okResp.Header.Get("Content-Type"); ct != telemetry.ContentType {
		t.Fatalf("Content-Type = %q, want %q", ct, telemetry.ContentType)
	}
	if cc := okResp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", cc)
	}
	raw, err := io.ReadAll(okResp.Body)
	check(t, err)
	samples := parsePromSamples(t, string(raw))

	required := []string{
		"ndx_ipd_mode",
		"ndx_ipd_generation",
		"ndx_ipd_raft_leader_id",
		"ndx_ipd_raft_is_leader",
		"ndx_ipd_raft_applied_index",
		"ndx_ipd_viewers",
		"ndx_ipd_admins",
		"ndx_ipd_cert_not_after_unix",
		"ndx_ipd_auth_failures_total",
		"ndx_ipd_submissions_failed_total",
	}
	for _, metric := range required {
		if _, ok := samples[metric]; !ok {
			t.Fatalf("missing metric %q in:\n%s", metric, string(raw))
		}
	}
	if samples["ndx_ipd_mode"] != "2" {
		t.Fatalf("ndx_ipd_mode = %s, want 2", samples["ndx_ipd_mode"])
	}
	if samples["ndx_ipd_generation"] != "1" {
		t.Fatalf("ndx_ipd_generation = %s, want 1", samples["ndx_ipd_generation"])
	}
	if samples["ndx_ipd_raft_leader_id"] != strconv.FormatUint(uint64(leaderIdx+1), 10) {
		t.Fatalf("ndx_ipd_raft_leader_id = %s, want %d", samples["ndx_ipd_raft_leader_id"], leaderIdx+1)
	}
	if samples["ndx_ipd_raft_is_leader"] != "1" {
		t.Fatalf("ndx_ipd_raft_is_leader = %s, want 1", samples["ndx_ipd_raft_is_leader"])
	}
	applied, err := strconv.ParseUint(samples["ndx_ipd_raft_applied_index"], 10, 64)
	check(t, err)
	if applied < 2 {
		t.Fatalf("ndx_ipd_raft_applied_index = %d, want >= 2", applied)
	}
	if samples["ndx_ipd_auth_failures_total"] != "1" {
		t.Fatalf("ndx_ipd_auth_failures_total = %s, want 1", samples["ndx_ipd_auth_failures_total"])
	}
	if samples["ndx_ipd_submissions_failed_total"] != "1" {
		t.Fatalf("ndx_ipd_submissions_failed_total = %s, want 1", samples["ndx_ipd_submissions_failed_total"])
	}
	if samples["ndx_ipd_cert_not_after_unix"] != strconv.FormatInt(serverCert.Leaf.NotAfter.Unix(), 10) {
		t.Fatalf("ndx_ipd_cert_not_after_unix = %s, want %d", samples["ndx_ipd_cert_not_after_unix"], serverCert.Leaf.NotAfter.Unix())
	}
}
