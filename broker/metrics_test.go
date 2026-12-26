// SPDX-License-Identifier: Apache-2.0

package broker

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/enrollment"
	"github.com/ndx-au/ndx-ip/internal/telemetry"
	"github.com/ndx-au/ndx-ip/overlay/transport"
)

func TestBrokerMetricsEndpointAndCounters(t *testing.T) {
	now := uint64(time.Now().Unix()) - 5
	n, err := enrollment.Init(now)
	check(t, err)
	readerID, err := n.Enroll("default", "reader", now)
	check(t, err)
	_, err = n.Enroll("default", "provider", now)
	check(t, err)
	check(t, n.Grant("reader", "provider", now))
	bundle, err := n.Build(now)
	check(t, err)

	eng, err := transport.Open(transport.Config{
		Device: w.ID(readerID),
		WG:     n.Nodes[0].WG,
		TLS:    n.Nodes[0].TLS,
		Pin:    n.Pin,
	}, bundle)
	check(t, err)
	defer eng.Close()

	var renewals atomic.Uint64
	renewals.Store(3)

	srv := New(eng)
	srv.Diagnostics = func() Status {
		return Status{
			ActiveStream:     "https://dir.example/v3/stream",
			Generation:       1,
			LastUpdateUnix:   1700000000,
			CertNotAfterUnix: 1900000000,
			RelayConnected:   true,
			GrantExpiresUnix: 1800000000,
			Stale:            false,
		}
	}
	srv.RenewalFailures = renewals.Load

	// 1. Successful identity request.
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, prefix+"identity", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("identity status = %d", rec.Code)
	}

	// 2. Failed call request (missing nonce -> 403 REPLAY).
	recErr := httptest.NewRecorder()
	srv.ServeHTTP(recErr, httptest.NewRequestWithContext(context.Background(), http.MethodPost, prefix+"call", bytes.NewReader([]byte(`{}`))))
	if recErr.Code != http.StatusForbidden {
		t.Fatalf("unauthenticated call status = %d, want 403", recErr.Code)
	}

	// 3. Scrape /broker/v1/metrics.
	mrec := httptest.NewRecorder()
	srv.ServeHTTP(mrec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, prefix+"metrics", nil))
	if mrec.Code != http.StatusOK {
		t.Fatalf("metrics status = %d, want 200", mrec.Code)
	}
	if ct := mrec.Header().Get("Content-Type"); ct != telemetry.ContentType {
		t.Fatalf("Content-Type = %q, want %q", ct, telemetry.ContentType)
	}
	if cc := mrec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", cc)
	}
	body, err := io.ReadAll(mrec.Body)
	check(t, err)
	text := string(body)

	for _, want := range []string{
		"ndx_netd_generation 1",
		"ndx_netd_stale 0",
		"ndx_netd_peers 1",
		"ndx_netd_relay_connected 1",
		"ndx_netd_cert_not_after_unix 1900000000",
		"ndx_netd_relay_grant_expires_unix 1800000000",
		"ndx_netd_handshake_failures_total 0",
		"ndx_netd_renewal_failures_total 3",
		`ndx_netd_broker_requests_total{endpoint="identity",result="ok"} 1`,
		`ndx_netd_broker_requests_total{endpoint="call",result="error"} 1`,
		`ndx_netd_broker_requests_total{endpoint="metrics",result="ok"} 1`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q in metrics:\n%s", want, text)
		}
	}
}
