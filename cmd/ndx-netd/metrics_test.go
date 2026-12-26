// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ndx-au/ndx-ip/enrollment"
	"github.com/ndx-au/ndx-ip/internal/telemetry"
)

func TestNetdMetricsListenLoopbackSlogAndKnownBadControls(t *testing.T) {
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

	dir := t.TempDir()
	check(t, os.Chmod(dir, 0700))
	sockDir, err := os.MkdirTemp("", "n")
	check(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	check(t, os.Chmod(sockDir, 0700))
	statePath := filepath.Join(dir, "state.json")
	bundlePath := filepath.Join(dir, "bundle.ndx")
	sockPath := filepath.Join(sockDir, "s.sock")
	check(t, save(statePath, state{
		DeviceID:  readerID.String(),
		WG:        n.Nodes[0].WG,
		TLS:       n.Nodes[0].TLS,
		Pin:       n.Pin,
		RelaySeed: n.Nodes[0].Seed,
	}))
	check(t, os.WriteFile(bundlePath, bundle, 0600))

	// Known-bad controls: non-loopback --metrics-listen and invalid log flags must
	// fail closed before acquiring the state lock or creating the broker socket.
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"wildcard-v4", []string{"--metrics-listen", "0.0.0.0:9100"}},
		{"wildcard-v6", []string{"--metrics-listen", "[::]:9100"}},
		{"public-ip", []string{"--metrics-listen", "192.0.2.10:9100"}},
		{"hostname", []string{"--metrics-listen", "localhost:9100"}},
		{"bad-log-format", []string{"--log-format", "yaml"}},
		{"bad-log-level", []string{"--log-level", "trace"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{
				"serve", "--state", statePath, "--bundle", bundlePath, "--socket", sockPath,
			}, tc.args...)
			if err := runWith(t.Context(), args, runOpts{logOut: &bytes.Buffer{}}); err == nil {
				t.Fatalf("expected %s to fail closed", tc.name)
			}
			if _, err := os.Stat(sockPath); !os.IsNotExist(err) {
				t.Fatalf("socket created despite rejected flag %s", tc.name)
			}
			if _, err := os.Stat(statePath + ".lock"); !os.IsNotExist(err) {
				t.Fatalf("lock file created despite rejected flag %s", tc.name)
			}
		})
	}

	// Valid loopback --metrics-listen + JSON structured logging.
	var logBuf bytes.Buffer
	metricsAddrCh := make(chan net.Addr, 1)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- runWith(ctx, []string{
			"serve", "--state", statePath, "--bundle", bundlePath, "--socket", sockPath,
			"--metrics-listen", "127.0.0.1:0",
			"--log-format", "json", "--log-level", "info",
		}, runOpts{
			logOut:          &logBuf,
			onMetricsListen: func(a net.Addr) { metricsAddrCh <- a },
		})
	}()

	var metricsAddr net.Addr
	select {
	case metricsAddr = <-metricsAddrCh:
	case err := <-done:
		t.Fatalf("ndx-netd exited early: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for --metrics-listen")
	}

	httpClient := &http.Client{Timeout: 3 * time.Second}
	resp, err := httpClient.Get("http://" + metricsAddr.String() + "/metrics")
	check(t, err)
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	check(t, err)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != telemetry.ContentType {
		t.Fatalf("loopback /metrics status=%d ct=%q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	text := string(body)
	for _, want := range []string{
		"ndx_netd_generation 1",
		"ndx_netd_stale 0",
		"ndx_netd_peers 1",
		"ndx_netd_relay_connected 0",
		"ndx_netd_handshake_failures_total 0",
		"ndx_netd_renewal_failures_total 0",
		`ndx_netd_broker_requests_total{endpoint="identity",result="ok"} 0`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q in loopback /metrics:\n%s", want, text)
		}
	}

	// Broker control endpoints MUST NOT be exposed on --metrics-listen.
	for _, controlPath := range []string{"/broker/v1/identity", "/broker/v1/call", "/broker/v1/diagnostics"} {
		ctrlResp, err := httpClient.Get("http://" + metricsAddr.String() + controlPath)
		check(t, err)
		ctrlResp.Body.Close()
		if ctrlResp.StatusCode != http.StatusNotFound {
			t.Fatalf("control endpoint %s on metrics listener returned %d, want 404", controlPath, ctrlResp.StatusCode)
		}
	}

	// Unix socket GET /broker/v1/metrics must also work cleanly.
	unixClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
			},
		},
		Timeout: 3 * time.Second,
	}
	uResp, err := unixClient.Get("http://broker/broker/v1/metrics")
	check(t, err)
	uBody, err := io.ReadAll(uResp.Body)
	uResp.Body.Close()
	check(t, err)
	if uResp.StatusCode != http.StatusOK || uResp.Header.Get("Content-Type") != telemetry.ContentType {
		t.Fatalf("unix /broker/v1/metrics status=%d ct=%q", uResp.StatusCode, uResp.Header.Get("Content-Type"))
	}
	if !strings.Contains(string(uBody), `ndx_netd_broker_requests_total{endpoint="metrics",result="ok"} 1`) {
		t.Fatalf("unix /broker/v1/metrics missing metrics counter:\n%s", string(uBody))
	}

	cancel()
	check(t, <-done)

	// Verify structured JSON logs contain required fields and zero key secrets.
	rawLogs := strings.TrimSpace(logBuf.String())
	if rawLogs == "" {
		t.Fatal("expected JSON logs on stderr")
	}
	msgs := map[string]bool{}
	for _, line := range strings.Split(rawLogs, "\n") {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("invalid JSON log line %q: %v", line, err)
		}
		for _, key := range []string{"time", "level", "msg", "daemon"} {
			if _, ok := entry[key]; !ok {
				t.Fatalf("missing key %q in %q", key, line)
			}
		}
		if entry["daemon"] != "ndx-netd" {
			t.Fatalf("daemon = %v, want ndx-netd", entry["daemon"])
		}
		if m, ok := entry["msg"].(string); ok {
			msgs[m] = true
		}
	}
	for _, want := range []string{"netd starting", "initial view loaded", "netd shutting down"} {
		if !msgs[want] {
			t.Fatalf("missing log event %q in:\n%s", want, rawLogs)
		}
	}
	for _, secret := range [][]byte{n.Nodes[0].WG, n.Nodes[0].TLS, n.Nodes[0].Seed} {
		for _, repr := range []string{hex.EncodeToString(secret), base64.StdEncoding.EncodeToString(secret)} {
			if strings.Contains(rawLogs, repr) {
				t.Fatal("private key secret leaked into ndx-netd logs")
			}
		}
	}
}
