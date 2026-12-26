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
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ndx-au/ndx-ip/internal/telemetry"
)

func makeDiagClientCert(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	check(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(99),
		DNSNames:     []string{"metrics-client.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(nil, tmpl, tmpl, pub, priv)
	check(t, err)
	leaf, err := x509.ParseCertificate(der)
	check(t, err)
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, hex.EncodeToString(sum[:])
}

func TestRelayCLIMetricsAndStructuredJSONLogs(t *testing.T) {
	f := newRelayFixture(t)
	trustPath := filepath.Join(f.dir, "trust.json")
	check(t, os.WriteFile(trustPath, f.trustBin, 0600))
	diagCert, diagSPKIHex := makeDiagClientCert(t)

	// Known-bad control: invalid --log-format or --log-level fails closed before listening.
	for _, badFlag := range [][]string{{"--log-format", "xml"}, {"--log-level", "verbose"}} {
		args := append([]string{
			"serve", "--listen", "127.0.0.1:0",
			"--tls-cert", f.certPath, "--tls-key", f.keyPath,
			"--pin", hex.EncodeToString(f.pin[:]),
			"--network", hex.EncodeToString(f.network[:]),
			"--trust", trustPath,
		}, badFlag...)
		if err := runWithOptions(t.Context(), args, runOptions{errOut: &bytes.Buffer{}}); err == nil {
			t.Fatalf("expected error for %v", badFlag)
		}
	}

	var logBuf bytes.Buffer
	addrCh := make(chan net.Addr, 1)
	reloadCh := make(chan struct{}, 2)
	reloaded := make(chan error, 2)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- runWithOptions(ctx, []string{
			"serve", "--listen", "127.0.0.1:0",
			"--tls-cert", f.certPath, "--tls-key", f.keyPath,
			"--pin", hex.EncodeToString(f.pin[:]),
			"--network", hex.EncodeToString(f.network[:]),
			"--trust", trustPath,
			"--diagnostics-spki", diagSPKIHex,
			"--log-format", "json", "--log-level", "info",
		}, runOptions{
			errOut:   &logBuf,
			onListen: func(a net.Addr) { addrCh <- a },
			reloadCh: reloadCh,
			onReload: func(err error) { reloaded <- err },
		})
	}()

	addr := <-addrCh
	hc := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS13,
				CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768},
				InsecureSkipVerify: true,
				Certificates:       []tls.Certificate{diagCert},
			},
		},
		Timeout: 3 * time.Second,
	}

	resp, err := hc.Get("https://" + addr.String() + "/metrics")
	check(t, err)
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	check(t, err)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != telemetry.ContentType {
		t.Fatalf("metrics response status=%d ct=%q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	if !strings.Contains(string(body), "ndx_relay_trust_revision 1") {
		t.Fatalf("unexpected metrics body:\n%s", string(body))
	}

	// Trigger a valid reload and then a malformed reload so slog logs both paths.
	reloadCh <- struct{}{}
	if err := <-reloaded; err != nil {
		t.Fatalf("valid reload failed: %v", err)
	}
	check(t, os.WriteFile(trustPath, []byte("{bad"), 0600))
	reloadCh <- struct{}{}
	if err := <-reloaded; err == nil {
		t.Fatal("expected malformed trust reload to fail")
	}

	cancel()
	check(t, <-done)

	rawLogs := strings.TrimSpace(logBuf.String())
	if rawLogs == "" {
		t.Fatal("expected JSON logs")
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
		if entry["daemon"] != "ndx-relay" {
			t.Fatalf("daemon = %v, want ndx-relay", entry["daemon"])
		}
		if msg, ok := entry["msg"].(string); ok {
			msgs[msg] = true
		}
	}
	for _, want := range []string{"relay starting", "trust reloaded", "trust reload failed", "relay draining", "relay shutting down"} {
		if !msgs[want] {
			t.Fatalf("missing expected log event %q in:\n%s", want, rawLogs)
		}
	}
	if strings.Contains(rawLogs, "BEGIN PRIVATE KEY") {
		t.Fatal("private key material leaked into relay logs")
	}
}
