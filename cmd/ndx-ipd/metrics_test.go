// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ndx-au/ndx-ip/core/identity"
	"github.com/ndx-au/ndx-ip/enrollment"
)

func TestStructuredLogsAndInvalidLogFlags(t *testing.T) {
	now := uint64(time.Now().Unix()) - 5
	n, err := enrollment.Init(now)
	check(t, err)
	dir := t.TempDir()
	certPath, keyPath, caPEM, spkiHex := makeTestCertFiles(t, dir)
	b := bootstrap{
		Pin:           n.Pin,
		DirectorySeed: n.Offline,
		CA:            caPEM,
		Admins:        []string{spkiHex},
		Viewers:       map[string]string{strings.Repeat("cd", 32): identity.DeviceID{1}.String()},
	}
	b.Pin.OnlineMode = 1
	raw, err := json.Marshal(b)
	check(t, err)
	bootPath := filepath.Join(dir, "boot.json")
	check(t, os.WriteFile(bootPath, raw, 0600))

	// Known-bad controls: invalid --log-format or --log-level fails closed before opening DB.
	for _, badArgs := range [][]string{
		{"--log-format", "yaml"},
		{"--log-level", "trace"},
	} {
		dataDir := filepath.Join(t.TempDir(), "unused")
		args := append([]string{
			"serve", "--mode", "1", "--data-dir", dataDir,
			"--listen", "127.0.0.1:0", "--tls-cert", certPath, "--tls-key", keyPath,
			"--bootstrap", bootPath,
		}, badArgs...)
		if err := runWith(t.Context(), args, &bytes.Buffer{}); err == nil {
			t.Fatalf("expected error for %v", badArgs)
		}
		if _, err := os.Stat(dataDir); !os.IsNotExist(err) {
			t.Fatalf("data-dir created despite invalid log flag %v", badArgs)
		}
	}

	// Valid JSON structured logging emits valid JSON lines and never leaks DirectorySeed.
	var logBuf bytes.Buffer
	dataDir := filepath.Join(dir, "data")
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	err = runWith(ctx, []string{
		"serve", "--mode", "1", "--data-dir", dataDir,
		"--listen", "127.0.0.1:0", "--tls-cert", certPath, "--tls-key", keyPath,
		"--bootstrap", bootPath, "--log-format", "json", "--log-level", "info",
	}, &logBuf)
	check(t, err)

	logs := strings.TrimSpace(logBuf.String())
	if logs == "" {
		t.Fatal("expected structured JSON logs on stderr")
	}
	lines := strings.Split(logs, "\n")
	sawStartup := false
	for _, line := range lines {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("non-JSON log line %q: %v", line, err)
		}
		for _, k := range []string{"time", "level", "msg", "daemon"} {
			if _, ok := entry[k]; !ok {
				t.Fatalf("missing key %q in log line %q", k, line)
			}
		}
		if entry["daemon"] != "ndx-ipd" {
			t.Fatalf("unexpected daemon field: %v", entry["daemon"])
		}
		if entry["msg"] == "directory server starting" {
			sawStartup = true
		}
	}
	if !sawStartup {
		t.Fatalf("missing startup log entry in:\n%s", logs)
	}
	for _, secret := range []string{
		hex.EncodeToString(n.Offline),
		base64.StdEncoding.EncodeToString(n.Offline),
		"BEGIN PRIVATE KEY",
	} {
		if strings.Contains(logs, secret) {
			t.Fatalf("secret leaked into ndx-ipd logs")
		}
	}
}
