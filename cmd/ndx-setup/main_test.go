// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ndx-au/ndx-ip/internal/version"
)

func TestCommandsDoNotOpenAuthority(t *testing.T) {
	cfg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfg)
	t.Setenv("HOME", cfg)
	var out bytes.Buffer
	if err := run(t.Context(), []string{"--version"}, &out); err != nil || out.String() != "ndx-setup "+version.Version+"\n" {
		t.Fatalf("version output %q, err %v", out.String(), err)
	}
	for _, args := range [][]string{{"-port", "65536"}, {"inventory"}, {"demo", "unknown"}, {"serve"}} {
		if err := run(t.Context(), args, io.Discard); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
	if entries, err := os.ReadDir(cfg); err != nil || len(entries) != 0 {
		t.Fatal("command touched profile")
	}
}

// Launch through the same flags as the binary, then exercise the web adapter
// without starting any host services or opening a LAN listener.
func TestWizard(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	dir := filepath.Join(t.TempDir(), "profile")
	reader, writer := io.Pipe()
	defer reader.Close()
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, []string{"-dir", dir, "-no-browser"}, writer)
		writer.Close()
	}()
	line, err := bufio.NewReader(reader).ReadString('\n')
	if err != nil {
		t.Fatalf("no launch URL: %v", <-done)
	}
	launch, err := url.Parse(strings.TrimSpace(line))
	if err != nil || launch.Hostname() != "127.0.0.1" || launch.Fragment == "" {
		t.Fatal("expected private one-use URL")
	}
	origin := launch.Scheme + "://" + launch.Host
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Timeout: 5 * time.Second}
	defer client.CloseIdleConnections()
	var csrf string
	call := func(route, body string, want int) []byte {
		t.Helper()
		method := "POST"
		if body == "" {
			method = "GET"
		}
		req, err := http.NewRequestWithContext(ctx, method, origin+"/api/setup/v1/"+route, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Origin", origin)
		req.Header.Set("X-Setup-CSRF", csrf)
		req.Header.Set("Content-Type", "application/json")
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("%s status %d, want %d", route, res.StatusCode, want)
		}
		raw, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	call("state", "", 401)
	if err := json.Unmarshal(call("session", launch.Fragment, 200), &csrf); err != nil {
		t.Fatal(err)
	}
	call("session", launch.Fragment, 401)
	call("action/create", `{"name":"demo","device":"lab","site":"home"}`, 400)
	call("action/create", `{"confirm":true,"name":"demo","device":"lab","site":"home","dir":"/"}`, 400)
	call("action/install", `{"confirm":true}`, 400)
	raw := call("action/create", `{"confirm":true,"name":"demo","device":"lab","site":"home"}`, 200)
	var current state
	if err := json.Unmarshal(raw, &current); err != nil || current.Profile.Phase != "backup" || current.Dir != dir {
		t.Fatal("profile creation did not reach recovery")
	}
	for _, forbidden := range []string{"Issuer", "ControlKey", "WG", "TLS", "Shares"} {
		if bytes.Contains(raw, []byte(`"`+forbidden+`"`)) {
			t.Errorf("private field %s exposed", forbidden)
		}
	}
	call("action/backup", `{"confirm":true}`, 200)
	call("action/restart", `{}`, 400)
	call("action/install", `{}`, 400)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
