// SPDX-License-Identifier: Apache-2.0

package web

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ndx-au/ndx-ip/internal/demo"
)

func TestMain(m *testing.M) {
	// Exercise the same child dispatch used by the production command.
	if len(os.Args) == 3 && os.Args[1] == "demo" && os.Args[2] == "--client" {
		if err := demo.Run(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

type backend struct{ actions int }

func (*backend) State() any { return map[string]any{"profile": map[string]string{"phase": "empty"}} }
func (b *backend) Do(ctx context.Context, action string, input json.RawMessage) error {
	b.actions++
	return nil
}

type session struct {
	s      *Server
	cookie *http.Cookie
	csrf   string
}

func (a session) request(method, path, body string) *http.Request {
	req := httptest.NewRequest(method, a.s.origin+path, strings.NewReader(body))
	req.Header.Set("Origin", a.s.origin)
	req.Header.Set("Content-Type", "application/json")
	if a.cookie != nil {
		req.AddCookie(a.cookie)
		req.Header.Set("X-Setup-CSRF", a.csrf)
	}
	return req
}

func (a session) check(t *testing.T, r *http.Request, status int) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	a.s.ServeHTTP(w, r)
	if w.Code != status {
		t.Fatalf("%s: got %d, want %d: %s", r.URL.Path, w.Code, status, w.Body)
	}
	return w
}

func login(t *testing.T, s *Server, link string) session {
	t.Helper()
	u, err := url.Parse(link)
	if err != nil || u.Fragment == "" || u.RawQuery != "" {
		t.Fatal("expected one-time URL fragment")
	}
	a := session{s: s}
	w := a.check(t, a.request("POST", api+"session", u.Fragment), 200)
	a.cookie = w.Result().Cookies()[0]
	if !a.cookie.Secure || !a.cookie.HttpOnly || a.cookie.SameSite != http.SameSiteStrictMode || a.cookie.Path != api {
		t.Fatal("session cookie lacks protection")
	}
	if err = json.Unmarshal(w.Body.Bytes(), &a.csrf); err != nil || a.csrf == "" {
		t.Fatal("missing CSRF token")
	}
	a.check(t, a.request("POST", api+"session", u.Fragment), 401)
	return a
}

func TestLocalSession(t *testing.T) {
	b := &backend{}
	s, link := New("127.0.0.1:7890", b)
	defer s.Close()
	a := session{s: s}
	for _, path := range []string{"/", "/style.css", "/app.js", "/network.svg", "/fonts/PlusJakartaSans.ttf"} {
		w := a.check(t, a.request("GET", path, ""), 200)
		if w.Header().Get("Content-Security-Policy") == "" || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("missing security header")
		}
	}
	for _, path := range []string{"state", "events"} {
		a.check(t, a.request("GET", api+path, ""), 401)
	}
	a.check(t, a.request("POST", api+"session", "wrong"), 401)
	a = login(t, s, link)
	a.check(t, a.request("GET", api+"state", ""), 200)
	for _, mutate := range []func(*http.Request){
		func(r *http.Request) { r.Host = "untrusted.example" },
		func(r *http.Request) { r.Header.Set("Origin", "http://127.0.0.1:8000") },
		func(r *http.Request) { r.Header.Del("Origin") },
	} {
		req := a.request("POST", api+"action/create", "{}")
		mutate(req)
		a.check(t, req, 403)
	}
	req := a.request("POST", api+"action/create", "{}")
	req.Header.Del("X-Setup-CSRF")
	a.check(t, req, 401)
	for _, body := range []string{"", "[1]", strings.Repeat(" ", 8193) + "{}"} {
		a.check(t, a.request("POST", api+"action/create", body), 400)
	}
	if b.actions != 0 {
		t.Fatal("unauthorised mutation")
	}
	a.check(t, a.request("POST", api+"action/create", "{}"), 200)
	if b.actions != 1 {
		t.Fatal("mutation missing")
	}
	s.expires = time.Now().Add(-time.Hour)
	a.check(t, a.request("GET", api+"state", ""), 401)
}

func TestPractice(t *testing.T) {
	b := &backend{}
	ts := httptest.NewUnstartedServer(nil)
	s, link := New(ts.Listener.Addr().String(), b)
	ts.Config.Handler = s
	ts.Start()
	defer ts.Close()
	defer s.Close()
	a := login(t, s, link)
	stream := a.request("GET", api+"events", "")
	stream.RequestURI = ""
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	res, err := ts.Client().Do(stream.WithContext(ctx))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("progress stream missing: %v", res.Status)
	}
	scanner := bufio.NewScanner(res.Body)
	for i, want := range []string{"idle", "enrolled", "granted", "denied", "connected", "revoked", "idle"} {
		switch i {
		case 0:
		case 1:
			a.check(t, a.request("POST", api+"action/practice", "{}"), 200)
		case 6:
			a.check(t, a.request("POST", api+"action/reset", "{}"), 200)
		default:
			a.check(t, a.request("POST", api+"action/advance", "{}"), 200)
		}
		for {
			if !scanner.Scan() {
				t.Fatalf("waiting for %s: %v", want, scanner.Err())
			}
			line := scanner.Text()
			if line == "" || line == "data: running" {
				continue
			}
			if line != "data: "+want {
				t.Fatalf("want %s got %s", want, line)
			}
			break
		}
	}
	if b.actions != 0 {
		t.Fatal("practice touched live profile")
	}
}
