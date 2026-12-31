// SPDX-License-Identifier: Apache-2.0

// Package web serves the embedded local setup wizard.
package web

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"sync"
	"time"

	"github.com/ndx-au/ndx-ip/internal/demo"
)

// Backend owns the private profile. Only return display-safe data and errors.
type Backend interface {
	State() any
	Do(ctx context.Context, action string, input json.RawMessage) error
}

//go:embed assets
var assets embed.FS

const api = "/api/setup/v1/"

type Server struct {
	mux                               *http.ServeMux
	origin, cookieName, session, csrf string
	backend                           Backend
	mu                                sync.Mutex
	token                             string
	expires                           time.Time
	practice                          *exercise
	mutation                          sync.Mutex
	stopped                           chan struct{}
	workers                           sync.WaitGroup
}

// New expects the bound IPv4 loopback address including its port. The fragment
// of the launch URL is consumed once, without crossing the HTTP request line.
func New(host string, b Backend) (*Server, string) {
	s := &Server{
		stopped: make(chan struct{}), mux: http.NewServeMux(), origin: "http://" + host, backend: b, token: rand.Text(),
		session: rand.Text(), cookieName: "ndx-" + rand.Text(), csrf: rand.Text(),
		expires: time.Now().Add(10 * time.Minute),
	}
	files, err := fs.Sub(assets, "assets")
	if err != nil {
		panic(err)
	}
	s.mux.Handle("GET /", http.FileServerFS(files))
	s.mux.HandleFunc("POST "+api+"session", s.login)
	s.mux.HandleFunc("GET "+api+"state", func(w http.ResponseWriter, r *http.Request) { respond(w, b.State()) })
	s.mux.HandleFunc("POST "+api+"action/{name}", s.action)
	s.mux.HandleFunc("GET "+api+"events", s.events)
	return s, s.origin + "/#" + s.token
}

// Close cancels active practice and progress streams before HTTP shutdown.
func (s *Server) Close() {
	s.mu.Lock()
	select {
	case <-s.stopped:
	default:
		close(s.stopped)
		if s.practice != nil {
			s.practice.cancel()
		}
	}
	s.mu.Unlock()
	s.workers.Wait()
}

func respond(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'; form-action 'none'")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	origin := r.Header.Get("Origin")
	if "http://"+r.Host != s.origin || (origin != "" || r.Method == "POST") && origin != s.origin {
		http.Error(w, "Invalid setup origin", http.StatusForbidden)
		return
	}
	// Static paths are public. Protect all others before the mux can apply
	// path cleaning or unescaping. Cookies alone cannot isolate loopback ports.
	path := r.URL.Path
	if path == "" || path != "/" && !fs.ValidPath(path[1:]) {
		http.NotFound(w, r)
		return
	}
	_, assetErr := fs.Stat(assets, "assets"+path)
	public := (r.Method == "GET" || r.Method == "HEAD") && (path == "/" || assetErr == nil)
	if !public && path != api+"session" {
		c, err := r.Cookie(s.cookieName)
		s.mu.Lock()
		valid := s.token == "" && time.Now().Before(s.expires)
		s.mu.Unlock()
		if err != nil || !valid || !equal(c.Value, s.session) || !equal(r.Header.Get("X-Setup-CSRF"), s.csrf) {
			http.Error(w, "Allow local cookies in your browser, then restart ndx-setup and use the new local link.", http.StatusUnauthorized)
			return
		}
	}
	s.mux.ServeHTTP(w, r)
}

func equal(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	secret, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 128))
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil || s.token == "" || !time.Now().Before(s.expires) || !equal(string(secret), s.token) {
		http.Error(w, "This link is invalid or expired. Restart ndx-setup for a fresh link.", http.StatusUnauthorized)
		return
	}
	s.token = ""
	s.expires = time.Now().Add(time.Hour)
	http.SetCookie(w, &http.Cookie{Name: s.cookieName, Value: s.session, Path: api, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: 3600})
	respond(w, s.csrf)
}

func (s *Server) action(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8192))
	if err != nil || !json.Valid(data) || data[0] != '{' || r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "Expected a JSON object.", http.StatusBadRequest)
		return
	}
	if !s.mutation.TryLock() {
		http.Error(w, "Another action is running. Refresh before trying again.", http.StatusConflict)
		return
	}
	defer s.mutation.Unlock()
	action := r.PathValue("name")
	switch action {
	case "practice", "advance", "reset":
		s.exerciseAction(w, action)
	default:
		if err := s.backend.Do(r.Context(), action, data); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		respond(w, s.backend.State())
	}
}

// Each exercise pauses the actual transport demo at verified checkpoints. The
// worker never touches a provisioned profile. Time out abandoned exercises.
type exercise struct {
	cancel context.CancelFunc
	next   chan struct{}
	stage  string
}

func (s *Server) exerciseAction(w http.ResponseWriter, action string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.stopped:
		http.Error(w, "Setup has stopped.", http.StatusServiceUnavailable)
		return
	default:
	}
	e := s.practice
	switch action {
	case "reset":
		if e != nil {
			e.cancel()
		}
		s.practice = nil
		respond(w, "idle")
		return
	case "practice":
		if e != nil {
			e.cancel()
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		e = &exercise{cancel: cancel, next: make(chan struct{}, 1), stage: "running"}
		s.practice = e
		s.workers.Go(func() { s.run(ctx, e) })
	case "advance":
		if e == nil || e.stage == "running" || e.stage == "failed" || e.stage == "revoked" {
			http.Error(w, "No pending practice step.", http.StatusConflict)
			return
		}
		e.stage = "running"
		e.next <- struct{}{}
	}
	respond(w, e.stage)
}

func (s *Server) run(ctx context.Context, e *exercise) {
	defer e.cancel()
	err := demo.Practice(ctx, true, func(stage string) error {
		s.mu.Lock()
		e.stage = stage
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-e.next:
			return nil
		}
	})
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		e.stage = "failed"
	} else {
		e.stage = "revoked"
	}
}

// Stream only progress markers. Invitations and profile data are fetched
// separately through the authenticated state endpoint.
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	last := ""
	heartbeats := 0
	for {
		s.mu.Lock()
		stage := "idle"
		if s.practice != nil {
			stage = s.practice.stage
		}
		expired := !time.Now().Before(s.expires)
		s.mu.Unlock()
		if expired {
			return
		}
		if stage != last || heartbeats == 10 {
			if _, err := fmt.Fprintf(w, "data: %s\n\n", stage); err != nil {
				return
			}
			if err := http.NewResponseController(w).Flush(); err != nil {
				return
			}
			last, heartbeats = stage, 0
		}
		select {
		case <-s.stopped:
			return
		case <-r.Context().Done():
			return
		case <-tick.C:
			heartbeats++
		}
	}
}
