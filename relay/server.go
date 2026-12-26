// SPDX-License-Identifier: Apache-2.0

package relay

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	crypto "github.com/ndx-au/ndx-ip/core/crypto"
	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/internal/telemetry"
)

type ServerConfig struct {
	Network, Pin     w.ID
	Trust            Trust
	MaxConnections   int
	DiagnosticsSPKIs []w.ID
	DiagnosticsCAs   *x509.CertPool
	CertNotAfter     func() int64
}

// ServerDiagnostics reports public-only operational state for ndx-relay.
type ServerDiagnostics struct {
	ActiveSessions    int    `json:"active_sessions"`
	ActiveConnections int    `json:"active_connections"`
	TrustRevision     uint64 `json:"trust_revision"`
	Draining          bool   `json:"draining"`
	CertNotAfterUnix  int64  `json:"cert_not_after_unix"`
	LastReloadError   string `json:"last_reload_error"`
	LastReloadUnix    int64  `json:"last_reload_unix"`
}

type Server struct {
	trustMu            sync.Mutex
	revision           uint64
	mu                 sync.Mutex
	cfg                ServerConfig
	trust              *compiledTrust
	sessions           map[w.Nonce]*session
	connections        int
	closed             bool
	draining           bool
	staticCertNotAfter int64
	lastReloadError    string
	lastReloadUnix     int64
	validCrypto        atomic.Uint64
	reloadErrors       atomic.Uint64
	handshakeFailures  atomic.Uint64
	dropRateLimit      atomic.Uint64
	dropQueueFull      atomic.Uint64
	dropUnauthorized   atomic.Uint64
	dropInvalidSession atomic.Uint64
	dropUnknownDest    atomic.Uint64
}
type session struct {
	checkedAt, revision  uint64
	validStart, validEnd uint64
	verified             bool
	ws                   *websocket.Conn
	grant                w.Record
	fields               w.RelayGrant
	handle               w.Nonce
	queue                chan w.RelayFrame
	drain                chan w.RelayFrame
	done                 chan struct{}
	second               uint64
	packets              uint32
	draining             bool
}

func NewServer(c ServerConfig) (*Server, error) {
	if c.Network == (w.ID{}) || c.Pin == (w.ID{}) {
		return nil, denied
	}
	if c.MaxConnections <= 0 {
		c.MaxConnections = 1024
	}
	c.DiagnosticsSPKIs = slices.Clone(c.DiagnosticsSPKIs)
	compiled := c.Trust.compile(c.Network, c.Pin)
	return &Server{cfg: c, trust: compiled, revision: 1, sessions: map[w.Nonce]*session{}}, nil
}

// SetTrust compiles and verifies the replacement snapshot outside s.mu, then
// swaps it and disconnects invalidated sessions before returning.
func (s *Server) SetTrust(t Trust) {
	s.trustMu.Lock()
	defer s.trustMu.Unlock()
	compiled := t.compile(s.cfg.Network, s.cfg.Pin)
	s.applyCompiledTrust(t, compiled, unix(), false)
}

// ReloadTrust compiles and validates t outside s.mu. Invalid or unverifiable
// snapshots (including unparseable, denied, pin-mismatched, or expired roots)
// are rejected fail-closed while leaving the active trust and live sessions
// completely untouched.
func (s *Server) ReloadTrust(t Trust) error {
	s.trustMu.Lock()
	defer s.trustMu.Unlock()
	compiled := t.compile(s.cfg.Network, s.cfg.Pin)
	now := unix()
	if !compiled.rootValid || now < compiled.rootStart || now >= compiled.rootEnd {
		err := w.Fail(w.DENIED, "invalid relay trust")
		s.RecordReloadError(err)
		return err
	}
	s.applyCompiledTrust(t, compiled, now, true)
	return nil
}

// RecordReloadError records a failed external trust reload attempt (such as a
// malformed file on disk) in diagnostics without affecting active trust.
func (s *Server) RecordReloadError(err error) {
	if err == nil {
		return
	}
	s.reloadErrors.Add(1)
	s.mu.Lock()
	s.lastReloadError = err.Error()
	s.lastReloadUnix = time.Now().Unix()
	s.mu.Unlock()
}

func (s *Server) applyCompiledTrust(t Trust, compiled *compiledTrust, now uint64, recordReload bool) {
	var drop []*websocket.Conn
	s.mu.Lock()
	s.cfg.Trust = t
	s.trust = compiled
	s.revision++
	if recordReload {
		s.lastReloadError = ""
		s.lastReloadUnix = time.Now().Unix()
	}
	for h, p := range s.sessions {
		var vg verifiedGrant
		var err error
		if p.draining {
			err = denied
		} else if p.verified {
			vg, err = compiled.revalidate(p.grant, now)
		} else {
			vg, err = compiled.authenticate(p.grant, now)
			if err == nil {
				p.verified = true
			}
		}
		if err != nil {
			delete(s.sessions, h)
			if p.ws != nil {
				drop = append(drop, p.ws)
			}
			continue
		}
		p.revision = s.revision
		p.validStart, p.validEnd = vg.start, vg.end
		p.checkedAt = now
	}
	s.mu.Unlock()
	for _, ws := range drop {
		ws.CloseNow()
	}
}

// Diagnostics returns public-only server status without exposing secrets or
// datagram payloads.
func (s *Server) Diagnostics() ServerDiagnostics {
	var certNotAfter int64
	if s.cfg.CertNotAfter != nil {
		certNotAfter = s.cfg.CertNotAfter()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if certNotAfter == 0 {
		certNotAfter = s.staticCertNotAfter
	}
	return ServerDiagnostics{
		ActiveSessions:    len(s.sessions),
		ActiveConnections: s.connections,
		TrustRevision:     s.revision,
		Draining:          s.draining,
		CertNotAfterUnix:  certNotAfter,
		LastReloadError:   s.lastReloadError,
		LastReloadUnix:    s.lastReloadUnix,
	}
}
func (s *Server) valid(p *session, now uint64) error {
	if p.draining {
		return denied
	}
	if p.revision == s.revision && s.revision != 0 {
		if now < p.validStart || now >= p.validEnd {
			return denied
		}
		p.checkedAt = now
		return nil
	}
	s.validCrypto.Add(1)
	vg, err := s.trust.authenticate(p.grant, now)
	if err != nil {
		return err
	}
	p.verified = true
	p.revision = s.revision
	p.validStart, p.validEnd = vg.start, vg.end
	p.checkedAt = now
	return nil
}
func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	for h, p := range s.sessions {
		delete(s.sessions, h)
		if p.ws != nil {
			p.ws.CloseNow()
		}
	}
	return nil
}

// Drain stops forwarding on currently connected sessions and enqueues type-6
// DRAIN notices. Clients may reconnect with fresh grants after the backoff.
func (s *Server) Drain(delay uint64) {
	s.drainSessions(delay, false)
}

// DrainAndWait marks the server as draining (rejecting new /v1/relay requests
// with HTTP 503), enqueues type-6 DRAIN notices on every active session, and
// waits until active session writers flush DRAIN and exit or ctx expires.
func (s *Server) DrainAndWait(ctx context.Context, delay uint64) {
	waiters := s.drainSessions(delay, true)
	for _, done := range waiters {
		select {
		case <-done:
		case <-ctx.Done():
			return
		}
	}
}

func (s *Server) drainSessions(delay uint64, terminal bool) []chan struct{} {
	delay = max(1, min(60, delay))
	frame := control(6, uint64(1), delay)
	s.mu.Lock()
	defer s.mu.Unlock()
	if terminal {
		s.draining = true
	}
	waiters := make([]chan struct{}, 0, len(s.sessions))
	for _, p := range s.sessions {
		p.draining = true
		if p.done != nil {
			waiters = append(waiters, p.done)
		}
		if p.drain != nil {
			select {
			case p.drain <- frame:
			default:
			}
		} else {
			select {
			case p.queue <- frame:
			default:
				if p.ws != nil {
					p.ws.CloseNow()
				}
			}
		}
	}
	return waiters
}

func (s *Server) tlsConfig(getCert func(*tls.ClientHelloInfo) (*tls.Certificate, error)) *tls.Config {
	cfg := TLSConfig()
	cfg.GetCertificate = getCert
	if len(s.cfg.DiagnosticsSPKIs) > 0 {
		cfg.ClientAuth = tls.RequestClientCert
	}
	return cfg
}

// Serve accepts an injectable listener with a static certificate; callers own
// listener shutdown.
func (s *Server) Serve(l net.Listener, cert tls.Certificate) error {
	if cert.Leaf == nil && len(cert.Certificate) > 0 {
		if leaf, err := x509.ParseCertificate(cert.Certificate[0]); err == nil {
			cert.Leaf = leaf
		}
	}
	if cert.Leaf != nil {
		s.mu.Lock()
		s.staticCertNotAfter = cert.Leaf.NotAfter.Unix()
		s.mu.Unlock()
	}
	c := cert
	return s.ServeTLS(l, func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &c, nil })
}

// ServeTLS serves mandatory hybrid TLS 1.3 with dynamic certificate retrieval
// (for example via internal/tlsreload) so live cert rotation takes effect on
// subsequent handshakes without dropping active tunnels.
func (s *Server) ServeTLS(l net.Listener, getCert func(*tls.ClientHelloInfo) (*tls.Certificate, error)) error {
	if getCert == nil {
		return denied
	}
	cfg := s.tlsConfig(getCert)
	srv := &http.Server{Handler: s, TLSConfig: cfg, ReadHeaderTimeout: 10 * time.Second}
	return srv.Serve(tls.NewListener(l, cfg))
}

func (s *Server) authorizeDiagnostics(rw http.ResponseWriter, r *http.Request) bool {
	if r.TLS == nil || hybrid(*r.TLS) != nil || len(s.cfg.DiagnosticsSPKIs) == 0 || len(r.TLS.PeerCertificates) == 0 {
		http.Error(rw, "denied", http.StatusForbidden)
		return false
	}
	leaf := r.TLS.PeerCertificates[0]
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		http.Error(rw, "denied", http.StatusForbidden)
		return false
	}
	if s.cfg.DiagnosticsCAs != nil {
		var inters *x509.CertPool
		if len(r.TLS.PeerCertificates) > 1 {
			inters = x509.NewCertPool()
			for _, ic := range r.TLS.PeerCertificates[1:] {
				inters.AddCert(ic)
			}
		}
		if _, err := leaf.Verify(x509.VerifyOptions{
			Roots:         s.cfg.DiagnosticsCAs,
			Intermediates: inters,
			CurrentTime:   now,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}); err != nil {
			http.Error(rw, "denied", http.StatusForbidden)
			return false
		}
	}
	if !slices.Contains(s.cfg.DiagnosticsSPKIs, SPKI(*r.TLS)) {
		http.Error(rw, "denied", http.StatusForbidden)
		return false
	}
	if r.Method != http.MethodGet {
		http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	return true
}

func (s *Server) serveDiagnostics(rw http.ResponseWriter, r *http.Request) {
	if !s.authorizeDiagnostics(rw, r) {
		return
	}
	rw.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(rw).Encode(s.Diagnostics())
}

func (s *Server) metricsFamilies() []telemetry.Family {
	d := s.Diagnostics()
	return []telemetry.Family{
		{
			Name:    "ndx_relay_active_sessions",
			Help:    "Current number of authenticated relay sessions.",
			Type:    telemetry.GaugeType,
			Samples: []telemetry.Sample{telemetry.IntSample(int64(d.ActiveSessions))},
		},
		{
			Name:    "ndx_relay_active_connections",
			Help:    "Current number of active relay WebSocket connections.",
			Type:    telemetry.GaugeType,
			Samples: []telemetry.Sample{telemetry.IntSample(int64(d.ActiveConnections))},
		},
		{
			Name:    "ndx_relay_trust_revision",
			Help:    "Current monotonic compiled trust snapshot revision.",
			Type:    telemetry.GaugeType,
			Samples: []telemetry.Sample{telemetry.UintSample(d.TrustRevision)},
		},
		{
			Name:    "ndx_relay_draining",
			Help:    "1 if the relay is draining for shutdown, 0 otherwise.",
			Type:    telemetry.GaugeType,
			Samples: []telemetry.Sample{telemetry.BoolSample(d.Draining)},
		},
		{
			Name:    "ndx_relay_cert_not_after_unix",
			Help:    "Unix timestamp when the active relay TLS server certificate expires.",
			Type:    telemetry.GaugeType,
			Samples: []telemetry.Sample{telemetry.IntSample(d.CertNotAfterUnix)},
		},
		{
			Name:    "ndx_relay_last_reload_unix",
			Help:    "Unix timestamp of the last trust reload attempt.",
			Type:    telemetry.GaugeType,
			Samples: []telemetry.Sample{telemetry.IntSample(d.LastReloadUnix)},
		},
		{
			Name:    "ndx_relay_reload_errors_total",
			Help:    "Total failed trust reload attempts.",
			Type:    telemetry.CounterType,
			Samples: []telemetry.Sample{telemetry.UintSample(s.reloadErrors.Load())},
		},
		{
			Name:    "ndx_relay_handshake_failures_total",
			Help:    "Total failed relay WebSocket or authentication handshakes.",
			Type:    telemetry.CounterType,
			Samples: []telemetry.Sample{telemetry.UintSample(s.handshakeFailures.Load())},
		},
		{
			Name: "ndx_relay_forwarding_drops_total",
			Help: "Total dropped relay forwarding datagrams by reason.",
			Type: telemetry.CounterType,
			Samples: []telemetry.Sample{
				telemetry.UintSample(s.dropInvalidSession.Load(), telemetry.Label{Name: "reason", Value: "invalid_session"}),
				telemetry.UintSample(s.dropQueueFull.Load(), telemetry.Label{Name: "reason", Value: "queue_full"}),
				telemetry.UintSample(s.dropRateLimit.Load(), telemetry.Label{Name: "reason", Value: "rate_limit"}),
				telemetry.UintSample(s.dropUnauthorized.Load(), telemetry.Label{Name: "reason", Value: "unauthorized"}),
				telemetry.UintSample(s.dropUnknownDest.Load(), telemetry.Label{Name: "reason", Value: "unknown_dest"}),
			},
		},
	}
}

func (s *Server) serveMetrics(rw http.ResponseWriter, r *http.Request) {
	if !s.authorizeDiagnostics(rw, r) {
		return
	}
	telemetry.WriteHTTP(rw, s.metricsFamilies())
}

func (s *Server) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/diagnostics" || r.URL.Path == "/v1/diagnostics" {
		s.serveDiagnostics(rw, r)
		return
	}
	if r.URL.Path == "/metrics" {
		s.serveMetrics(rw, r)
		return
	}
	if r.URL.Path != "/v1/relay" || r.TLS == nil || hybrid(*r.TLS) != nil || strings.TrimSpace(r.Header.Get("Sec-WebSocket-Protocol")) != Subprotocol {
		if r.URL.Path == "/v1/relay" {
			s.handshakeFailures.Add(1)
		}
		http.Error(rw, "denied", http.StatusForbidden)
		return
	}
	s.mu.Lock()
	if s.closed || s.draining || s.connections >= s.cfg.MaxConnections {
		s.mu.Unlock()
		s.handshakeFailures.Add(1)
		http.Error(rw, "unavailable", 503)
		return
	}
	s.connections++
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.connections--; s.mu.Unlock() }()
	c, e := websocket.Accept(rw, r, &websocket.AcceptOptions{Subprotocols: []string{Subprotocol}, CompressionMode: websocket.CompressionDisabled})
	if e != nil {
		s.handshakeFailures.Add(1)
		return
	}
	defer c.CloseNow()
	c.SetReadLimit(4116)
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	var challenge w.ID
	rand.Read(challenge[:])
	e = write(ctx, c, control(1, challenge, uint64(2048), uint64(4096)))
	var f w.RelayFrame
	if e == nil {
		f, e = read(ctx, c)
	}
	cancel()
	fail := func() { _ = write(r.Context(), c, control(5, uint64(7))) }
	if e != nil || f.Type != 2 {
		s.handshakeFailures.Add(1)
		fail()
		return
	}
	var raw [2]w.Record
	// Decode into raw records through Parse to retain the typed fields.
	var a []wRaw
	if w.Decode(f.Payload, &a) != nil || len(a) != 2 {
		s.handshakeFailures.Add(1)
		fail()
		return
	}
	for i := range a {
		raw[i], e = w.Parse(a[i])
		if e != nil {
			s.handshakeFailures.Add(1)
			fail()
			return
		}
	}
	g, ok := raw[0].Body.Fields.(w.RelayGrant)
	proof, ok2 := raw[1].Body.Fields.(w.RelayProof)
	exp, e := exporter(r.TLS)
	if !ok || !ok2 || e != nil || raw[1].Body.Policy != 1 || raw[1].Body.Sequence != 1 || raw[1].Body.End-raw[1].Body.Start > 30 || raw[1].Body.ValidAt(unix()) != nil || proof.Challenge != challenge || proof.Grant != raw[0].Body.ID() || proof.Exporter != exp || crypto.Verify(raw[1], w.Keys{g.PoP}) != nil {
		s.handshakeFailures.Add(1)
		fail()
		return
	}
	p := &session{
		ws:     c,
		grant:  raw[0],
		fields: g,
		queue:  make(chan w.RelayFrame, 64),
		drain:  make(chan w.RelayFrame, 1),
		done:   make(chan struct{}),
	}
	for {
		s.mu.Lock()
		if s.closed || s.draining {
			s.mu.Unlock()
			e = denied
			break
		}
		snap, rev := s.trust, s.revision
		s.mu.Unlock()

		now := unix()
		vg, err := snap.authenticate(raw[0], now)
		if err != nil {
			e = denied
			break
		}

		s.mu.Lock()
		if s.closed || s.draining {
			s.mu.Unlock()
			e = denied
			break
		}
		if s.revision != rev {
			s.mu.Unlock()
			continue
		}
		p.verified = true
		p.revision = rev
		p.validStart, p.validEnd = vg.start, vg.end
		p.checkedAt = now
		// Transfer the scoped handle only for a live, authenticated renewal.
		for _, old := range s.sessions {
			if old.fields.Device == g.Device && bytes.Equal(old.fields.PoP.Data, g.PoP.Data) && old.grant.Body.End < p.grant.Body.End && s.valid(old, now) == nil {
				p.handle = old.handle
				p.second, p.packets = old.second, old.packets
				old.draining = true
				break
			}
		}
		for p.handle == (w.Nonce{}) {
			rand.Read(p.handle[:])
			if s.sessions[p.handle] != nil {
				p.handle = w.Nonce{}
			}
		}
		s.sessions[p.handle] = p
		s.mu.Unlock()
		e = nil
		break
	}
	if e != nil {
		s.handshakeFailures.Add(1)
		fail()
		return
	}
	writerStarted := false
	defer func() {
		s.mu.Lock()
		if s.sessions[p.handle] == p {
			delete(s.sessions, p.handle)
		}
		s.mu.Unlock()
		if !writerStarted {
			close(p.done)
		}
	}()
	ctx, cancel = context.WithDeadline(r.Context(), time.Unix(int64(raw[0].Body.End), 0))
	defer cancel()
	if write(ctx, c, control(3, p.handle, raw[0].Body.End, uint64(2048), uint64(4096))) != nil {
		return
	}
	writerStarted = true
	defer func() { cancel(); c.CloseNow(); <-p.done }()
	go func() {
		defer close(p.done)
		defer c.CloseNow()
		tick := time.NewTicker(15 * time.Second)
		defer tick.Stop()
		validity := time.NewTicker(time.Second)
		defer validity.Stop()
		for {
			select {
			case df := <-p.drain:
				_ = write(ctx, c, df)
				return
			default:
			}
			select {
			case <-ctx.Done():
				return
			case df := <-p.drain:
				_ = write(ctx, c, df)
				return
			case f := <-p.queue:
				select {
				case df := <-p.drain:
					_ = write(ctx, c, df)
					return
				default:
				}
				s.mu.Lock()
				valid := f.Type == 6
				if f.Type == 4 {
					sender := s.sessions[f.Handle]
					// A renewed sender may retain its handle with a narrower peer list.
					now := unix()
					switch {
					case sender == nil:
						s.dropUnknownDest.Add(1)
					case s.valid(sender, now) != nil || s.valid(p, now) != nil:
						s.dropInvalidSession.Add(1)
					case !allowedPair(sender, p):
						s.dropUnauthorized.Add(1)
					default:
						valid = true
					}
				}
				s.mu.Unlock()
				if !valid {
					continue
				}
				if write(ctx, c, f) != nil || f.Type == 6 {
					return
				}
			case <-validity.C:
				s.mu.Lock()
				valid := s.valid(p, unix()) == nil
				s.mu.Unlock()
				if !valid {
					return
				}
			case <-tick.C:
				ping, stop := context.WithTimeout(ctx, 5*time.Second)
				err := c.Ping(ping)
				stop()
				if err != nil {
					return
				}
			}
		}
	}()
	for {
		f, e = read(ctx, c)
		if e != nil {
			return
		}
		if f.Type != 4 {
			fail()
			return
		}
		s.forward(p, f)
	}
}
func (s *Server) forward(src *session, f w.RelayFrame) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := unix()
	if s.valid(src, now) != nil {
		s.dropInvalidSession.Add(1)
		return
	}
	if src.second != now {
		src.second = now
		src.packets = 0
	}
	src.packets++
	if src.packets > uint32(src.fields.Rate) {
		s.dropRateLimit.Add(1)
		return
	}
	dst := s.sessions[f.Handle]
	if dst == nil {
		s.dropUnknownDest.Add(1)
		return
	}
	if s.valid(dst, now) != nil {
		s.dropInvalidSession.Add(1)
		return
	}
	if !allowedPair(src, dst) {
		s.dropUnauthorized.Add(1)
		return
	}
	f.Handle = src.handle
	select {
	case dst.queue <- f:
	default:
		s.dropQueueFull.Add(1)
	}
}

func allowedPair(src, dst *session) bool {
	return slices.Contains(src.fields.Peers, dst.fields.Device) && slices.Contains(dst.fields.Peers, src.fields.Device)
}
