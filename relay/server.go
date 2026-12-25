// SPDX-License-Identifier: Apache-2.0

package relay

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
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
)

type ServerConfig struct {
	Network, Pin   w.ID
	Trust          Trust
	MaxConnections int
}
type Server struct {
	trustMu     sync.Mutex
	revision    uint64
	mu          sync.Mutex
	cfg         ServerConfig
	trust       *compiledTrust
	sessions    map[w.Nonce]*session
	connections int
	closed      bool
	validCrypto atomic.Uint64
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
	compiled := c.Trust.compile(c.Network, c.Pin)
	return &Server{cfg: c, trust: compiled, revision: 1, sessions: map[w.Nonce]*session{}}, nil
}

// SetTrust compiles and verifies the replacement snapshot outside s.mu, then
// swaps it and disconnects invalidated sessions before returning.
func (s *Server) SetTrust(t Trust) {
	s.trustMu.Lock()
	defer s.trustMu.Unlock()
	compiled := t.compile(s.cfg.Network, s.cfg.Pin)
	now := unix()
	var drop []*websocket.Conn
	s.mu.Lock()
	s.cfg.Trust = t
	s.trust = compiled
	s.revision++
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

// Drain stops forwarding immediately. Clients must acquire fresh grants and
// scoped handle mappings when reconnecting.
func (s *Server) Drain(delay uint64) {
	delay = max(1, min(60, delay))
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.sessions {
		p.draining = true
		select {
		case p.queue <- control(6, uint64(1), delay):
		default:
			if p.ws != nil {
				p.ws.CloseNow()
			}
		}
	}
}

// Serve accepts an injectable listener; callers own listener shutdown.
func (s *Server) Serve(l net.Listener, cert tls.Certificate) error {
	cfg := TLSConfig()
	cfg.Certificates = []tls.Certificate{cert}
	srv := &http.Server{Handler: s, TLSConfig: cfg, ReadHeaderTimeout: 10 * time.Second}
	return srv.Serve(tls.NewListener(l, cfg))
}
func (s *Server) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/v1/relay" || r.TLS == nil || hybrid(*r.TLS) != nil || strings.TrimSpace(r.Header.Get("Sec-WebSocket-Protocol")) != Subprotocol {
		http.Error(rw, "denied", http.StatusForbidden)
		return
	}
	s.mu.Lock()
	if s.closed || s.connections >= s.cfg.MaxConnections {
		s.mu.Unlock()
		http.Error(rw, "unavailable", 503)
		return
	}
	s.connections++
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.connections--; s.mu.Unlock() }()
	c, e := websocket.Accept(rw, r, &websocket.AcceptOptions{Subprotocols: []string{Subprotocol}, CompressionMode: websocket.CompressionDisabled})
	if e != nil {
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
		fail()
		return
	}
	var raw [2]w.Record
	// Decode into raw records through Parse to retain the typed fields.
	var a []wRaw
	if w.Decode(f.Payload, &a) != nil || len(a) != 2 {
		fail()
		return
	}
	for i := range a {
		raw[i], e = w.Parse(a[i])
		if e != nil {
			fail()
			return
		}
	}
	g, ok := raw[0].Body.Fields.(w.RelayGrant)
	proof, ok2 := raw[1].Body.Fields.(w.RelayProof)
	exp, e := exporter(r.TLS)
	if !ok || !ok2 || e != nil || raw[1].Body.Policy != 1 || raw[1].Body.Sequence != 1 || raw[1].Body.End-raw[1].Body.Start > 30 || raw[1].Body.ValidAt(unix()) != nil || proof.Challenge != challenge || proof.Grant != raw[0].Body.ID() || proof.Exporter != exp || crypto.Verify(raw[1], w.Keys{g.PoP}) != nil {
		fail()
		return
	}
	p := &session{ws: c, grant: raw[0], fields: g, queue: make(chan w.RelayFrame, 64)}
	for {
		s.mu.Lock()
		if s.closed {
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
		if s.closed {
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
		fail()
		return
	}
	defer func() {
		s.mu.Lock()
		if s.sessions[p.handle] == p {
			delete(s.sessions, p.handle)
		}
		s.mu.Unlock()
	}()
	ctx, cancel = context.WithDeadline(r.Context(), time.Unix(int64(raw[0].Body.End), 0))
	defer cancel()
	if write(ctx, c, control(3, p.handle, raw[0].Body.End, uint64(2048), uint64(4096))) != nil {
		return
	}
	done := make(chan struct{})
	defer func() { cancel(); c.CloseNow(); <-done }()
	go func() {
		defer close(done)
		defer c.CloseNow()
		tick := time.NewTicker(15 * time.Second)
		defer tick.Stop()
		validity := time.NewTicker(time.Second)
		defer validity.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case f := <-p.queue:
				s.mu.Lock()
				valid := f.Type == 6
				if f.Type == 4 {
					sender := s.sessions[f.Handle]
					// A renewed sender may retain its handle with a narrower peer list.
					valid = sender != nil && s.valid(sender, unix()) == nil && s.valid(p, unix()) == nil && allowedPair(sender, p)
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
		return
	}
	if src.second != now {
		src.second = now
		src.packets = 0
	}
	src.packets++
	if src.packets > uint32(src.fields.Rate) {
		return
	}
	dst := s.sessions[f.Handle]
	if dst == nil || s.valid(dst, now) != nil || !allowedPair(src, dst) {
		return
	}
	f.Handle = src.handle
	select {
	case dst.queue <- f:
	default:
	}
}

func allowedPair(src, dst *session) bool {
	return slices.Contains(src.fields.Peers, dst.fields.Device) && slices.Contains(dst.fields.Peers, src.fields.Device)
}
