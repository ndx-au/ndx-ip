// SPDX-License-Identifier: Apache-2.0

package consensus

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type SendFunc func(uint64, []byte)

func (f SendFunc) Send(to uint64, data []byte) { f(to, data) }

type Memory struct{ nodes sync.Map }

func (m *Memory) Attach(id uint64, n *Node) {
	if n == nil {
		m.nodes.Delete(id)
	} else {
		m.nodes.Store(id, n)
	}
}
func (m *Memory) Link(from uint64) Transport {
	return SendFunc(func(to uint64, data []byte) {
		if n, ok := m.nodes.Load(to); ok {
			go n.(*Node).Receive(context.Background(), from, data)
		}
	})
}

func Hybrid(cs tls.ConnectionState) error {
	if cs.Version != tls.VersionTLS13 || cs.DidResume || cs.NegotiatedProtocol != "h2" || len(cs.VerifiedChains) == 0 || len(cs.PeerCertificates) == 0 || cs.CurveID != tls.X25519MLKEM768 && cs.CurveID != tls.SecP384r1MLKEM1024 {
		return errors.New("authenticated hybrid HTTP/2 required")
	}
	return nil
}

func TLS(cert tls.Certificate, ca *x509.CertPool) *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: ca, RootCAs: ca, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024}, NextProtos: []string{"h2"}, SessionTicketsDisabled: true, VerifyConnection: Hybrid}
}

func validatePeerAddr(host string) error {
	name, port, err := net.SplitHostPort(host)
	numPort, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || name == "" || portErr != nil || numPort == 0 || strings.ContainsAny(host, "/@?#") {
		return broken
	}
	return nil
}

// PeerManager updates dynamic Raft transport peers when membership changes commit.
type PeerManager interface {
	UpsertPeer(id uint64, host string, pin [32]byte) error
	RemovePeer(id uint64)
}

// HTTPS binds both directions to individually provisioned voter SPKIs.
type HTTPS struct {
	mu          sync.RWMutex
	DialContext func(context.Context, string, string) (net.Conn, error)
	ID          uint64
	Hosts       map[uint64]string
	Pins        map[uint64][32]byte
	Config      *tls.Config
	Node        *Node
	clients     sync.Map
	inflight    chan struct{}
	once        sync.Once
	closed      atomic.Bool
}

// UpsertPeer registers or updates a pinned voter peer and evicts any stale cached HTTP client.
func (h *HTTPS) UpsertPeer(id uint64, host string, pin [32]byte) error {
	if id == 0 || pin == ([32]byte{}) || validatePeerAddr(host) != nil {
		return broken
	}
	h.mu.Lock()
	if h.Hosts == nil {
		h.Hosts = map[uint64]string{}
	}
	if h.Pins == nil {
		h.Pins = map[uint64][32]byte{}
	}
	for otherID, otherPin := range h.Pins {
		if otherID != id && otherPin == pin {
			h.mu.Unlock()
			return broken
		}
	}
	h.Hosts[id] = host
	h.Pins[id] = pin
	h.mu.Unlock()
	if c, ok := h.clients.LoadAndDelete(id); ok {
		c.(*http.Client).CloseIdleConnections()
	}
	return nil
}

// RemovePeer removes a voter peer, evicts and closes its cached HTTP client,
// and immediately denies future inbound /raft requests from that peer.
func (h *HTTPS) RemovePeer(id uint64) {
	h.mu.Lock()
	delete(h.Hosts, id)
	delete(h.Pins, id)
	h.mu.Unlock()
	if c, ok := h.clients.LoadAndDelete(id); ok {
		c.(*http.Client).CloseIdleConnections()
	}
}

func (h *HTTPS) peerSnapshot() (map[uint64]string, map[uint64][32]byte) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return maps.Clone(h.Hosts), maps.Clone(h.Pins)
}

func (h *HTTPS) pinOf(id uint64) ([32]byte, bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	p, ok := h.Pins[id]
	return p, ok
}

func (h *HTTPS) hostOf(id uint64) (string, bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	host, ok := h.Hosts[id]
	return host, ok
}

func (h *HTTPS) client(to uint64) *http.Client {
	if h.closed.Load() {
		return nil
	}
	if _, ok := h.pinOf(to); !ok {
		return nil
	}
	if c, ok := h.clients.Load(to); ok {
		return c.(*http.Client)
	}
	cfg := h.Config.Clone()
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		want, ok := h.pinOf(to)
		if !ok || Hybrid(cs) != nil || sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo) != want {
			return broken
		}
		return nil
	}
	fresh := &http.Client{
		Timeout:       3 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true, DialContext: h.DialContext},
		CheckRedirect: func(*http.Request, []*http.Request) error { return broken },
	}
	actual, loaded := h.clients.LoadOrStore(to, fresh)
	if loaded {
		fresh.CloseIdleConnections()
	}
	if h.closed.Load() {
		h.clients.Delete(to)
		actual.(*http.Client).CloseIdleConnections()
		return nil
	}
	return actual.(*http.Client)
}

// Close closes idle connections across all cached peer HTTP clients and stops future sends.
func (h *HTTPS) Close() error {
	h.closed.Store(true)
	h.clients.Range(func(k, v any) bool {
		if c, ok := v.(*http.Client); ok {
			c.CloseIdleConnections()
		}
		h.clients.Delete(k)
		return true
	})
	return nil
}

func (h *HTTPS) Send(to uint64, data []byte) {
	if h.closed.Load() {
		return
	}
	host, ok := h.hostOf(to)
	if !ok || host == "" {
		return
	}
	h.once.Do(func() { h.inflight = make(chan struct{}, 64) })
	select {
	case h.inflight <- struct{}{}:
	default:
		return
	}
	go func() {
		defer func() { <-h.inflight }()
		client := h.client(to)
		if client == nil {
			return
		}
		req, err := http.NewRequest("POST", "https://"+host+"/raft", bytes.NewReader(data))
		if err != nil {
			return
		}
		req.Header.Set("Raft-From", strconv.FormatUint(h.ID, 10))
		resp, err := client.Do(req)
		if err == nil {
			resp.Body.Close()
		}
	}()
}
func (h *HTTPS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseUint(r.Header.Get("Raft-From"), 10, 64)
	wantPin, ok := h.pinOf(id)
	if err != nil || !ok || r.Method != "POST" || r.ProtoMajor != 2 || r.TLS == nil || Hybrid(*r.TLS) != nil || sha256.Sum256(r.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo) != wantPin {
		w.WriteHeader(403)
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 128<<20))
	if err != nil || h.Node.Receive(r.Context(), id, data) != nil {
		w.WriteHeader(400)
		return
	}
	w.WriteHeader(204)
}
