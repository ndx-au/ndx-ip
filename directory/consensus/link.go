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
	"net"
	"net/http"
	"strconv"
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

// HTTPS binds both directions to individually provisioned voter SPKIs.
type HTTPS struct {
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

func (h *HTTPS) client(to uint64) *http.Client {
	if h.closed.Load() {
		return nil
	}
	if c, ok := h.clients.Load(to); ok {
		return c.(*http.Client)
	}
	cfg := h.Config.Clone()
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if Hybrid(cs) != nil || sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo) != h.Pins[to] {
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
		req, err := http.NewRequest("POST", "https://"+h.Hosts[to]+"/raft", bytes.NewReader(data))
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
	if err != nil || r.Method != "POST" || r.ProtoMajor != 2 || r.TLS == nil || Hybrid(*r.TLS) != nil || sha256.Sum256(r.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo) != h.Pins[id] {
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
