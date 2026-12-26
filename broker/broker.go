// SPDX-License-Identifier: Apache-2.0

// Package broker exposes bounded service operations over authenticated local IPC.
package broker

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ndx-au/ndx-ip/core/identity"
	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/internal/telemetry"
	"github.com/ndx-au/ndx-ip/overlay/admission"
	"github.com/ndx-au/ndx-ip/overlay/resolver"
	"github.com/ndx-au/ndx-ip/overlay/service"
	"github.com/ndx-au/ndx-ip/overlay/transport"
)

const (
	prefix      = "/broker/v1/"
	nonceHeader = "Ndx-Request-Id"
	maxBody     = 1 << 20
)

type Summary struct {
	DeviceID    string     `json:"device_id"`
	Incarnation w.ID       `json:"incarnation"`
	SPKI        w.ID       `json:"spki"`
	Address     netip.Addr `json:"address"`
	Generation  uint64     `json:"generation"`
	Peers       int        `json:"peers"`
}
type Discovery struct {
	DeviceID string            `json:"device_id"`
	Services []w.ServiceRecord `json:"services"`
	Stale    bool              `json:"stale"`
}
type Call struct {
	TargetDeviceID string  `json:"target_device_id,omitempty"`
	Name           string  `json:"name,omitempty"`
	ServiceName    w.Token `json:"service_name"`
	Action         w.Token `json:"action"`
	Consequence    w.Class `json:"consequence"`
	Method         string  `json:"method,omitempty"`
	Path           string  `json:"path,omitempty"`
	OperationID    string  `json:"operation_id,omitempty"`
	ContentType    string  `json:"content_type,omitempty"`
	Body           []byte  `json:"body,omitempty"`
}
type verification struct {
	service.ServiceRef
	Evidence []byte `json:"evidence,omitempty"`
}
type Response struct {
	Status  int         `json:"status"`
	Headers http.Header `json:"headers"`
	Body    []byte      `json:"body"`
}

// Service access is restricted to Call, even for in-process interface users.
type restrictedStreams struct{}

func (restrictedStreams) Dial(context.Context, service.ServiceRef) (net.Conn, service.VerifiedService, error) {
	return nil, service.VerifiedService{}, denied
}
func (restrictedStreams) Listen(service.ServiceRef) (service.Listener, error) { return nil, denied }

// PoolConfig configures bounded per-(capability, generation) HTTP/2 transport
// pooling inside Server. The zero value enables pooling with safe bounded defaults.
type PoolConfig struct {
	Disable              bool
	MaxEntries           int
	MaxIdleConnsPerEntry int
	IdleTimeout          time.Duration
}

const (
	defaultPoolMaxEntries   = 64
	defaultPoolMaxIdleConns = 2
	defaultPoolIdleTimeout  = 30 * time.Second
)

// poolKey covers every authority-defining dimension of service.VerifiedService
// (matching SameAuthority) so pooled HTTP/2 transports are never shared across
// capabilities, grants, actions, consequence classes, services, peers, or generations.
type poolKey struct {
	network    w.ID
	generation uint64
	capability w.ID
	grant      w.ID
	peer       service.PeerIdentity
	ref        service.ServiceRef
}

func makePoolKey(v service.VerifiedService) poolKey {
	return poolKey{
		network:    v.Network,
		generation: v.Generation,
		capability: v.Capability,
		grant:      v.Grant,
		peer:       v.Peer,
		ref:        v.Ref,
	}
}

type poolEntry struct {
	key      poolKey
	lifetime context.Context
	tr       *http.Transport
	stopLife func() bool
	lastUsed time.Time
}

type brokerEndpointCounter struct {
	ok  atomic.Uint64
	err atomic.Uint64
}

type brokerCounters struct {
	identity    brokerEndpointCounter
	resolve     brokerEndpointCounter
	verify      brokerEndpointCounter
	call        brokerEndpointCounter
	diagnostics brokerEndpointCounter
	metrics     brokerEndpointCounter
	other       brokerEndpointCounter
}

func (c *brokerCounters) forPath(path string) *brokerEndpointCounter {
	switch path {
	case prefix + "identity":
		return &c.identity
	case prefix + "resolve":
		return &c.resolve
	case prefix + "verify":
		return &c.verify
	case prefix + "call":
		return &c.call
	case prefix + "diagnostics", "/v1/diagnostics":
		return &c.diagnostics
	case prefix + "metrics":
		return &c.metrics
	default:
		return &c.other
	}
}

func (c *brokerCounters) record(path string, ok bool) {
	target := c.forPath(path)
	if ok {
		target.ok.Add(1)
	} else {
		target.err.Add(1)
	}
}

func (c *brokerCounters) samples() []telemetry.Sample {
	items := []struct {
		name string
		cnt  *brokerEndpointCounter
	}{
		{"call", &c.call},
		{"diagnostics", &c.diagnostics},
		{"identity", &c.identity},
		{"metrics", &c.metrics},
		{"resolve", &c.resolve},
		{"verify", &c.verify},
	}
	samples := make([]telemetry.Sample, 0, len(items)*2+2)
	for _, it := range items {
		samples = append(samples,
			telemetry.UintSample(it.cnt.ok.Load(), telemetry.Label{Name: "endpoint", Value: it.name}, telemetry.Label{Name: "result", Value: "ok"}),
			telemetry.UintSample(it.cnt.err.Load(), telemetry.Label{Name: "endpoint", Value: it.name}, telemetry.Label{Name: "result", Value: "error"}),
		)
	}
	if c.other.ok.Load() > 0 || c.other.err.Load() > 0 {
		samples = append(samples,
			telemetry.UintSample(c.other.ok.Load(), telemetry.Label{Name: "endpoint", Value: "other"}, telemetry.Label{Name: "result", Value: "ok"}),
			telemetry.UintSample(c.other.err.Load(), telemetry.Label{Name: "endpoint", Value: "other"}, telemetry.Label{Name: "result", Value: "error"}),
		)
	}
	return samples
}

type Server struct {
	Diagnostics     func() Status
	RenewalFailures func() uint64
	Pool            PoolConfig
	restrictedStreams
	engine    *transport.Engine
	slots     chan struct{}
	mu        sync.Mutex
	pending   map[string]time.Time
	poolMu    sync.Mutex
	pool      map[poolKey]*poolEntry
	closed    bool
	poolDials atomic.Uint64
	requests  brokerCounters
}

func New(e *transport.Engine) *Server {
	return &Server{
		engine:  e,
		slots:   make(chan struct{}, 32),
		pending: make(map[string]time.Time),
		pool:    make(map[poolKey]*poolEntry),
	}
}

var _ service.Overlay = (*Server)(nil)

func (s *Server) Identity() (service.PeerIdentity, error) { return s.engine.Identity() }
func (s *Server) Verify(ref service.ServiceRef) (service.VerifiedService, error) {
	return s.engine.Verify(ref)
}

func (s *Server) closePool(markClosed bool) {
	s.poolMu.Lock()
	if markClosed {
		s.closed = true
	}
	entries := make([]*poolEntry, 0, len(s.pool))
	for k, e := range s.pool {
		entries = append(entries, e)
		delete(s.pool, k)
	}
	s.poolMu.Unlock()
	for _, e := range entries {
		if e.stopLife != nil {
			e.stopLife()
		}
		e.tr.CloseIdleConnections()
	}
}

func (s *Server) evictEntry(key poolKey, target *poolEntry) {
	s.poolMu.Lock()
	if cur, ok := s.pool[key]; ok && cur == target {
		delete(s.pool, key)
	}
	s.poolMu.Unlock()
	target.tr.CloseIdleConnections()
}

func (s *Server) poolSize() int {
	s.poolMu.Lock()
	defer s.poolMu.Unlock()
	return len(s.pool)
}

func (s *Server) newTransport(lifetime context.Context, decision service.VerifiedService, maxIdle int, idleTimeout time.Duration) *http.Transport {
	ref := decision.Ref
	return &http.Transport{
		ForceAttemptHTTP2:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: 16384,
		MaxIdleConns:           maxIdle,
		MaxIdleConnsPerHost:    maxIdle,
		IdleConnTimeout:        idleTimeout,
		DialTLSContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
			if lifetime.Err() != nil {
				return nil, denied
			}
			dctx, dcancel := context.WithCancel(dialCtx)
			stop := context.AfterFunc(lifetime, dcancel)
			s.poolDials.Add(1)
			conn, current, err := s.engine.Dial(dctx, ref)
			stop()
			dcancel()
			if err == nil && (lifetime.Err() != nil || !current.SameAuthority(decision)) {
				conn.Close()
				return nil, denied
			}
			return conn, err
		},
	}
}

func (s *Server) acquireTransport(lifetime context.Context, decision service.VerifiedService) (*http.Transport, func()) {
	maxIdle := s.Pool.MaxIdleConnsPerEntry
	if maxIdle <= 0 {
		maxIdle = defaultPoolMaxIdleConns
	}
	idleTimeout := s.Pool.IdleTimeout
	if idleTimeout <= 0 {
		idleTimeout = defaultPoolIdleTimeout
	}
	if s.Pool.Disable || lifetime == nil || lifetime.Err() != nil {
		tr := s.newTransport(lifetime, decision, 1, idleTimeout)
		return tr, tr.CloseIdleConnections
	}
	maxEntries := s.Pool.MaxEntries
	if maxEntries <= 0 {
		maxEntries = defaultPoolMaxEntries
	}
	key := makePoolKey(decision)
	now := time.Now()
	var evicted []*poolEntry

	s.poolMu.Lock()
	if s.closed {
		s.poolMu.Unlock()
		tr := s.newTransport(lifetime, decision, 1, idleTimeout)
		return tr, tr.CloseIdleConnections
	}
	if s.pool == nil {
		s.pool = make(map[poolKey]*poolEntry)
	}
	if cur, ok := s.pool[key]; ok {
		if cur.lifetime == lifetime && lifetime.Err() == nil {
			cur.lastUsed = now
			tr := cur.tr
			s.poolMu.Unlock()
			return tr, func() {}
		}
		delete(s.pool, key)
		evicted = append(evicted, cur)
	}
	for len(s.pool) >= maxEntries {
		var oldestKey poolKey
		var oldest *poolEntry
		for k, e := range s.pool {
			if oldest == nil || e.lastUsed.Before(oldest.lastUsed) {
				oldestKey = k
				oldest = e
			}
		}
		if oldest == nil {
			break
		}
		delete(s.pool, oldestKey)
		evicted = append(evicted, oldest)
	}
	tr := s.newTransport(lifetime, decision, maxIdle, idleTimeout)
	entry := &poolEntry{
		key:      key,
		lifetime: lifetime,
		tr:       tr,
		lastUsed: now,
	}
	entry.stopLife = context.AfterFunc(lifetime, func() {
		s.evictEntry(key, entry)
	})
	if lifetime.Err() != nil {
		s.poolMu.Unlock()
		entry.stopLife()
		for _, e := range evicted {
			if e.stopLife != nil {
				e.stopLife()
			}
			e.tr.CloseIdleConnections()
		}
		return tr, tr.CloseIdleConnections
	}
	s.pool[key] = entry
	s.poolMu.Unlock()

	for _, e := range evicted {
		if e.stopLife != nil {
			e.stopLife()
		}
		e.tr.CloseIdleConnections()
	}
	return tr, func() {}
}

// Close evicts and closes all pooled transports and deactivates the engine.
// Cancel the Serve context to stop accepting IPC.
func (s *Server) Close() error {
	s.closePool(true)
	return s.engine.Close()
}

// Serve takes ownership of l. Injected listeners must authenticate their callers.
func (s *Server) Serve(ctx context.Context, l net.Listener) error {
	h := &http.Server{
		Handler: s, ReadTimeout: 5 * time.Second, WriteTimeout: 35 * time.Second,
		IdleTimeout: 10 * time.Second, MaxHeaderBytes: 8192,
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
	stop := context.AfterFunc(ctx, func() { h.Close() })
	defer stop()
	defer h.Close()
	defer s.closePool(false)
	err := h.Serve(l)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Single-use IDs expire on timeout or daemon restart.
func (s *Server) issue() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for k, end := range s.pending {
		if !end.After(now) {
			delete(s.pending, k)
		}
	}
	if len(s.pending) >= 1024 {
		return ""
	}
	id := rand.Text()
	s.pending[id] = now.Add(30 * time.Second)
	return id
}
func (s *Server) consume(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	end := s.pending[id]
	delete(s.pending, id)
	return time.Now().Before(end)
}

var denied = w.Fail(w.DENIED, "broker policy")

type upstreamError struct{ err error }

func (e upstreamError) Error() string { return e.err.Error() }
func (e upstreamError) Unwrap() error { return e.err }

func errorStatus(err error) (int, w.Code) {
	var up upstreamError
	if errors.As(err, &up) {
		return http.StatusBadGateway, w.UNAVAILABLE
	}
	code := w.DENIED
	if e, ok := errors.AsType[*w.Error](err); ok {
		code = e.Code
	}
	switch code {
	case w.UNAVAILABLE, w.STALE:
		return http.StatusServiceUnavailable, code
	case w.LIMIT:
		return http.StatusRequestEntityTooLarge, code
	default:
		return http.StatusForbidden, code
	}
}

// MetricsFamilies returns public-only Prometheus metric families for ndx-netd.
func (s *Server) MetricsFamilies() []telemetry.Family {
	var st Status
	if s.Diagnostics != nil {
		st = s.Diagnostics()
	}
	var peers int
	var handshakes uint64
	if s.engine != nil {
		handshakes = s.engine.HandshakeFailures()
		if t := s.engine.Snapshot(); t != nil {
			peers = len(t.Peers())
			if s.Diagnostics == nil {
				st.Generation = t.Generation()
				st.Stale = t.Current(uint64(time.Now().Unix())) != nil
			}
		}
	}
	var renewalFailures uint64
	if s.RenewalFailures != nil {
		renewalFailures = s.RenewalFailures()
	}
	return []telemetry.Family{
		{
			Name:    "ndx_netd_generation",
			Help:    "Current verified authority generation active in ndx-netd.",
			Type:    telemetry.GaugeType,
			Samples: []telemetry.Sample{telemetry.UintSample(st.Generation)},
		},
		{
			Name:    "ndx_netd_stale",
			Help:    "1 if the active view is stale or expired, 0 otherwise.",
			Type:    telemetry.GaugeType,
			Samples: []telemetry.Sample{telemetry.BoolSample(st.Stale)},
		},
		{
			Name:    "ndx_netd_peers",
			Help:    "Current number of admitted remote overlay peers.",
			Type:    telemetry.GaugeType,
			Samples: []telemetry.Sample{telemetry.IntSample(int64(peers))},
		},
		{
			Name:    "ndx_netd_relay_connected",
			Help:    "1 if the outbound relay session is connected, 0 otherwise.",
			Type:    telemetry.GaugeType,
			Samples: []telemetry.Sample{telemetry.BoolSample(st.RelayConnected)},
		},
		{
			Name:    "ndx_netd_cert_not_after_unix",
			Help:    "Unix timestamp when the local online client TLS certificate expires.",
			Type:    telemetry.GaugeType,
			Samples: []telemetry.Sample{telemetry.IntSample(st.CertNotAfterUnix)},
		},
		{
			Name:    "ndx_netd_relay_grant_expires_unix",
			Help:    "Unix timestamp when the active relay grant expires.",
			Type:    telemetry.GaugeType,
			Samples: []telemetry.Sample{telemetry.UintSample(st.GrantExpiresUnix)},
		},
		{
			Name:    "ndx_netd_handshake_failures_total",
			Help:    "Total failed overlay TLS or capability verification handshakes.",
			Type:    telemetry.CounterType,
			Samples: []telemetry.Sample{telemetry.UintSample(handshakes)},
		},
		{
			Name:    "ndx_netd_renewal_failures_total",
			Help:    "Total directory view or relay grant renewal failures.",
			Type:    telemetry.CounterType,
			Samples: []telemetry.Sample{telemetry.UintSample(renewalFailures)},
		},
		{
			Name:    "ndx_netd_broker_requests_total",
			Help:    "Total broker IPC HTTP requests by endpoint and result.",
			Type:    telemetry.CounterType,
			Samples: s.requests.samples(),
		},
	}
}

func (s *Server) ServeHTTP(out http.ResponseWriter, r *http.Request) {
	out.Header().Set("Cache-Control", "no-store")
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		s.requests.record(r.URL.Path, false)
		http.Error(out, "LIMIT", http.StatusTooManyRequests)
		return
	}
	if r.URL.IsAbs() || r.URL.RawPath != "" {
		s.requests.record(r.URL.Path, false)
		http.Error(out, "POLICY", http.StatusForbidden)
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == prefix+"metrics" {
		s.requests.record(r.URL.Path, true)
		telemetry.WriteHTTP(out, s.MetricsFamilies())
		return
	}
	result, err := s.dispatch(out, r)
	if err != nil {
		s.requests.record(r.URL.Path, false)
		status, code := errorStatus(err)
		http.Error(out, code.String(), status)
		return
	}
	s.requests.record(r.URL.Path, true)
	out.Header().Set("Content-Type", "application/json")
	json.NewEncoder(out).Encode(result)
}

func (s *Server) dispatch(out http.ResponseWriter, r *http.Request) (any, error) {
	now := uint64(time.Now().Unix())
	res := resolver.Resolver{Snapshot: s.engine.Snapshot}
	switch r.Method + " " + r.URL.Path {
	case "GET " + prefix + "diagnostics", "GET /v1/diagnostics":
		if s.Diagnostics == nil {
			return nil, denied
		}
		return s.Diagnostics(), nil
	case "GET " + prefix + "identity":
		t := s.engine.Snapshot()
		if t == nil {
			return nil, denied
		}
		if err := t.Current(now); err != nil {
			return nil, err
		}
		p := t.Local()
		id := s.issue()
		if id == "" {
			return nil, w.Fail(w.LIMIT, "request IDs")
		}
		out.Header().Set(nonceHeader, id)
		return Summary{identity.DeviceID(p.Device).String(), p.Incarnation, p.SPKI, p.Address, t.Generation(), len(t.Peers())}, nil
	case "GET " + prefix + "resolve":
		a, err := res.Discover(r.URL.Query().Get("name"), now)
		if err != nil {
			return nil, err
		}
		return Discovery{identity.DeviceID(a.Device).String(), a.Services, a.Stale}, nil
	case "POST " + prefix + "verify", "POST " + prefix + "call":
		if r.URL.RawQuery != "" || !s.consume(r.Header.Get(nonceHeader)) {
			return nil, w.Fail(w.REPLAY, "request ID")
		}
		limit := int64(8192)
		if r.URL.Path == prefix+"verify" {
			limit += 2 * w.MaxWire
		} else {
			limit += 512 << 10
		}
		d := json.NewDecoder(http.MaxBytesReader(out, r.Body, limit))
		d.DisallowUnknownFields()
		if r.URL.Path == prefix+"verify" {
			var ref verification
			if d.Decode(&ref) != nil || d.Decode(new(any)) != io.EOF {
				return nil, denied
			}
			if ref.Evidence != nil {
				t := s.engine.Snapshot()
				if t == nil {
					return nil, denied
				}
				return t.VerifyEvidence(ref.ServiceRef, ref.Evidence, uint64(time.Now().Unix()))
			}
			return s.Verify(ref.ServiceRef)
		}
		var c Call
		if d.Decode(&c) != nil || d.Decode(new(any)) != io.EOF {
			return nil, denied
		}
		if (c.Name == "") == (c.TargetDeviceID == "") || !c.valid() {
			return nil, denied
		}
		view, lifetime := s.engine.SnapshotWithLifetime()
		if view == nil {
			return nil, denied
		}
		var id w.ID
		if c.Name != "" {
			res.Snapshot = func() *admission.Table { return view }
			a, err := res.Lookup(c.Name, uint64(time.Now().Unix()))
			if err != nil {
				return nil, err
			}
			id = a.Device
		} else {
			dev, err := identity.ParseDeviceID(c.TargetDeviceID)
			if err != nil {
				return nil, denied
			}
			id = w.ID(dev)
		}
		for _, record := range view.Services(id) {
			if record.Name == c.ServiceName && record.Protocol == 6 {
				ref := service.ServiceRef{Provider: id, Name: record.Name, Action: c.Action, Class: c.Consequence, Protocol: record.Protocol, Port: record.Port}
				decision, err := view.Authorize(view.Local().Device, ref, uint64(time.Now().Unix()))
				if err != nil {
					return nil, err
				}
				return s.call(r.Context(), lifetime, decision, c)
			}
		}
	}
	return nil, denied
}

var segment = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9_.-]*$`)

var operationID = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
var actionToken = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)

func (c Call) valid() bool {
	if !segment.MatchString(string(c.ServiceName)) {
		return false
	}
	if c.Path != "" {
		if len(c.Path) > 256 || c.Path[0] != '/' || strings.Count(c.Path, "/") > 8 {
			return false
		}
		for part := range strings.SplitSeq(c.Path[1:], "/") {
			if !segment.MatchString(part) {
				return false
			}
		}
	}
	switch c.Consequence {
	case 1:
		return c.Action == "read" && (c.Method == "" || c.Method == "GET") && len(c.Body) == 0 && c.OperationID == "" && c.ContentType == ""
	case 2:
		return c.Method == "POST" && c.Action != "read" && actionToken.MatchString(string(c.Action)) && operationID.MatchString(c.OperationID) && len(c.Body) <= 256<<10 && (c.ContentType == "" || c.ContentType == "application/json")
	}
	return false
}

func (s *Server) call(ctx, lifetime context.Context, decision service.VerifiedService, c Call) (Response, error) {
	ref := decision.Ref
	var zero Response
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	stopLife := context.AfterFunc(lifetime, cancel)
	defer stopLife()
	tr, cleanup := s.acquireTransport(lifetime, decision)
	defer cleanup()
	if c.Path == "" {
		c.Path = "/" + string(ref.Name)
	}
	req, err := http.NewRequestWithContext(ctx, c.Method, "https://overlay.ndx.internal"+c.Path, bytes.NewReader(c.Body))
	if err != nil {
		return zero, denied
	}
	if c.Consequence == 2 {
		req.Header.Set("X-Ndx-Operation-Id", c.OperationID)
		if len(c.Body) > 0 || c.ContentType != "" {
			req.Header.Set("Content-Type", "application/json")
		}
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		if lifetime.Err() != nil {
			return zero, denied
		}
		if _, ok := errors.AsType[*w.Error](err); ok {
			return zero, err
		}
		return zero, upstreamError{err: err}
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 == 3 || resp.ProtoMajor != 2 || resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 {
		return zero, denied
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		if _, ok := errors.AsType[*w.Error](err); ok {
			return zero, err
		}
		return zero, upstreamError{err: err}
	}
	if len(body) > maxBody {
		return zero, w.Fail(w.LIMIT, "response")
	}
	current, err := s.engine.Verify(ref)
	if err != nil {
		return zero, err
	}
	if lifetime.Err() != nil || !current.SameAuthority(decision) {
		return zero, denied
	}
	return Response{resp.StatusCode, resp.Header, body}, nil
}

// Status contains only public lifecycle metadata for the local principal.
type Status struct {
	ActiveStream     string `json:"active_stream"`
	Generation       uint64 `json:"generation"`
	LastUpdateUnix   int64  `json:"last_update_unix"`
	CertNotAfterUnix int64  `json:"cert_not_after_unix"`
	RelayConnected   bool   `json:"relay_connected"`
	GrantExpiresUnix uint64 `json:"grant_expires_unix"`
	Stale            bool   `json:"stale"`
}
