// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"crypto/ecdh"
	"crypto/tls"

	"fmt"
	"maps"
	"net"
	"net/netip"
	"sync"
	"time"

	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/enrollment"
	"github.com/ndx-au/ndx-ip/overlay/admission"
	"github.com/ndx-au/ndx-ip/overlay/service"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

type Config struct {
	Device  w.ID
	WG, TLS []byte
	Pin     enrollment.Pin
	// Persist must atomically save the new trust state before activation.
	// Leave nil only for ephemeral runs.
	Persist   func(enrollment.Pin) error
	Endpoints map[w.ID]netip.AddrPort
	Bind      conn.Bind
	Port      uint16
	// PQStrict forces fail-closed post-quantum WireGuard PSK enforcement
	// even if the signed NetworkManifest uses ProfileStandard.
	PQStrict bool
	// PQPSK supplies externally negotiated 32-byte post-quantum WireGuard PSKs.
	// Required whenever PQStrict or Table.PQStrict() is true.
	PQPSK PQPSKProvider
}

type pqPeerState struct {
	peer      admission.Peer
	installed bool
	expiresAt time.Time
	epoch     uint64
	timer     *time.Timer
}

type Engine struct {
	mu               sync.Mutex
	pin              enrollment.Pin
	persist          func(enrollment.Pin) error
	local            admission.Peer
	endpoints        map[w.ID]netip.AddrPort
	cert             *certificateProvider
	dev              *device.Device
	stack            *netstack.Net
	gate             *filter
	table            *admission.Table
	lifetime         context.Context
	invalidate       context.CancelFunc
	sessions         map[*tracked]w.ID
	timer            *time.Timer
	closed           bool
	handshakeTimeout time.Duration
	pqStrict         bool
	pqProvider       PQPSKProvider
	pqActive         bool
	pqPeers          map[w.ID]*pqPeerState
	pqCancel         context.CancelFunc
	pqWG             sync.WaitGroup
	pqClock          func() time.Time
}

var _ service.Overlay = (*Engine)(nil)

func now() uint64 { return uint64(time.Now().Unix()) }

func Open(c Config, bundle []byte) (*Engine, error) {
	last := c.Pin.Last
	t, err := admission.Compile(&c.Pin, bundle, c.Device, now())
	if err != nil && c.Persist != nil && (c.Pin.Quarantined || c.Pin.Last != last) {
		if saveErr := c.Persist(c.Pin); saveErr != nil {
			return nil, saveErr
		}
	}
	if err != nil {
		return nil, err
	}
	return openTable(c, t)
}

func OpenView(c Config, raw [][]byte) (*Engine, error) {
	last := c.Pin.Last
	t, err := admission.CompileView(&c.Pin, raw, c.Device, now())
	if err != nil && c.Persist != nil && (c.Pin.Quarantined || c.Pin.Last != last) {
		if saveErr := c.Persist(c.Pin); saveErr != nil {
			return nil, saveErr
		}
	}
	if err != nil {
		return nil, err
	}
	return openTable(c, t)
}

func openTable(c Config, t *admission.Table) (*Engine, error) {
	if (c.PQStrict || t.PQStrict()) && c.PQPSK == nil {
		return nil, w.Fail(w.POLICY, "PQ_STRICT requires PQPSKProvider")
	}
	local := t.Local()
	key, err := ecdh.X25519().NewPrivateKey(c.WG)
	if err != nil || w.ID(key.PublicKey().Bytes()) != local.Key {
		return nil, w.Fail(w.TRUST, "WireGuard key")
	}
	cert, err := newCertificateProvider(c.TLS, local.PeerIdentity, time.Now)
	if err != nil {
		return nil, err
	}
	if c.Persist != nil {
		if err = c.Persist(c.Pin); err != nil {
			return nil, err
		}
	}
	tun, stack, err := netstack.CreateNetTUN([]netip.Addr{local.Address}, nil, 1280)
	if err != nil {
		return nil, err
	}
	if c.Bind == nil {
		c.Bind = conn.NewDefaultBind()
	}
	e := &Engine{
		pin: c.Pin, persist: c.Persist, local: local, endpoints: maps.Clone(c.Endpoints),
		cert: cert, stack: stack, gate: &filter{Device: tun}, sessions: map[*tracked]w.ID{},
		pqStrict: c.PQStrict, pqProvider: c.PQPSK,
	}
	e.dev = device.NewDevice(e.gate, c.Bind, device.NewLogger(device.LogLevelSilent, ""))
	settings := fmt.Sprintf("private_key=%x\n", c.WG)
	if c.Port != 0 {
		settings += fmt.Sprintf("listen_port=%d\n", c.Port)
	}
	if err = e.dev.IpcSet(settings); err == nil {
		err = e.dev.Up()
	}
	if err == nil {
		e.mu.Lock()
		err = e.activate(t)
		e.mu.Unlock()
	}
	if err != nil {
		e.Close()
		return nil, err
	}
	return e, nil
}

func (e *Engine) clockNow() time.Time {
	if e.pqClock != nil {
		return e.pqClock()
	}
	return time.Now()
}

func (e *Engine) effectivePQStrict(t *admission.Table) bool {
	return e.pqStrict || (t != nil && t.PQStrict())
}

// Caller holds mu. Deny packets before tearing down sessions and routes.
func (e *Engine) block() {
	e.gate.configure(nil, false)
	if e.pqCancel != nil {
		e.pqCancel()
		e.pqCancel = nil
	}
	for _, ps := range e.pqPeers {
		if ps.timer != nil {
			ps.timer.Stop()
			ps.timer = nil
		}
	}
	e.pqPeers = nil
	e.pqActive = false
	if e.invalidate != nil {
		e.invalidate()
	}
	if e.timer != nil {
		e.timer.Stop()
	}
	for c := range e.sessions {
		c.Conn.Close()
		delete(e.sessions, c)
	}
	e.dev.RemoveAllPeers()
	e.table = nil
}

func (e *Engine) activate(t *admission.Table) error {
	if t.Local() != e.local {
		return w.Fail(w.TRUST, "local binding changed")
	}
	if err := t.Current(now()); err != nil {
		return err
	}
	strict := e.effectivePQStrict(t)
	if strict && e.pqProvider == nil {
		e.block()
		return w.Fail(w.POLICY, "PQ_STRICT requires PQPSKProvider")
	}
	peers := t.Peers()
	for _, p := range peers {
		if ep, ok := e.endpoints[p.Device]; ok {
			if !ep.IsValid() || ep.Port() == 0 || ep.Addr().Zone() != "" {
				e.block()
				return w.Fail(w.POLICY, "endpoint")
			}
		}
	}
	if !strict {
		for _, p := range peers {
			cfg := fmt.Sprintf("public_key=%x\nallowed_ip=%s\n", p.Key, p.AllowedIP)
			if ep, ok := e.endpoints[p.Device]; ok {
				cfg += "endpoint=" + ep.String() + "\n"
			}
			if err := e.dev.IpcSet(cfg); err != nil {
				e.block()
				return err
			}
		}
		e.lifetime, e.invalidate = context.WithCancel(context.Background())
		e.table = t
		e.pqActive = false
		e.pqPeers = nil
		e.gate.configure(t, false)
		e.expire(t)
		return nil
	}
	// PQ_STRICT: withhold all WireGuard peer installation until a valid, non-zero,
	// unexpired PQ-PSK arrives for each peer.
	life, cancelLife := context.WithCancel(context.Background())
	pqCtx, pqCancel := context.WithCancel(life)
	pqPeers := make(map[w.ID]*pqPeerState, len(peers))
	watchList := make([]PQPSKPeer, 0, len(peers))
	for _, p := range peers {
		pqPeers[p.Device] = &pqPeerState{peer: p}
		watchList = append(watchList, PQPSKPeer{Device: p.Device, WGKey: p.Key})
	}
	ch, err := e.pqProvider.Watch(pqCtx, watchList)
	if err != nil || ch == nil {
		pqCancel()
		cancelLife()
		e.block()
		if err != nil {
			return w.Fail(w.UNAVAILABLE, "PQ-PSK provider: "+err.Error())
		}
		return w.Fail(w.UNAVAILABLE, "PQ-PSK provider returned nil channel")
	}
	e.lifetime, e.invalidate = life, cancelLife
	e.table = t
	e.pqActive = true
	e.pqPeers = pqPeers
	e.pqCancel = pqCancel
	e.gate.configure(t, true)
	e.expire(t)
	e.pqWG.Add(1)
	go e.watchPQ(pqCtx, life, ch)
	return nil
}

func (e *Engine) watchPQ(ctx context.Context, lifetime context.Context, ch <-chan PQPSKUpdate) {
	defer e.pqWG.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case upd, ok := <-ch:
			if !ok {
				e.invalidateAllPQPeers(ctx, lifetime)
				return
			}
			e.applyPQUpdate(ctx, lifetime, upd)
		}
	}
}

func (e *Engine) invalidateAllPQPeers(ctx context.Context, lifetime context.Context) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || ctx.Err() != nil || e.lifetime != lifetime || !e.pqActive {
		return
	}
	e.invalidateAllPQPeersLocked()
}

func (e *Engine) invalidateAllPQPeersLocked() {
	for id := range e.pqPeers {
		e.revokePQPeerLocked(id)
	}
}

func (e *Engine) revokePQPeerLocked(peerID w.ID) {
	e.gate.clearPeerPSK(peerID)
	for c, dev := range e.sessions {
		if dev == peerID {
			c.Conn.Close()
			delete(e.sessions, c)
		}
	}
	ps := e.pqPeers[peerID]
	if ps == nil {
		return
	}
	if ps.timer != nil {
		ps.timer.Stop()
		ps.timer = nil
	}
	ps.expiresAt = time.Time{}
	if ps.installed {
		ps.installed = false
		_ = e.dev.IpcSet(fmt.Sprintf("public_key=%x\nremove=true\n", ps.peer.Key))
	}
}

func (e *Engine) applyPQUpdate(ctx context.Context, lifetime context.Context, upd PQPSKUpdate) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || ctx.Err() != nil || e.lifetime != lifetime || !e.pqActive || e.table == nil {
		return
	}
	if upd.Peer == (w.ID{}) {
		if !upd.Active || upd.Err != nil {
			e.invalidateAllPQPeersLocked()
		}
		return
	}
	ps, admitted := e.pqPeers[upd.Peer]
	if !admitted {
		return
	}
	at := e.clockNow()
	if err := validatePQPSKUpdate(upd, true, ps.epoch, at); err != nil {
		e.revokePQPeerLocked(upd.Peer)
		return
	}
	var cfg string
	if !ps.installed {
		cfg = fmt.Sprintf("public_key=%x\npreshared_key=%x\nallowed_ip=%s\n", ps.peer.Key, upd.Key, ps.peer.AllowedIP)
		if ep, ok := e.endpoints[ps.peer.Device]; ok {
			cfg += "endpoint=" + ep.String() + "\n"
		}
	} else {
		// Live PSK rotation without dropping healthy active streams or peer state.
		cfg = fmt.Sprintf("public_key=%x\npreshared_key=%x\n", ps.peer.Key, upd.Key)
	}
	if err := e.dev.IpcSet(cfg); err != nil {
		e.revokePQPeerLocked(upd.Peer)
		return
	}
	ps.installed = true
	ps.expiresAt = upd.ExpiresAt
	ps.epoch = upd.Epoch
	e.gate.setPeerPSK(upd.Peer, upd.ExpiresAt)
	if ps.timer != nil {
		ps.timer.Stop()
	}
	ttl := upd.ExpiresAt.Sub(at)
	peerID := upd.Peer
	expectedExp := upd.ExpiresAt
	expectedLife := lifetime
	ps.timer = time.AfterFunc(ttl, func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		if e.closed || e.lifetime != expectedLife || !e.pqActive {
			return
		}
		cur, ok := e.pqPeers[peerID]
		if !ok || !cur.expiresAt.Equal(expectedExp) {
			return
		}
		if !e.clockNow().Before(cur.expiresAt) {
			e.revokePQPeerLocked(peerID)
		}
	})
}

func (e *Engine) pqPeerReadyLocked(peer w.ID) bool {
	if !e.pqActive {
		return true
	}
	ps, ok := e.pqPeers[peer]
	if !ok || !ps.installed || ps.expiresAt.IsZero() {
		return false
	}
	if !e.clockNow().Before(ps.expiresAt) {
		e.revokePQPeerLocked(peer)
		return false
	}
	return true
}

func (e *Engine) pqPeerReady(peer w.ID) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.pqPeerReadyLocked(peer)
}

func (e *Engine) expire(t *admission.Table) {
	if e.timer != nil {
		e.timer.Stop()
	}
	e.timer = time.AfterFunc(time.Until(time.Unix(int64(t.Expires()), 0)), func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		if e.table == t {
			e.block()
			e.table = t
		} // retain only for stale discovery
	})
}

// ApplyBundle invalidates every old-generation stream before activating
// replacement routes. Revocations arrive in the linked signed checkpoint.
func (e *Engine) ApplyBundle(raw []byte) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return net.ErrClosed
	}
	if e.pin.Quarantined {
		return w.Fail(w.EQUIVOCATION, "quarantined")
	}
	pin := e.pin
	t, err := admission.Compile(&pin, raw, e.local.Device, now())
	if !pin.Quarantined && pin.Last == e.pin.Last && (err != nil || e.table != nil) {
		return err
	}
	e.block()
	e.pin = pin
	if e.persist != nil {
		if saveErr := e.persist(pin); saveErr != nil {
			return saveErr
		}
	}
	if err != nil {
		return err
	}
	return e.activate(t)
}

func (e *Engine) ApplyRevocation(bundle []byte) error { return e.ApplyBundle(bundle) }
func (e *Engine) Snapshot() *admission.Table          { e.mu.Lock(); defer e.mu.Unlock(); return e.table }

// SnapshotWithLifetime returns the immutable view and a context canceled on
// withdrawal, expiry or generation change. Overlapping renewals preserve it.
// A nil table has no usable lifetime. Always check the table's validity too.
func (e *Engine) SnapshotWithLifetime() (*admission.Table, context.Context) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.table, e.lifetime
}

func (e *Engine) Close() error {
	e.mu.Lock()
	alreadyClosed := e.closed
	if !alreadyClosed {
		e.closed = true
		e.block()
	}
	e.mu.Unlock()
	if !alreadyClosed {
		e.pqWG.Wait()
		e.dev.Close()
	}
	return nil
}

var unavailable = w.Fail(w.UNAVAILABLE, "inactive overlay")

func (e *Engine) Identity() (service.PeerIdentity, error) {
	t := e.Snapshot()
	if t == nil {
		return service.PeerIdentity{}, unavailable
	}
	if err := t.Current(now()); err != nil {
		return service.PeerIdentity{}, err
	}
	return t.Local().PeerIdentity, nil
}

func (e *Engine) Verify(ref service.ServiceRef) (service.VerifiedService, error) {
	t := e.Snapshot()
	if t == nil {
		return service.VerifiedService{}, unavailable
	}
	return t.Authorize(e.local.Device, ref, now())
}

type tracked struct {
	net.Conn
	engine *Engine
}

func (c *tracked) Close() error {
	c.engine.mu.Lock()
	delete(c.engine.sessions, c)
	c.engine.mu.Unlock()
	return c.Conn.Close()
}

func (e *Engine) secure(ctx context.Context, raw net.Conn, lifetime context.Context, v *service.VerifiedService, server bool, alpn string) (net.Conn, error) {
	stream, _, err := e.secureTracked(ctx, raw, lifetime, v, server, alpn)
	return stream, err
}

func (e *Engine) secureTracked(ctx context.Context, raw net.Conn, lifetime context.Context, v *service.VerifiedService, server bool, alpn string) (net.Conn, *tracked, error) {
	e.mu.Lock()
	if lifetime.Err() != nil || e.table == nil || e.pin.Generation != v.Generation || e.table.Current(now()) != nil || !e.pqPeerReadyLocked(v.Peer.Device) {
		e.mu.Unlock()
		raw.Close()
		return nil, nil, unavailable
	}
	c := &tracked{raw, e}
	e.sessions[c] = v.Peer.Device
	timeout := e.handshakeTimeout
	e.mu.Unlock()
	cfg := config(e.cert, v.Peer, server, alpn)
	// Bind the exact approved capability to the TLS transcript.
	name := fmt.Sprintf("%x.%x.ndx.internal", v.Capability[:16], v.Capability[16:])
	if server {
		verify := cfg.VerifyConnection
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if cs.ServerName != name {
				return w.Fail(w.DENIED, "capability mismatch")
			}
			return verify(cs)
		}
	} else {
		cfg.ServerName = name
	}
	stream, err := handshakeWithTimeout(ctx, c, cfg, server, timeout)
	if err != nil {
		c.Close()
		return nil, nil, err
	}
	e.mu.Lock()
	_, active := e.sessions[c]
	if active && e.pqPeerReadyLocked(v.Peer.Device) {
		source := e.local.Device
		if server {
			source = v.Peer.Device
		}
		var current service.VerifiedService
		current, err = e.table.Authorize(source, v.Ref, now())
		if err == nil && !current.SameAuthority(*v) {
			err = unavailable
		}
		*v = current
	} else {
		err = unavailable
	}
	e.mu.Unlock()
	if err != nil {
		c.Close()
		return nil, nil, err
	}
	return stream, c, nil
}

func (e *Engine) verifyQueued(c *tracked, lifetime context.Context, v *service.VerifiedService) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || lifetime.Err() != nil || e.table == nil || e.pin.Generation != v.Generation || !e.pqPeerReadyLocked(v.Peer.Device) {
		return false
	}
	if _, active := e.sessions[c]; !active {
		return false
	}
	current, err := e.table.Authorize(v.Peer.Device, v.Ref, now())
	if err != nil || !current.SameAuthority(*v) {
		return false
	}
	*v = current
	return true
}

func (e *Engine) Dial(ctx context.Context, ref service.ServiceRef) (net.Conn, service.VerifiedService, error) {
	return e.dial(ctx, ref, http2ALPN)
}

// DialStream opens a byte-transparent TCP stream to an authorized service.
func (e *Engine) DialStream(ctx context.Context, ref service.ServiceRef) (net.Conn, service.VerifiedService, error) {
	if ref.Protocol != 6 {
		return nil, service.VerifiedService{}, w.Fail(w.DENIED, "TCP required")
	}
	return e.dial(ctx, ref, StreamALPN)
}

func (e *Engine) dial(ctx context.Context, ref service.ServiceRef, alpn string) (net.Conn, service.VerifiedService, error) {
	t, lifetime := e.SnapshotWithLifetime()
	if t == nil {
		return nil, service.VerifiedService{}, unavailable
	}
	v, err := t.Authorize(e.local.Device, ref, now())
	if err != nil {
		return nil, service.VerifiedService{}, err
	}
	if !e.pqPeerReady(v.Peer.Device) {
		return nil, service.VerifiedService{}, w.Fail(w.UNAVAILABLE, "PQ-PSK not active for peer")
	}
	raw, err := e.stack.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(v.Peer.Address, uint16(ref.Port)))
	if err != nil {
		return nil, service.VerifiedService{}, err
	}
	stream, err := e.secure(ctx, raw, lifetime, &v, false, alpn)
	if err != nil {
		return nil, service.VerifiedService{}, err
	}
	return stream, v, nil
}

const (
	defaultAcceptWorkers = 32
	defaultAcceptQueue   = 32
)

type acceptedStream struct {
	conn     net.Conn
	track    *tracked
	verified service.VerifiedService
	lifetime context.Context
}

type listener struct {
	net.Listener
	engine    *Engine
	ref       service.ServiceRef
	alpn      string
	ctx       context.Context
	cancel    context.CancelFunc
	sem       chan struct{}
	ready     chan acceptedStream
	done      chan struct{}
	wg        sync.WaitGroup
	closeOnce sync.Once
	closeErr  error
	errMu     sync.Mutex
	err       error
}

func newListener(raw net.Listener, e *Engine, ref service.ServiceRef, alpn string, maxHandshakes, queueSize int) *listener {
	if maxHandshakes <= 0 {
		maxHandshakes = defaultAcceptWorkers
	}
	if queueSize <= 0 {
		queueSize = defaultAcceptQueue
	}
	ctx, cancel := context.WithCancel(context.Background())
	l := &listener{
		Listener: raw,
		engine:   e,
		ref:      ref,
		alpn:     alpn,
		ctx:      ctx,
		cancel:   cancel,
		sem:      make(chan struct{}, maxHandshakes),
		ready:    make(chan acceptedStream, queueSize),
		done:     make(chan struct{}),
	}
	go l.acceptLoop()
	return l
}

func (e *Engine) Listen(ref service.ServiceRef) (service.Listener, error) {
	return e.listen(ref, http2ALPN)
}

// ListenStream accepts byte-transparent TCP streams from authorized peers.
func (e *Engine) ListenStream(ref service.ServiceRef) (service.Listener, error) {
	if ref.Protocol != 6 {
		return nil, w.Fail(w.DENIED, "TCP required")
	}
	return e.listen(ref, StreamALPN)
}

func (e *Engine) listen(ref service.ServiceRef, alpn string) (service.Listener, error) {
	t := e.Snapshot()
	if t == nil {
		return nil, unavailable
	}
	for _, p := range t.Peers() {
		if _, err := t.Incoming(p.Address, ref, now()); err == nil {
			l, err := e.stack.ListenTCPAddrPort(netip.AddrPortFrom(e.local.Address, uint16(ref.Port)))
			if err != nil {
				return nil, err
			}
			return newListener(l, e, ref, alpn, defaultAcceptWorkers, defaultAcceptQueue), nil
		}
	}
	return nil, w.Fail(w.DENIED, "listener")
}

func (l *listener) acceptLoop() {
	defer func() {
		l.cancel()
		l.wg.Wait()
		for {
			select {
			case item := <-l.ready:
				item.conn.Close()
			default:
				close(l.done)
				return
			}
		}
	}()
	for {
		raw, err := l.Listener.Accept()
		if err != nil {
			l.errMu.Lock()
			l.err = err
			l.errMu.Unlock()
			return
		}
		if l.ctx.Err() != nil {
			raw.Close()
			return
		}
		t, lifetime := l.engine.SnapshotWithLifetime()
		tcpAddr, ok := raw.RemoteAddr().(*net.TCPAddr)
		if t == nil || lifetime == nil || !ok {
			raw.Close()
			continue
		}
		v, err := t.Incoming(tcpAddr.AddrPort().Addr(), l.ref, now())
		if err != nil || !l.engine.pqPeerReady(v.Peer.Device) {
			raw.Close()
			continue
		}
		select {
		case l.sem <- struct{}{}:
		default:
			raw.Close()
			continue
		}
		l.wg.Add(1)
		go func(raw net.Conn, lifetime context.Context, v service.VerifiedService) {
			defer l.wg.Done()
			defer func() { <-l.sem }()
			hctx, hcancel := context.WithCancel(l.ctx)
			stopLifetime := context.AfterFunc(lifetime, hcancel)
			stream, track, err := l.engine.secureTracked(hctx, raw, lifetime, &v, true, l.alpn)
			stopLifetime()
			hcancel()
			if err != nil {
				return
			}
			select {
			case l.ready <- acceptedStream{conn: stream, track: track, verified: v, lifetime: lifetime}:
			case <-l.ctx.Done():
				stream.Close()
			case <-lifetime.Done():
				stream.Close()
			}
		}(raw, lifetime, v)
	}
}

func (l *listener) acceptErr() error {
	l.errMu.Lock()
	err := l.err
	l.errMu.Unlock()
	if err != nil {
		return err
	}
	return net.ErrClosed
}

func (l *listener) Close() error {
	l.closeOnce.Do(func() {
		l.cancel()
		l.closeErr = l.Listener.Close()
	})
	<-l.done
	return l.closeErr
}

func (l *listener) Accept() (net.Conn, error) {
	stream, _, err := l.AcceptVerified()
	return stream, err
}

func (l *listener) AcceptVerified() (net.Conn, service.VerifiedService, error) {
	for {
		if l.ctx.Err() != nil {
			<-l.done
			return nil, service.VerifiedService{}, l.acceptErr()
		}
		select {
		case <-l.done:
			return nil, service.VerifiedService{}, l.acceptErr()
		case item := <-l.ready:
			if l.ctx.Err() != nil || !l.engine.verifyQueued(item.track, item.lifetime, &item.verified) {
				item.conn.Close()
				continue
			}
			return item.conn, item.verified, nil
		}
	}
}

// ApplyView replaces routes and closes old sessions under the admission lock.
func (e *Engine) ApplyView(raw [][]byte) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return net.ErrClosed
	}
	if e.pin.Quarantined {
		return w.Fail(w.EQUIVOCATION, "quarantined")
	}
	pin := e.pin
	t, err := admission.CompileView(&pin, raw, e.local.Device, now())
	if err != nil {
		if pin.Quarantined || pin.Last != e.pin.Last {
			e.block()
			e.pin = pin
			if e.persist != nil {
				if saveErr := e.persist(pin); saveErr != nil {
					return saveErr
				}
			}
		}
		return err
	}
	if pin.Last == e.pin.Last && e.table != nil {
		return nil
	}
	// Same-generation renewals have identical signed object sets and
	// freshly checked routes. Preserve established flows and PQ-PSK state only in this case.
	strict := e.effectivePQStrict(t)
	renew := e.table != nil && e.table.Current(now()) == nil && e.pin.Generation == pin.Generation && e.pqActive == strict
	if !renew {
		e.block()
	}
	e.pin = pin
	if e.persist != nil {
		if err = e.persist(pin); err != nil {
			e.block()
			return err
		}
	}
	if renew {
		if strict && e.pqProvider == nil {
			e.block()
			return w.Fail(w.POLICY, "PQ_STRICT requires PQPSKProvider")
		}
		// Persistence can outlast the old view while the expiry timer waits
		// for mu. Check both views at the point of route replacement.
		e.gate.mu.Lock()
		at := now()
		if e.table.Current(at) != nil || t.Current(at) != nil || e.lifetime.Err() != nil {
			e.gate.mu.Unlock()
			e.block()
			return e.activate(t)
		}
		e.table = t
		e.gate.table = t
		e.gate.indexPeersLocked(t)
		e.gate.mu.Unlock()
		e.expire(t)
		return nil
	}
	return e.activate(t)
}
