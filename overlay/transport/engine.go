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

// Caller holds mu. Deny packets before tearing down sessions and routes.
func (e *Engine) block() {
	e.gate.reset(nil)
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
	for _, p := range t.Peers() {
		cfg := fmt.Sprintf("public_key=%x\nallowed_ip=%s\n", p.Key, p.AllowedIP)
		if ep, ok := e.endpoints[p.Device]; ok {
			if !ep.IsValid() || ep.Port() == 0 || ep.Addr().Zone() != "" {
				e.block()
				return w.Fail(w.POLICY, "endpoint")
			}
			cfg += "endpoint=" + ep.String() + "\n"
		}
		if err := e.dev.IpcSet(cfg); err != nil {
			e.block()
			return err
		}
	}
	e.lifetime, e.invalidate = context.WithCancel(context.Background())
	e.table = t
	e.gate.reset(t)
	e.expire(t)
	return nil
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
	defer e.mu.Unlock()
	if !e.closed {
		e.closed = true
		e.block()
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
	if lifetime.Err() != nil || e.table == nil || e.pin.Generation != v.Generation || e.table.Current(now()) != nil {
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
	if active {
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
	if e.closed || lifetime.Err() != nil || e.table == nil || e.pin.Generation != v.Generation {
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
		if err != nil {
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
	// freshly checked routes. Preserve established flows only in this case.
	renew := e.table != nil && e.table.Current(now()) == nil && e.pin.Generation == pin.Generation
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
		e.gate.mu.Unlock()
		e.expire(t)
		return nil
	}
	return e.activate(t)
}
