// SPDX-License-Identifier: Apache-2.0

package relay

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	w "github.com/ndx-au/ndx-ip/core/wire"
	"golang.zx2c4.com/wireguard/conn"
)

// PeerPath uses a stable synthetic address for WireGuard configuration and a
// separately refreshed opaque relay handle. Direct is optional.
type PeerPath struct {
	Address netip.AddrPort
	Handle  w.Nonce
	Direct  string
}
type path struct {
	cfg                     PeerPath
	direct                  conn.Endpoint
	directGen               uint64
	progress, probe, failed time.Time
	probeDefer              time.Time
	directRx, relayYield    time.Time
	wake                    chan struct{}
}

const (
	directProbeAckDefer    = 200 * time.Millisecond
	directProbeRelayYield  = 10 * time.Millisecond
	directProbeYieldWindow = 500 * time.Millisecond
	directSmallTransport   = 112
)

func isSmallTransport(buf []byte) bool {
	return len(buf) >= 4 && len(buf) <= directSmallTransport && binary.LittleEndian.Uint32(buf) == 4
}

type HybridBind struct {
	mu            sync.Mutex
	Client        *Client
	Direct        conn.Bind
	peers         map[netip.AddrPort]*path
	cancel        context.CancelFunc
	done          chan struct{}
	directRxCount atomic.Uint64
}

var _ conn.Bind = (*HybridBind)(nil)

func validatePeerPath(p PeerPath, direct conn.Bind) (conn.Endpoint, error) {
	if !p.Address.IsValid() || !p.Address.Addr().Is6() || p.Address.Addr().Is4In6() || p.Address.Addr().Zone() != "" || p.Address.Port() == 0 || p.Handle == (w.Nonce{}) {
		return nil, denied
	}
	if p.Direct == "" {
		return nil, nil
	}
	if direct == nil {
		return nil, denied
	}
	if ap, err := netip.ParseAddrPort(p.Direct); err == nil && (ap.Port() == 0 || ap.Addr().Zone() != "") {
		return nil, denied
	}
	ep, err := direct.ParseEndpoint(p.Direct)
	if err != nil {
		return nil, err
	}
	return ep, nil
}

// NewDefaultHybridBind uses the platform UDP bind only when direct paths are enabled.
func NewDefaultHybridBind(client *Client, directUDP bool, peers []PeerPath) (*HybridBind, error) {
	var direct conn.Bind
	if directUDP {
		direct = conn.NewDefaultBind()
	}
	return NewHybridBind(client, direct, peers)
}

func NewHybridBind(client *Client, direct conn.Bind, peers []PeerPath) (*HybridBind, error) {
	b := &HybridBind{Client: client, Direct: direct, peers: map[netip.AddrPort]*path{}}
	for _, p := range peers {
		if b.peers[p.Address] != nil {
			return nil, denied
		}
		ep, err := validatePeerPath(p, direct)
		if err != nil {
			return nil, err
		}
		b.peers[p.Address] = &path{cfg: p, direct: ep}
	}
	return b, nil
}

// UpsertPeer inserts a new peer or updates an existing peer's relay handle
// and/or direct endpoint at runtime without disrupting unrelated peers.
func (b *HybridBind) UpsertPeer(p PeerPath) error {
	ep, err := validatePeerPath(p, b.Direct)
	if err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if cur, ok := b.peers[p.Address]; ok {
		cur.cfg.Handle = p.Handle
		if cur.cfg.Direct != p.Direct {
			cur.cfg.Direct = p.Direct
			cur.direct = ep
			cur.directGen++
			cur.progress = time.Time{}
			cur.probe = time.Time{}
			cur.probeDefer = time.Time{}
			cur.directRx = time.Time{}
			cur.relayYield = time.Time{}
			cur.failed = time.Now()
			if cur.wake != nil {
				close(cur.wake)
				cur.wake = nil
			}
		}
		return nil
	}
	entry := &path{cfg: p, direct: ep}
	if b.cancel != nil && ep != nil {
		entry.progress = time.Now()
	}
	b.peers[p.Address] = entry
	return nil
}

// UpdateDirect updates an existing peer's optional direct UDP endpoint at
// runtime while keeping WSS active until WireGuard confirms the new direct path.
func (b *HybridBind) UpdateDirect(peer netip.AddrPort, direct string) error {
	var ep conn.Endpoint
	if direct != "" {
		if b.Direct == nil {
			return denied
		}
		if ap, err := netip.ParseAddrPort(direct); err == nil && (ap.Port() == 0 || ap.Addr().Zone() != "") {
			return denied
		}
		var err error
		ep, err = b.Direct.ParseEndpoint(direct)
		if err != nil {
			return err
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	cur := b.peers[peer]
	if cur == nil {
		return denied
	}
	if cur.cfg.Direct == direct {
		return nil
	}
	cur.cfg.Direct = direct
	cur.direct = ep
	cur.directGen++
	cur.progress = time.Time{}
	cur.probe = time.Time{}
	cur.probeDefer = time.Time{}
	cur.directRx = time.Time{}
	cur.relayYield = time.Time{}
	cur.failed = time.Now()
	if cur.wake != nil {
		close(cur.wake)
		cur.wake = nil
	}
	return nil
}

// RemovePeer removes a departed or revoked peer and wakes any pending relay
// yield waiter without affecting remaining peers.
func (b *HybridBind) RemovePeer(peer netip.AddrPort) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	p, ok := b.peers[peer]
	if !ok {
		return false
	}
	delete(b.peers, peer)
	if p.wake != nil {
		close(p.wake)
		p.wake = nil
	}
	return true
}

// UpdateHandle is called only with authenticated scoped directory information.
func (b *HybridBind) UpdateHandle(peer netip.AddrPort, h w.Nonce) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.peers[peer]
	if p == nil || h == (w.Nonce{}) {
		return denied
	}
	p.cfg.Handle = h
	return nil
}

// ConfirmDirect must be called only after authenticated WireGuard or overlay
// progress on the direct path. Receiving an unverified UDP packet is insufficient.
func (b *HybridBind) ConfirmDirect(peer netip.AddrPort) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if p := b.peers[peer]; p != nil {
		p.progress = time.Now()
		p.probeDefer = time.Time{}
		if p.wake != nil {
			close(p.wake)
			p.wake = nil
		}
	}
}
func (b *HybridBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.cancel != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	if b.Client == nil {
		return nil, 0, denied
	}
	var fns []conn.ReceiveFunc
	if b.Direct != nil {
		var e error
		fns, port, e = b.Direct.Open(port)
		if e != nil {
			return nil, 0, e
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	for i, receive := range fns {
		fns[i] = func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			n, err := receive(bufs, sizes, eps)
			if n <= 0 {
				return n, err
			}
			now := time.Now()
			b.mu.Lock()
			for j := 0; j < n; j++ {
				b.directRxCount.Add(1)
				rawEp := eps[j]
				if rawEp == nil {
					sizes[j] = 0
					continue
				}
				matched := false
				rawDst := rawEp.DstToString()
				for a, p := range b.peers {
					if p.direct != nil && rawDst == p.direct.DstToString() {
						eps[j] = &endpoint{AddrPort: a, observed: now, directSrc: rawEp, directGen: p.directGen}
						p.directRx = now
						matched = true
						break
					}
				}
				if !matched {
					// Support safe NAT port-rebind discovery: if exactly one
					// direct-configured peer shares the observed source IP,
					// pass the candidate source to WireGuard without mutating
					// p.direct, p.progress, or p.directRx until WireGuard
					// cryptographically authenticates the peer and responds
					// with a type 2 or type 4 packet.
					var candAddr netip.AddrPort
					var candGen uint64
					candCount := 0
					rawIP := rawEp.DstIP()
					if rawIP.IsValid() {
						for a, p := range b.peers {
							if p.direct != nil && p.direct.DstIP() == rawIP {
								candAddr = a
								candGen = p.directGen
								candCount++
							}
						}
					}
					if candCount == 1 {
						eps[j] = &endpoint{AddrPort: candAddr, observed: now, directSrc: rawEp, directGen: candGen}
						matched = true
					}
				}
				if !matched {
					sizes[j] = 0
				}
			}
			b.mu.Unlock()
			return n, err
		}
	}
	b.cancel = cancel
	b.done = make(chan struct{})
	done := b.done
	for _, p := range b.peers {
		p.progress = time.Now()
	}
	recv := func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		h, p, e := b.Client.Receive(ctx)
		if e != nil {
			return 0, net.ErrClosed
		}
		var yieldFor time.Duration
		var wake chan struct{}
		b.mu.Lock()
		for a, peer := range b.peers {
			if peer.cfg.Handle == h {
				if len(p) > len(bufs[0]) {
					b.mu.Unlock()
					return 0, denied
				}
				sizes[0] = copy(bufs[0], p)
				eps[0] = &endpoint{AddrPort: a}
				now := time.Now()
				if peer.direct != nil && now.Sub(peer.progress) >= 5*time.Second && !peer.directRx.IsZero() {
					age := now.Sub(peer.directRx)
					if age < directProbeRelayYield && (peer.relayYield.IsZero() || now.Sub(peer.relayYield) >= directProbeYieldWindow) {
						peer.relayYield = now
						yieldFor = directProbeRelayYield - age
						if peer.wake == nil {
							peer.wake = make(chan struct{})
						}
						wake = peer.wake
					}
				}
				b.mu.Unlock()
				if yieldFor > 0 {
					timer := time.NewTimer(yieldFor)
					select {
					case <-ctx.Done():
					case <-wake:
					case <-timer.C:
					}
					timer.Stop()
				}
				return 1, nil
			}
		}
		b.mu.Unlock()
		return 0, nil
	}
	// A watcher makes all pending reads terminate when Close cancels the bind.
	go func() { defer close(done); <-ctx.Done(); b.Client.Close() }()
	return append(fns, recv), port, nil
}
func (b *HybridBind) Close() error {
	b.mu.Lock()
	cancel, done := b.cancel, b.done
	b.cancel = nil
	b.mu.Unlock()
	if cancel == nil {
		return nil
	}
	cancel()
	if b.Direct != nil {
		b.Direct.Close()
	}
	<-done
	return nil
}
func (b *HybridBind) BatchSize() int {
	if b.Direct != nil {
		return b.Direct.BatchSize()
	}
	return 1
}
func (b *HybridBind) SetMark(m uint32) error {
	if b.Direct != nil {
		return b.Direct.SetMark(m)
	}
	return nil
}
func (b *HybridBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	a, e := netip.ParseAddrPort(s)
	if e != nil {
		return nil, e
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.peers[a] != nil {
		return &endpoint{AddrPort: a}, nil
	}
	if b.Direct != nil {
		return b.Direct.ParseEndpoint(s)
	}
	return nil, denied
}
func (b *HybridBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	e, ok := ep.(*endpoint)
	if !ok {
		if b.Direct != nil {
			return b.Direct.Send(bufs, ep)
		}
		return conn.ErrWrongEndpointType
	}
	b.mu.Lock()
	p := b.peers[e.AddrPort]
	if p == nil || b.cancel == nil {
		b.mu.Unlock()
		return net.ErrClosed
	}
	now := time.Now()
	// WireGuard uses a received endpoint for a handshake response or
	// encrypted transport send only after authenticating and adopting it.
	// Cookie responses (type 3) never confirm progress or adopt a candidate
	// direct endpoint.
	if !e.observed.IsZero() && e.observed.After(p.failed) && e.directGen == p.directGen {
		for _, buf := range bufs {
			if len(buf) >= 4 {
				typ := binary.LittleEndian.Uint32(buf)
				if typ == 2 || typ == 4 {
					if e.observed.After(p.progress) {
						p.progress = e.observed
					}
					if e.directSrc != nil && p.direct != nil && e.directSrc.DstToString() != p.direct.DstToString() {
						p.direct = e.directSrc
						p.cfg.Direct = e.directSrc.DstToString()
					}
				}
			}
		}
	}
	h, d := p.cfg.Handle, p.direct
	direct := d != nil && now.Sub(p.progress) < 5*time.Second
	if direct {
		p.probeDefer = time.Time{}
		if p.wake != nil {
			close(p.wake)
			p.wake = nil
		}
	}
	probe := false
	if d != nil && !direct && len(bufs) > 0 && now.Sub(p.probe) >= 30*time.Second {
		// Prefer a payload-bearing datagram over a bare TCP ACK / keepalive
		// for a short window so recovery probes elicit a peer reply instead of
		// being immediately overwritten by the following request on relay.
		if isSmallTransport(bufs[0]) {
			if p.probeDefer.IsZero() {
				p.probeDefer = now
			} else if now.Sub(p.probeDefer) >= directProbeAckDefer {
				probe = true
			}
		} else {
			probe = true
		}
		if probe {
			p.probe = now
			p.probeDefer = time.Time{}
		}
	}
	b.mu.Unlock()
	if direct {
		if err := b.Direct.Send(bufs, d); err == nil {
			return nil
		}
		b.mu.Lock()
		p.progress = time.Time{}
		p.failed = time.Now()
		b.mu.Unlock()
	} else if probe && len(bufs) > 0 {
		// Send one probe exclusively on direct. Racing identical ciphertext
		// through relay would let WireGuard's replay filter discard a slower
		// direct probe and prevent authenticated recovery indefinitely.
		if b.Direct.Send(bufs[:1], d) == nil {
			bufs = bufs[1:]
		}
	}
	for _, buf := range bufs {
		if err := b.Client.Send(context.Background(), h, buf); err != nil {
			return err
		}
	}
	return nil
}

type endpoint struct {
	netip.AddrPort
	observed  time.Time
	directSrc conn.Endpoint
	directGen uint64
}

func (e *endpoint) ClearSrc()           {}
func (e *endpoint) SrcToString() string { return "" }
func (e *endpoint) DstToString() string { return e.String() }
func (e *endpoint) DstToBytes() []byte  { return e.AddrPort.AppendTo(nil) }
func (e *endpoint) DstIP() netip.Addr   { return e.Addr() }
func (e *endpoint) SrcIP() netip.Addr   { return netip.Addr{} }

func (b *HybridBind) Diagnostics() Diagnostics { return b.Client.Diagnostics() }
