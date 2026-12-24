// SPDX-License-Identifier: Apache-2.0

package relay

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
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
	cfg             PeerPath
	direct          conn.Endpoint
	progress, probe time.Time
}
type HybridBind struct {
	mu     sync.Mutex
	Client *Client
	Direct conn.Bind
	peers  map[netip.AddrPort]*path
	cancel context.CancelFunc
	done   chan struct{}
}

var _ conn.Bind = (*HybridBind)(nil)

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
		if !p.Address.IsValid() || !p.Address.Addr().Is6() || p.Address.Port() == 0 || p.Handle == (w.Nonce{}) || b.peers[p.Address] != nil {
			return nil, denied
		}
		entry := &path{cfg: p}
		if p.Direct != "" {
			if direct == nil {
				return nil, denied
			}
			ep, e := direct.ParseEndpoint(p.Direct)
			if e != nil {
				return nil, e
			}
			entry.direct = ep
		}
		b.peers[p.Address] = entry
	}
	return b, nil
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

	for i, receive := range fns {
		fns[i] = func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			n, err := receive(bufs, sizes, eps)
			b.mu.Lock()
			defer b.mu.Unlock()
			for j := 0; j < n; j++ {
				matched := false
				for a, p := range b.peers {
					if p.direct != nil && eps[j] != nil && eps[j].DstToString() == p.direct.DstToString() {
						eps[j] = &endpoint{AddrPort: a, observed: time.Now()}
						matched = true
						break
					}
				}
				if !matched {
					sizes[j] = 0
				}
			}
			return n, err
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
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
		b.mu.Lock()
		defer b.mu.Unlock()
		for a, peer := range b.peers {
			if peer.cfg.Handle == h {
				if len(p) > len(bufs[0]) {
					return 0, denied
				}
				sizes[0] = copy(bufs[0], p)
				eps[0] = &endpoint{AddrPort: a}
				return 1, nil
			}
		}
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
	// WireGuard uses a received endpoint for a handshake response or
	// encrypted transport send only after authenticating and adopting it.
	// Cookie responses (type 3) do not establish authenticated progress.
	if !e.observed.IsZero() {
		for _, buf := range bufs {
			if len(buf) >= 4 {
				typ := binary.LittleEndian.Uint32(buf)
				if (typ == 2 || typ == 4) && e.observed.After(p.progress) {
					p.progress = e.observed
				}
			}
		}
	}
	h, d := p.cfg.Handle, p.direct
	direct := d != nil && time.Since(p.progress) < 5*time.Second
	probe := d != nil && !direct && time.Since(p.probe) >= 30*time.Second
	if probe {
		p.probe = time.Now()
	}
	b.mu.Unlock()
	if direct {
		if err := b.Direct.Send(bufs, d); err == nil {
			return nil
		}
		b.mu.Lock()
		p.progress = time.Time{}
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
	observed time.Time
}

func (e *endpoint) ClearSrc()           {}
func (e *endpoint) SrcToString() string { return "" }
func (e *endpoint) DstToString() string { return e.String() }
func (e *endpoint) DstToBytes() []byte  { return e.AddrPort.AppendTo(nil) }
func (e *endpoint) DstIP() netip.Addr   { return e.Addr() }
func (e *endpoint) SrcIP() netip.Addr   { return netip.Addr{} }

func (b *HybridBind) Diagnostics() Diagnostics { return b.Client.Diagnostics() }
