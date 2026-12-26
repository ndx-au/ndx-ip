// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/overlay/admission"
	"golang.zx2c4.com/wireguard/tun"
)

type flow struct{ client, server netip.AddrPort }
type state struct {
	last                                      time.Time
	synAck, established, clientFIN, serverFIN bool
}

// filter sees outbound packets before encryption and inbound packets after
// WireGuard source validation. The embedded TCP stack validates TCP sequences.
type filter struct {
	tun.Device
	mu         sync.Mutex
	writeMu    sync.RWMutex
	halted     bool
	hadTraffic atomic.Bool
	lastIO     atomic.Int64
	table      *admission.Table
	flows      map[flow]state
	pqStrict   bool
	pqExpires  map[w.ID]time.Time
	addrToPeer map[netip.Addr]w.ID
	peerToAddr map[w.ID]netip.Addr
	clock      func() time.Time
}

// halt permanently stops inbound packet injection into the underlying netstack
// TUN and waits for any in-flight netTun.Write call to finish.
func (f *filter) halt() {
	f.writeMu.Lock()
	f.halted = true
	f.writeMu.Unlock()
}

// waitDrain waits briefly while wireguard-go's RoutineReadFromTUN drains any
// last in-memory gVisor tcp.processor segments before netTun.Close() closes
// its notification channels.
func (f *filter) waitDrain() {
	if !f.hadTraffic.Load() {
		return
	}
	const quiet = 15 * time.Millisecond
	const maxWait = 75 * time.Millisecond
	start := time.Now()
	for {
		last := time.Unix(0, f.lastIO.Load())
		if time.Since(last) >= quiet || time.Since(start) >= maxWait {
			return
		}
		time.Sleep(3 * time.Millisecond)
	}
}

func (f *filter) now() time.Time {
	if f.clock != nil {
		return f.clock()
	}
	return time.Now()
}

func (f *filter) indexPeersLocked(t *admission.Table) {
	if t == nil {
		f.addrToPeer = nil
		f.peerToAddr = nil
		return
	}
	peers := t.Peers()
	f.addrToPeer = make(map[netip.Addr]w.ID, len(peers))
	f.peerToAddr = make(map[w.ID]netip.Addr, len(peers))
	for _, p := range peers {
		f.addrToPeer[p.Address] = p.Device
		f.peerToAddr[p.Device] = p.Address
	}
}

func (f *filter) reset(t *admission.Table) {
	f.configure(t, t != nil && t.PQStrict())
}

func (f *filter) configure(t *admission.Table, pqStrict bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.table = t
	f.flows = make(map[flow]state)
	f.pqStrict = t != nil && pqStrict
	f.pqExpires = make(map[w.ID]time.Time)
	f.indexPeersLocked(t)
}

// diff updates the active admission table and PQ-PSK clearances in place while
// preserving established TCP flows whose peer identity, TCP service rule, and
// (under PQ_STRICT) PSK state remain authorized in the replacement table. Any
// flow for a removed/changed peer, revoked service/port, expired table, or
// unready PQ peer is purged immediately.
func (f *filter) diff(t *admission.Table, pqStrict bool, removedAddrs map[netip.Addr]bool, keepPQ map[w.ID]time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if t == nil {
		f.table = nil
		f.flows = make(map[flow]state)
		f.pqStrict = false
		f.pqExpires = make(map[w.ID]time.Time)
		f.indexPeersLocked(nil)
		return
	}
	now := f.now()
	nowUnix := uint64(now.Unix())
	f.table = t
	f.pqStrict = pqStrict
	if pqStrict {
		nextPQ := make(map[w.ID]time.Time, len(keepPQ))
		for id, exp := range keepPQ {
			if now.Before(exp) {
				nextPQ[id] = exp
			}
		}
		f.pqExpires = nextPQ
	} else {
		f.pqExpires = make(map[w.ID]time.Time)
	}
	f.indexPeersLocked(t)
	if t.Current(nowUnix) != nil {
		f.flows = make(map[flow]state)
		return
	}
	localAddr := t.Local().Address
	for k, s := range f.flows {
		if now.Sub(s.last) >= 300*time.Second {
			delete(f.flows, k)
			continue
		}
		if removedAddrs[k.client.Addr()] || removedAddrs[k.server.Addr()] {
			delete(f.flows, k)
			continue
		}
		if !t.AllowsTCP(k.client.Addr(), k.server.Addr(), k.server.Port(), nowUnix) {
			delete(f.flows, k)
			continue
		}
		if f.pqStrict {
			remoteAddr := k.server.Addr()
			if k.server.Addr() == localAddr {
				remoteAddr = k.client.Addr()
			}
			peer, ok := f.addrToPeer[remoteAddr]
			if !ok || !f.peerPSKReadyLocked(peer, now) {
				delete(f.flows, k)
				continue
			}
		}
	}
}

func (f *filter) setPQStrict(strict bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pqStrict = strict
	if !strict {
		return
	}
	now := f.now()
	for k := range f.flows {
		clientPeer, okC := f.addrToPeer[k.client.Addr()]
		serverPeer, okS := f.addrToPeer[k.server.Addr()]
		if (okC && !f.peerPSKReadyLocked(clientPeer, now)) || (okS && !f.peerPSKReadyLocked(serverPeer, now)) {
			delete(f.flows, k)
		}
	}
}

func (f *filter) setPeerPSK(peer w.ID, expires time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.pqExpires == nil {
		f.pqExpires = make(map[w.ID]time.Time)
	}
	f.pqExpires[peer] = expires
}

func (f *filter) clearPeerPSK(peer w.ID) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.pqExpires, peer)
	if addr, ok := f.peerToAddr[peer]; ok {
		for k := range f.flows {
			if k.client.Addr() == addr || k.server.Addr() == addr {
				delete(f.flows, k)
			}
		}
	}
}

func (f *filter) peerPSKReadyLocked(peer w.ID, now time.Time) bool {
	if !f.pqStrict {
		return true
	}
	exp, ok := f.pqExpires[peer]
	return ok && now.Before(exp)
}

func (f *filter) allow(p []byte, inbound bool) bool {
	if len(p) < 60 || p[0]>>4 != 6 || p[6] != 6 || int(binary.BigEndian.Uint16(p[4:])) != len(p)-40 || p[52]>>4 < 5 || 40+int(p[52]>>4)*4 > len(p) {
		return false
	}
	src := netip.AddrPortFrom(netip.AddrFrom16([16]byte(p[8:24])), binary.BigEndian.Uint16(p[40:]))
	dst := netip.AddrPortFrom(netip.AddrFrom16([16]byte(p[24:40])), binary.BigEndian.Uint16(p[42:]))
	f.mu.Lock()
	defer f.mu.Unlock()
	t := f.table
	now := f.now()
	if t == nil || t.Current(uint64(now.Unix())) != nil || inbound != (dst.Addr() == t.Local().Address) || inbound == (src.Addr() == t.Local().Address) {
		return false
	}
	if f.pqStrict {
		remoteAddr := dst.Addr()
		if inbound {
			remoteAddr = src.Addr()
		}
		peer, ok := f.addrToPeer[remoteAddr]
		if !ok || !f.peerPSKReadyLocked(peer, now) {
			delete(f.flows, flow{src, dst})
			delete(f.flows, flow{dst, src})
			return false
		}
	}
	k := flow{src, dst}
	flags := p[53]
	syn, ack, fin, rst := flags&2 != 0, flags&16 != 0, flags&1 != 0, flags&4 != 0
	if syn && !ack {
		if fin || rst || !t.AllowsTCP(src.Addr(), dst.Addr(), dst.Port(), uint64(now.Unix())) {
			return false
		}
		if len(f.flows) >= 4096 {
			for key, v := range f.flows {
				if now.Sub(v.last) >= 300*time.Second {
					delete(f.flows, key)
				}
			}
			if len(f.flows) >= 4096 {
				return false
			}
		}
		f.flows[k] = state{last: now}
		return true
	}
	s, ok := f.flows[k]
	reverse := !ok
	if reverse {
		k = flow{dst, src}
		s, ok = f.flows[k]
	}
	if !ok || now.Sub(s.last) >= 300*time.Second {
		delete(f.flows, k)
		return false
	}
	if rst {
		delete(f.flows, k)
		return true
	}
	if !ack {
		return false
	}
	if syn {
		if !reverse || fin {
			return false
		}
		s.synAck = true
	} else if !s.established {
		if reverse || !s.synAck {
			return false
		}
		s.established = true
	}
	if fin {
		if reverse {
			s.serverFIN = true
		} else {
			s.clientFIN = true
		}
	} else if s.serverFIN && s.clientFIN {
		delete(f.flows, k)
		return true
	}
	s.last = now
	f.flows[k] = s
	return true
}

func (f *filter) Read(buf [][]byte, sizes []int, offset int) (int, error) {
	for {
		n, err := f.Device.Read(buf, sizes, offset)
		if err != nil || n == 0 {
			return n, err
		}
		f.hadTraffic.Store(true)
		f.lastIO.Store(time.Now().UnixNano())
		// CreateNetTUN always emits one packet.
		if f.allow(buf[0][offset:offset+sizes[0]], false) {
			return 1, nil
		}
	}
}

func (f *filter) Write(buf [][]byte, offset int) (int, error) {
	f.writeMu.RLock()
	defer f.writeMu.RUnlock()
	if f.halted {
		return len(buf), nil
	}
	for i, b := range buf {
		if f.allow(b[offset:], true) {
			f.hadTraffic.Store(true)
			f.lastIO.Store(time.Now().UnixNano())
			if _, err := f.Device.Write(buf[i:i+1], offset); err != nil {
				return i, err
			}
		}
	}
	return len(buf), nil
}
