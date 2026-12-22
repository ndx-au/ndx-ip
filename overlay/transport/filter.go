// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"time"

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
	mu    sync.Mutex
	table *admission.Table
	flows map[flow]state
}

func (f *filter) reset(t *admission.Table) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.table = t
	f.flows = make(map[flow]state)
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
	now := time.Now()
	if t == nil || t.Current(uint64(now.Unix())) != nil || inbound != (dst.Addr() == t.Local().Address) || inbound == (src.Addr() == t.Local().Address) {
		return false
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
		// CreateNetTUN always emits one packet.
		if f.allow(buf[0][offset:offset+sizes[0]], false) {
			return 1, nil
		}
	}
}

func (f *filter) Write(buf [][]byte, offset int) (int, error) {
	for i, b := range buf {
		if f.allow(b[offset:], true) {
			if _, err := f.Device.Write(buf[i:i+1], offset); err != nil {
				return i, err
			}
		}
	}
	return len(buf), nil
}
