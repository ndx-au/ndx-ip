// SPDX-License-Identifier: Apache-2.0

package dns

import (
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	d "github.com/miekg/dns"
	"github.com/ndx-au/ndx-ip/core/identity"
	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/enrollment"
	"github.com/ndx-au/ndx-ip/overlay/admission"
)

type cache struct {
	table *admission.Table
	names map[string][]d.RR
	soa   *d.SOA
}

type Resolver struct {
	zone    string
	viewer  w.ID
	addr    net.IP
	grace   uint64
	mu      sync.Mutex
	pin     enrollment.Pin
	current atomic.Pointer[cache]
}

func New(pin enrollment.Pin, viewer w.ID, suffix string, addr net.IP, grace time.Duration) (*Resolver, error) {
	if suffix == "" {
		suffix = "ndx.internal."
	}
	zone := strings.ToLower(d.Fqdn(suffix))
	if _, ok := d.IsDomainName(zone); !ok || zone == "." || strings.ContainsAny(zone, "*\\") || grace < 0 || grace > 300*time.Second || addr.To4() != nil || addr.To16() == nil {
		return nil, w.Fail(w.POLICY, "DNS configuration")
	}
	return &Resolver{zone: zone, viewer: viewer, pin: pin, addr: append(net.IP(nil), addr.To16()...), grace: uint64(grace / time.Second)}, nil
}
func (r *Resolver) Install(raw [][]byte, now uint64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, err := admission.CompileView(&r.pin, raw, r.viewer, now)
	if err != nil {
		return err
	}
	z := r.zone
	hdr := func(name string, kind uint16) d.RR_Header {
		return d.RR_Header{Name: name, Rrtype: kind, Class: d.ClassINET}
	}
	ns := "ns." + z
	c := &cache{table: t, names: map[string][]d.RR{}, soa: &d.SOA{Hdr: hdr(z, d.TypeSOA), Ns: ns, Mbox: "hostmaster." + z, Serial: uint32(t.Generation()), Refresh: 30, Retry: 10, Expire: 300, Minttl: 30}}
	add := func(rr d.RR) {
		name := rr.Header().Name
		c.names[name] = append(c.names[name], rr)
		for name != z {
			_, name, _ = strings.Cut(name, ".")
			if _, ok := c.names[name]; !ok {
				c.names[name] = nil
			}
		}
	}
	add(c.soa)
	add(&d.NS{Hdr: hdr(z, d.TypeNS), Ns: ns})
	add(&d.AAAA{Hdr: hdr(ns, d.TypeAAAA), AAAA: r.addr})
	for _, p := range append(t.Peers(), t.Local()) {
		site := string(p.Site) + "." + z
		owner := string(p.Label) + "." + site
		add(&d.AAAA{Hdr: hdr(owner, d.TypeAAAA), AAAA: p.Address.AsSlice()})
		add(&d.TXT{Hdr: hdr(owner, d.TypeTXT), Txt: []string{fmt.Sprintf("v=ndx3; id=%s; gen=%d", identity.DeviceID(p.Device), t.Generation())}})
		for _, s := range t.Services(p.Device) {
			proto := "_tcp."
			if s.Protocol == 17 {
				proto = "_udp."
			}
			prefix := "_" + string(s.Name) + "." + proto
			for _, suffix := range []string{site, owner} {
				add(&d.SRV{Hdr: hdr(prefix+suffix, d.TypeSRV), Port: uint16(s.Port), Target: owner})
			}
			add(&d.TXT{Hdr: hdr(prefix+owner, d.TypeTXT), Txt: []string{fmt.Sprintf("id=%x", t.ServiceID(s))}})
		}
	}
	r.current.Store(c)
	return nil
}

// Authorization never consumes the DNS grace interval.
func (r *Resolver) Authorization(now uint64) (*admission.Table, error) {
	c := r.current.Load()
	if c == nil {
		return nil, w.Fail(w.UNAVAILABLE, "no verified view")
	}
	if err := c.table.Current(now); err != nil {
		return nil, err
	}
	return c.table, nil
}
func (r *Resolver) Answer(q *d.Msg, now uint64) *d.Msg {
	a := new(d.Msg).SetReply(q)
	a.RecursionAvailable = false
	if len(q.Question) != 1 || q.Opcode != d.OpcodeQuery {
		a.Rcode = d.RcodeFormatError
		return a
	}
	x := q.Question[0]
	name := strings.ToLower(x.Name)
	if _, ok := d.IsDomainName(name); !ok || !d.IsFqdn(name) {
		a.Rcode = d.RcodeFormatError
		return a
	}
	if !d.IsSubDomain(r.zone, name) || x.Qclass != d.ClassINET || x.Qtype == d.TypeAXFR || x.Qtype == d.TypeIXFR {
		a.Rcode = d.RcodeRefused
		return a
	}
	a.Authoritative = true
	fail := func() *d.Msg {
		a.Rcode = d.RcodeServerFailure
		a.SetEdns0(1232, false)
		opt := a.IsEdns0()
		opt.Option = append(opt.Option, &d.EDNS0_EDE{InfoCode: d.ExtendedErrorCodeNotReady, ExtraText: "no current verified view"})
		return a
	}
	c := r.current.Load()
	if c == nil {
		return fail()
	}
	end := c.table.Expires()
	var ttl uint32
	if c.table.Current(now) == nil {
		ttl = uint32(min(60, end-now))
	} else if now < end || now-end >= r.grace {
		return fail()
	}
	records, exists := c.names[name]
	for _, rr := range records {
		if rr.Header().Rrtype == x.Qtype {
			copy := d.Copy(rr)
			copy.Header().Ttl = ttl
			a.Answer = append(a.Answer, copy)
		}
	}
	if len(a.Answer) == 0 {
		if ttl == 0 {
			return fail()
		}
		if !exists {
			a.Rcode = d.RcodeNameError
		}
		soa := *c.soa
		soa.Hdr.Ttl = min(30, ttl)
		a.Ns = []d.RR{&soa}
	}
	return a
}
func (r *Resolver) ServeDNS(dst d.ResponseWriter, q *d.Msg) {
	a := r.Answer(q, uint64(time.Now().Unix()))
	if strings.HasPrefix(dst.RemoteAddr().Network(), "udp") {
		size := 512
		if opt := q.IsEdns0(); opt != nil {
			size = min(1232, int(opt.UDPSize()))
		}
		a.Truncate(size)
	}
	dst.WriteMsg(a)
}

// Invalidate removes even stale answers after a known withdrawal.
func (r *Resolver) Invalidate() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.current.Store(nil)
}
