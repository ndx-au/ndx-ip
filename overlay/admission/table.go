// SPDX-License-Identifier: Apache-2.0

package admission

import (
	"crypto/sha256"
	"errors"
	"net/netip"
	"slices"

	"github.com/ndx-au/ndx-ip/core/capability"
	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/enrollment"
	"github.com/ndx-au/ndx-ip/overlay/address"
	"github.com/ndx-au/ndx-ip/overlay/service"
)

type Peer struct {
	service.PeerIdentity
	Key         w.ID
	AllowedIP   netip.Prefix
	Label, Site w.Token
}

type rule struct {
	source w.ID
	ref    service.ServiceRef
}

// Table is immutable. Only the local viewer and its authorized peers are indexed.
type Table struct {
	evidence               map[w.ID][32]byte
	handles                w.Handles
	local, network         w.ID
	profile                w.Profile
	generation, start, end uint64
	peers                  map[w.ID]Peer
	byIP                   map[netip.Addr]w.ID
	rules                  map[rule]service.VerifiedService
	ids                    map[serviceKey]w.ID
	records                map[w.ID][]w.ServiceRecord
	denied                 w.IDs
}

var denied = w.Fail(w.DENIED, "service admission")

// Compile advances the caller's serialized trust pin on authenticated updates,
// including withdrawals of the viewer itself.
func Compile(pin *enrollment.Pin, raw []byte, local w.ID, now uint64) (*Table, error) {
	records, err := enrollment.VerifyRecords(pin, raw, now)
	if err != nil {
		var issue *w.Error
		if errors.As(err, &issue) && issue.Code == w.EQUIVOCATION {
			pin.Quarantined = true
		}
		return nil, err
	}
	return compile(pin, records, local, now)
}

// CompileView accepts only a verified online transfer for this viewer.
func CompileView(pin *enrollment.Pin, raw [][]byte, local w.ID, now uint64) (*Table, error) {
	next := *pin
	records, err := enrollment.VerifyView(&next, raw, local, now)
	if err != nil {
		var issue *w.Error
		if errors.As(err, &issue) && issue.Code == w.EQUIVOCATION {
			pin.Quarantined = true
			if next.Conflicts != nil {
				pin.Conflicts = next.Conflicts
			}
		}
		return nil, err
	}
	t, err := compile(&next, records, local, now)
	if err == nil {
		*pin = next
		return t, nil
	}
	var issue *w.Error
	if errors.As(err, &issue) && issue.Code == w.REVOKED {
		*pin = next
	}
	return nil, err
}

func (t *Table) Generation() uint64 { return t.generation }
func (t *Table) Network() w.ID      { return t.network }
func (t *Table) Profile() w.Profile { return t.profile }
func (t *Table) PQStrict() bool     { return t.profile == w.ProfilePQStrict }

func compile(pin *enrollment.Pin, records map[w.ID]w.Record, local w.ID, now uint64) (*Table, error) {
	manifest := records[pin.ManifestID].Body.Fields.(w.NetworkManifest)
	t := &Table{
		evidence: make(map[w.ID][32]byte),
		ids:      map[serviceKey]w.ID{}, local: local, network: pin.Network, profile: manifest.Profile, generation: pin.Generation,
		start: now, end: ^uint64(0), denied: slices.Clone(pin.Denied),
		peers: map[w.ID]Peer{}, byIP: map[netip.Addr]w.ID{},
		rules: map[rule]service.VerifiedService{}, records: map[w.ID][]w.ServiceRecord{},
	}
	if slices.Contains(t.denied, local) {
		return nil, w.Fail(w.REVOKED, "local device")
	}
	sites := map[uint16]w.Token{}
	for _, s := range manifest.Sites {
		sites[s.Subnet] = s.Label
	}
	var view w.PeerView
	nodes := map[w.ID]Peer{}
	pins := map[w.ID]bool{}
	for _, r := range records {
		// An archived tombstone is permanent evidence of withdrawal.
		// The current checkpoint bounds online authorization.
		if pin.OnlineMode == 0 || r.Body.Kind != w.KindRevocationTombstone {
			t.end = min(t.end, r.Body.End)
		}
		switch x := r.Body.Fields.(type) {
		case w.PeerView:
			if x.Viewer == local {
				view = x
			}
		case w.IPNodeRecord:
			if pins[x.TLS] || x.TLS == (w.ID{}) {
				return nil, w.Fail(w.COLLISION, "TLS pin")
			}
			pins[x.TLS] = true
			inc := records[x.Incarnation].Body.Fields.(w.DeviceIncarnation)
			b := records[inc.Binding].Body.Fields.(w.TransportKeyBinding)
			host := address.Host(x.Address)
			nodes[x.Device] = Peer{PeerIdentity: service.PeerIdentity{Device: x.Device, Incarnation: x.Incarnation, SPKI: x.TLS, Address: host.Addr()}, Key: b.WG, AllowedIP: host, Label: x.Label, Site: sites[x.Subnet]}
		}
	}
	if view.Viewer != local || !nodes[local].Address.IsValid() {
		return nil, denied
	}
	t.handles = slices.Clone(view.Handles)
	t.peers[local] = nodes[local]
	t.byIP[nodes[local].Address] = local
	visible := map[w.ID]bool{}
	for _, route := range view.Routes {
		c := records[route.Capability].Body.Fields.(w.IPCapability)
		g := records[c.Grant].Body.Fields.(w.ServiceGrant)
		s := records[g.Service].Body.Fields.(w.ServiceRecord)
		src, dst := g.Client, g.Limits.Audience
		loc := w.Locality(1)
		if nodes[src].Site != nodes[dst].Site {
			loc = 2
		}
		if s.Protocol != 6 || (s.Class != 1 && s.Class != 2) {
			continue
		}
		p := nodes[route.Device]
		allowed := false
		for _, action := range s.Actions {
			if capability.Authorize(g.Limits, dst, g.Limits.Resource, action, s.Class, loc) != nil || capability.Authorize(c.Base.Limits, dst, g.Limits.Resource, action, s.Class, loc) != nil {
				continue
			}
			ref := service.ServiceRef{Provider: dst, Name: s.Name, Action: action, Class: s.Class, Protocol: s.Protocol, Port: s.Port}
			t.rules[rule{src, ref}] = service.VerifiedService{Ref: ref, Peer: p.PeerIdentity, Network: t.network, Capability: route.Capability, Grant: c.Grant, Generation: t.generation, Expires: t.end}
			allowed = true
		}
		if !allowed {
			continue
		}

		t.peers[p.Device] = p
		t.byIP[p.Address] = p.Device
		for _, id := range []w.ID{route.Capability, c.Grant} {
			raw, err := records[id].Marshal()
			if err != nil {
				return nil, err
			}
			t.evidence[id] = sha256.Sum256(raw)
		}
		if !visible[g.Service] {
			t.records[dst] = append(t.records[dst], s)
			visible[g.Service] = true
			t.ids[serviceKey{s.Node, s.Name}] = g.Service
		}
	}
	return t, nil
}

func (t *Table) Local() Peer     { return t.peers[t.local] }
func (t *Table) Expires() uint64 { return t.end }
func (t *Table) Current(now uint64) error {
	if now < t.start || now >= t.end {
		return w.Fail(w.STALE, "view validity")
	}
	return nil
}
func (t *Table) Peers() []Peer {
	var peers []Peer
	for id, p := range t.peers {
		if id != t.local {
			peers = append(peers, p)
		}
	}
	return peers
}
func (t *Table) Services(id w.ID) []w.ServiceRecord {
	out := slices.Clone(t.records[id])
	for i := range out {
		out[i].Actions = slices.Clone(out[i].Actions)
	}
	return out
}

func (t *Table) Authorize(src w.ID, ref service.ServiceRef, now uint64) (service.VerifiedService, error) {
	var zero service.VerifiedService
	if err := t.Current(now); err != nil {
		return zero, err
	}
	if slices.Contains(t.denied, src) || slices.Contains(t.denied, ref.Provider) {
		return zero, w.Fail(w.REVOKED, "device")
	}
	v, ok := t.rules[rule{src, ref}]
	if !ok {
		return zero, denied
	}
	return v, nil
}

func (t *Table) Incoming(ip netip.Addr, ref service.ServiceRef, now uint64) (service.VerifiedService, error) {
	if ref.Provider != t.local {
		return service.VerifiedService{}, denied
	}
	return t.Authorize(t.byIP[ip], ref, now)
}

func (t *Table) AllowsTCP(src, dst netip.Addr, port uint16, now uint64) bool {
	if t.Current(now) != nil {
		return false
	}
	for k := range t.rules {
		if k.source == t.byIP[src] && k.ref.Provider == t.byIP[dst] && uint16(k.ref.Port) == port {
			return true
		}
	}
	return false
}

type serviceKey struct {
	node w.ID
	name w.Token
}

func (t *Table) ServiceID(s w.ServiceRecord) w.ID { return t.ids[serviceKey{s.Node, s.Name}] }

func (t *Table) Handles(now uint64) w.Handles {
	if t.Current(now) != nil {
		return nil
	}
	return slices.Clone(t.handles)
}

// VerifyEvidence binds a signed envelope, including its signatures, to the
// exact grant or capability authenticated when this view was compiled.
func (t *Table) VerifyEvidence(ref service.ServiceRef, raw []byte, now uint64) (service.VerifiedService, error) {
	v, err := t.Authorize(t.local, ref, now)
	if err != nil {
		return service.VerifiedService{}, err
	}
	sum := sha256.Sum256(raw)
	if sum != t.evidence[v.Capability] && sum != t.evidence[v.Grant] {
		return service.VerifiedService{}, denied
	}
	return v, nil
}
