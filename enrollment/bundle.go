// SPDX-License-Identifier: Apache-2.0

package enrollment

import (
	"bytes"
	"cmp"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"maps"
	"slices"

	"github.com/ndx-au/ndx-ip/core/authority"
	"github.com/ndx-au/ndx-ip/core/capability"
	"github.com/ndx-au/ndx-ip/core/crypto"
	"github.com/ndx-au/ndx-ip/core/identity"
	"github.com/ndx-au/ndx-ip/core/revocation"
	w "github.com/ndx-au/ndx-ip/core/wire"
)

const MaxBundle = 64 << 20

type evidence struct {
	root     authority.Root
	manifest w.NetworkManifest
	records  map[w.ID]w.Record
	byKind   map[w.Kind][]w.ID
	routes   map[w.ID]w.Routes
	visible  map[w.ID]w.IDs
	sites    w.IDs
}

func readEvidence(raws [][]byte, pin Pin, now uint64) (*evidence, error) {
	return readMode(raws, pin, now, 0)
}
func readMode(raws [][]byte, pin Pin, now uint64, mode w.Mode) (*evidence, error) {
	if len(raws) > 4096 {
		return nil, w.Fail(w.LIMIT, "object count")
	}
	e := &evidence{records: map[w.ID]w.Record{}, byKind: map[w.Kind][]w.ID{}, routes: map[w.ID]w.Routes{}, visible: map[w.ID]w.IDs{}}
	size := 0
	for _, raw := range raws {
		size += len(raw) + 4
		if size > MaxBundle {
			return nil, w.Fail(w.LIMIT, "evidence")
		}
		r, err := w.Parse(raw)
		if err != nil {
			return nil, err
		}
		if err = r.Body.ValidAt(now); err != nil && !(mode != 0 && (r.Body.Kind == 10 || r.Body.Kind == 11) && now >= r.Body.End) {
			return nil, err
		}
		id := r.Body.ID()
		if _, dup := e.records[id]; dup {
			return nil, invalid
		}
		e.records[id] = r
		e.byKind[r.Body.Kind] = append(e.byKind[r.Body.Kind], id)
	}
	root, err := authority.VerifyRoot(pin.Authority, e.records[pin.Authority.Root], now)
	if err != nil {
		return nil, err
	}
	e.root = root
	if len(e.byKind[32]) != 1 || len(e.byKind[4]) != 1 || pin.Manifest == 0 || pin.Generation == 0 {
		return nil, invalid
	}
	r := e.records[e.byKind[32][0]]
	if err = root.Verify(r, now); err != nil {
		return nil, err
	}
	m := r.Body.Fields.(w.NetworkManifest)
	if pin.Profile != 0 && pin.Profile != w.ProfileStandard && pin.Profile != w.ProfilePQStrict {
		return nil, w.Fail(w.POLICY, "profile")
	}
	if m.Profile != w.ProfileStandard && m.Profile != w.ProfilePQStrict {
		return nil, w.Fail(w.POLICY, "profile")
	}
	if pin.Profile == w.ProfilePQStrict && m.Profile != w.ProfilePQStrict {
		return nil, w.Fail(w.POLICY, "profile downgrade")
	}
	if m.Mode != mode || m.Zone != pin.Authority.Zone || m.Network != pin.Network || m.Prefix != pin.Prefix || m.Prefix[0] != 0xfd || w.Digest("KEYS", m.Directory) != pin.Directory || r.Body.Sequence < pin.Manifest || mode == 0 && len(m.Relays) != 0 {
		return nil, invalid
	}
	if r.Body.Sequence == pin.Manifest && pin.ManifestID != (w.ID{}) && r.Body.ID() != pin.ManifestID {
		return nil, w.Fail(w.EQUIVOCATION, "manifest")
	}
	e.manifest = m
	if err = e.verifyObjects(now); err != nil {
		return nil, err
	}
	return e, nil
}

func (e *evidence) verifyObjects(now uint64) error {
	rec := e.records
	m := e.manifest
	used := map[w.ID]bool{e.root.Pin.Root: true, e.byKind[32][0]: true}
	paths := map[uint16]authority.Path{}
	labels := map[w.Token]bool{}
	leases := map[w.ID]authority.Path{}
	for _, id := range e.byKind[6] {
		l := rec[id].Body.Fields.(w.AuthorityLease)
		c, ok := rec[l.Cert].Body.Fields.(w.SiteAuthorityCert)
		if !ok {
			return invalid
		}
		p, err := e.root.Delegate(rec[c.Operator], rec[l.Cert], rec[id], now)
		if err != nil {
			return err
		}
		leases[id] = p
	}
	siteIDs := map[uint16]w.IDs{}
	for _, s := range m.Sites {
		if labels[s.Label] {
			return invalid
		}
		labels[s.Label] = true
		for id, p := range leases {
			if p.Lease.Cert != s.Cert {
				continue
			}
			if p.Operator.Subnet != s.Subnet || paths[s.Subnet].ID != (w.ID{}) || !slices.Contains(p.Lease.Rights, 33) {
				return invalid
			}
			paths[s.Subnet] = p
			siteIDs[s.Subnet] = w.IDs{id, s.Cert, p.Cert.Operator}
			e.sites = append(e.sites, siteIDs[s.Subnet]...)
			for _, x := range siteIDs[s.Subnet] {
				used[x] = true
			}
		}
		if paths[s.Subnet].ID == (w.ID{}) {
			return invalid
		}
	}
	keys := map[w.ID]w.Keys{}
	nodes := map[w.ID]w.ID{}
	bindings := map[w.ID]w.ID{}
	seen := map[w.Address]bool{}
	wg := map[w.ID]bool{}
	tlsPins := map[w.ID]bool{}
	names := map[w.Token]bool{}
	if len(e.byKind[33]) == 0 && m.Mode == 0 {
		return invalid
	}
	probe, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	for _, id := range e.byKind[33] {
		r := rec[id]
		n := r.Body.Fields.(w.IPNodeRecord)
		path, ok := paths[n.Subnet]
		if !ok {
			return invalid
		}
		if err := path.Verify(r, now); err != nil {
			return err
		}
		d, err := identity.Genesis(rec[n.Device])
		if err != nil {
			return err
		}
		inc := rec[n.Incarnation]
		x, ok := inc.Body.Fields.(w.DeviceIncarnation)
		if !ok {
			return invalid
		}
		binding := rec[x.Binding]
		var rotation w.ID
		if x.Epoch != 0 {
			for _, rid := range e.byKind[2] {
				if rec[rid].Body.Fields.(w.KeyRotation).Device == n.Device {
					rotation = rid
					break
				}
			}
			err = d.Rotate(rec[rotation], inc, binding, now, false)
		} else {
			err = d.Accept(inc, binding, now, false)
		}
		if err != nil {
			return err
		}
		b := binding.Body.Fields.(w.TransportKeyBinding)
		if n.Network != m.Network || b.Network != m.Network || b.Address != n.Address || n.Address != Address(m, n.Subnet, n.Device, n.Collision) {
			return invalid
		}
		pub, err := ecdh.X25519().NewPublicKey(b.WG[:])
		if err != nil {
			return invalid
		}
		if _, err = probe.ECDH(pub); err != nil {
			return invalid
		}
		if binary.BigEndian.Uint64(n.Address[8:]) == 0 {
			return invalid
		}
		if m.Mode != 0 && (tlsPins[n.TLS] || n.TLS == (w.ID{})) {
			return invalid
		}
		tlsPins[n.TLS] = true
		if names[n.Label] || seen[n.Address] || wg[b.WG] || keys[n.Device] != nil {
			return w.Fail(w.COLLISION, "binding")
		}
		seen[n.Address] = true
		names[n.Label] = true
		wg[b.WG] = true
		keys[n.Device] = d.Keys
		nodes[n.Device] = id
		bindings[n.Device] = x.Binding
		e.routes[n.Device] = nil
		ids := append(slices.Clone(siteIDs[n.Subnet]), n.Device, n.Incarnation, x.Binding, id, e.byKind[32][0])
		if rotation != (w.ID{}) {
			ids = append(ids, rotation)
		}
		for _, v := range ids {
			used[v] = true
		}
		e.visible[n.Device] = ids
	}
	services := map[w.ID]w.IDs{}
	for _, id := range e.byKind[35] {
		r := rec[id]
		s := r.Body.Fields.(w.ServiceRecord)
		n, ok := rec[s.Node].Body.Fields.(w.IPNodeRecord)
		if !ok {
			return invalid
		}
		if err := crypto.Verify(r, keys[n.Device]); err != nil {
			return err
		}
		for _, other := range services[n.Device] {
			prior := rec[other].Body.Fields.(w.ServiceRecord)
			if prior.Name == s.Name || prior.Protocol == s.Protocol && prior.Port == s.Port {
				return w.Fail(w.COLLISION, "service")
			}
		}
		services[n.Device] = append(services[n.Device], id)
		used[id] = true
	}
	if m.Mode != 0 {
		for _, id := range e.byKind[38] {
			r := rec[id]
			h := r.Body.Fields.(w.EndpointHint)
			b, ok := rec[h.Binding].Body.Fields.(w.TransportKeyBinding)
			if !ok || bindings[b.Device] != h.Binding || r.Body.End-r.Body.Start > 60 || crypto.Verify(r, keys[b.Device]) != nil {
				return invalid
			}
			used[id] = true
			e.visible[b.Device] = append(e.visible[b.Device], id)
		}
		if len(e.byKind[9]) != 0 {
			return invalid
		}
		for dev := range e.visible {
			for _, ids := range siteIDs {
				e.visible[dev] = append(e.visible[dev], ids...)
			}
		}
	}
	for _, id := range e.byKind[9] {
		r := rec[id]
		c := r.Body.Fields.(w.Capability)
		p, ok := leases[c.Lease]
		if !ok {
			return invalid
		}
		if _, err := capability.Chain(p, []w.Record{r}, keys, c.Holder, nil, now); err != nil {
			return err
		}
		used[id] = true
		for _, dev := range []w.ID{c.Holder, c.Limits.Audience} {
			if keys[dev] == nil {
				return invalid
			}
			e.visible[dev] = append(e.visible[dev], id)
		}
	}
	for _, id := range e.byKind[10] {
		if err := e.root.Verify(rec[id], min(now, rec[id].Body.End-1)); err != nil {
			return err
		}
		used[id] = true
		for dev := range e.visible {
			e.visible[dev] = append(e.visible[dev], id)
		}
	}
	base := map[w.ID]w.IDs{}
	for dev, ids := range e.visible {
		base[dev] = slices.Clone(ids)
		if service, ok := services[dev]; ok && m.Mode == 0 {
			base[dev] = append(base[dev], service...)
		}
		e.visible[dev] = slices.Clone(base[dev])
	}
	parents := map[w.ID]bool{}
	for _, id := range e.byKind[37] {
		p := rec[id].Body.Fields.(w.IPCapability).Base.Parent
		parents[w.ID(p)] = true
	}
	for _, id := range e.byKind[37] {
		if parents[id] {
			continue
		}
		r := rec[id]
		c := r.Body.Fields.(w.IPCapability)
		g, ok := rec[c.Grant].Body.Fields.(w.ServiceGrant)
		if !ok {
			return invalid
		}
		p, ok := leases[g.Lease]
		if !ok {
			return invalid
		}
		a, b := g.Client, g.Limits.Audience
		if a == b || keys[a] == nil || keys[b] == nil || !slices.Contains(services[b], g.Service) || p.Cert.Operator != paths[p.Operator.Subnet].Cert.Operator {
			return invalid
		}
		if err := capability.VerifyGrant(p, rec[nodes[b]], rec[g.Service], rec[c.Grant], keys[b], now); err != nil {
			return err
		}
		grant := rec[c.Grant]
		chain := []w.Record{r}
		extra := w.IDs{id, c.Grant, g.Lease, p.Lease.Cert}
		if m.Mode != 0 {
			extra = append(extra, g.Service)
		}
		for parent := w.ID(c.Base.Parent); parent != (w.ID{}); {
			ancestor, ok := rec[parent].Body.Fields.(w.IPCapability)
			if !ok || len(chain) >= 9 {
				return invalid
			}
			chain = append(chain, rec[parent])
			extra = append(extra, parent)
			parent = w.ID(ancestor.Base.Parent)
		}
		slices.Reverse(chain)
		if _, err := capability.Chain(p, chain, keys, a, &grant, now); err != nil {
			return err
		}
		locality := w.Locality(1)
		if rec[nodes[a]].Body.Fields.(w.IPNodeRecord).Subnet != p.Operator.Subnet {
			locality = 2
		}
		svc := rec[g.Service].Body.Fields.(w.ServiceRecord)
		for _, action := range c.Base.Limits.Actions {
			if err := capability.Authorize(c.Base.Limits, b, g.Limits.Resource, action, svc.Class, locality); err != nil {
				return err
			}
		}

		for _, v := range extra {
			used[v] = true
		}
		for _, pair := range [][2]w.ID{{a, b}, {b, a}} {
			viewer, peer := pair[0], pair[1]
			e.routes[viewer] = append(e.routes[viewer], w.Route{Device: peer, Binding: bindings[peer], Node: nodes[peer], Capability: id})
			e.visible[viewer] = append(append(e.visible[viewer], base[peer]...), extra...)
		}
	}
	for dev, rows := range e.routes {
		slices.SortFunc(rows, func(a, b w.Route) int {
			if n := bytes.Compare(a.Device[:], b.Device[:]); n != 0 {
				return n
			}
			return bytes.Compare(a.Capability[:], b.Capability[:])
		})
		e.visible[dev] = slices.Compact(sorted(e.visible[dev]))
	}
	for id, r := range rec {
		if !used[id] {
			switch r.Body.Kind {
			case 11, 40, 42, 43:
			case 41:
				if m.Mode == 0 {
					return invalid
				}
			default:
				return invalid
			}
		}
	}
	return nil
}

func (e *evidence) live(cp w.ID) w.IDs {
	ids := w.IDs{cp}
	for id, r := range e.records {
		switch r.Body.Kind {
		case 4, 11, 40, 42, 43:
		default:
			ids = append(ids, id)
		}
	}
	return sorted(ids)
}

func (n *Network) Build(now uint64) ([]byte, error) {
	raws := [][]byte{n.Root, n.Manifest}
	for _, s := range n.Sites {
		raws = append(raws, s.Operator, s.Cert, s.Lease)
	}
	for _, v := range n.Nodes {
		raws = append(raws, v.Genesis, v.Incarnation, v.Binding, v.Node, v.Service)
		raws = append(raws, v.AdditionalServices...)
	}
	for _, g := range n.Grants {
		raws = append(raws, g.Cert, g.Lease, g.Grant, g.Capability)
	}
	e, err := readEvidence(raws, n.Pin, now)
	if err != nil {
		return nil, err
	}
	seq := n.Sequence + 1
	i := issuer{now, min(now+86400, n.End), nil}
	cp, cid := i.sign(n.Seed, 11, seq, w.AuthorityCheckpoint{Zone: e.manifest.Zone, Previous: w.Optional(n.Checkpoint), Denied: n.Pin.Denied, Floors: n.Pin.Floors})
	live := e.live(cid)
	snapshot, sid := i.sign(n.Offline, 42, seq, w.ZoneCheckpoint{Network: n.Pin.Network, Previous: w.Optional(n.Snapshot), Checkpoint: cid, Live: live})
	raws = append(raws, cp, snapshot)
	var views w.IDs
	for dev, rows := range e.routes {
		view, id := i.sign(n.Offline, 40, seq, w.PeerView{Network: n.Pin.Network, Viewer: dev, Generation: w.Positive(seq), Checkpoint: cid, Objects: sorted(append(e.visible[dev], cid)), Routes: rows})
		raws = append(raws, view)
		views = append(views, id)
	}
	bundle, _ := i.sign(n.Seed, 43, seq, w.StaticBundle{Manifest: e.byKind[32][0], Snapshot: sid, Views: sorted(views), Objects: live})
	if i.err != nil {
		return nil, i.err
	}
	var out []byte
	for _, raw := range append(raws, bundle) {
		out = binary.BigEndian.AppendUint32(out, uint32(len(raw)))
		out = append(out, raw...)
	}
	pin := n.Pin
	pin.Generation = seq
	pin.Snapshot = n.Snapshot
	pin.Checkpoint = n.Checkpoint
	if err = Verify(&pin, out, now); err != nil {
		return nil, err
	}
	n.Sequence = seq
	n.Snapshot = sid
	n.Checkpoint = cid
	return out, nil
}

// Verify accepts a length-prefixed stream of public records only. Persist
// the updated pin atomically before activating views. An authenticated
// incarnation conflict also updates quarantine evidence on error.
func Verify(pin *Pin, data []byte, now uint64) error {
	return verify(pin, data, now, nil)
}

// VerifyRecords exposes exactly the records checked by Verify on success.
func VerifyRecords(pin *Pin, data []byte, now uint64) (map[w.ID]w.Record, error) {
	var records map[w.ID]w.Record
	err := verify(pin, data, now, &records)
	return records, err
}

func verify(pin *Pin, data []byte, now uint64, out *map[w.ID]w.Record) error {
	if pin == nil {
		return invalid
	}
	if pin.Quarantined {
		return w.Fail(w.EQUIVOCATION, "quarantined signer")
	}
	if now < pin.VerifiedAt {
		return w.Fail(w.STALE, "clock regression")
	}
	if len(data) > MaxBundle {
		return w.Fail(w.LIMIT, "bundle")
	}
	var raws [][]byte
	for len(data) > 0 {
		if len(data) < 4 || len(raws) >= 4096 {
			return invalid
		}
		n := binary.BigEndian.Uint32(data)
		data = data[4:]
		if n == 0 || n > uint32(len(data)) {
			return invalid
		}
		raws = append(raws, data[:n])
		data = data[n:]
	}
	e, err := readEvidence(raws, *pin, now)
	if err != nil {
		return err
	}
	for _, k := range []w.Kind{11, 42, 43} {
		if len(e.byKind[k]) != 1 {
			return invalid
		}
	}
	bid, cid, sid := e.byKind[43][0], e.byKind[11][0], e.byKind[42][0]
	bundle, cp, snap := e.records[bid], e.records[cid], e.records[sid]
	seq := bundle.Body.Sequence
	for _, r := range []w.Record{bundle, cp} {
		if err = e.root.Verify(r, now); err != nil {
			return err
		}
	}
	if err = revocation.CheckGeneration(bundle.Body, max(pin.Generation, uint64(e.manifest.Minimum)), now); err != nil {
		return err
	}
	if pin.Last != (w.ID{}) && seq == pin.Generation && bid != pin.Last {
		return w.Fail(w.EQUIVOCATION, "bundle")
	}
	b := bundle.Body.Fields.(w.StaticBundle)
	c := cp.Body.Fields.(w.AuthorityCheckpoint)
	s := snap.Body.Fields.(w.ZoneCheckpoint)
	if bid != pin.Last && (c.Previous != w.Optional(pin.Checkpoint) || s.Previous != w.Optional(pin.Snapshot) || pin.Last != (w.ID{}) && seq != pin.Generation+1) {
		return w.Fail(w.ROLLBACK, "history gap")
	}
	if cp.Body.Sequence != seq || c.Zone != pin.Authority.Zone || s.Network != pin.Network || s.Checkpoint != cid || !slices.Equal(s.Live, e.live(cid)) || b.Manifest != e.byKind[32][0] || b.Snapshot != sid || !slices.Equal(b.Objects, s.Live) || !slices.Equal(b.Views, sorted(e.byKind[40])) || len(b.Views) != len(e.routes) || bundle.Body.End-bundle.Body.Start > 86400 {
		return invalid
	}
	for _, id := range append(slices.Clone(b.Views), sid) {
		r := e.records[id]
		if err = crypto.Verify(r, e.manifest.Directory); err != nil {
			return err
		}
		if r.Body.Sequence != seq || r.Body.End-r.Body.Start > 86400 {
			return invalid
		}
		if id == sid {
			continue
		}
		v := r.Body.Fields.(w.PeerView)
		rows, ok := e.routes[v.Viewer]
		if !ok || v.Network != pin.Network || uint64(v.Generation) != seq || v.Checkpoint != cid || len(v.Handles) != 0 || !slices.Equal(rows, v.Routes) || !slices.Equal(v.Objects, sorted(append(e.visible[v.Viewer], cid))) {
			return invalid
		}
		delete(e.routes, v.Viewer)
	}
	if err = e.restrictions(*pin, cp, now); err != nil {
		return err
	}
	if err = e.continuity(pin, now); err != nil {
		return err
	}
	pin.ManifestID = b.Manifest
	pin.Profile = e.manifest.Profile
	pin.Floors = c.Floors
	pin.Denied = c.Denied
	pin.VerifiedAt = now
	pin.Last = bid
	pin.Generation = seq
	pin.Snapshot = sid
	pin.Checkpoint = cid
	pin.Manifest = e.records[b.Manifest].Body.Sequence
	if out != nil {
		*out = e.records
	}
	return nil
}

// Merge signed restrictions only after verifying the entire proposed graph.
func (e *evidence) restrictions(pin Pin, cp w.Record, now uint64) error {
	state := revocation.New(pin.Authority.Zone)
	for _, id := range pin.Denied {
		state.Denied[id] = true
	}
	for _, f := range pin.Floors {
		state.Floors[revocation.Stream{Kind: f.Kind, Subject: f.Subject}] = f.Minimum
	}
	if e.manifest.Mode != 0 && cp.Body.Sequence > 1 && pin.Checkpoint == (w.ID{}) {
		state.Checkpoint = revocation.Position{Sequence: cp.Body.Sequence - 1, ID: w.ID(cp.Body.Fields.(w.AuthorityCheckpoint).Previous)}
	}
	if pin.Checkpoint != (w.ID{}) {
		seq := pin.Generation
		if pin.Last == (w.ID{}) && e.manifest.Mode == 0 {
			seq--
		}
		state.ValidUntil = cp.Body.End
		state.Checkpoint = revocation.Position{Sequence: seq, ID: pin.Checkpoint}
	}
	tombs := e.byKind[10]
	slices.SortFunc(tombs, func(a, b w.ID) int { return cmp.Compare(e.records[a].Body.Sequence, e.records[b].Body.Sequence) })
	for _, id := range tombs {
		if err := state.Apply(e.root, e.records[id], min(now, e.records[id].Body.End-1)); err != nil {
			return err
		}
	}
	if err := state.Apply(e.root, cp, now); err != nil {
		return err
	}
	for id, r := range e.records {
		if r.Body.Kind == 10 && e.manifest.Mode != 0 {
			continue
		}
		subject := r.Body.Issuer
		switch x := r.Body.Fields.(type) {
		case w.GenesisIdentityDoc:
			subject = id
		case w.KeyRotation:
			subject = x.Device
		case w.DeviceIncarnation:
			subject = x.Device
		case w.RootZoneKey, w.AuthorityCheckpoint, w.RevocationTombstone:
			subject = pin.Authority.Zone
		case w.SiteAuthorityCert:
			subject = x.Operator
		case w.AuthorityLease:
			subject = x.Cert
		case w.NetworkManifest, w.ZoneCheckpoint, w.ZoneDelta, w.StaticBundle:
			subject = pin.Network
		case w.PeerView:
			subject = w.Digest("OBJECT", []any{pin.Network, x.Viewer})
		case w.IPNodeRecord:
			subject = w.Digest("OBJECT", []any{pin.Network, x.Device})
		case w.TransportKeyBinding:
			subject = w.Digest("OBJECT", []any{pin.Network, x.Device})
		case w.ServiceRecord:
			n := e.records[x.Node].Body.Fields.(w.IPNodeRecord)
			subject = capability.Resource(pin.Network, n.Device, x.Name)
		}
		if err := state.CheckSession(now, revocation.Dependency{Body: r.Body, Subject: subject}); err != nil {
			return err
		}
	}
	return nil
}

// Compare incarnations only after authenticating the complete bundle.
// Offline import has no independent retirement proof, so require expiry.
func (e *evidence) continuity(pin *Pin, now uint64) error {
	live := maps.Clone(pin.Incarnations)
	if live == nil {
		live = map[string][]byte{}
	}
	for _, id := range e.byKind[3] {
		current := e.records[id]
		x := current.Body.Fields.(w.DeviceIncarnation)
		name := identity.DeviceID(x.Device).String()
		if pin.Conflicts[name] != nil {
			return w.Fail(w.EQUIVOCATION, "quarantined device")
		}
		raw, err := current.Marshal()
		if err != nil {
			return err
		}
		if prior, ok := live[name]; ok {
			old, err := w.Parse(prior)
			if err != nil {
				return err
			}
			prev, ok := old.Body.Fields.(w.DeviceIncarnation)
			if !ok || prev.Device != x.Device {
				return invalid
			}
			if old.Body.ID() == id {
				continue
			}
			if x.Epoch < prev.Epoch || current.Body.Sequence < old.Body.Sequence {
				return w.Fail(w.ROLLBACK, "device position")
			}
			if current.Body.Sequence == old.Body.Sequence || now < old.Body.End {
				if pin.Conflicts == nil {
					pin.Conflicts = map[string][]byte{}
				}
				pin.Conflicts[name] = raw
				return w.Fail(w.EQUIVOCATION, "conflicting device incarnation")
			}
		}
		live[name] = raw
	}
	pin.Incarnations = live
	return nil
}
