// SPDX-License-Identifier: Apache-2.0

package enrollment

import (
	"bytes"
	"cmp"
	"fmt"
	"maps"
	"slices"

	"github.com/ndx-au/ndx-ip/core/capability"
	"github.com/ndx-au/ndx-ip/core/crypto"
	"github.com/ndx-au/ndx-ip/core/revocation"
	w "github.com/ndx-au/ndx-ip/core/wire"
)

// Zone is a verified online graph. Its signing key stays with the publisher.
type Zone struct {
	Pin      Pin
	graph    *evidence
	previous w.ID
}

var regression = w.Fail(w.ROLLBACK, "directory history")

func online(raw [][]byte, pin *Pin, now uint64) (*Zone, error) {
	if pin == nil {
		return nil, invalid
	}
	if pin.Quarantined {
		return nil, w.Fail(w.EQUIVOCATION, "quarantined signer")
	}
	p := *pin
	if (p.OnlineMode != 1 && p.OnlineMode != 2) || now < p.VerifiedAt {
		return nil, invalid
	}
	e, err := readMode(raw, p, now, p.OnlineMode)
	if err != nil {
		return nil, err
	}
	if len(e.byKind[11]) == 0 || len(e.byKind[43]) != 0 {
		return nil, invalid
	}
	// A fresh scoped checkpoint carries the root-signed checkpoint chain
	// anchored at generation 1, a root-signed compacted epoch (NetworkManifest.Minimum),
	// or a pinned warm checkpoint. Replay historical restrictions, never historical service authority.
	chain := e.byKind[11]
	slices.SortFunc(chain, func(a, b w.ID) int { return cmp.Compare(e.records[a].Body.Sequence, e.records[b].Body.Sequence) })
	epoch := uint64(e.manifest.Minimum)
	if len(chain) > 1 {
		hasView := len(e.byKind[40])+len(e.byKind[41])+len(e.byKind[42]) > 0
		if hasView && (len(e.byKind[42]) != 1 || len(e.byKind[40]) != 1 || len(e.byKind[41]) != 0) {
			return nil, invalid
		}
	}
	cid := chain[len(chain)-1]
	cp := e.records[cid]
	c := cp.Body.Fields.(w.AuthorityCheckpoint)
	gen := cp.Body.Sequence
	firstSeq := e.records[chain[0]].Body.Sequence
	if gen < p.Generation || gen < epoch {
		return nil, regression
	}
	if p.Checkpoint != (w.ID{}) && gen == p.Generation && cid != p.Checkpoint {
		if err = e.root.Verify(cp, now); err != nil {
			return nil, err
		}
		return nil, w.Fail(w.EQUIVOCATION, "checkpoint")
	}
	if cp.Body.ValidAt(now) != nil {
		return nil, invalid
	}
	if (gen == 1) != (c.Previous == w.Optional{}) {
		return nil, regression
	}

	compactedFinal := false
	prior := p
	switch {
	case p.Checkpoint != (w.ID{}) && gen == p.Generation:
		// Same-generation renewal: only the current checkpoint may be present.
		if len(chain) != 1 {
			return nil, regression
		}
		prior.Checkpoint = w.ID(c.Previous)
		prior.Generation = gen - 1
	case len(chain) == 1:
		switch {
		case p.Checkpoint != (w.ID{}) && gen == p.Generation+1:
			// Direct +1 step from pinned checkpoint (must link Previous == p.Checkpoint).
		case gen == 1 && p.Checkpoint == (w.ID{}):
			// Initial generation 1 cold start.
		case epoch > 1 && gen == epoch && (p.Checkpoint == (w.ID{}) || p.Generation < epoch):
			// O(1) single-checkpoint compacted epoch anchor.
			compactedFinal = true
		default:
			return nil, regression
		}
	default:
		// Multi-checkpoint tail [firstSeq .. gen]: verify anchor and contiguous links.
		history := revocation.New(p.Authority.Zone)
		useCompactedStart := false
		switch {
		case p.Checkpoint != (w.ID{}) && firstSeq == p.Generation+1:
			// Warm reconnect tail (p.Generation .. gen] linking directly from p.Checkpoint.
			for _, id := range p.Denied {
				history.Denied[id] = true
			}
			for _, f := range p.Floors {
				history.Floors[revocation.Stream{Kind: f.Kind, Subject: f.Subject}] = f.Minimum
			}
			history.Checkpoint = revocation.Position{Sequence: p.Generation, ID: p.Checkpoint}
		case epoch > 1 && firstSeq == epoch:
			// Compacted epoch tail [epoch .. gen].
			if p.Checkpoint != (w.ID{}) && p.Generation < epoch {
				for _, id := range p.Denied {
					history.Denied[id] = true
				}
				for _, f := range p.Floors {
					history.Floors[revocation.Stream{Kind: f.Kind, Subject: f.Subject}] = f.Minimum
				}
				history.Checkpoint = revocation.Position{Sequence: p.Generation, ID: p.Checkpoint}
			}
			useCompactedStart = true
		case firstSeq == 1:
			// Full uncompacted chain [1 .. gen].
		default:
			return nil, regression
		}
		for i, id := range chain {
			r := e.records[id]
			at := min(now, r.Body.End-1)
			if i == len(chain)-1 {
				at = now
			}
			if i == 0 && useCompactedStart {
				if err := history.ApplyCompacted(e.root, r, epoch, at); err != nil {
					return nil, err
				}
			} else {
				if err := history.Apply(e.root, r, at); err != nil {
					return nil, err
				}
			}
			if r.Body.Sequence == p.Generation && p.Checkpoint != (w.ID{}) && id != p.Checkpoint {
				return nil, w.Fail(w.EQUIVOCATION, "checkpoint")
			}
		}
		for _, id := range chain[:len(chain)-1] {
			delete(e.records, id)
		}
		e.byKind[11] = chain[len(chain)-1:]
		prior.Checkpoint = chain[len(chain)-2]
		prior.Generation = gen - 1
	}
	if err = e.restrictions(prior, cp, now, compactedFinal); err != nil {
		return nil, err
	}
	tombs := e.byKind[10]
	if len(tombs) < len(p.Tombstones) || !slices.Equal(tombs[:len(p.Tombstones)], p.Tombstones) {
		return nil, regression
	}
	// Keep high-water marks even while a name or service is withdrawn.
	p.Positions = maps.Clone(p.Positions)
	if p.Positions == nil {
		p.Positions = map[string]revocation.Position{}
	}
	for _, r := range e.records {
		var subject w.ID
		switch x := r.Body.Fields.(type) {
		case w.IPNodeRecord:
			subject = x.Device
		case w.ServiceRecord:
			n := e.records[x.Node].Body.Fields.(w.IPNodeRecord)
			subject = capability.Resource(p.Network, n.Device, x.Name)
		default:
			continue
		}
		stream := fmt.Sprintf("%d/%x", r.Body.Kind, subject)
		pos, err := p.Positions[stream].Advance(r)
		if err != nil {
			return nil, err
		}
		p.Positions[stream] = pos
	}
	p.Conflicts = maps.Clone(p.Conflicts)
	if err = e.continuity(&p, now); err != nil {
		if p.Conflicts != nil {
			pin.Conflicts = p.Conflicts
		}
		return nil, err
	}
	p.ManifestID = e.byKind[32][0]
	p.Manifest = e.records[p.ManifestID].Body.Sequence
	p.Profile = e.manifest.Profile
	p.Generation, p.Checkpoint, p.VerifiedAt = gen, cid, now
	p.Floors, p.Denied, p.Tombstones = c.Floors, c.Denied, tombs
	p.Last = cid
	return &Zone{Pin: p, graph: e, previous: p.Snapshot}, nil
}

// VerifyZone validates a complete replacement, including all archival
// tombstones. New submissions always advance the signed authority checkpoint.
func VerifyZone(raw [][]byte, p Pin, now uint64) (*Zone, error) {
	z, err := online(raw, &p, now)
	if err != nil {
		return nil, err
	}
	for _, k := range []w.Kind{40, 41, 42} {
		if len(z.graph.byKind[k]) != 0 {
			return nil, invalid
		}
	}
	return z, nil
}

func (z *Zone) view(dev w.ID) (w.PeerView, error) {
	rows, ok := z.graph.routes[dev]
	if !ok {
		if slices.Contains(z.Pin.Denied, dev) {
			ids := append(slices.Clone(z.graph.sites), z.graph.byKind[32][0], z.Pin.Checkpoint)
			ids = append(ids, z.graph.byKind[10]...)
			ids = slices.Compact(sorted(ids))
			return w.PeerView{Network: z.Pin.Network, Viewer: dev, Generation: w.Positive(z.Pin.Generation), Checkpoint: z.Pin.Checkpoint, Objects: ids}, nil
		}
		return w.PeerView{}, w.Fail(w.DENIED, "unknown viewer")
	}
	ids := sorted(append(slices.Clone(z.graph.visible[dev]), z.Pin.Checkpoint))
	return w.PeerView{Network: z.Pin.Network, Viewer: dev, Generation: w.Positive(z.Pin.Generation), Checkpoint: z.Pin.Checkpoint, Objects: ids, Routes: rows}, nil
}

func difference(a, b w.IDs) w.IDs {
	var out w.IDs
	for _, id := range a {
		if !slices.Contains(b, id) {
			out = append(out, id)
		}
	}
	return out
}

// Cursor belongs to a single authenticated subscription.
type Cursor struct {
	Viewer, State w.ID
	Generation    uint64
	Objects       w.IDs
	ViewSequence  uint64
}

// Mapping is short-lived local provisioning from an authenticated relay
// session. It cannot introduce a peer or authorize a new relay.
type Mapping struct {
	Viewer  w.ID
	Handle  w.Handle
	Expires uint64
}

func (e *evidence) permits(v w.PeerView, h w.Handle) bool {
	if h.Value == (w.Nonce{}) || !slices.Contains(e.manifest.Relays, h.Server) {
		return false
	}
	return slices.ContainsFunc(v.Routes, func(r w.Route) bool { return r.Device == h.Device })
}

// Publish starts a subscription with a scoped checkpoint, then links changes
// only within that subscription. Renewals replace just the view attestation.
func (z *Zone) Publish(key crypto.KeyPair, dev w.ID, now uint64, prev Cursor, mappings ...Mapping) ([][]byte, Cursor, error) {
	v, err := z.view(dev)
	if err != nil {
		return nil, prev, err
	}
	if w.Digest("KEYS", key.Public()) != z.Pin.Directory || now < z.Pin.VerifiedAt || prev.Generation != 0 && (prev.Viewer != dev || z.Pin.Generation < prev.Generation || z.Pin.Generation > prev.Generation+1) {
		return nil, prev, regression
	}
	end := now + 60
	for _, m := range mappings {
		if m.Viewer == dev && m.Expires > now && z.graph.permits(v, m.Handle) {
			v.Handles = append(v.Handles, m.Handle)
			end = min(end, m.Expires)
		}
	}
	slices.SortFunc(v.Handles, func(a, b w.Handle) int {
		if n := bytes.Compare(a.Device[:], b.Device[:]); n != 0 {
			return n
		}
		return bytes.Compare(a.Server[:], b.Server[:])
	})
	var out [][]byte
	for _, id := range append(slices.Clone(v.Objects), z.Pin.Authority.Root) {
		r := z.graph.records[id]
		if err = r.Body.ValidAt(now); err != nil && r.Body.Kind != 10 {
			return nil, prev, err
		}
		if r.Body.Kind != 10 {
			end = min(end, r.Body.End)
		}
		b, err := r.Marshal()
		if err != nil {
			return nil, prev, err
		}
		out = append(out, b)
	}
	sign := func(kind w.Kind, seq uint64, f any) (w.ID, error) {
		r, err := key.Sign(w.Body{Suite: 1, Kind: kind, Sequence: seq, Start: now, End: end, Fields: f})
		if err != nil {
			return w.ID{}, err
		}
		b, err := r.Marshal()
		out = append(out, b)
		return r.Body.ID(), err
	}
	gen := z.Pin.Generation
	next := Cursor{Viewer: dev, State: prev.State, Generation: gen, Objects: v.Objects, ViewSequence: prev.ViewSequence}
	if prev.Generation == 0 {
		next.State, err = sign(42, gen, w.ZoneCheckpoint{Network: v.Network, Previous: w.Optional(z.previous), Checkpoint: v.Checkpoint, Live: v.Objects})
	} else if prev.Generation != gen {
		next.State, err = sign(41, gen, w.ZoneDelta{Network: v.Network, Previous: prev.State, Checkpoint: v.Checkpoint, Add: difference(v.Objects, prev.Objects), Remove: difference(prev.Objects, v.Objects)})
	}
	if err != nil {
		return nil, prev, err
	}
	viewSeq := now + gen
	if viewSeq <= prev.ViewSequence {
		viewSeq = prev.ViewSequence + 1
	}
	_, err = sign(40, viewSeq, v)
	next.ViewSequence = viewSeq
	return out, next, err
}

// VerifyView authenticates the staged transfer before advancing any floors.
func VerifyView(pin *Pin, raw [][]byte, dev w.ID, now uint64) (map[w.ID]w.Record, error) {
	if pin == nil {
		return nil, invalid
	}
	z, err := online(raw, pin, now)
	if err != nil {
		return nil, err
	}
	e := z.graph
	if len(e.byKind[40]) != 1 || len(e.byKind[41])+len(e.byKind[42]) > 1 {
		return nil, invalid
	}
	want, err := z.view(dev)
	if err != nil {
		return nil, err
	}
	p := z.Pin
	vid := e.byKind[40][0]
	r := e.records[vid]
	v := r.Body.Fields.(w.PeerView)
	if v.Network != want.Network || v.Viewer != dev || v.Generation != want.Generation || v.Checkpoint != want.Checkpoint || !slices.Equal(v.Objects, want.Objects) || !slices.Equal(v.Routes, want.Routes) {
		return nil, invalid
	}
	for _, h := range v.Handles {
		if !e.permits(v, h) {
			return nil, invalid
		}
	}
	if pin.ViewSequence != 0 && pin.Generation == p.Generation && !slices.Equal(pin.Visible, v.Objects) {
		return nil, regression
	}
	if r.Body.Sequence < p.ViewSequence || r.Body.Sequence == p.ViewSequence && vid != pin.Last {
		return nil, regression
	}
	for id, obj := range e.records {
		switch x := obj.Body.Fields.(type) {
		case w.PeerView, w.ZoneCheckpoint, w.ZoneDelta:
			if obj.Body.End-obj.Body.Start > 60 || crypto.Verify(obj, e.manifest.Directory) != nil {
				return nil, invalid
			}
			if obj.Body.Kind != 40 && obj.Body.Sequence != p.Generation {
				return nil, regression
			}
			switch a := x.(type) {
			case w.ZoneCheckpoint:
				compactedOrigin := uint64(e.manifest.Minimum) > 1 && p.Generation == uint64(e.manifest.Minimum)
				if ((p.Generation == 1) != (a.Previous == w.Optional{}) && !(compactedOrigin && a.Previous == w.Optional{})) || a.Network != v.Network || a.Checkpoint != v.Checkpoint || !slices.Equal(a.Live, v.Objects) {
					return nil, invalid
				}
				p.Snapshot = id
			case w.ZoneDelta:
				if pin.Snapshot == (w.ID{}) || a.Previous != pin.Snapshot || pin.Generation+1 != p.Generation || a.Network != v.Network || a.Checkpoint != v.Checkpoint || !slices.Equal(a.Add, difference(v.Objects, pin.Visible)) || !slices.Equal(a.Remove, difference(pin.Visible, v.Objects)) {
					return nil, regression
				}
				p.Snapshot = id
			}
		default:
			if id != p.Authority.Root && !slices.Contains(v.Objects, id) || obj.Body.Kind != 10 && obj.Body.End < r.Body.End {
				return nil, invalid
			}
		}
	}
	if len(e.byKind[41])+len(e.byKind[42]) == 0 && (pin.Snapshot == (w.ID{}) || pin.Generation != p.Generation || !slices.Equal(pin.Visible, v.Objects)) {
		return nil, regression
	}
	p.Last, p.ViewSequence, p.Visible = vid, r.Body.Sequence, v.Objects
	*pin = p
	return e.records, nil
}

// Authority returns a copy of the current root checkpoint for cold sync.
func (z *Zone) Authority() ([]byte, error) { return z.graph.records[z.Pin.Checkpoint].Marshal() }

// ManifestMinimum returns the root-signed compacted checkpoint floor from the
// committed NetworkManifest (always >= 1).
func (z *Zone) ManifestMinimum() uint64 {
	if z == nil || z.graph == nil || z.graph.manifest.Minimum == 0 {
		return 1
	}
	return uint64(z.graph.manifest.Minimum)
}

// Viewers derives the active viewer TLS SPKI -> Device ID mapping from verified
// IPNodeRecords in the committed zone, excluding denied devices.
func (z *Zone) Viewers() map[[32]byte]w.ID {
	out := map[[32]byte]w.ID{}
	if z == nil || z.graph == nil {
		return out
	}
	for _, id := range z.graph.byKind[33] {
		rec, ok := z.graph.records[id]
		if !ok {
			continue
		}
		node, ok := rec.Body.Fields.(w.IPNodeRecord)
		if !ok || node.TLS == (w.ID{}) || slices.Contains(z.Pin.Denied, node.Device) {
			continue
		}
		out[[32]byte(node.TLS)] = node.Device
	}
	return out
}

// Checkpoint signs the full zone for the durable archive, never for viewers.
func (z *Zone) Checkpoint(key crypto.KeyPair, previous w.ID) ([]byte, w.ID, error) {
	p := z.Pin
	end := p.VerifiedAt + 60
	for _, r := range z.graph.records {
		if r.Body.Kind != 10 {
			end = min(end, r.Body.End)
		}
	}
	r, err := key.Sign(w.Body{Kind: 42, Suite: 1, Sequence: p.Generation, Start: p.VerifiedAt, End: end, Fields: w.ZoneCheckpoint{Network: p.Network, Previous: w.Optional(previous), Checkpoint: p.Checkpoint, Live: z.graph.live(p.Checkpoint)}})
	if err != nil {
		return nil, w.ID{}, err
	}
	raw, err := r.Marshal()
	return raw, r.Body.ID(), err
}

// OnlineRecords runs on the provisioning side. It emits public envelopes
// only. Keep the root, operator and device seeds off directory servers.
func (n *Network) OnlineRecords(mode w.Mode, generation uint64, previous w.ID, tombstones [][]byte, now uint64) ([][]byte, error) {
	if mode != 1 && mode != 2 {
		return nil, invalid
	}
	r, err := w.Parse(n.Manifest)
	if err != nil {
		return nil, err
	}
	m, ok := r.Body.Fields.(w.NetworkManifest)
	if !ok {
		return nil, invalid
	}
	m.Mode = mode
	i := issuer{r.Body.Start, n.End, nil}
	manifest, _ := i.sign(n.Seed, 32, r.Body.Sequence+1, m)
	i.now = now
	cp, _ := i.sign(n.Seed, 11, generation, w.AuthorityCheckpoint{Zone: m.Zone, Previous: w.Optional(previous), Denied: n.Pin.Denied, Floors: n.Pin.Floors})
	if i.err != nil {
		return nil, i.err
	}
	out := [][]byte{n.Root, manifest, cp}
	for _, s := range n.Sites {
		out = append(out, s.Operator, s.Cert, s.Lease)
	}
	for _, v := range n.Nodes {
		out = append(out, v.Genesis, v.Incarnation, v.Binding, v.Node, v.Service)
		out = append(out, v.AdditionalServices...)
	}
	for _, g := range n.Grants {
		out = append(out, g.Cert, g.Lease, g.Grant, g.Capability)
	}
	return append(out, tombstones...), nil
}
