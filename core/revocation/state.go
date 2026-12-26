// SPDX-License-Identifier: Apache-2.0

package revocation

import (
	"math"
	"slices"

	"github.com/ndx-au/ndx-ip/core/authority"
	w "github.com/ndx-au/ndx-ip/core/wire"
)

type Stream struct {
	Kind    w.Kind
	Subject w.ID
}

type Position struct {
	Sequence uint64
	ID       w.ID
}

// State is owned by one serialized writer per zone. Persist before admission.
type State struct {
	Zone                  w.ID
	ValidUntil            uint64
	Checkpoint, Tombstone Position
	Floors                map[Stream]uint64
	Denied                map[w.ID]bool
}

func New(zone w.ID) *State {
	return &State{Zone: zone, Floors: map[Stream]uint64{}, Denied: map[w.ID]bool{}}
}

var rollback = w.Fail(w.ROLLBACK, "state regression")

func (p Position) Advance(r w.Record) (Position, error) {
	n := Position{r.Body.Sequence, r.Body.ID()}
	if n.Sequence < p.Sequence || n.Sequence == 0 {
		return p, rollback
	}
	if p.Sequence == n.Sequence && p.ID != n.ID {
		return p, w.Fail(w.EQUIVOCATION, "conflicting position")
	}
	return n, nil
}

func (s *State) Apply(root authority.Root, r w.Record, now uint64) error {
	if e := root.Verify(r, now); e != nil {
		return e
	}
	if root.Pin.Zone != s.Zone {
		return w.Fail(w.TRUST, "zone")
	}
	switch x := r.Body.Fields.(type) {
	case w.RevocationTombstone:
		p, e := s.Tombstone.Advance(r)
		if e != nil {
			return e
		}
		if p == s.Tombstone {
			return nil
		}
		if x.Zone != s.Zone || x.Through == math.MaxUint64 || p.Sequence != s.Tombstone.Sequence+1 {
			return rollback
		}
		if x.Through == 0 {
			s.Denied[x.Target] = true
		} else {
			k := Stream{x.TargetKind, x.Target}
			s.Floors[k] = max(s.Floors[k], x.Through+1)
		}
		s.Tombstone = p
	case w.AuthorityCheckpoint:
		p, e := s.Checkpoint.Advance(r)
		if e != nil {
			return e
		}
		if p == s.Checkpoint {
			return nil
		}
		if x.Zone != s.Zone || p.Sequence != s.Checkpoint.Sequence+1 || x.Previous != w.Optional(s.Checkpoint.ID) {
			return rollback
		}
		floors := map[Stream]uint64{}
		for _, f := range x.Floors {
			floors[Stream{f.Kind, f.Subject}] = f.Minimum
		}
		for k, v := range s.Floors {
			if n, ok := floors[k]; !ok || n < v {
				return rollback
			}
		}
		for id := range s.Denied {
			if !slices.Contains(x.Denied, id) {
				return rollback
			}
		}
		s.Floors = floors
		for _, id := range x.Denied {
			s.Denied[id] = true
		}
		s.Checkpoint = p
		s.ValidUntil = min(root.Body.End, r.Body.End)
	default:
		return w.Fail(w.TRUST, "unexpected restriction")
	}
	return nil
}

// ApplyCompacted verifies a dual-root-signed AuthorityCheckpoint at Sequence >= minimum
// without requiring contiguous step-by-step replay from sequence 1. Existing Denied
// entries and stream Floors must be preserved monotonically.
func (s *State) ApplyCompacted(root authority.Root, r w.Record, minimum uint64, now uint64) error {
	if e := root.Verify(r, now); e != nil {
		return e
	}
	if root.Pin.Zone != s.Zone {
		return w.Fail(w.TRUST, "zone")
	}
	x, ok := r.Body.Fields.(w.AuthorityCheckpoint)
	if !ok {
		return w.Fail(w.TRUST, "unexpected restriction")
	}
	p, e := s.Checkpoint.Advance(r)
	if e != nil {
		return e
	}
	if minimum < 1 {
		minimum = 1
	}
	if x.Zone != s.Zone || p.Sequence < minimum || (p.Sequence == 1) != (x.Previous == w.Optional{}) {
		return rollback
	}
	floors := make(map[Stream]uint64, len(x.Floors))
	for _, f := range x.Floors {
		k := Stream{f.Kind, f.Subject}
		floors[k] = max(floors[k], f.Minimum)
	}
	for k, v := range s.Floors {
		if n, ok := floors[k]; !ok || n < v {
			return rollback
		}
	}
	denied := make(map[w.ID]bool, len(x.Denied))
	for _, id := range x.Denied {
		denied[id] = true
	}
	for id := range s.Denied {
		if !denied[id] {
			return rollback
		}
	}
	s.Floors = floors
	for id := range denied {
		s.Denied[id] = true
	}
	s.Checkpoint = p
	s.ValidUntil = min(root.Body.End, r.Body.End)
	return nil
}

type Dependency struct {
	Body    w.Body
	Subject w.ID
}

func (s *State) CheckSession(now uint64, deps ...Dependency) error {
	if len(deps) == 0 || s.Checkpoint.Sequence == 0 {
		return w.Fail(w.TRUST, "missing evidence")
	}
	if now >= s.ValidUntil {
		return w.Fail(w.STALE, "checkpoint expired")
	}
	for _, dep := range deps {
		b := dep.Body
		if s.Denied[b.ID()] || s.Denied[b.Issuer] || s.Denied[dep.Subject] {
			return w.Fail(w.REVOKED, "withdrawn dependency")
		}
		if b.Sequence < s.Floors[Stream{b.Kind, dep.Subject}] {
			return rollback
		}
		if e := b.ValidAt(now); e != nil {
			return e
		}
	}
	return nil
}

func CheckGeneration(b w.Body, floor, now uint64) error {
	generation := b.Sequence
	if view, ok := b.Fields.(w.PeerView); ok {
		generation = uint64(view.Generation)
	}
	if generation < floor {
		return rollback
	}
	return b.ValidAt(now)
}
