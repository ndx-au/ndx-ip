// SPDX-License-Identifier: Apache-2.0

package revocation

import (
	"testing"

	"github.com/ndx-au/ndx-ip/core/authority"
	"github.com/ndx-au/ndx-ip/core/crypto"
	w "github.com/ndx-au/ndx-ip/core/wire"
)

func TestRestrictionsSurviveReplacement(t *testing.T) {
	key, e := crypto.GenerateDualKeyPair()
	if e != nil {
		t.Fatal(e)
	}
	sign := func(k w.Kind, n uint64, x any) w.Record {
		r, e := key.Sign(w.Body{Kind: k, Suite: 1, Sequence: n, End: 100, Fields: x})
		if e != nil {
			t.Fatal(e)
		}
		return r
	}
	zone, subject := w.ID{1}, w.ID{2}
	record := sign(4, 1, w.RootZoneKey{Zone: zone, Anchors: key.Public()})
	root, e := authority.VerifyRoot(authority.Pin{Zone: zone, Root: record.Body.ID(), Minimum: 1}, record, 1)
	if e != nil {
		t.Fatal(e)
	}
	state := New(zone)
	apply := func(pass bool, r w.Record) {
		t.Helper()
		if e := state.Apply(root, r, 1); (e == nil) != pass {
			t.Fatalf("want pass=%t, got %v", pass, e)
		}
	}
	tomb := w.RevocationTombstone{Zone: zone, TargetKind: 2, Target: subject, Through: 3, Reason: 1}
	apply(true, sign(10, 1, tomb))
	cp := w.AuthorityCheckpoint{Zone: zone}
	apply(false, sign(11, 1, cp))
	cp.Floors = w.Floors{{Kind: 2, Subject: subject, Minimum: 4}}
	first := sign(11, 1, cp)
	apply(true, first)
	dep := Dependency{Body: record.Body, Subject: subject}
	if e = state.CheckSession(1, dep); e != nil {
		t.Fatal(e)
	}
	tomb.Target = record.Body.ID()
	tomb.Through = 0
	tomb.TargetKind = 4
	apply(true, sign(10, 2, tomb))
	if e = state.CheckSession(1, dep); e == nil {
		t.Fatal("live session not fenced")
	}
	cp.Previous = w.Optional(first.Body.ID())
	apply(false, sign(11, 2, cp))
	cp.Denied = w.IDs{tomb.Target}
	apply(true, sign(11, 2, cp))
	apply(false, first)
}
