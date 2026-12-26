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

func TestApplyCompacted(t *testing.T) {
	key, err := crypto.GenerateDualKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := crypto.GenerateDualKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	signWith := func(signer crypto.KeyPair, k w.Kind, n uint64, x any) w.Record {
		r, e := signer.Sign(w.Body{Kind: k, Suite: 1, Sequence: n, Start: 1, End: 200, Fields: x})
		if e != nil {
			t.Fatal(e)
		}
		return r
	}
	requireCode := func(err error, want w.Code) {
		t.Helper()
		if err == nil {
			t.Fatalf("expected error %v, got nil", want)
		}
		issue, ok := err.(*w.Error)
		if !ok || issue.Code != want {
			t.Fatalf("expected wire error %v, got %v", want, err)
		}
	}

	zone := w.ID{1}
	devA, devB := w.ID{2}, w.ID{3}
	prev := w.ID{9}
	rootRec := signWith(key, 4, 1, w.RootZoneKey{Zone: zone, Anchors: key.Public()})
	root, err := authority.VerifyRoot(authority.Pin{Zone: zone, Root: rootRec.Body.ID(), Minimum: 1}, rootRec, 10)
	if err != nil {
		t.Fatal(err)
	}

	// Cold state accepting compacted checkpoint at sequence 5000 (>= minimum 5000).
	s := New(zone)
	cp5000 := signWith(key, 11, 5000, w.AuthorityCheckpoint{
		Zone:     zone,
		Previous: w.Optional(prev),
		Denied:   w.IDs{devA},
		Floors:   w.Floors{{Kind: 33, Subject: devB, Minimum: 7}},
	})
	if err := s.ApplyCompacted(root, cp5000, 5000, 10); err != nil {
		t.Fatalf("ApplyCompacted(5000) failed: %v", err)
	}
	if s.Checkpoint.Sequence != 5000 || s.Checkpoint.ID != cp5000.Body.ID() || s.ValidUntil != 200 {
		t.Fatalf("unexpected checkpoint state: %+v validUntil=%d", s.Checkpoint, s.ValidUntil)
	}
	if !s.Denied[devA] || s.Floors[Stream{Kind: 33, Subject: devB}] != 7 {
		t.Fatalf("restrictions not recorded: denied=%v floors=%v", s.Denied, s.Floors)
	}

	// Idempotent re-application of the identical checkpoint succeeds.
	if err := s.ApplyCompacted(root, cp5000, 5000, 10); err != nil {
		t.Fatalf("idempotent ApplyCompacted failed: %v", err)
	}

	// Known-bad: sequence < minimum fails with ROLLBACK.
	cp4999 := signWith(key, 11, 4999, w.AuthorityCheckpoint{
		Zone:     zone,
		Previous: w.Optional(prev),
		Denied:   w.IDs{devA},
		Floors:   w.Floors{{Kind: 33, Subject: devB, Minimum: 7}},
	})
	requireCode(New(zone).ApplyCompacted(root, cp4999, 5000, 10), w.ROLLBACK)

	// Known-bad: Sequence > 1 with zero Previous fails with ROLLBACK.
	cpZeroPrev := signWith(key, 11, 5001, w.AuthorityCheckpoint{
		Zone:   zone,
		Denied: w.IDs{devA},
		Floors: w.Floors{{Kind: 33, Subject: devB, Minimum: 7}},
	})
	requireCode(s.ApplyCompacted(root, cpZeroPrev, 5000, 10), w.ROLLBACK)

	// Known-bad: omitted Denied entry fails with ROLLBACK.
	cpDropDenied := signWith(key, 11, 5001, w.AuthorityCheckpoint{
		Zone:     zone,
		Previous: w.Optional(cp5000.Body.ID()),
		Floors:   w.Floors{{Kind: 33, Subject: devB, Minimum: 7}},
	})
	requireCode(s.ApplyCompacted(root, cpDropDenied, 5000, 10), w.ROLLBACK)

	// Known-bad: lowered Floor fails with ROLLBACK.
	cpLowerFloor := signWith(key, 11, 5001, w.AuthorityCheckpoint{
		Zone:     zone,
		Previous: w.Optional(cp5000.Body.ID()),
		Denied:   w.IDs{devA},
		Floors:   w.Floors{{Kind: 33, Subject: devB, Minimum: 6}},
	})
	requireCode(s.ApplyCompacted(root, cpLowerFloor, 5000, 10), w.ROLLBACK)

	// Known-bad: omitted Floor fails with ROLLBACK.
	cpOmitFloor := signWith(key, 11, 5001, w.AuthorityCheckpoint{
		Zone:     zone,
		Previous: w.Optional(cp5000.Body.ID()),
		Denied:   w.IDs{devA},
	})
	requireCode(s.ApplyCompacted(root, cpOmitFloor, 5000, 10), w.ROLLBACK)

	// Known-bad: conflicting same-sequence checkpoint ID fails with EQUIVOCATION.
	cp5000Conflict, err := key.Sign(w.Body{
		Kind: 11, Suite: 1, Sequence: 5000, Start: 2, End: 200,
		Fields: w.AuthorityCheckpoint{
			Zone:     zone,
			Previous: w.Optional(prev),
			Denied:   w.IDs{devA},
			Floors:   w.Floors{{Kind: 33, Subject: devB, Minimum: 7}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	requireCode(s.ApplyCompacted(root, cp5000Conflict, 5000, 10), w.EQUIVOCATION)

	// Known-bad: wrong root signer fails with TRUST, tampered signature fails with SIGNATURE.
	cpWrongIssuer := signWith(otherKey, 11, 5001, w.AuthorityCheckpoint{
		Zone:     zone,
		Previous: w.Optional(cp5000.Body.ID()),
		Denied:   w.IDs{devA},
		Floors:   w.Floors{{Kind: 33, Subject: devB, Minimum: 7}},
	})
	requireCode(s.ApplyCompacted(root, cpWrongIssuer, 5000, 10), w.TRUST)

	cpBadSig := signWith(key, 11, 5001, w.AuthorityCheckpoint{
		Zone:     zone,
		Previous: w.Optional(cp5000.Body.ID()),
		Denied:   w.IDs{devA},
		Floors:   w.Floors{{Kind: 33, Subject: devB, Minimum: 7}},
	})
	rawBad, err := cpBadSig.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	rawBad[len(rawBad)-1] ^= 1
	cpBadSig, err = w.Parse(rawBad)
	if err != nil {
		t.Fatal(err)
	}
	requireCode(s.ApplyCompacted(root, cpBadSig, 5000, 10), w.SIGNATURE)

	// Advancing to a later compacted epoch (5500) preserving and extending Denied + Floors succeeds.
	cp5500 := signWith(key, 11, 5500, w.AuthorityCheckpoint{
		Zone:     zone,
		Previous: w.Optional(w.ID{8}),
		Denied:   w.IDs{devA, w.ID{4}},
		Floors:   w.Floors{{Kind: 33, Subject: devB, Minimum: 9}},
	})
	if err := s.ApplyCompacted(root, cp5500, 5500, 10); err != nil {
		t.Fatalf("ApplyCompacted(5500) failed: %v", err)
	}
	if s.Checkpoint.Sequence != 5500 || !s.Denied[w.ID{4}] || s.Floors[Stream{Kind: 33, Subject: devB}] != 9 {
		t.Fatalf("unexpected advanced state: %+v", s)
	}
}
