// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"crypto/sha256"
	"testing"

	"github.com/ndx-au/ndx-ip/core/crypto"
	w "github.com/ndx-au/ndx-ip/core/wire"
)

func TestRootTransitions(t *testing.T) {
	old, e := crypto.GenerateDualKeyPair()
	if e != nil {
		t.Fatal(e)
	}
	next, e := crypto.GenerateDualKeyPair()
	if e != nil {
		t.Fatal(e)
	}
	sign := func(k crypto.KeyPair, kind w.Kind, seq uint64, x any) w.Record {
		r, e := k.Sign(w.Body{Kind: kind, Suite: 1, Sequence: seq, End: 100, Fields: x})
		if e != nil {
			t.Fatal(e)
		}
		return r
	}
	zone := w.ID{1}
	r := sign(old, 4, 1, w.RootZoneKey{Zone: zone, Anchors: old.Public()})
	pin := Pin{zone, r.Body.ID(), 1}
	root, e := VerifyRoot(pin, r, 20)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = VerifyRoot(pin, r, 100); e == nil {
		t.Fatal("expired root")
	}
	successor := sign(next, 4, 2, w.RootZoneKey{Zone: zone, Predecessor: w.Optional(pin.Root), Anchors: next.Public()})
	receipt := []byte("approval")
	proof := sign(old, 8, 1, w.RecoveryRecord{Zone: zone, Method: 1, Successor: successor.Body.ID(), Evidence: sha256.Sum256(receipt)})
	if _, e = root.Recover(proof, successor, receipt, 20); e != nil {
		t.Fatal(e)
	}
	if _, e = root.Recover(proof, successor, []byte("wrong"), 20); e == nil {
		t.Fatal("wrong receipt")
	}
	replacement := sign(next, 4, 1, w.RootZoneKey{Zone: w.ID{2}, Anchors: next.Public()})
	other := Pin{w.ID{2}, replacement.Body.ID(), 1}
	if _, e = root.Discontinuity(false, other, replacement, 20); e == nil {
		t.Fatal("unacknowledged reset")
	}
	if _, e = root.Discontinuity(true, other, replacement, 20); e != nil {
		t.Fatal(e)
	}
}
