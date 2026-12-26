// SPDX-License-Identifier: Apache-2.0

package enrollment

import (
	"errors"
	"slices"
	"testing"

	"github.com/ndx-au/ndx-ip/core/crypto"
	w "github.com/ndx-au/ndx-ip/core/wire"
)

func requireWireCode(t *testing.T, err error, code w.Code) {
	t.Helper()
	var issue *w.Error
	if !errors.As(err, &issue) || issue.Code != code {
		t.Fatalf("expected wire error %v, got %v", code, err)
	}
}

func TestOnlineEquivocationAndRevocation(t *testing.T) {
	const start = uint64(1800000000)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	makeOnline := func() (*Network, w.ID, w.ID, crypto.KeyPair, *Zone, [][]byte, Cursor) {
		n, err := Init(start)
		check(err)
		reader, err := n.Enroll("default", "reader", start)
		check(err)
		provider, err := n.Enroll("default", "provider", start)
		check(err)
		check(n.Grant("reader", "provider", start))
		n.Pin.OnlineMode = 1
		dirKey, err := crypto.NewEd25519FromSeed(n.Offline)
		check(err)
		raw, err := n.OnlineRecords(1, 1, w.ID{}, nil, start)
		check(err)
		z, err := VerifyZone(raw, n.Pin, start)
		check(err)
		view, cur, err := z.Publish(dirKey, w.ID(reader), start, Cursor{})
		check(err)
		return n, w.ID(reader), w.ID(provider), dirKey, z, view, cur
	}

	t.Run("continuity-conflict-preserves-conflicts", func(t *testing.T) {
		n, reader, _, dirKey, z1, view1, cur1 := makeOnline()
		pin := n.Pin
		_, err := VerifyView(&pin, view1, reader, start)
		check(err)
		oldGen, oldLast := pin.Generation, pin.Last

		// Build a conflicting incarnation for reader at the same sequence/validity.
		node := &n.Nodes[0]
		r, err := w.Parse(node.Binding)
		check(err)
		b := r.Body.Fields.(w.TransportKeyBinding)
		b.Instance[0] ^= 1
		i := issuer{start, n.End, nil}
		node.Binding, _ = i.sign(node.Seed, 34, 1, b)
		node.Incarnation, _ = i.sign(node.Seed, 3, 1, w.DeviceIncarnation{Device: reader, Instance: b.Instance, Binding: i.id(node.Binding)})
		r, err = w.Parse(node.Node)
		check(err)
		x := r.Body.Fields.(w.IPNodeRecord)
		x.Incarnation = i.id(node.Incarnation)
		node.Node, _ = i.sign(n.Sites[0].Seed, 33, 2, x)
		r, err = w.Parse(node.Service)
		check(err)
		s := r.Body.Fields.(w.ServiceRecord)
		s.Node = i.id(node.Node)
		node.Service, _ = i.sign(node.Seed, 35, 2, s)
		check(i.err)

		// Verify gen 2 on an independent zone pin that has not seen gen 1's incarnation.
		raw2, err := n.OnlineRecords(1, 2, z1.Pin.Checkpoint, nil, start+1)
		check(err)
		freshPin := n.Pin
		freshPin.Generation = 1
		freshPin.Checkpoint = z1.Pin.Checkpoint
		freshPin.ManifestID = z1.Pin.ManifestID
		freshPin.Manifest = z1.Pin.Manifest
		z2, err := VerifyZone(raw2, freshPin, start+1)
		check(err)
		conflictView, _, err := z2.Publish(dirKey, reader, start+1, cur1)
		check(err)

		_, err = VerifyView(&pin, conflictView, reader, start+1)
		requireWireCode(t, err, w.EQUIVOCATION)
		if len(pin.Conflicts) == 0 {
			t.Fatal("VerifyView discarded Pin.Conflicts on online equivocation")
		}
		if pin.Generation != oldGen || pin.Last != oldLast {
			t.Fatalf("equivocation mutated generation/last: got (%d,%x) want (%d,%x)", pin.Generation, pin.Last, oldGen, oldLast)
		}
	})

	t.Run("checkpoint-conflict-and-forged-rejection", func(t *testing.T) {
		n, reader, _, dirKey, _, view1, _ := makeOnline()
		pin := n.Pin
		_, err := VerifyView(&pin, view1, reader, start)
		check(err)

		// Second valid root-signed checkpoint at generation 1 with a different timestamp (different ID).
		rawConflict, err := n.OnlineRecords(1, 1, w.ID{}, nil, start+1)
		check(err)
		zConflict, err := VerifyZone(rawConflict, n.Pin, start+1)
		check(err)
		conflictView, _, err := zConflict.Publish(dirKey, reader, start+1, Cursor{})
		check(err)

		_, err = VerifyView(&pin, conflictView, reader, start+1)
		requireWireCode(t, err, w.EQUIVOCATION)

		// Tampering with the checkpoint signature must fail with SIGNATURE, not EQUIVOCATION.
		forged := slices.Clone(conflictView)
		for idx, raw := range forged {
			rec, err := w.Parse(raw)
			check(err)
			if rec.Body.Kind == 11 {
				bad := slices.Clone(raw)
				bad[len(bad)-1] ^= 1
				forged[idx] = bad
			}
		}
		_, err = VerifyView(&pin, forged, reader, start+1)
		requireWireCode(t, err, w.SIGNATURE)
	})

	t.Run("quarantined-pin-fails-closed-with-equivocation", func(t *testing.T) {
		n, reader, _, _, _, view1, _ := makeOnline()
		pin := n.Pin
		pin.Quarantined = true
		_, err := VerifyView(&pin, view1, reader, start)
		requireWireCode(t, err, w.EQUIVOCATION)
	})

	t.Run("local-device-revocation-view-advances-pin", func(t *testing.T) {
		n, reader, _, dirKey, z1, view1, cur1 := makeOnline()
		pin := n.Pin
		_, err := VerifyView(&pin, view1, reader, start)
		check(err)

		check(n.Revoke(reader))
		rootKey, err := crypto.FromSeed(4, n.Seed)
		check(err)
		tomb, err := rootKey.Sign(w.Body{
			Kind: 10, Suite: 1, Sequence: 1, Start: start, End: n.End,
			Fields: w.RevocationTombstone{Zone: n.Pin.Authority.Zone, TargetKind: 1, Target: reader, Reason: 1},
		})
		check(err)
		tombRaw, err := tomb.Marshal()
		check(err)
		raw2, err := n.OnlineRecords(1, 2, z1.Pin.Checkpoint, [][]byte{tombRaw}, start+1)
		check(err)
		z2, err := VerifyZone(raw2, z1.Pin, start+1)
		check(err)
		revView, _, err := z2.Publish(dirKey, reader, start+1, cur1)
		check(err)

		_, err = VerifyView(&pin, revView, reader, start+1)
		check(err)
		if pin.Generation != 2 || pin.Checkpoint != z2.Pin.Checkpoint || !slices.Contains(pin.Denied, reader) {
			t.Fatalf("pin did not advance on local revocation view: gen=%d denied=%v", pin.Generation, pin.Denied)
		}
	})
}

func TestCompactedAuthorityCheckpoint(t *testing.T) {
	const start = uint64(1800000000)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	n, err := Init(start)
	check(err)
	reader, err := n.Enroll("default", "reader", start)
	check(err)
	provider, err := n.Enroll("default", "provider", start)
	check(err)
	revokedDev, err := n.Enroll("default", "revoked", start)
	check(err)
	check(n.Grant("reader", "provider", start))
	n.Pin.OnlineMode = 1
	dirKey, err := crypto.NewEd25519FromSeed(n.Offline)
	check(err)
	rootKey, err := crypto.FromSeed(4, n.Seed)
	check(err)

	// Record a historical revocation tombstone (Denied) and a floor tombstone before compaction.
	check(n.Revoke(w.ID(revokedDev)))
	floorSubject := w.ID{0x77}
	n.Pin.Floors = w.Floors{{Kind: 33, Subject: floorSubject, Minimum: 4}}
	tombDenyRec, err := rootKey.Sign(w.Body{
		Kind: 10, Suite: 1, Sequence: 1, Start: start, End: n.End,
		Fields: w.RevocationTombstone{Zone: n.Pin.Authority.Zone, TargetKind: 1, Target: w.ID(revokedDev), Reason: 1},
	})
	check(err)
	tombDenyRaw, err := tombDenyRec.Marshal()
	check(err)
	tombFloorRec, err := rootKey.Sign(w.Body{
		Kind: 10, Suite: 1, Sequence: 2, Start: start, End: n.End,
		Fields: w.RevocationTombstone{Zone: n.Pin.Authority.Zone, TargetKind: 33, Target: floorSubject, Through: 3, Reason: 1},
	})
	check(err)
	tombFloorRaw, err := tombFloorRec.Marshal()
	check(err)
	tombs := [][]byte{tombDenyRaw, tombFloorRaw}

	// Capture an early cold pin (Manifest=1, Minimum=1, Checkpoint=0).
	coldPin := n.Pin

	// Advance NetworkManifest.Minimum monotonically to 5000.
	requireWireCode(t, n.AdvanceMinimum(0, start+1), w.ROLLBACK)
	check(n.AdvanceMinimum(5000, start+1))
	requireWireCode(t, n.AdvanceMinimum(4999, start+1), w.ROLLBACK)

	// 1. O(1) single-checkpoint compacted cold sync at generation 5000 (VerifyZone + VerifyView).
	prevAnchor := w.ID{0xaa}
	raw5000, err := n.OnlineRecords(1, 5000, prevAnchor, tombs, start+2)
	check(err)
	z5000, err := VerifyZone(raw5000, coldPin, start+2)
	check(err)
	if z5000.Pin.Generation != 5000 || !slices.Contains(z5000.Pin.Denied, w.ID(revokedDev)) {
		t.Fatalf("unexpected compacted zone at 5000: gen=%d denied=%v", z5000.Pin.Generation, z5000.Pin.Denied)
	}
	_, sid5000, err := z5000.Checkpoint(dirKey, w.ID{0xbb})
	check(err)
	z5000.Pin.Snapshot = sid5000
	view5000, _, err := z5000.Publish(dirKey, w.ID(reader), start+2, Cursor{})
	check(err)
	clientPin5000 := coldPin
	if _, err := VerifyView(&clientPin5000, view5000, w.ID(reader), start+2); err != nil {
		t.Fatalf("O(1) compacted cold VerifyView(5000) failed: %v", err)
	}
	if clientPin5000.Generation != 5000 || clientPin5000.Checkpoint != z5000.Pin.Checkpoint {
		t.Fatalf("clientPin did not advance to 5000: %+v", clientPin5000)
	}

	// Build a bounded contiguous tail [5000 .. 5005].
	zones := map[uint64]*Zone{5000: z5000}
	cpRaws := map[uint64][]byte{}
	cp5000Raw, err := z5000.Authority()
	check(err)
	cpRaws[5000] = cp5000Raw
	prevZone := z5000
	for gen := uint64(5001); gen <= 5005; gen++ {
		raw, err := n.OnlineRecords(1, gen, prevZone.Pin.Checkpoint, tombs, start+2+gen-5000)
		check(err)
		z, err := VerifyZone(raw, prevZone.Pin, start+2+gen-5000)
		check(err)
		_, sid, err := z.Checkpoint(dirKey, prevZone.Pin.Snapshot)
		check(err)
		z.Pin.Snapshot = sid
		cpRaw, err := z.Authority()
		check(err)
		cpRaws[gen] = cpRaw
		zones[gen] = z
		prevZone = z
	}

	// 2. Bounded compacted tail [5000 .. 5005] cold VerifyZone & VerifyView.
	view5005Base, _, err := zones[5005].Publish(dirKey, w.ID(reader), start+10, Cursor{})
	check(err)
	tail5000To5005 := make([][]byte, 0, len(view5005Base)+5)
	for gen := uint64(5000); gen <= 5004; gen++ {
		tail5000To5005 = append(tail5000To5005, cpRaws[gen])
	}
	tail5000To5005 = append(tail5000To5005, view5005Base...)
	coldPinTail := coldPin
	if _, err := VerifyView(&coldPinTail, tail5000To5005, w.ID(reader), start+10); err != nil {
		t.Fatalf("bounded compacted tail [5000..5005] VerifyView failed: %v", err)
	}
	if coldPinTail.Generation != 5005 {
		t.Fatalf("expected generation 5005, got %d", coldPinTail.Generation)
	}

	// VerifyZone also accepts bounded tail [5000 .. 5005].
	raw5005, err := n.OnlineRecords(1, 5005, zones[5004].Pin.Checkpoint, tombs, start+10)
	check(err)
	zoneTail := append([][]byte{cpRaws[5000], cpRaws[5001], cpRaws[5002], cpRaws[5003], cpRaws[5004]}, raw5005...)
	if zTail, err := VerifyZone(zoneTail, coldPin, start+10); err != nil || zTail.Pin.Generation != 5005 {
		t.Fatalf("bounded compacted tail VerifyZone failed: z=%v err=%v", zTail, err)
	}

	// 3. Warm reconnect from pinned checkpoint (5000, cp_5000) to 5003 using ONLY [5001 .. 5003].
	view5003Base, _, err := zones[5003].Publish(dirKey, w.ID(reader), start+10, Cursor{})
	check(err)
	warmTail := append([][]byte{cpRaws[5001], cpRaws[5002]}, view5003Base...)
	warmPin := clientPin5000
	if _, err := VerifyView(&warmPin, warmTail, w.ID(reader), start+10); err != nil {
		t.Fatalf("warm reconnect [5001..5003] from (5000, cp_5000) failed: %v", err)
	}
	if warmPin.Generation != 5003 || warmPin.Checkpoint != zones[5003].Pin.Checkpoint {
		t.Fatalf("warm reconnect pin mismatch: gen=%d", warmPin.Generation)
	}

	// 4. Known-bad controls:
	pinNoTombs := clientPin5000
	pinNoTombs.Tombstones = nil
	freshColdPin := coldPin
	freshColdPin.Denied = nil
	freshColdPin.Floors = nil
	freshColdPin.Tombstones = nil

	t.Run("omitted-denied-fails-rollback", func(t *testing.T) {
		// Client already pinned with revokedDev in Denied; compacted checkpoint at 5010 drops Denied.
		badNet := *n
		badNet.Pin.Denied = nil
		check(badNet.AdvanceMinimum(5010, start+15))

		// Matching tombstones ensure online.go's tombstone prefix check passes so ApplyCompacted is decisive.
		badRawWithTombs, err := badNet.OnlineRecords(1, 5010, w.ID{0xcc}, tombs, start+16)
		check(err)
		_, err = VerifyZone(badRawWithTombs, clientPin5000, start+16)
		requireWireCode(t, err, w.ROLLBACK)

		// Also verify against a pin carrying historical Denied with Tombstones == nil via VerifyZone and VerifyView.
		badRawNoTombs, err := badNet.OnlineRecords(1, 5010, w.ID{0xcc}, nil, start+16)
		check(err)
		_, err = VerifyZone(badRawNoTombs, pinNoTombs, start+16)
		requireWireCode(t, err, w.ROLLBACK)

		badZone, err := VerifyZone(badRawNoTombs, freshColdPin, start+16)
		check(err)
		badView, _, err := badZone.Publish(dirKey, w.ID(reader), start+16, Cursor{})
		check(err)
		viewPin := pinNoTombs
		_, err = VerifyView(&viewPin, badView, w.ID(reader), start+16)
		requireWireCode(t, err, w.ROLLBACK)
	})

	t.Run("lowered-or-omitted-floor-fails-rollback", func(t *testing.T) {
		badNet := *n
		badNet.Pin.Floors = w.Floors{{Kind: 33, Subject: floorSubject, Minimum: 3}}
		check(badNet.AdvanceMinimum(5010, start+15))

		// Matching tombstones ensure ApplyCompacted's floor check is decisive for both lowered and omitted floors.
		badRawWithTombs, err := badNet.OnlineRecords(1, 5010, w.ID{0xcc}, tombs, start+16)
		check(err)
		_, err = VerifyZone(badRawWithTombs, clientPin5000, start+16)
		requireWireCode(t, err, w.ROLLBACK)

		// Also verify lowered floor against a pin carrying historical Floors with Tombstones == nil via VerifyZone and VerifyView.
		badRawNoTombs, err := badNet.OnlineRecords(1, 5010, w.ID{0xcc}, nil, start+16)
		check(err)
		_, err = VerifyZone(badRawNoTombs, pinNoTombs, start+16)
		requireWireCode(t, err, w.ROLLBACK)

		badZoneLower, err := VerifyZone(badRawNoTombs, freshColdPin, start+16)
		check(err)
		badViewLower, _, err := badZoneLower.Publish(dirKey, w.ID(reader), start+16, Cursor{})
		check(err)
		viewPinLower := pinNoTombs
		_, err = VerifyView(&viewPinLower, badViewLower, w.ID(reader), start+16)
		requireWireCode(t, err, w.ROLLBACK)

		badNet.Pin.Floors = nil
		badRawOmitTombs, err := badNet.OnlineRecords(1, 5010, w.ID{0xcc}, tombs, start+16)
		check(err)
		_, err = VerifyZone(badRawOmitTombs, clientPin5000, start+16)
		requireWireCode(t, err, w.ROLLBACK)

		badRawOmitNoTombs, err := badNet.OnlineRecords(1, 5010, w.ID{0xcc}, nil, start+16)
		check(err)
		_, err = VerifyZone(badRawOmitNoTombs, pinNoTombs, start+16)
		requireWireCode(t, err, w.ROLLBACK)

		badZoneOmit, err := VerifyZone(badRawOmitNoTombs, freshColdPin, start+16)
		check(err)
		badViewOmit, _, err := badZoneOmit.Publish(dirKey, w.ID(reader), start+16, Cursor{})
		check(err)
		viewPinOmit := pinNoTombs
		_, err = VerifyView(&viewPinOmit, badViewOmit, w.ID(reader), start+16)
		requireWireCode(t, err, w.ROLLBACK)
	})

	t.Run("uncovered-tombstone-fails-rollback", func(t *testing.T) {
		// Compacted view carries tombDenyRaw + tombFloorRaw, but checkpoint omits revokedDev from Denied.
		badNet := *n
		badNet.Pin.Denied = nil
		badRaw, err := badNet.OnlineRecords(1, 5000, prevAnchor, tombs, start+2)
		check(err)
		_, err = VerifyZone(badRaw, coldPin, start+2)
		requireWireCode(t, err, w.ROLLBACK)
	})

	t.Run("uncompacted-dropped-checkpoint-fails-rollback", func(t *testing.T) {
		uNet, err := Init(start)
		check(err)
		uReader, err := uNet.Enroll("default", "reader", start)
		check(err)
		_, err = uNet.Enroll("default", "provider", start)
		check(err)
		check(uNet.Grant("reader", "provider", start))
		uNet.Pin.OnlineMode = 1
		uDirKey, err := crypto.NewEd25519FromSeed(uNet.Offline)
		check(err)
		uRaw1, err := uNet.OnlineRecords(1, 1, w.ID{}, nil, start)
		check(err)
		uZ1, err := VerifyZone(uRaw1, uNet.Pin, start)
		check(err)
		_, uSid1, err := uZ1.Checkpoint(uDirKey, w.ID{})
		check(err)
		uZ1.Pin.Snapshot = uSid1
		uRaw2, err := uNet.OnlineRecords(1, 2, uZ1.Pin.Checkpoint, nil, start+1)
		check(err)
		uZ2, err := VerifyZone(uRaw2, uZ1.Pin, start+1)
		check(err)
		// Publish gen 2 WITHOUT prepending cp_1 while Minimum == 1 and Pin.Checkpoint == 0.
		uView2Only, _, err := uZ2.Publish(uDirKey, w.ID(uReader), start+1, Cursor{})
		check(err)
		uColdPin := uNet.Pin
		_, err = VerifyView(&uColdPin, uView2Only, w.ID(uReader), start+1)
		requireWireCode(t, err, w.ROLLBACK)
	})

	t.Run("tampered-manifest-or-checkpoint-signature-fails-signature", func(t *testing.T) {
		for _, targetKind := range []w.Kind{32, 11} {
			tampered := slices.Clone(view5000)
			for idx, raw := range tampered {
				rec, err := w.Parse(raw)
				check(err)
				if rec.Body.Kind == targetKind {
					bad := slices.Clone(raw)
					bad[len(bad)-1] ^= 1
					tampered[idx] = bad
				}
			}
			p := coldPin
			_, err := VerifyView(&p, tampered, w.ID(reader), start+2)
			requireWireCode(t, err, w.SIGNATURE)
		}
	})

	_ = provider
}
