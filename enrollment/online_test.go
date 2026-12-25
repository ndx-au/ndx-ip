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
