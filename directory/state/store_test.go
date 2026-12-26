// SPDX-License-Identifier: Apache-2.0

package state_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/ndx-au/ndx-ip/core/crypto"
	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/directory/state"
	"github.com/ndx-au/ndx-ip/enrollment"
	bolt "go.etcd.io/bbolt"
)

func requireCode(t *testing.T, err error, want w.Code) {
	t.Helper()
	var issue *w.Error
	if !errors.As(err, &issue) || issue.Code != want {
		t.Fatalf("expected wire error %v, got %v", want, err)
	}
}

func TestStoreCompactedSuffixAndBackup(t *testing.T) {
	at := uint64(time.Now().Unix()) - 10
	n, err := enrollment.Init(at)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := n.Enroll("default", "reader", at)
	if err != nil {
		t.Fatal(err)
	}
	_, err = n.Enroll("default", "provider", at)
	if err != nil {
		t.Fatal(err)
	}
	revokedDev, err := n.Enroll("default", "revoked", at)
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Grant("reader", "provider", at); err != nil {
		t.Fatal(err)
	}
	n.Pin.OnlineMode = 1
	dirKey, err := crypto.NewEd25519FromSeed(n.Offline)
	if err != nil {
		t.Fatal(err)
	}
	rootKey, err := crypto.FromSeed(4, n.Seed)
	if err != nil {
		t.Fatal(err)
	}

	// Establish a historical denial and stream floor before advancing past 5,000.
	if err := n.Revoke(w.ID(revokedDev)); err != nil {
		t.Fatal(err)
	}
	floorSubject := w.ID{0x55}
	n.Pin.Floors = w.Floors{{Kind: 33, Subject: floorSubject, Minimum: 5}}
	tombDeny, err := rootKey.Sign(w.Body{
		Kind: 10, Suite: 1, Sequence: 1, Start: at, End: n.End,
		Fields: w.RevocationTombstone{Zone: n.Pin.Authority.Zone, TargetKind: 1, Target: w.ID(revokedDev), Reason: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	tombDenyRaw, err := tombDeny.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	tombFloor, err := rootKey.Sign(w.Body{
		Kind: 10, Suite: 1, Sequence: 2, Start: at, End: n.End,
		Fields: w.RevocationTombstone{Zone: n.Pin.Authority.Zone, TargetKind: 33, Target: floorSubject, Through: 4, Reason: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	tombFloorRaw, err := tombFloor.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	tombs := [][]byte{tombDenyRaw, tombFloorRaw}

	coldPin := n.Pin
	if err := n.AdvanceMinimum(5000, at+1); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	dbPath := filepath.Join(dir, "directory.db")
	s, err := state.Open(dbPath, coldPin, dirKey)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	// Commit compacted epoch 5000..5005.
	prevCP := w.ID{0xaa}
	var expected uint64
	for gen := uint64(5000); gen <= 5005; gen++ {
		raw, err := n.OnlineRecords(1, gen, prevCP, tombs, at+2)
		if err != nil {
			t.Fatal(err)
		}
		cpRec, err := w.Parse(raw[2])
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Commit(state.Mutation{Expected: expected, At: at + 2, Records: raw}); err != nil {
			t.Fatalf("commit gen %d failed: %v", gen, err)
		}
		prevCP = cpRec.Body.ID()
		expected = gen
	}
	if s.Generation() != 5005 {
		t.Fatalf("expected generation 5005, got %d", s.Generation())
	}

	// Verify bounded suffix view [5000..5005] contains exactly 6 checkpoints (5 in prefix + 1 current).
	view5005, _, _, err := s.View(w.ID(reader), 5000, at+3, enrollment.Cursor{})
	if err != nil {
		t.Fatalf("View(5005) failed: %v", err)
	}
	cpCount := 0
	for _, b := range view5005 {
		r, err := w.Parse(b)
		if err != nil {
			t.Fatal(err)
		}
		if r.Body.Kind == 11 {
			cpCount++
		}
	}
	if cpCount != 6 {
		t.Fatalf("expected 6 checkpoints in [5000..5005] suffix, got %d", cpCount)
	}
	clientPin := coldPin
	if _, err := enrollment.VerifyView(&clientPin, view5005, w.ID(reader), at+3); err != nil {
		t.Fatalf("VerifyView(5005) failed: %v", err)
	}
	if clientPin.Generation != 5005 || !slices.Contains(clientPin.Denied, w.ID(revokedDev)) {
		t.Fatalf("unexpected verified pin: gen=%d denied=%v", clientPin.Generation, clientPin.Denied)
	}

	// Known-bad: minimum > Store.Generation() fails closed with ROLLBACK.
	_, _, _, err = s.View(w.ID(reader), 5006, at+3, enrollment.Cursor{})
	requireCode(t, err, w.ROLLBACK)

	// Known-bad: committing generation 5006 omitting Denied or lowering Floor fails with ROLLBACK.
	badDropDenied := *n
	badDropDenied.Pin.Denied = nil
	rawBadDenied, err := badDropDenied.OnlineRecords(1, 5006, prevCP, tombs, at+4)
	if err != nil {
		t.Fatal(err)
	}
	requireCode(t, s.Commit(state.Mutation{Expected: 5005, At: at + 4, Records: rawBadDenied}), w.ROLLBACK)

	badLowerFloor := *n
	badLowerFloor.Pin.Floors = w.Floors{{Kind: 33, Subject: floorSubject, Minimum: 4}}
	rawBadFloor, err := badLowerFloor.OnlineRecords(1, 5006, prevCP, tombs, at+4)
	if err != nil {
		t.Fatal(err)
	}
	requireCode(t, s.Commit(state.Mutation{Expected: 5005, At: at + 4, Records: rawBadFloor}), w.ROLLBACK)

	// Advance Minimum to 5006 and commit generation 5006 for pure O(1) single-checkpoint view.
	if err := n.AdvanceMinimum(5006, at+5); err != nil {
		t.Fatal(err)
	}
	raw5006, err := n.OnlineRecords(1, 5006, prevCP, tombs, at+5)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Commit(state.Mutation{Expected: 5005, At: at + 5, Records: raw5006}); err != nil {
		t.Fatalf("commit gen 5006 failed: %v", err)
	}
	view5006, _, _, err := s.View(w.ID(reader), 5006, at+5, enrollment.Cursor{})
	if err != nil {
		t.Fatalf("View(5006) failed: %v", err)
	}
	cpCount = 0
	for _, b := range view5006 {
		r, err := w.Parse(b)
		if err != nil {
			t.Fatal(err)
		}
		if r.Body.Kind == 11 {
			cpCount++
		}
	}
	if cpCount != 1 {
		t.Fatalf("expected O(1) 1 checkpoint at compacted epoch 5006, got %d", cpCount)
	}

	// Consistent online Store.Backup produces 0600 DB passing Open + VerifyArchive + identical View.
	backupPath := filepath.Join(dir, "backup.db")
	if err := s.Backup(backupPath); err != nil {
		t.Fatalf("Store.Backup failed: %v", err)
	}
	info, err := os.Stat(backupPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("expected backup mode 0600, got %o", info.Mode().Perm())
	}
	bStore, err := state.Open(backupPath, coldPin, dirKey)
	if err != nil {
		t.Fatalf("state.Open(backup) failed: %v", err)
	}
	defer bStore.Close()
	if err := bStore.VerifyArchive(); err != nil {
		t.Fatalf("backup VerifyArchive failed: %v", err)
	}
	if bStore.Generation() != 5006 {
		t.Fatalf("backup generation %d != 5006", bStore.Generation())
	}
	bView, _, _, err := bStore.View(w.ID(reader), 5006, at+5, enrollment.Cursor{})
	if err != nil {
		t.Fatalf("backup View failed: %v", err)
	}
	if len(bView) != len(view5006) {
		t.Fatalf("backup view len %d != %d", len(bView), len(view5006))
	}
	for i := range view5006 {
		if !bytes.Equal(bView[i], view5006[i]) {
			t.Fatalf("backup view record %d differed", i)
		}
	}

	// Known-bad: corrupting a tip/history entry inside the compacted suffix fails View and VerifyArchive.
	if err := bStore.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := bolt.Open(backupPath, 0600, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		h := tx.Bucket([]byte("tip")).Bucket([]byte("history"))
		k := binary.BigEndian.AppendUint64(nil, 5006)
		v := slices.Clone(h.Get(k))
		v[len(v)-1] ^= 1
		return h.Put(k, v)
	}); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if badOpen, err := state.Open(backupPath, coldPin, dirKey); err == nil {
		badOpen.Close()
		t.Fatal("state.Open accepted corrupted tip/history entry")
	}

	// Also corrupt an interior entry in the [5000..5005] suffix on a store at gen 5005 (Minimum=5000):
	// Open succeeds (loadTip checks tip only), then View and VerifyArchive MUST both fail closed!
	suffixPath := filepath.Join(dir, "suffix.db")
	s2, err := state.Open(suffixPath, coldPin, dirKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := n.AdvanceMinimum(5006, at+5); err != nil {
		t.Fatal(err)
	}
	// Fresh network at Minimum=5000 committed through 5002 so 5001 is interior to the served suffix [5000..5002].
	n2, err := enrollment.Init(at)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := n2.Enroll("default", "reader", at)
	if err != nil {
		t.Fatal(err)
	}
	_, err = n2.Enroll("default", "provider", at)
	if err != nil {
		t.Fatal(err)
	}
	if err := n2.Grant("reader", "provider", at); err != nil {
		t.Fatal(err)
	}
	n2.Pin.OnlineMode = 1
	k2, err := crypto.NewEd25519FromSeed(n2.Offline)
	if err != nil {
		t.Fatal(err)
	}
	p2 := n2.Pin
	if err := n2.AdvanceMinimum(5000, at+1); err != nil {
		t.Fatal(err)
	}
	s2.Close()
	suffixPath2 := filepath.Join(dir, "suffix2.db")
	s2, err = state.Open(suffixPath2, p2, k2)
	if err != nil {
		t.Fatal(err)
	}
	prev2 := w.ID{0x11}
	var exp2 uint64
	for gen := uint64(5000); gen <= 5002; gen++ {
		raw, err := n2.OnlineRecords(1, gen, prev2, nil, at+2)
		if err != nil {
			t.Fatal(err)
		}
		cpRec, err := w.Parse(raw[2])
		if err != nil {
			t.Fatal(err)
		}
		if err := s2.Commit(state.Mutation{Expected: exp2, At: at + 2, Records: raw}); err != nil {
			t.Fatal(err)
		}
		prev2 = cpRec.Body.ID()
		exp2 = gen
	}
	if err := s2.Close(); err != nil {
		t.Fatal(err)
	}
	db2, err := bolt.Open(suffixPath2, 0600, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := db2.Update(func(tx *bolt.Tx) error {
		h := tx.Bucket([]byte("tip")).Bucket([]byte("history"))
		k := binary.BigEndian.AppendUint64(nil, 5001)
		v := slices.Clone(h.Get(k))
		v[len(v)-1] ^= 1
		return h.Put(k, v)
	}); err != nil {
		db2.Close()
		t.Fatal(err)
	}
	if err := db2.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err = state.Open(suffixPath2, p2, k2)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if _, _, _, err := s2.View(w.ID(r2), 5000, at+3, enrollment.Cursor{}); err == nil {
		t.Fatal("Store.View accepted corrupted interior tip/history entry in compacted suffix")
	}
	if err := s2.VerifyArchive(); err == nil {
		t.Fatal("Store.VerifyArchive accepted corrupted interior tip/history entry")
	}
}
