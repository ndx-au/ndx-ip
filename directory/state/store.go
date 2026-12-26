// SPDX-License-Identifier: Apache-2.0

package state

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/ndx-au/ndx-ip/core/crypto"
	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/enrollment"
	bolt "go.etcd.io/bbolt"
)

// Mutation replaces the live graph. At is assigned by the authenticated writer.
type Mutation struct {
	Expected, At, Rollback uint64
	Records                [][]byte
}

type Store struct {
	mu       sync.RWMutex
	db       *bolt.DB
	key      crypto.KeyPair
	pin      enrollment.Pin
	zone     *enrollment.Zone
	viewers  map[[32]byte]w.ID
	head     [32]byte
	sealKey  []byte
	mappings []enrollment.Mapping
	changed  chan struct{}
}

var archive = []byte("archive")
var invalid = w.Fail(w.TRUST, "directory mutation")

func index(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }

// Open verifies the last transition at commit time, replaying legacy archives
// once. Publication always checks current validity again.
func Open(path string, p enrollment.Pin, key crypto.KeyPair, mappings ...enrollment.Mapping) (store *Store, err error) {
	if w.Digest("KEYS", key.Public()) != p.Directory || p.OnlineMode < 1 || p.OnlineMode > 2 {
		return nil, invalid
	}
	anchor, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	sealKey, err := hkdf.Key(sha256.New, key.Seed(), anchor, "ndx-ip/directory/tip/v1", sha256.Size)
	if err != nil {
		return nil, err
	}
	db, err := bolt.Open(path, 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, err
	}
	defer func() {
		if recover() != nil {
			_ = db.Close()
			store = nil
			err = invalid
		}
	}()
	s := &Store{sealKey: sealKey, mappings: slices.Clone(mappings), db: db, key: key, pin: p, viewers: map[[32]byte]w.ID{}, changed: make(chan struct{})}
	err = db.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(archive)
		if err != nil {
			return err
		}
		if tx.Bucket(tip) != nil {
			return s.loadTip(tx)
		}
		if k, _ := b.Cursor().Last(); k == nil && tx.Bucket(checkpoints) == nil {
			return nil
		}
		return s.replay(tx, true)
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	if s.zone != nil {
		s.viewers = s.zone.Viewers()
	}
	return s, nil
}

var (
	tip         = []byte("tip")
	checkpoints = []byte("checkpoints")
	history     = []byte("history")
)

// Keep the prior high-water marks so VerifyZone can check the last transition.
// The authenticated history head lets cold views load the proof chain lazily.
type resume struct {
	Prior, Pin enrollment.Pin
	Head       [32]byte
}

func (s *Store) prior() enrollment.Pin {
	if s.zone != nil {
		return s.zone.Pin
	}
	return s.pin
}

func (s *Store) seal(data, raw, cp []byte) []byte {
	mac := hmac.New(sha256.New, s.sealKey)
	for _, part := range [][]byte{data, raw, cp} {
		mac.Write(index(uint64(len(part))))
		mac.Write(part)
	}
	return mac.Sum(nil)
}

// Each history row binds the previous head, exact archived bytes and proof.
// The per-generation MAC also permits checking a rollback target directly.
const proofOffset = 2 * sha256.Size

func (s *Store) historyRow(gen uint64, raw, cp, proof []byte) []byte {
	row := make([]byte, 0, proofOffset+len(proof))
	row = append(row, s.head[:]...)
	row = append(row, s.seal(index(gen), raw, cp)...)
	return append(row, proof...)
}

func (s *Store) saveTip(tx *bolt.Tx, z *enrollment.Zone, raw, cp []byte) ([32]byte, error) {
	var head [32]byte
	b, err := tx.CreateBucketIfNotExists(tip)
	if err != nil {
		return head, err
	}
	proofs, err := b.CreateBucketIfNotExists(history)
	if err != nil {
		return head, err
	}
	proof, err := z.Authority()
	if err != nil {
		return head, err
	}
	entry := s.historyRow(z.Pin.Generation, raw, cp, proof)
	head = sha256.Sum256(entry)
	if err = proofs.Put(index(z.Pin.Generation), entry); err != nil {
		return head, err
	}
	data, err := json.Marshal(resume{s.prior(), z.Pin, head})
	if err != nil {
		return head, err
	}
	if err = b.Put([]byte("state"), data); err != nil {
		return head, err
	}
	return head, b.Put([]byte("mac"), s.seal(data, raw, cp))
}

func (s *Store) loadTip(tx *bolt.Tx) error {
	b := tx.Bucket(tip)
	a, c, h := tx.Bucket(archive), tx.Bucket(checkpoints), b.Bucket(history)
	if a == nil || c == nil || h == nil {
		return invalid
	}
	k, raw := a.Cursor().Last()
	ck, cp := c.Cursor().Last()
	hk, entry := h.Cursor().Last()
	data := b.Get([]byte("state"))
	var r resume
	if !hmac.Equal(b.Get([]byte("mac")), s.seal(data, raw, cp)) || json.Unmarshal(data, &r) != nil {
		return invalid
	}
	if r.Pin.Generation == 0 || !bytes.Equal(k, index(r.Pin.Generation)) || !bytes.Equal(k, ck) || !bytes.Equal(k, hk) {
		return invalid
	}
	if len(entry) < proofOffset || sha256.Sum256(entry) != r.Head {
		return invalid
	}
	if r.Prior.Checkpoint != (w.ID{}) {
		s.zone = &enrollment.Zone{Pin: r.Prior}
	}
	var m Mutation
	if json.Unmarshal(raw, &m) != nil {
		return invalid
	}
	z, want, err := s.validate(a, m)
	if err != nil || !bytes.Equal(cp, want) || !reflect.DeepEqual(z.Pin, r.Pin) {
		return invalid
	}
	proof, err := z.Authority()
	if err != nil || !bytes.Equal(entry[proofOffset:], proof) {
		return invalid
	}
	s.zone, s.head = z, r.Head
	return nil
}

func (s *Store) replay(tx *bolt.Tx, migrate bool) error {
	a, c := tx.Bucket(archive), tx.Bucket(checkpoints)
	if a == nil || c == nil {
		return invalid
	}
	cur := c.Cursor()
	ck, cp := cur.First()
	err := a.ForEach(func(k, raw []byte) error {
		var m Mutation
		if json.Unmarshal(raw, &m) != nil {
			return invalid
		}
		z, want, err := s.validate(a, m)
		if err != nil {
			return err
		}
		if !bytes.Equal(k, index(z.Pin.Generation)) || !bytes.Equal(k, ck) || !bytes.Equal(cp, want) {
			return invalid
		}
		if migrate {
			s.head, err = s.saveTip(tx, z, raw, cp)
			if err != nil {
				return err
			}
		} else {
			proof, err := z.Authority()
			if err != nil {
				return err
			}
			entry := s.historyRow(z.Pin.Generation, raw, cp, proof)
			if !bytes.Equal(entry, tx.Bucket(tip).Bucket(history).Get(k)) {
				return invalid
			}
			s.head = sha256.Sum256(entry)
		}
		s.zone = z
		ck, cp = cur.Next()
		return nil
	})
	if err != nil {
		return err
	}
	if ck != nil || s.zone == nil {
		return invalid
	}
	return nil
}

// VerifyArchive independently replays all archived generations and checks the live tip.
func (s *Store) VerifyArchive() (err error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	defer func() {
		if recover() != nil {
			err = invalid
		}
	}()
	return s.db.View(func(tx *bolt.Tx) error {
		if s.zone == nil {
			k, _ := tx.Bucket(archive).Cursor().Last()
			if k != nil || tx.Bucket(checkpoints) != nil || tx.Bucket(tip) != nil {
				return invalid
			}
			return nil
		}
		check := &Store{key: s.key, pin: s.pin, sealKey: s.sealKey}
		if tx.Bucket(tip) == nil || check.loadTip(tx) != nil || check.head != s.head || !reflect.DeepEqual(check.zone.Pin, s.zone.Pin) {
			return invalid
		}
		audit := &Store{key: s.key, pin: s.pin, sealKey: s.sealKey}
		if err := audit.replay(tx, false); err != nil {
			return err
		}
		if audit.head != s.head || !reflect.DeepEqual(audit.zone.Pin, s.zone.Pin) {
			return invalid
		}
		return nil
	})
}

func (s *Store) Close() error { return s.db.Close() }

// Backup writes a consistent read-only bbolt snapshot to dstPath with 0600
// permissions via an atomic temp-file and rename in the destination directory.
func (s *Store) Backup(dstPath string) error {
	if dstPath == "" {
		return invalid
	}
	dir := filepath.Dir(dstPath)
	tmp, err := os.CreateTemp(dir, ".ndx-ipd-backup-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	s.mu.RLock()
	err = s.db.View(func(tx *bolt.Tx) error {
		return tx.CopyFile(tmpPath, 0600)
	})
	s.mu.RUnlock()
	if err != nil {
		cleanup()
		return err
	}
	if err := os.Chmod(tmpPath, 0600); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		cleanup()
		return err
	}
	return nil
}

func (s *Store) Generation() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.zone == nil {
		return 0
	}
	return s.zone.Pin.Generation
}

// Viewer resolves an active, non-denied viewer device ID by its verified
// IPNodeRecord TLS SPKI digest.
func (s *Store) Viewer(spki [32]byte) (w.ID, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	dev, ok := s.viewers[spki]
	return dev, ok
}

// Viewers returns a snapshot of active verified viewer SPKI -> Device mappings.
func (s *Store) Viewers() map[[32]byte]w.ID {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.viewers) == 0 {
		return map[[32]byte]w.ID{}
	}
	return maps.Clone(s.viewers)
}

// Denied reports whether dev is permanently denied in the current committed zone.
func (s *Store) Denied(dev w.ID) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.zone != nil && slices.Contains(s.zone.Pin.Denied, dev)
}

// ValidateMappings checks that every relay handle mapping has non-zero identity,
// relay server, handle nonce, and expiry timestamp.
func ValidateMappings(mappings []enrollment.Mapping) error {
	for _, m := range mappings {
		if m.Viewer == (w.ID{}) || m.Handle.Device == (w.ID{}) || m.Handle.Server == (w.ID{}) || m.Handle.Value == (w.Nonce{}) || m.Expires == 0 {
			return invalid
		}
	}
	return nil
}

// Mappings returns a copy of the currently active short-lived relay handle mappings.
func (s *Store) Mappings() []enrollment.Mapping {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.mappings)
}

// SetMappings validates, prunes expired entries, atomically replaces active
// short-lived relay handle mappings, and wakes /v3/stream subscribers without
// advancing signed directory Generation.
func (s *Store) SetMappings(mappings []enrollment.Mapping, now uint64) error {
	if err := ValidateMappings(mappings); err != nil {
		return err
	}
	active := make([]enrollment.Mapping, 0, len(mappings))
	for _, m := range mappings {
		if m.Expires > now {
			active = append(active, m)
		}
	}
	s.mu.Lock()
	s.mappings = active
	close(s.changed)
	s.changed = make(chan struct{})
	s.mu.Unlock()
	return nil
}

// Rollbacks must restore historical names and services for surviving nodes.
// The ordinary verifier still requires current grants and cumulative denials.
func restored(old, live [][]byte) bool {
	type published struct {
		label    w.Token
		services map[w.ID]bool
	}
	content := func(raw [][]byte) map[w.ID]published {
		result := map[w.ID]published{}
		nodes := map[w.ID]w.ID{}
		var services []w.ServiceRecord
		for _, b := range raw {
			r, err := w.Parse(b)
			if err != nil {
				return nil
			}
			switch x := r.Body.Fields.(type) {
			case w.IPNodeRecord:
				result[x.Device] = published{x.Label, map[w.ID]bool{}}
				nodes[r.Body.ID()] = x.Device
			case w.ServiceRecord:
				services = append(services, x)
			}
		}
		for _, svc := range services {
			dev, ok := nodes[svc.Node]
			if !ok {
				return nil
			}
			// Compare service content independently of its freshly signed node ID.
			svc.Node = dev
			result[dev].services[w.Digest("OBJECT", svc)] = true
		}
		return result
	}
	before, after := content(old), content(live)
	if before == nil || after == nil {
		return false
	}
	for dev, n := range after {
		if n.label != before[dev].label {
			return false
		}
		for id := range n.services {
			if !before[dev].services[id] {
				return false
			}
		}
	}
	return true
}

func (s *Store) validate(b *bolt.Bucket, m Mutation) (*enrollment.Zone, []byte, error) {
	p := s.pin
	var gen uint64
	if s.zone != nil {
		p = s.zone.Pin
		gen = p.Generation
	}
	if m.Expected != gen {
		return nil, nil, w.Fail(w.ROLLBACK, "prior generation")
	}
	if m.Rollback != 0 {
		var old Mutation
		if m.Rollback >= gen {
			return nil, nil, invalid
		}
		k := index(m.Rollback)
		raw := b.Get(k)
		cp := b.Tx().Bucket(checkpoints).Get(k)
		row := b.Tx().Bucket(tip).Bucket(history).Get(k)
		if len(row) < proofOffset || !hmac.Equal(row[sha256.Size:proofOffset], s.seal(k, raw, cp)) || json.Unmarshal(raw, &old) != nil || !restored(old.Records, m.Records) {
			return nil, nil, invalid
		}
	}
	size := 0
	for _, r := range m.Records {
		size += 4 + len(r)
	}
	if size > enrollment.MaxBundle {
		return nil, nil, invalid
	}
	z, err := enrollment.VerifyZone(m.Records, p, m.At)
	if err != nil {
		return nil, nil, err
	}
	if gen == 0 {
		if z.Pin.Generation != 1 && !(z.ManifestMinimum() > 1 && z.Pin.Generation == z.ManifestMinimum()) {
			return nil, nil, w.Fail(w.ROLLBACK, "checkpoint sequence")
		}
	} else if z.Pin.Generation != gen+1 {
		return nil, nil, w.Fail(w.ROLLBACK, "checkpoint sequence")
	}
	cp, id, err := z.Checkpoint(s.key, p.Snapshot)
	z.Pin.Snapshot = id
	return z, cp, err
}

// Apply returns validation and storage errors separately. A storage failure
// must stop a voter, whereas an invalid log command is a deterministic no-op.
func (s *Store) Apply(m Mutation) (rejected, storage error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var z *enrollment.Zone
	var head [32]byte
	storage = s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(archive)
		var cp []byte
		z, cp, rejected = s.validate(b, m)
		if rejected != nil {
			return nil
		}
		raw, err := json.Marshal(m)
		if err != nil {
			return err
		}
		k := index(z.Pin.Generation)
		if err = b.Put(k, raw); err != nil {
			return err
		}
		c, err := tx.CreateBucketIfNotExists(checkpoints)
		if err != nil {
			return err
		}
		if err = c.Put(k, cp); err != nil {
			return err
		}
		head, err = s.saveTip(tx, z, raw, cp)
		return err
	})
	if storage == nil && rejected == nil {
		s.head = head
		s.zone = z
		s.viewers = z.Viewers()
		close(s.changed)
		s.changed = make(chan struct{})
	}
	return
}

func (s *Store) Commit(m Mutation) error {
	a, b := s.Apply(m)
	return errors.Join(a, b)
}

func (s *Store) View(dev w.ID, minimum, now uint64, c enrollment.Cursor) ([][]byte, enrollment.Cursor, <-chan struct{}, error) {
	s.mu.RLock()
	z, changed, head, mappings := s.zone, s.changed, s.head, slices.Clone(s.mappings)
	s.mu.RUnlock()
	if z == nil || z.Pin.Generation < minimum {
		return nil, c, changed, w.Fail(w.ROLLBACK, "generation floor")
	}
	if slices.Contains(z.Pin.Denied, dev) {
		return nil, c, changed, w.Fail(w.REVOKED, "viewer")
	}
	if c.Generation != 0 && c.Generation+1 < z.Pin.Generation {
		c = enrollment.Cursor{}
	}
	raw, next, err := z.Publish(s.key, dev, now, c, mappings...)
	if err == nil && c.Generation == 0 && z.Pin.Generation >= 1 {
		start := max(uint64(1), z.ManifestMinimum())
		if start > z.Pin.Generation {
			return nil, c, changed, w.Fail(w.ROLLBACK, "compaction floor")
		}
		tailLen := z.Pin.Generation - start
		if tailLen > 4096 {
			return nil, c, changed, w.Fail(w.LIMIT, "history")
		}
		var prefix [][]byte
		if tailLen > 0 {
			prefix = make([][]byte, tailLen)
		}
		err = s.db.View(func(tx *bolt.Tx) error {
			proofs := tx.Bucket(tip).Bucket(history)
			size := 0
			for i := z.Pin.Generation; i >= start; i-- {
				entry := proofs.Get(index(i))
				if len(entry) < proofOffset || sha256.Sum256(entry) != head {
					return invalid
				}
				copy(head[:], entry)
				if i < z.Pin.Generation {
					size += len(entry) - proofOffset + 4
					if size > enrollment.MaxBundle {
						return w.Fail(w.LIMIT, "history")
					}
					prefix[i-start] = bytes.Clone(entry[proofOffset:])
				}
			}
			return nil
		})
		if err != nil {
			return nil, c, changed, err
		}
		if len(prefix) > 0 {
			raw = append(prefix, raw...)
		}
	}
	size := 0
	for _, b := range raw {
		size += len(b) + 4
	}
	if len(raw) > 4096 || size > enrollment.MaxBundle {
		return nil, c, changed, w.Fail(w.LIMIT, "scoped evidence")
	}
	return raw, next, changed, err
}
