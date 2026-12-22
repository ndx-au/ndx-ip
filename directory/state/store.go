// SPDX-License-Identifier: Apache-2.0

package state

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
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
	history  [][]byte
	mappings []enrollment.Mapping
	changed  chan struct{}
}

var archive = []byte("archive")
var invalid = w.Fail(w.TRUST, "directory mutation")

func index(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }

// Open binds one file to one provisioned network. Replay checks the archived
// signatures at commit time. Publication always checks current validity again.
func Open(path string, p enrollment.Pin, key crypto.KeyPair, mappings ...enrollment.Mapping) (*Store, error) {
	if w.Digest("KEYS", key.Public()) != p.Directory || p.OnlineMode < 1 || p.OnlineMode > 2 {
		return nil, invalid
	}
	db, err := bolt.Open(path, 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, err
	}
	s := &Store{mappings: slices.Clone(mappings), db: db, key: key, pin: p, changed: make(chan struct{})}
	err = db.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(archive)
		if err != nil {
			return err
		}
		return b.ForEach(func(k, v []byte) error {
			var m Mutation
			if json.Unmarshal(v, &m) != nil {
				return invalid
			}
			z, cp, err := s.validate(b, m)
			if err != nil {
				return err
			}
			if tx.Bucket([]byte("checkpoints")) == nil || !bytes.Equal(k, index(z.Pin.Generation)) || !bytes.Equal(tx.Bucket([]byte("checkpoints")).Get(k), cp) {
				return invalid
			}
			proof, err := z.Authority()
			if err != nil {
				return err
			}
			s.history = append(s.history, proof)
			s.zone = z
			return nil
		})
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}
func (s *Store) Close() error { return s.db.Close() }
func (s *Store) Generation() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.zone == nil {
		return 0
	}
	return s.zone.Pin.Generation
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
		if m.Rollback >= gen || json.Unmarshal(b.Get(index(m.Rollback)), &old) != nil || !restored(old.Records, m.Records) {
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
	if z.Pin.Generation != gen+1 {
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
	var proof []byte
	storage = s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(archive)
		var cp []byte
		z, cp, rejected = s.validate(b, m)
		if rejected != nil {
			return nil
		}
		var err error
		proof, err = z.Authority()
		if err != nil {
			return err
		}
		raw, err := json.Marshal(m)
		if err != nil {
			return err
		}
		k := index(z.Pin.Generation)
		if err = b.Put(k, raw); err != nil {
			return err
		}
		c, err := tx.CreateBucketIfNotExists([]byte("checkpoints"))
		if err != nil {
			return err
		}
		return c.Put(k, cp)
	})
	if storage == nil && rejected == nil {
		s.history = append(s.history, proof)
		s.zone = z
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
	z, changed, history := s.zone, s.changed, s.history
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
	raw, next, err := z.Publish(s.key, dev, now, c, s.mappings...)
	if err == nil && c.Generation == 0 && len(history) > 1 {
		prefix := make([][]byte, 0, len(history)-1+len(raw))
		for _, proof := range history[:len(history)-1] {
			prefix = append(prefix, bytes.Clone(proof))
		}
		raw = append(prefix, raw...)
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
