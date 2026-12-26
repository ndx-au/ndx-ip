// SPDX-License-Identifier: Apache-2.0

package consensus

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ndx-au/ndx-ip/directory/state"
	"github.com/ndx-au/ndx-ip/enrollment"
	bolt "go.etcd.io/bbolt"
	"go.etcd.io/raft/v3"
	pb "go.etcd.io/raft/v3/raftpb"
	"google.golang.org/protobuf/proto"
)

type Writer interface {
	Submit(context.Context, state.Mutation) error
	Barrier(context.Context) error
}

// RuntimeWriter replicates runtime directory control state (short-lived relay
// handle mappings and admin SPKI rotation) without advancing signed Generation.
type RuntimeWriter interface {
	SubmitMappings(context.Context, []enrollment.Mapping, uint64) error
	SubmitAdmins(context.Context, [][32]byte) error
}

type Single struct{ Store *state.Store }

func (s Single) Submit(ctx context.Context, m state.Mutation) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.Store.Commit(m)
}
func (Single) Barrier(ctx context.Context) error { return ctx.Err() }

func (s Single) SubmitMappings(ctx context.Context, mappings []enrollment.Mapping, now uint64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.Store.SetMappings(mappings, now)
}

func (Single) SubmitAdmins(ctx context.Context, admins [][32]byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return validateAdmins(admins)
}

func validateAdmins(admins [][32]byte) error {
	if len(admins) == 0 {
		return broken
	}
	seen := make(map[[32]byte]bool, len(admins))
	for _, a := range admins {
		if a == ([32]byte{}) || seen[a] {
			return broken
		}
		seen[a] = true
	}
	return nil
}

// Transport queues serialized messages without blocking the Ready loop.
type Transport interface{ Send(uint64, []byte) }

type Node struct {
	mu             sync.RWMutex
	id             uint64
	voters         []uint64
	admins         [][32]byte
	onAdmins       func([][32]byte)
	r              raft.Node
	db             *bolt.DB
	mem            *raft.MemoryStorage
	store          *state.Store
	link           Transport
	applied        uint64
	reads          []raft.ReadState
	floorTarget    uint64
	floorTerm      uint64
	floorSentAt    time.Time
	floorProposals atomic.Uint64
	pending        sync.Map
	stop, done     chan struct{}
	once           sync.Once
	err            error
}

var broken = errors.New("inconsistent voter storage or membership")
var wal = []byte("log")
var meta = []byte("meta")

func number(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }
func put(b *bolt.Bucket, k []byte, v proto.Message) error {
	raw, err := proto.Marshal(v)
	if err != nil {
		return err
	}
	return b.Put(k, raw)
}

// Start retains every entry needed for catch-up. The local snapshot references the
// immutable state archive by generation. No unauthenticated snapshot install
// or runtime membership change is supported.
func Start(path string, id uint64, voters []uint64, s *state.Store, t Transport) (*Node, error) {
	ids := slices.Clone(voters)
	slices.Sort(ids)
	if len(ids) != 3 && len(ids) != 5 || len(slices.Compact(slices.Clone(ids))) != len(ids) || ids[0] == 0 || !slices.Contains(ids, id) || t == nil {
		return nil, broken
	}
	db, err := bolt.Open(path, 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, err
	}
	n := &Node{id: id, voters: ids, db: db, mem: raft.NewMemoryStorage(), store: s, link: t, stop: make(chan struct{}), done: make(chan struct{})}
	err = db.Update(n.restore)
	if err != nil {
		db.Close()
		return nil, err
	}
	n.r = raft.RestartNode(&raft.Config{ID: id, Storage: n.mem, Applied: n.applied, ElectionTick: 10, HeartbeatTick: 1, CheckQuorum: true, PreVote: true, MaxSizePerMsg: 4 << 20, MaxInflightMsgs: 64, MaxUncommittedEntriesSize: 128 << 20})
	go n.run()
	return n, nil
}
func (n *Node) restore(tx *bolt.Tx) error {
	b, err := tx.CreateBucketIfNotExists(meta)
	if err != nil {
		return err
	}
	log, err := tx.CreateBucketIfNotExists(wal)
	if err != nil {
		return err
	}
	cs := pb.EnsureConfState(&pb.ConfState{Voters: n.voters})
	base := &pb.Snapshot{Metadata: &pb.SnapshotMetadata{Index: proto.Uint64(1), Term: proto.Uint64(1), ConfState: cs}, Data: number(0)}
	h := &pb.HardState{Term: proto.Uint64(1), Commit: proto.Uint64(1)}
	if b.Get([]byte("id")) == nil {
		if k, _ := log.Cursor().First(); k != nil || b.Get([]byte("snapshot")) != nil || n.store.Generation() != 0 {
			return broken
		}
		if err = b.Put([]byte("id"), number(n.id)); err != nil {
			return err
		}
		if err = put(b, []byte("hard"), h); err != nil {
			return err
		}
		if err = put(b, []byte("snapshot"), base); err != nil {
			return err
		}
	}
	snap := new(pb.Snapshot)
	if string(b.Get([]byte("id"))) != string(number(n.id)) || proto.Unmarshal(b.Get([]byte("hard")), h) != nil || proto.Unmarshal(b.Get([]byte("snapshot")), snap) != nil || !proto.Equal(cs, pb.EnsureConfState(snap.GetMetadata().GetConfState())) || len(snap.Data) != 8 || binary.BigEndian.Uint64(snap.Data) > n.store.Generation() {
		return broken
	}
	n.applied = snap.Metadata.GetIndex()
	// The applied snapshot can be ahead of the retained log boundary.
	// Legacy databases have the original bootstrap boundary at (1,1).
	if raw := b.Get([]byte("base")); raw != nil {
		if proto.Unmarshal(raw, base) != nil || !proto.Equal(cs, pb.EnsureConfState(base.GetMetadata().GetConfState())) {
			return broken
		}
	}
	last, term := base.GetMetadata().GetIndex(), base.GetMetadata().GetTerm()
	if last == 0 || term == 0 || last > n.applied || n.applied > h.GetCommit() || term > h.GetTerm() {
		return broken
	}
	if err = n.mem.ApplySnapshot(base); err != nil {
		return err
	}
	err = log.ForEach(func(k, v []byte) error {
		e := new(pb.Entry)
		if proto.Unmarshal(v, e) != nil || e.GetType() != pb.EntryNormal || e.GetIndex() != last+1 || !bytes.Equal(k, number(e.GetIndex())) || e.GetTerm() < term || e.GetTerm() > h.GetTerm() {
			return broken
		}
		last, term = e.GetIndex(), e.GetTerm()
		return n.mem.Append([]*pb.Entry{e})
	})
	if err != nil {
		return err
	}
	appliedTerm, err := n.mem.Term(n.applied)
	if err != nil || appliedTerm != snap.Metadata.GetTerm() || h.GetCommit() > last {
		return broken
	}
	if n.applied > base.Metadata.GetIndex() {
		if _, err = n.mem.CreateSnapshot(n.applied, cs, snap.Data); err != nil {
			return err
		}
	}
	// A crash can leave exactly one committed mutation ahead of its snapshot.
	gen := binary.BigEndian.Uint64(snap.Data)
	if n.store.Generation() != gen {
		if n.store.Generation() != gen+1 || h.GetCommit() <= n.applied {
			return broken
		}
		es, err := n.mem.Entries(n.applied+1, n.applied+2, ^uint64(0))
		var cmd command
		if err != nil || len(es) != 1 || json.Unmarshal(es[0].Data, &cmd) != nil || cmd.Mutation.Expected != gen || cmd.Floor != 0 || cmd.HasMappings || len(cmd.Admins) > 0 {
			return broken
		}
	}
	if raw := b.Get([]byte("admins")); raw != nil {
		var admins [][32]byte
		if json.Unmarshal(raw, &admins) != nil || validateAdmins(admins) != nil {
			return broken
		}
		n.admins = admins
	}
	return n.mem.SetHardState(h)
}
func (n *Node) persist(rd raft.Ready) error {
	if !raft.IsEmptySnap(rd.Snapshot) {
		return broken
	}
	if len(rd.Entries) == 0 && raft.IsEmptyHardState(rd.HardState) {
		return nil
	}
	return n.db.Update(func(tx *bolt.Tx) error {
		log := tx.Bucket(wal)
		if len(rd.Entries) > 0 {
			c := log.Cursor()
			for k, _ := c.Last(); k != nil && binary.BigEndian.Uint64(k) >= rd.Entries[0].GetIndex(); k, _ = c.Last() {
				if err := c.Delete(); err != nil {
					return err
				}
			}
			for _, e := range rd.Entries {
				if err := put(log, number(e.GetIndex()), e); err != nil {
					return err
				}
			}
		}
		if !raft.IsEmptyHardState(rd.HardState) {
			return put(tx.Bucket(meta), []byte("hard"), rd.HardState)
		}
		return nil
	})
}

const compactTail = 16
const compactBatch = 8

// Only the leader knows the durable match of every static voter. Replicate
// its safe floor in batches so followers can also prune without guessing.
func (n *Node) proposeFloor() {
	status := n.r.Status()
	if status.Lead != n.id {
		n.floorTarget = 0
		n.floorTerm = 0
		return
	}
	term := status.GetTerm()
	if term != n.floorTerm {
		n.floorTarget = 0
		n.floorTerm = term
	}
	floor := n.applied
	for _, id := range n.voters {
		floor = min(floor, status.Progress[id].Match)
	}
	first, _ := n.mem.FirstIndex()
	if floor < first-1+compactTail+compactBatch {
		return
	}
	target := floor - compactTail
	if n.floorTarget >= target && time.Since(n.floorSentAt) < 2*time.Second {
		return
	}
	raw, _ := json.Marshal(command{Floor: target})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := n.r.Propose(ctx, raw); err == nil {
		n.floorTarget = target
		n.floorTerm = term
		n.floorSentAt = time.Now()
		n.floorProposals.Add(1)
	}
}

func (n *Node) snapshot(snap *pb.Snapshot, floor uint64) error {
	first, _ := n.mem.FirstIndex()
	if floor < first {
		floor = 0
	}
	var base *pb.Snapshot
	if floor != 0 {
		if floor >= n.applied || n.applied-floor <= compactTail {
			return broken
		}
		term, err := n.mem.Term(floor)
		if err != nil {
			return err
		}
		base = &pb.Snapshot{Metadata: &pb.SnapshotMetadata{Index: &floor, Term: &term, ConfState: snap.Metadata.ConfState}}
	}
	err := n.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(meta)
		if err := put(b, []byte("snapshot"), snap); err != nil || base == nil {
			return err
		}
		if err := put(b, []byte("base"), base); err != nil {
			return err
		}
		c := tx.Bucket(wal).Cursor()
		for k, _ := c.First(); k != nil && binary.BigEndian.Uint64(k) <= floor; k, _ = c.First() {
			if err := c.Delete(); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil || base == nil {
		return err
	}
	return n.mem.Compact(floor)
}

// WALCount reports the number of durable entries after the retained boundary.
func (n *Node) WALCount() (int, error) {
	var count int
	err := n.db.View(func(tx *bolt.Tx) error { count = tx.Bucket(wal).Stats().KeyN; return nil })
	return count, err
}

// MemoryWALCount reports retained entries, excluding the boundary term.
func (n *Node) MemoryWALCount() uint64 {
	first, _ := n.mem.FirstIndex()
	last, _ := n.mem.LastIndex()
	return last - first + 1
}

type command struct {
	Floor       uint64               `json:",omitempty"`
	ID          string               `json:",omitempty"`
	Mutation    state.Mutation       `json:",omitempty"`
	HasMappings bool                 `json:",omitempty"`
	Mappings    []enrollment.Mapping `json:",omitempty"`
	MappingsAt  uint64               `json:",omitempty"`
	Admins      [][32]byte           `json:",omitempty"`
}

// SetAdminHandler registers a callback invoked whenever replicated admin SPKI
// rotation commits (and immediately if a rotated admin set was restored from disk).
func (n *Node) SetAdminHandler(fn func([][32]byte)) {
	n.mu.Lock()
	n.onAdmins = fn
	existing := slices.Clone(n.admins)
	n.mu.Unlock()
	if fn != nil && len(existing) > 0 {
		fn(existing)
	}
}

// Admins returns the latest Raft-replicated admin SPKI set, or nil if none has been rotated.
func (n *Node) Admins() [][32]byte {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return slices.Clone(n.admins)
}

func (n *Node) finish(id string, err error) {
	if ch, ok := n.pending.LoadAndDelete(id); ok {
		ch.(chan error) <- err
	}
}
func (n *Node) ready(rd raft.Ready) error {
	if err := n.persist(rd); err != nil {
		return err
	}
	if err := n.mem.Append(rd.Entries); err != nil {
		return err
	}
	for _, m := range rd.Messages {
		data, err := proto.Marshal(m)
		if err != nil {
			return err
		}
		n.link.Send(m.GetTo(), data)
	}
	for _, e := range rd.CommittedEntries {
		if e.GetType() != pb.EntryNormal || e.GetIndex() != n.applied+1 {
			return broken
		}
		var cmd command
		var rejected error
		if len(e.Data) > 0 && json.Unmarshal(e.Data, &cmd) != nil {
			return broken
		}
		if len(e.Data) > 0 {
			switch {
			case cmd.Floor != 0:
			case cmd.HasMappings:
				rejected = n.store.SetMappings(cmd.Mappings, cmd.MappingsAt)
			case len(cmd.Admins) > 0:
				if err := validateAdmins(cmd.Admins); err != nil {
					rejected = err
				} else {
					rawAdmins, err := json.Marshal(cmd.Admins)
					if err != nil {
						return err
					}
					if err := n.db.Update(func(tx *bolt.Tx) error {
						return tx.Bucket(meta).Put([]byte("admins"), rawAdmins)
					}); err != nil {
						return err
					}
					copied := slices.Clone(cmd.Admins)
					n.mu.Lock()
					n.admins = copied
					handler := n.onAdmins
					n.mu.Unlock()
					if handler != nil {
						handler(slices.Clone(copied))
					}
				}
			default:
				var err error
				rejected, err = n.store.Apply(cmd.Mutation)
				if err != nil {
					return err
				}
			}
		}
		n.applied = e.GetIndex()
		snap, err := n.mem.CreateSnapshot(n.applied, &pb.ConfState{Voters: n.voters}, number(n.store.Generation()))
		if err != nil {
			return err
		}
		if err = n.snapshot(snap, cmd.Floor); err != nil {
			return err
		}
		if cmd.Floor != 0 && cmd.Floor >= n.floorTarget {
			n.floorTarget = 0
		}
		n.finish(cmd.ID, rejected)
	}
	n.reads = append(n.reads, rd.ReadStates...)
	if len(n.reads) > 0 {
		keep := n.reads[:0]
		for _, r := range n.reads {
			if n.applied >= r.Index {
				n.finish(string(r.RequestCtx), nil)
			} else {
				keep = append(keep, r)
			}
		}
		clear(n.reads[len(keep):])
		n.reads = keep
	}
	return nil
}
func (n *Node) run() {
	defer func() {
		n.reads = nil
		close(n.done)
	}()
	defer n.r.Stop()
	tick := time.NewTicker(35 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-n.stop:
			return
		case <-tick.C:
			n.r.Tick()
			n.proposeFloor()
		case rd := <-n.r.Ready():
			if n.err = n.ready(rd); n.err != nil {
				return
			}
			n.r.Advance()
		}
	}
}
func (n *Node) Close() error {
	n.once.Do(func() {
		close(n.stop)
		<-n.done
		var linkErr error
		if closer, ok := n.link.(io.Closer); ok {
			linkErr = closer.Close()
		}
		n.err = errors.Join(n.err, linkErr, n.db.Close())
	})
	return n.err
}
func (n *Node) Leader() uint64 { return n.r.Status().Lead }
func (n *Node) Receive(ctx context.Context, from uint64, data []byte) error {
	m := new(pb.Message)
	if !slices.Contains(n.voters, from) || from == n.id || proto.Unmarshal(data, m) != nil || m.GetTo() != n.id || m.GetFrom() != from || raft.IsLocalMsg(m.GetType()) || m.GetType() == pb.MsgSnap {
		return broken
	}
	return n.r.Step(ctx, m)
}
func (n *Node) wait(ctx context.Context, send func(string) error) error {
	id := rand.Text()
	ch := make(chan error, 1)
	n.pending.Store(id, ch)
	defer n.pending.Delete(id)
	if err := send(id); err != nil {
		return err
	}
	select {
	case err := <-ch:
		return err
	case <-ctx.Done():
		return ctx.Err()
	case <-n.done:
		return raft.ErrStopped
	}
}
func (n *Node) Submit(ctx context.Context, m state.Mutation) error {
	return n.wait(ctx, func(id string) error {
		raw, err := json.Marshal(command{ID: id, Mutation: m})
		if err != nil {
			return err
		}
		return n.r.Propose(ctx, raw)
	})
}
func (n *Node) SubmitMappings(ctx context.Context, mappings []enrollment.Mapping, now uint64) error {
	if err := state.ValidateMappings(mappings); err != nil {
		return err
	}
	return n.wait(ctx, func(id string) error {
		raw, err := json.Marshal(command{ID: id, HasMappings: true, Mappings: slices.Clone(mappings), MappingsAt: now})
		if err != nil {
			return err
		}
		return n.r.Propose(ctx, raw)
	})
}
func (n *Node) SubmitAdmins(ctx context.Context, admins [][32]byte) error {
	if err := validateAdmins(admins); err != nil {
		return err
	}
	return n.wait(ctx, func(id string) error {
		raw, err := json.Marshal(command{ID: id, Admins: slices.Clone(admins)})
		if err != nil {
			return err
		}
		return n.r.Propose(ctx, raw)
	})
}
func (n *Node) Barrier(ctx context.Context) error {
	return n.wait(ctx, func(id string) error { return n.r.ReadIndex(ctx, []byte(id)) })
}
