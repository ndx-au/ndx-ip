// SPDX-License-Identifier: Apache-2.0

package consensus

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/ndx-au/ndx-ip/directory/state"
	bolt "go.etcd.io/bbolt"
	"go.etcd.io/raft/v3"
	pb "go.etcd.io/raft/v3/raftpb"
	"google.golang.org/protobuf/proto"
)

type Writer interface {
	Submit(context.Context, state.Mutation) error
	Barrier(context.Context) error
}

type Single struct{ Store *state.Store }

func (s Single) Submit(ctx context.Context, m state.Mutation) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.Store.Commit(m)
}
func (Single) Barrier(ctx context.Context) error { return ctx.Err() }

// Transport queues serialized messages without blocking the Ready loop.
type Transport interface{ Send(uint64, []byte) }

type Node struct {
	id         uint64
	voters     []uint64
	r          raft.Node
	db         *bolt.DB
	mem        *raft.MemoryStorage
	store      *state.Store
	link       Transport
	applied    uint64
	pending    sync.Map
	stop, done chan struct{}
	once       sync.Once
	err        error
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

// Retain the complete WAL for catch-up. The local snapshot references the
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
	cs := &pb.ConfState{Voters: n.voters}
	base := &pb.Snapshot{Metadata: &pb.SnapshotMetadata{Index: proto.Uint64(1), Term: proto.Uint64(1), ConfState: cs}, Data: number(0)}
	if err = n.mem.ApplySnapshot(base); err != nil {
		return err
	}
	h := &pb.HardState{Term: proto.Uint64(1), Commit: proto.Uint64(1)}
	if b.Get([]byte("id")) == nil {
		if n.store.Generation() != 0 {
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
	last := uint64(1)
	err = log.ForEach(func(_, v []byte) error {
		e := new(pb.Entry)
		if proto.Unmarshal(v, e) != nil || e.GetIndex() != last+1 {
			return broken
		}
		last++
		return n.mem.Append([]*pb.Entry{e})
	})
	if err != nil {
		return err
	}
	if n.applied > h.GetCommit() || h.GetCommit() > last {
		return broken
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

type command struct {
	ID       string
	Mutation state.Mutation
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
		if len(e.Data) > 0 && json.Unmarshal(e.Data, &cmd) == nil {
			var err error
			rejected, err = n.store.Apply(cmd.Mutation)
			if err != nil {
				return err
			}
		}
		n.applied = e.GetIndex()
		snap, err := n.mem.CreateSnapshot(n.applied, &pb.ConfState{Voters: n.voters}, number(n.store.Generation()))
		if err != nil {
			return err
		}
		if err = n.db.Update(func(tx *bolt.Tx) error { return put(tx.Bucket(meta), []byte("snapshot"), snap) }); err != nil {
			return err
		}
		n.finish(cmd.ID, rejected)
	}
	for _, r := range rd.ReadStates {
		if n.applied >= r.Index {
			n.finish(string(r.RequestCtx), nil)
		}
	}
	return nil
}
func (n *Node) run() {
	defer close(n.done)
	defer n.r.Stop()
	tick := time.NewTicker(35 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-n.stop:
			return
		case <-tick.C:
			n.r.Tick()
		case rd := <-n.r.Ready():
			if n.err = n.ready(rd); n.err != nil {
				return
			}
			n.r.Advance()
		}
	}
}
func (n *Node) Close() error {
	n.once.Do(func() { close(n.stop); <-n.done; n.err = errors.Join(n.err, n.db.Close()) })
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
		raw, err := json.Marshal(command{id, m})
		if err != nil {
			return err
		}
		return n.r.Propose(ctx, raw)
	})
}
func (n *Node) Barrier(ctx context.Context) error {
	return n.wait(ctx, func(id string) error { return n.r.ReadIndex(ctx, []byte(id)) })
}
