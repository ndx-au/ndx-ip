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
// Implementations apply committed admin sets in strict commit order (for
// example via Node.SetAdminHandler) rather than relying on HTTP callers to
// apply request-local admin slices after SubmitAdmins returns.
type RuntimeWriter interface {
	SubmitMappings(context.Context, []enrollment.Mapping, uint64) error
	SubmitAdmins(context.Context, [][32]byte) error
}

// Voter describes a Mode 2 Raft cluster member for controlled ConfChange transitions.
type Voter struct {
	ID   uint64   `json:"id"`
	Host string   `json:"host,omitempty"`
	Pin  [32]byte `json:"pin,omitempty"`
}

// MembershipWriter executes controlled single-voter overlapping-majority transitions.
type MembershipWriter interface {
	AddVoter(context.Context, Voter) error
	RemoveVoter(context.Context, uint64) error
	Voters() []uint64
}

type Single struct{ Store *state.Store }

func (s Single) Submit(ctx context.Context, m state.Mutation) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.Store.Commit(m)
}
func (Single) Barrier(ctx context.Context) error { return ctx.Err() }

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
	adminMu        sync.Mutex
	id             uint64
	voters         []uint64
	peers          map[uint64]Voter
	join           bool
	admins         [][32]byte
	onAdmins       func([][32]byte)
	r              raft.Node
	db             *bolt.DB
	mem            *raft.MemoryStorage
	store          *state.Store
	link           Transport
	applied        uint64
	appliedIdx     atomic.Uint64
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

func validVoterIDs(ids []uint64, minCount, maxCount int) bool {
	if len(ids) < minCount || len(ids) > maxCount {
		return false
	}
	sorted := slices.Clone(ids)
	slices.Sort(sorted)
	return sorted[0] != 0 && len(slices.Compact(slices.Clone(sorted))) == len(sorted)
}

func initialPeersFromTransport(t Transport) map[uint64]Voter {
	peers := map[uint64]Voter{}
	if h, ok := t.(*HTTPS); ok {
		hosts, pins := h.peerSnapshot()
		for id, pin := range pins {
			peers[id] = Voter{ID: id, Host: hosts[id], Pin: pin}
		}
	}
	return peers
}

func startNode(path string, id uint64, voters []uint64, join bool, s *state.Store, t Transport) (*Node, error) {
	ids := slices.Clone(voters)
	slices.Sort(ids)
	if id == 0 || t == nil || s == nil {
		return nil, broken
	}
	if join {
		if !validVoterIDs(ids, 3, 5) || slices.Contains(ids, id) {
			return nil, broken
		}
	} else {
		if !validVoterIDs(ids, 3, 6) || !slices.Contains(ids, id) {
			return nil, broken
		}
	}
	db, err := bolt.Open(path, 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, err
	}
	n := &Node{
		id:     id,
		voters: ids,
		peers:  initialPeersFromTransport(t),
		join:   join,
		db:     db,
		mem:    raft.NewMemoryStorage(),
		store:  s,
		link:   t,
		stop:   make(chan struct{}),
		done:   make(chan struct{}),
	}
	err = db.Update(n.restore)
	if err != nil {
		db.Close()
		return nil, err
	}
	n.r = raft.RestartNode(&raft.Config{ID: id, Storage: n.mem, Applied: n.applied, ElectionTick: 10, HeartbeatTick: 1, CheckQuorum: true, PreVote: true, MaxSizePerMsg: 4 << 20, MaxInflightMsgs: 64, MaxUncommittedEntriesSize: 128 << 20})
	go n.run()
	return n, nil
}

// Start opens or initializes a Mode 2 Raft voter. Brand-new clusters require 3
// or 5 voters; restarting an existing voter restores its persisted ConfState.
func Start(path string, id uint64, voters []uint64, s *state.Store, t Transport) (*Node, error) {
	return startNode(path, id, voters, false, s, t)
}

// StartJoin starts a replacement voter joining an existing 3- to 5-voter cluster.
// When the cluster WAL still retains index 1, the store may start empty; after
// WAL compaction, seed directory.db from a Store.Backup verified by VerifyArchive.
func StartJoin(path string, id uint64, existingVoters []uint64, s *state.Store, t Transport) (*Node, error) {
	return startNode(path, id, existingVoters, true, s, t)
}

func (n *Node) syncTransportPeers() {
	h, ok := n.link.(*HTTPS)
	if !ok || len(n.peers) == 0 {
		return
	}
	_, curPins := h.peerSnapshot()
	for id := range curPins {
		if _, keep := n.peers[id]; !keep {
			h.RemovePeer(id)
		}
	}
	for id, v := range n.peers {
		if v.Host != "" && v.Pin != ([32]byte{}) {
			_ = h.UpsertPeer(id, v.Host, v.Pin)
		}
	}
}

func (n *Node) setApplied(idx uint64) {
	n.applied = idx
	n.appliedIdx.Store(idx)
}

// AppliedIndex returns the latest Raft log index applied to the state store.
func (n *Node) AppliedIndex() uint64 { return n.appliedIdx.Load() }

func (n *Node) restore(tx *bolt.Tx) error {
	b, err := tx.CreateBucketIfNotExists(meta)
	if err != nil {
		return err
	}
	log, err := tx.CreateBucketIfNotExists(wal)
	if err != nil {
		return err
	}
	if b.Get([]byte("id")) == nil {
		if k, _ := log.Cursor().First(); k != nil || b.Get([]byte("snapshot")) != nil {
			return broken
		}
		var base *pb.Snapshot
		var h *pb.HardState
		if n.join && n.store.Generation() > 0 {
			// Post-compaction archive-seeded join: wait for authenticated MsgSnap matching store.Generation().
			base = &pb.Snapshot{Metadata: &pb.SnapshotMetadata{Index: proto.Uint64(0), Term: proto.Uint64(0)}, Data: number(0)}
			h = &pb.HardState{Term: proto.Uint64(0), Commit: proto.Uint64(0)}
		} else {
			if !n.join && len(n.voters) != 3 && len(n.voters) != 5 {
				return broken
			}
			if n.store.Generation() != 0 {
				return broken
			}
			cs := pb.EnsureConfState(&pb.ConfState{Voters: n.voters})
			base = &pb.Snapshot{Metadata: &pb.SnapshotMetadata{Index: proto.Uint64(1), Term: proto.Uint64(1), ConfState: cs}, Data: number(0)}
			h = &pb.HardState{Term: proto.Uint64(1), Commit: proto.Uint64(1)}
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
		if err = put(b, []byte("base"), base); err != nil {
			return err
		}
		if len(n.peers) > 0 {
			rawPeers, err := json.Marshal(n.peers)
			if err != nil {
				return err
			}
			if err = b.Put([]byte("peers"), rawPeers); err != nil {
				return err
			}
		}
	}
	h := new(pb.HardState)
	snap := new(pb.Snapshot)
	if string(b.Get([]byte("id"))) != string(number(n.id)) || proto.Unmarshal(b.Get([]byte("hard")), h) != nil || proto.Unmarshal(b.Get([]byte("snapshot")), snap) != nil || len(snap.Data) != 8 {
		return broken
	}
	if raw := b.Get([]byte("peers")); raw != nil {
		var peers map[uint64]Voter
		if json.Unmarshal(raw, &peers) != nil {
			return broken
		}
		n.peers = peers
		n.syncTransportPeers()
	}
	if raw := b.Get([]byte("admins")); raw != nil {
		var admins [][32]byte
		if json.Unmarshal(raw, &admins) != nil || validateAdmins(admins) != nil {
			return broken
		}
		n.admins = admins
	}
	if snap.GetMetadata().GetIndex() == 0 {
		// Uninitialized archive-seeded join waiting for authenticated MsgSnap.
		if k, _ := log.Cursor().First(); k != nil || h.GetCommit() != 0 || h.GetTerm() != 0 {
			return broken
		}
		n.setApplied(0)
		return nil
	}
	snapCS := pb.EnsureConfState(snap.GetMetadata().GetConfState())
	if !validVoterIDs(snapCS.Voters, 3, 6) || binary.BigEndian.Uint64(snap.Data) > n.store.Generation() {
		return broken
	}
	sortedVoters := slices.Clone(snapCS.Voters)
	slices.Sort(sortedVoters)
	n.voters = sortedVoters
	n.setApplied(snap.Metadata.GetIndex())

	// The applied snapshot can be ahead of the retained log boundary.
	// Legacy databases without an explicit "base" key have the original bootstrap boundary at (1,1).
	base := &pb.Snapshot{Metadata: &pb.SnapshotMetadata{Index: proto.Uint64(1), Term: proto.Uint64(1), ConfState: snapCS}, Data: number(0)}
	if raw := b.Get([]byte("base")); raw != nil {
		if proto.Unmarshal(raw, base) != nil {
			return broken
		}
		baseCS := pb.EnsureConfState(base.GetMetadata().GetConfState())
		if !validVoterIDs(baseCS.Voters, 3, 6) {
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
		if proto.Unmarshal(v, e) != nil || (e.GetType() != pb.EntryNormal && e.GetType() != pb.EntryConfChange) || e.GetIndex() != last+1 || !bytes.Equal(k, number(e.GetIndex())) || e.GetTerm() < term || e.GetTerm() > h.GetTerm() {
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
		if _, err = n.mem.CreateSnapshot(n.applied, snapCS, snap.Data); err != nil {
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
		if err != nil || len(es) != 1 || es[0].GetType() != pb.EntryNormal || json.Unmarshal(es[0].Data, &cmd) != nil || cmd.Mutation.Expected != gen || cmd.Floor != 0 || cmd.HasMappings || len(cmd.Admins) > 0 {
			return broken
		}
	}
	return n.mem.SetHardState(h)
}

func (n *Node) validateSnapshot(snap *pb.Snapshot) error {
	if raft.IsEmptySnap(snap) {
		return broken
	}
	md := snap.GetMetadata()
	if md == nil || md.GetIndex() == 0 || md.GetTerm() == 0 || len(snap.Data) != 8 {
		return broken
	}
	cs := pb.EnsureConfState(md.GetConfState())
	if !validVoterIDs(cs.Voters, 3, 6) || !slices.Contains(cs.Voters, n.id) {
		return broken
	}
	// Never install unverified remote state: snapshot generation MUST match the
	// locally verified bbolt directory.db archive generation.
	if binary.BigEndian.Uint64(snap.Data) != n.store.Generation() {
		return broken
	}
	return nil
}

func (n *Node) persist(rd raft.Ready) error {
	hasSnap := !raft.IsEmptySnap(rd.Snapshot)
	if hasSnap {
		if err := n.validateSnapshot(rd.Snapshot); err != nil {
			return err
		}
	}
	if !hasSnap && len(rd.Entries) == 0 && raft.IsEmptyHardState(rd.HardState) {
		return nil
	}
	return n.db.Update(func(tx *bolt.Tx) error {
		log := tx.Bucket(wal)
		if hasSnap {
			b := tx.Bucket(meta)
			if err := put(b, []byte("snapshot"), rd.Snapshot); err != nil {
				return err
			}
			if err := put(b, []byte("base"), rd.Snapshot); err != nil {
				return err
			}
			c := log.Cursor()
			for k, _ := c.First(); k != nil; k, _ = c.First() {
				if err := c.Delete(); err != nil {
					return err
				}
			}
		}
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
	for _, id := range n.Voters() {
		pr, ok := status.Progress[id]
		if !ok {
			return
		}
		floor = min(floor, pr.Match)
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
	n.adminMu.Lock()
	defer n.adminMu.Unlock()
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

// Voters returns a sorted copy of the current active Raft voter IDs.
func (n *Node) Voters() []uint64 {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return slices.Clone(n.voters)
}

type confContext struct {
	ID   string   `json:"id,omitempty"`
	Host string   `json:"host,omitempty"`
	Pin  [32]byte `json:"pin,omitempty"`
}

func (n *Node) persistPeers() error {
	n.mu.RLock()
	raw, err := json.Marshal(n.peers)
	n.mu.RUnlock()
	if err != nil {
		return err
	}
	return n.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(meta).Put([]byte("peers"), raw)
	})
}

func (n *Node) ready(rd raft.Ready) error {
	if err := n.persist(rd); err != nil {
		return err
	}
	if !raft.IsEmptySnap(rd.Snapshot) {
		if err := n.mem.ApplySnapshot(rd.Snapshot); err != nil {
			return err
		}
		n.setApplied(rd.Snapshot.GetMetadata().GetIndex())
		cs := pb.EnsureConfState(rd.Snapshot.GetMetadata().GetConfState())
		sorted := slices.Clone(cs.Voters)
		slices.Sort(sorted)
		n.mu.Lock()
		n.voters = sorted
		n.mu.Unlock()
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
		if e.GetIndex() != n.applied+1 {
			return broken
		}
		switch e.GetType() {
		case pb.EntryNormal:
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
						n.adminMu.Lock()
						n.mu.Lock()
						n.admins = copied
						handler := n.onAdmins
						n.mu.Unlock()
						if handler != nil {
							handler(slices.Clone(copied))
						}
						n.adminMu.Unlock()
					}
				default:
					var err error
					rejected, err = n.store.Apply(cmd.Mutation)
					if err != nil {
						return err
					}
				}
			}
			n.setApplied(e.GetIndex())
			snap, err := n.mem.CreateSnapshot(n.applied, &pb.ConfState{Voters: n.Voters()}, number(n.store.Generation()))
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
		case pb.EntryConfChange:
			var cc pb.ConfChange
			if err := proto.Unmarshal(e.Data, &cc); err != nil {
				return broken
			}
			var cctx confContext
			if len(cc.Context) > 0 && json.Unmarshal(cc.Context, &cctx) != nil {
				return broken
			}
			var rejected error
			appliedChange := false
			nodeID := cc.GetNodeId()
			switch cc.GetType() {
			case pb.ConfChangeAddNode:
				n.mu.RLock()
				dupID := slices.Contains(n.voters, nodeID)
				tooMany := len(n.voters) >= 6
				dupPin := false
				if cctx.Pin != ([32]byte{}) {
					for otherID, v := range n.peers {
						if otherID != nodeID && v.Pin == cctx.Pin {
							dupPin = true
							break
						}
					}
				}
				n.mu.RUnlock()
				if nodeID == 0 || dupID || tooMany || dupPin || (cctx.Host != "" && validatePeerAddr(cctx.Host) != nil) {
					rejected = broken
				} else {
					if pm, ok := n.link.(PeerManager); ok && cctx.Host != "" && cctx.Pin != ([32]byte{}) {
						if err := pm.UpsertPeer(nodeID, cctx.Host, cctx.Pin); err != nil {
							rejected = err
						}
					}
					if rejected == nil {
						cs := n.r.ApplyConfChange(&cc)
						sorted := slices.Clone(cs.Voters)
						slices.Sort(sorted)
						n.mu.Lock()
						n.voters = sorted
						if cctx.Host != "" || cctx.Pin != ([32]byte{}) {
							if n.peers == nil {
								n.peers = map[uint64]Voter{}
							}
							n.peers[nodeID] = Voter{ID: nodeID, Host: cctx.Host, Pin: cctx.Pin}
						}
						n.mu.Unlock()
						appliedChange = true
					}
				}
			case pb.ConfChangeRemoveNode:
				n.mu.RLock()
				present := slices.Contains(n.voters, nodeID)
				tooFew := len(n.voters) <= 3
				n.mu.RUnlock()
				if nodeID == 0 || !present || tooFew {
					rejected = broken
				} else {
					cs := n.r.ApplyConfChange(&cc)
					sorted := slices.Clone(cs.Voters)
					slices.Sort(sorted)
					n.mu.Lock()
					n.voters = sorted
					delete(n.peers, nodeID)
					n.mu.Unlock()
					if pm, ok := n.link.(PeerManager); ok {
						pm.RemovePeer(nodeID)
					}
					appliedChange = true
				}
			default:
				rejected = broken
			}
			if !appliedChange {
				n.r.ApplyConfChange(&pb.ConfChange{})
			}
			n.setApplied(e.GetIndex())
			snap, err := n.mem.CreateSnapshot(n.applied, &pb.ConfState{Voters: n.Voters()}, number(n.store.Generation()))
			if err != nil {
				return err
			}
			if err = n.snapshot(snap, 0); err != nil {
				return err
			}
			if appliedChange {
				if err := n.persistPeers(); err != nil {
					return err
				}
			}
			n.finish(cctx.ID, rejected)
		default:
			return broken
		}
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
	if from == n.id {
		return broken
	}
	n.mu.RLock()
	allowed := slices.Contains(n.voters, from)
	n.mu.RUnlock()
	m := new(pb.Message)
	if !allowed || proto.Unmarshal(data, m) != nil || m.GetTo() != n.id || m.GetFrom() != from || raft.IsLocalMsg(m.GetType()) {
		return broken
	}
	if m.GetType() == pb.MsgSnap {
		if err := n.validateSnapshot(m.GetSnapshot()); err != nil {
			return err
		}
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

// AddVoter proposes a single-step Raft ConfChange adding a voter to the cluster
// (enforcing 3..6 overlapping-majority safety, unique IDs, and unique SPKI pins).
func (n *Node) AddVoter(ctx context.Context, v Voter) error {
	if v.ID == 0 {
		return broken
	}
	if _, isHTTPS := n.link.(*HTTPS); isHTTPS {
		if v.Pin == ([32]byte{}) || validatePeerAddr(v.Host) != nil {
			return broken
		}
	} else if v.Host != "" && validatePeerAddr(v.Host) != nil {
		return broken
	}
	n.mu.RLock()
	tooMany := len(n.voters) >= 6
	dupID := slices.Contains(n.voters, v.ID)
	dupPin := false
	if v.Pin != ([32]byte{}) {
		for otherID, existing := range n.peers {
			if otherID != v.ID && existing.Pin == v.Pin {
				dupPin = true
				break
			}
		}
	}
	n.mu.RUnlock()
	if tooMany || dupID || dupPin {
		return broken
	}
	return n.wait(ctx, func(id string) error {
		rawCtx, err := json.Marshal(confContext{ID: id, Host: v.Host, Pin: v.Pin})
		if err != nil {
			return err
		}
		return n.r.ProposeConfChange(ctx, &pb.ConfChange{
			Type:    pb.ConfChangeAddNode.Enum(),
			NodeId:  proto.Uint64(v.ID),
			Context: rawCtx,
		})
	})
}

// RemoveVoter proposes a single-step Raft ConfChange removing an existing voter
// while enforcing a minimum cluster size of 3 voters.
func (n *Node) RemoveVoter(ctx context.Context, target uint64) error {
	if target == 0 {
		return broken
	}
	n.mu.RLock()
	tooFew := len(n.voters) <= 3
	present := slices.Contains(n.voters, target)
	n.mu.RUnlock()
	if tooFew || !present {
		return broken
	}
	return n.wait(ctx, func(id string) error {
		rawCtx, err := json.Marshal(confContext{ID: id})
		if err != nil {
			return err
		}
		return n.r.ProposeConfChange(ctx, &pb.ConfChange{
			Type:    pb.ConfChangeRemoveNode.Enum(),
			NodeId:  proto.Uint64(target),
			Context: rawCtx,
		})
	})
}
