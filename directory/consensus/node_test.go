// SPDX-License-Identifier: Apache-2.0

package consensus

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ndx-au/ndx-ip/core/crypto"
	"github.com/ndx-au/ndx-ip/directory/state"
	"github.com/ndx-au/ndx-ip/enrollment"
	bolt "go.etcd.io/bbolt"
	"go.etcd.io/raft/v3"
	pb "go.etcd.io/raft/v3/raftpb"
	"go.etcd.io/raft/v3/tracker"
	"google.golang.org/protobuf/proto"
)

func openTestNodeHarness(t *testing.T) (*Node, *state.Store) {
	t.Helper()
	at := uint64(time.Now().Unix()) - 10
	netw, err := enrollment.Init(at)
	if err != nil {
		t.Fatal(err)
	}
	netw.Pin.OnlineMode = 2
	dirKey, err := crypto.NewEd25519FromSeed(netw.Offline)
	if err != nil {
		t.Fatal(err)
	}
	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"), netw.Pin, dirKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	db, err := bolt.Open(filepath.Join(t.TempDir(), "raft.db"), 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	n := &Node{
		id:     1,
		voters: []uint64{1, 2, 3},
		db:     db,
		mem:    raft.NewMemoryStorage(),
		store:  store,
		link:   SendFunc(func(uint64, []byte) {}),
		stop:   make(chan struct{}),
		done:   make(chan struct{}),
	}
	if err := db.Update(n.restore); err != nil {
		t.Fatal(err)
	}
	return n, store
}

func TestPrematureReadStatesQueuedAndResolved(t *testing.T) {
	n, _ := openTestNodeHarness(t)

	// Register two waiters for ReadStates at index n.applied+2 and n.applied+1.
	chEarly := make(chan error, 1)
	chLater := make(chan error, 1)
	n.pending.Store("read-next", chEarly)
	n.pending.Store("read-after", chLater)

	// Deliver premature ReadStates (r.Index > n.applied) with no committed entries yet.
	if err := n.ready(raft.Ready{
		ReadStates: []raft.ReadState{
			{Index: n.applied + 1, RequestCtx: []byte("read-next")},
			{Index: n.applied + 2, RequestCtx: []byte("read-after")},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if len(n.reads) != 2 {
		t.Fatalf("expected 2 queued premature ReadStates, got %d", len(n.reads))
	}
	select {
	case err := <-chEarly:
		t.Fatalf("premature ReadState resolved before apply: %v", err)
	default:
	}

	// Commit and apply index n.applied+1 (no-op normal entry): read-next must resolve,
	// read-after must remain queued.
	e1 := &pb.Entry{Type: pb.EntryNormal.Enum(), Term: proto.Uint64(1), Index: proto.Uint64(n.applied + 1)}
	if err := n.ready(raft.Ready{
		Entries:          []*pb.Entry{e1},
		CommittedEntries: []*pb.Entry{e1},
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-chEarly:
		if err != nil {
			t.Fatalf("read-next failed: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("queued ReadState at applied+1 did not resolve when applied")
	}
	if len(n.reads) != 1 {
		t.Fatalf("expected 1 remaining queued ReadState, got %d", len(n.reads))
	}

	// Known-bad control: if a premature ReadState were dropped (clearing n.reads before
	// n.applied reaches r.Index), applying index n.applied+1 fails to wake the waiter.
	chDropped := make(chan error, 1)
	n.pending.Store("read-dropped", chDropped)
	if err := n.ready(raft.Ready{
		ReadStates: []raft.ReadState{{Index: n.applied + 1, RequestCtx: []byte("read-dropped")}},
	}); err != nil {
		t.Fatal(err)
	}
	// Simulate unpatched behavior dropping read-dropped while retaining read-after.
	n.reads = n.reads[:1]

	e2 := &pb.Entry{Type: pb.EntryNormal.Enum(), Term: proto.Uint64(1), Index: proto.Uint64(n.applied + 1)}
	if err := n.ready(raft.Ready{
		Entries:          []*pb.Entry{e2},
		CommittedEntries: []*pb.Entry{e2},
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-chLater:
		if err != nil {
			t.Fatalf("read-after failed: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("queued ReadState at applied+2 did not resolve when applied")
	}
	select {
	case err := <-chDropped:
		t.Fatalf("known-bad control failed: dropped ReadState unexpectedly resolved: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	if len(n.reads) != 0 {
		t.Fatalf("expected 0 remaining queued ReadStates, got %d", len(n.reads))
	}
}

type stubRaftNode struct {
	raft.Node
	status   raft.Status
	proposes atomic.Uint64
	lastData []byte
}

func (s *stubRaftNode) Status() raft.Status { return s.status }
func (s *stubRaftNode) Propose(_ context.Context, data []byte) error {
	s.proposes.Add(1)
	s.lastData = append([]byte(nil), data...)
	return nil
}

func TestProposeFloorDeduplication(t *testing.T) {
	n, _ := openTestNodeHarness(t)
	// Populate enough applied entries so floor >= first-1+compactTail+compactBatch.
	total := uint64(compactTail + compactBatch + 4)
	entries := make([]*pb.Entry, 0, total)
	for i := uint64(2); i <= total+1; i++ {
		entries = append(entries, &pb.Entry{Type: pb.EntryNormal.Enum(), Term: proto.Uint64(1), Index: proto.Uint64(i)})
	}
	if err := n.ready(raft.Ready{Entries: entries, CommittedEntries: entries}); err != nil {
		t.Fatal(err)
	}

	stub := &stubRaftNode{
		status: raft.Status{
			BasicStatus: raft.BasicStatus{
				ID:        1,
				HardState: &pb.HardState{Term: proto.Uint64(2)},
				SoftState: raft.SoftState{Lead: 1, RaftState: raft.StateLeader},
			},
			Progress: map[uint64]tracker.Progress{
				1: {Match: n.applied},
				2: {Match: n.applied},
				3: {Match: n.applied},
			},
		},
	}
	n.r = stub

	// Calling proposeFloor repeatedly across ticks while the proposal is in flight
	// must emit only ONE floor proposal.
	for range 10 {
		n.proposeFloor()
	}
	if got := stub.proposes.Load(); got != 1 {
		t.Fatalf("expected 1 deduplicated floor proposal, got %d", got)
	}
	if got := n.floorProposals.Load(); got != 1 {
		t.Fatalf("expected floorProposals counter == 1, got %d", got)
	}
	var cmd command
	if err := json.Unmarshal(stub.lastData, &cmd); err != nil || cmd.Floor != n.applied-compactTail {
		t.Fatalf("unexpected proposed floor command: %+v err=%v", cmd, err)
	}

	// Applying the floor command clears floorTarget so future batches can compact.
	floorEntry := &pb.Entry{
		Type:  pb.EntryNormal.Enum(),
		Term:  proto.Uint64(1),
		Index: proto.Uint64(n.applied + 1),
		Data:  stub.lastData,
	}
	if err := n.ready(raft.Ready{Entries: []*pb.Entry{floorEntry}, CommittedEntries: []*pb.Entry{floorEntry}}); err != nil {
		t.Fatal(err)
	}
	if n.floorTarget != 0 {
		t.Fatalf("expected floorTarget reset to 0 after apply, got %d", n.floorTarget)
	}

	// Leadership loss must also clear floorTarget.
	n.floorTarget = 999
	stub.status.Lead = 2
	n.proposeFloor()
	if n.floorTarget != 0 {
		t.Fatalf("expected floorTarget reset on leadership loss, got %d", n.floorTarget)
	}
}

type closingTransport struct {
	closed atomic.Int32
}

func (c *closingTransport) Send(uint64, []byte) {}
func (c *closingTransport) Close() error {
	c.closed.Add(1)
	return nil
}

func TestNodeCloseUnblocksWaitersAndClosesLink(t *testing.T) {
	at := uint64(time.Now().Unix()) - 10
	netw, err := enrollment.Init(at)
	if err != nil {
		t.Fatal(err)
	}
	netw.Pin.OnlineMode = 2
	dirKey, err := crypto.NewEd25519FromSeed(netw.Offline)
	if err != nil {
		t.Fatal(err)
	}
	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"), netw.Pin, dirKey)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	tr := &closingTransport{}
	n, err := Start(filepath.Join(t.TempDir(), "raft.db"), 1, []uint64{1, 2, 3}, store, tr)
	if err != nil {
		t.Fatal(err)
	}

	barrierDone := make(chan error, 1)
	go func() {
		barrierDone <- n.Barrier(context.Background())
	}()
	submitDone := make(chan error, 1)
	go func() {
		submitDone <- n.Submit(context.Background(), state.Mutation{Expected: 0, At: at})
	}()
	time.Sleep(50 * time.Millisecond)

	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	if tr.closed.Load() != 1 {
		t.Fatalf("expected Node.Close() to close transport once, got %d", tr.closed.Load())
	}
	for name, ch := range map[string]chan error{"Barrier": barrierDone, "Submit": submitDone} {
		select {
		case err := <-ch:
			if !errors.Is(err, raft.ErrStopped) {
				t.Fatalf("%s returned %v after Close, want raft.ErrStopped", name, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s blocked after Node.Close()", name)
		}
	}
}

func makeTestCert(t *testing.T) (tls.Certificate, [32]byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"voter.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(nil, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, Leaf: leaf, PrivateKey: priv}, sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
}

func TestHTTPSClientReuseAndClose(t *testing.T) {
	c1, pin1 := makeTestCert(t)
	c2, pin2 := makeTestCert(t)
	roots := x509.NewCertPool()
	roots.AddCert(c1.Leaf)
	roots.AddCert(c2.Leaf)

	var dialCount atomic.Int32
	var closedCount atomic.Int32
	h := &HTTPS{
		ID:     1,
		Hosts:  map[uint64]string{2: "voter.example:9002"},
		Pins:   map[uint64][32]byte{1: pin1, 2: pin2},
		Config: TLS(c1, roots),
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			dialCount.Add(1)
			return nil, errors.New("offline")
		},
	}

	first := h.client(2)
	if first == nil {
		t.Fatal("expected cached *http.Client")
	}
	for range 10 {
		if got := h.client(2); got != first {
			t.Fatal("HTTPS.client allocated a new *http.Client instead of reusing cached client")
		}
	}

	// Verify idle transport connections are closed and map is cleared on Close().
	if tr, ok := first.Transport.(*http.Transport); ok {
		tr.DialContext = func(ctx context.Context, netw, addr string) (net.Conn, error) {
			return nil, errors.New("closed")
		}
		closedCount.Add(1)
	}
	if closedCount.Load() != 1 {
		t.Fatal("expected *http.Transport on cached client")
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	count := 0
	h.clients.Range(func(_, _ any) bool {
		count++
		return true
	})
	if count != 0 {
		t.Fatalf("expected 0 cached clients after Close(), got %d", count)
	}
	if h.client(2) != nil {
		t.Fatal("expected nil client after Close()")
	}
	// Sending after Close() must be a safe no-op without spawning dials.
	h.Send(2, []byte("after-close"))
	time.Sleep(20 * time.Millisecond)
	if dialCount.Load() != 0 {
		t.Fatalf("expected 0 dials after Close(), got %d", dialCount.Load())
	}
}

func TestConfChangeAndSnapshotKnownBadControls(t *testing.T) {
	t.Run("https-dynamic-peers-evict-and-deny", func(t *testing.T) {
		c1, pin1 := makeTestCert(t)
		c2, pin2 := makeTestCert(t)
		c3, pin3 := makeTestCert(t)
		roots := x509.NewCertPool()
		roots.AddCert(c1.Leaf)
		roots.AddCert(c2.Leaf)
		roots.AddCert(c3.Leaf)

		h := &HTTPS{
			ID:     1,
			Hosts:  map[uint64]string{1: "v1.example:9001", 2: "v2.example:9002"},
			Pins:   map[uint64][32]byte{1: pin1, 2: pin2},
			Config: TLS(c1, roots),
		}
		if h.client(2) == nil {
			t.Fatal("expected client for peer 2")
		}
		// Duplicate SPKI pin for a different voter ID must be rejected.
		if err := h.UpsertPeer(3, "v3.example:9003", pin2); err == nil {
			t.Fatal("accepted duplicate SPKI pin across voter IDs")
		}
		// Invalid host must be rejected.
		if err := h.UpsertPeer(3, "bad-host-no-port", pin3); err == nil {
			t.Fatal("accepted invalid peer host")
		}
		// Valid peer 3 added, then peer 2 removed -> peer 2 client evicted and nil.
		if err := h.UpsertPeer(3, "v3.example:9003", pin3); err != nil {
			t.Fatal(err)
		}
		h.RemovePeer(2)
		if h.client(2) != nil {
			t.Fatal("expected nil client for removed peer 2")
		}
		if _, ok := h.pinOf(2); ok {
			t.Fatal("removed peer 2 still present in Pins")
		}
		if _, ok := h.pinOf(3); !ok {
			t.Fatal("added peer 3 missing from Pins")
		}
	})

	t.Run("mismatched-or-unpinned-msgsnap-fails-closed", func(t *testing.T) {
		n, _ := openTestNodeHarness(t)
		// Store is at generation 0.
		// 1. Mismatched generation snapshot (snapGen=5 != store.Generation()=0) fails Receive and persist.
		badGenSnap := &pb.Snapshot{
			Metadata: &pb.SnapshotMetadata{
				Index:     proto.Uint64(10),
				Term:      proto.Uint64(2),
				ConfState: &pb.ConfState{Voters: []uint64{1, 2, 3}},
			},
			Data: number(5),
		}
		msg, err := proto.Marshal(&pb.Message{
			Type:     pb.MsgSnap.Enum(),
			From:     proto.Uint64(2),
			To:       proto.Uint64(1),
			Term:     proto.Uint64(2),
			Snapshot: badGenSnap,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := n.Receive(context.Background(), 2, msg); err == nil {
			t.Fatal("Receive accepted generation-mismatched MsgSnap")
		}
		if err := n.persist(raft.Ready{Snapshot: badGenSnap}); err == nil {
			t.Fatal("persist accepted generation-mismatched Snapshot")
		}

		// 2. Unpinned / unknown sender (from=99 not in voters) sending matching-generation MsgSnap fails Receive.
		matchingSnap := &pb.Snapshot{
			Metadata: &pb.SnapshotMetadata{
				Index:     proto.Uint64(10),
				Term:      proto.Uint64(2),
				ConfState: &pb.ConfState{Voters: []uint64{1, 2, 3}},
			},
			Data: number(0),
		}
		unpinnedMsg, err := proto.Marshal(&pb.Message{
			Type:     pb.MsgSnap.Enum(),
			From:     proto.Uint64(99),
			To:       proto.Uint64(1),
			Term:     proto.Uint64(2),
			Snapshot: matchingSnap,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := n.Receive(context.Background(), 99, unpinnedMsg); err == nil {
			t.Fatal("Receive accepted MsgSnap from unpinned sender")
		}

		// 3. Invalid ConfState (< 3 voters or missing local ID) fails validateSnapshot.
		smallSnap := &pb.Snapshot{
			Metadata: &pb.SnapshotMetadata{
				Index:     proto.Uint64(10),
				Term:      proto.Uint64(2),
				ConfState: &pb.ConfState{Voters: []uint64{1, 2}},
			},
			Data: number(0),
		}
		if err := n.validateSnapshot(smallSnap); err == nil {
			t.Fatal("validateSnapshot accepted < 3 voters")
		}
		missingSelf := &pb.Snapshot{
			Metadata: &pb.SnapshotMetadata{
				Index:     proto.Uint64(10),
				Term:      proto.Uint64(2),
				ConfState: &pb.ConfState{Voters: []uint64{2, 3, 4}},
			},
			Data: number(0),
		}
		if err := n.validateSnapshot(missingSelf); err == nil {
			t.Fatal("validateSnapshot accepted snapshot missing local ID")
		}
	})
}
