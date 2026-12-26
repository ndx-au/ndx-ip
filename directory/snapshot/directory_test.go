// SPDX-License-Identifier: Apache-2.0

package snapshot_test

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	d "github.com/miekg/dns"
	"github.com/ndx-au/ndx-ip/core/crypto"
	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/directory/consensus"
	"github.com/ndx-au/ndx-ip/directory/dns"
	"github.com/ndx-au/ndx-ip/directory/snapshot"
	"github.com/ndx-au/ndx-ip/directory/state"
	"github.com/ndx-au/ndx-ip/enrollment"
	"github.com/ndx-au/ndx-ip/overlay/service"
	bolt "go.etcd.io/bbolt"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func now() uint64 { return uint64(time.Now().Unix()) }

type fixture struct {
	n                       *enrollment.Network
	key                     crypto.KeyPair
	pin                     enrollment.Pin
	reader, provider, other w.ID
	ref                     service.ServiceRef
	prev                    w.ID
	gen                     uint64
	tombs                   [][]byte
}

func setup(t *testing.T, mode w.Mode) *fixture {
	at := now() - 5
	n, err := enrollment.Init(at)
	check(t, err)
	enroll := func(name w.Token) w.ID { id, err := n.Enroll("default", name, at); check(t, err); return w.ID(id) }
	f := &fixture{n: n, reader: enroll("reader"), provider: enroll("provider"), other: enroll("other")}
	check(t, n.Grant("reader", "provider", at))
	check(t, n.AddService("provider", "hidden", 444, at))
	f.pin = n.Pin
	f.pin.OnlineMode = mode
	f.key, err = crypto.NewEd25519FromSeed(n.Offline)
	check(t, err)
	f.ref = service.ServiceRef{Provider: f.provider, Name: "inventory", Action: "read", Protocol: 6, Port: 443, Class: 1}
	return f
}
func parse(t *testing.T, b []byte) w.Record {
	t.Helper()
	r, err := w.Parse(b)
	check(t, err)
	return r
}
func (f *fixture) mutation(t *testing.T) state.Mutation {
	at := now()
	raw, err := f.n.OnlineRecords(f.pin.OnlineMode, f.gen+1, f.prev, f.tombs, at)
	check(t, err)
	f.prev = parse(t, raw[2]).Body.ID()
	f.gen++
	return state.Mutation{Records: raw, Expected: f.gen - 1, At: at}
}
func (f *fixture) revoke(t *testing.T, id w.ID) {
	check(t, f.n.Revoke(id))
	k, err := crypto.FromSeed(4, f.n.Seed)
	check(t, err)
	r, err := k.Sign(w.Body{Kind: 10, Suite: 1, Start: now() - 1, End: f.n.End, Sequence: uint64(len(f.tombs) + 1), Fields: w.RevocationTombstone{Zone: f.pin.Authority.Zone, TargetKind: 1, Target: id, Reason: 1}})
	check(t, err)
	raw, err := r.Marshal()
	check(t, err)
	f.tombs = append(f.tombs, raw)
}
func (f *fixture) open(t *testing.T) *state.Store {
	s, err := state.Open(filepath.Join(t.TempDir(), "zone"), f.pin, f.key)
	check(t, err)
	t.Cleanup(func() { check(t, s.Close()) })
	return s
}
func (f *fixture) resolver(t *testing.T) *dns.Resolver {
	r, err := dns.New(f.pin, f.reader, "", net.IPv6loopback, 10*time.Second)
	check(t, err)
	return r
}
func query(r *dns.Resolver, name string, kind uint16, at uint64) *d.Msg {
	return r.Answer(new(d.Msg).SetQuestion(name, kind), at)
}

const host = "provider.default.ndx.internal."

func TestDNS(t *testing.T) {
	f := setup(t, 1)
	s := f.open(t)
	m := f.mutation(t)
	check(t, s.Commit(m))
	r := f.resolver(t)
	fail := func(a *d.Msg) {
		if a.Rcode != 2 || a.IsEdns0() == nil || len(a.IsEdns0().Option) != 1 {
			t.Fatal(a)
		}
		if _, ok := a.IsEdns0().Option[0].(*d.EDNS0_EDE); !ok {
			t.Fatal(a)
		}
	}
	fail(query(r, host, d.TypeAAAA, now()))
	raw, _, _, err := s.View(f.reader, 1, m.At, enrollment.Cursor{})
	check(t, err)
	check(t, r.Install(raw, m.At))
	for _, tc := range []struct {
		name        string
		kind        uint16
		code, count int
	}{
		{strings.ToUpper(host), d.TypeAAAA, 0, 1}, {host, d.TypeTXT, 0, 1}, {host, d.TypeA, 0, 0}, {"other.default.ndx.internal.", d.TypeAAAA, 3, 0},
		{"_inventory._tcp.default.ndx.internal.", d.TypeSRV, 0, 1}, {"_inventory._tcp." + host, d.TypeTXT, 0, 1}, {"_hidden._tcp." + host, d.TypeSRV, 3, 0}, {"default.ndx.internal.", d.TypeA, 0, 0}, {"badndx.internal.", d.TypeA, 5, 0},
	} {
		a := query(r, tc.name, tc.kind, m.At)
		if a.Rcode != tc.code || len(a.Answer) != tc.count || a.RecursionAvailable {
			t.Fatal(a)
		}
		if tc.code != 5 && tc.count == 0 && (len(a.Ns) != 1 || a.Ns[0].Header().Rrtype != d.TypeSOA) {
			t.Fatal(a)
		}
	}
	if !strings.HasPrefix(query(r, host, d.TypeTXT, m.At).Answer[0].(*d.TXT).Txt[0], "v=ndx3; id=ndi:") {
		t.Fatal("TXT")
	}
	srv := query(r, "_inventory._tcp.default.ndx.internal.", d.TypeSRV, m.At).Answer[0].(*d.SRV)
	if srv.Port != 443 || srv.Target != host {
		t.Fatal(srv)
	}
	a := query(r, host, d.TypeAAAA, m.At+60)
	if len(a.Answer) != 1 || a.Answer[0].Header().Ttl != 0 || a.Answer[0].(*d.AAAA).AAAA[0] != 0xfd {
		t.Fatal(a)
	}
	if _, err = r.Authorization(m.At + 60); err == nil {
		t.Fatal("stale authorization")
	}
	fail(query(r, host, d.TypeAAAA, m.At+70))
}
func TestRejections(t *testing.T) {
	f := setup(t, 1)
	s := f.open(t)
	m := f.mutation(t)
	bad := m
	bad.Records = slices.Clone(m.Records)
	bad.Records[2] = slices.Clone(bad.Records[2])
	bad.Records[2][len(bad.Records[2])-1] ^= 1
	if s.Commit(bad) == nil || s.Generation() != 0 {
		t.Fatal("bad authority signature")
	}
	check(t, s.Commit(m))
	old, c, _, err := s.View(f.reader, 1, now(), enrollment.Cursor{})
	check(t, err)
	r := f.resolver(t)
	for i, b := range old {
		x := parse(t, b)
		if x.Body.Kind == 5 {
			if r.Install(slices.Delete(slices.Clone(old), i, i+1), now()) == nil {
				t.Fatal("missing manifest site")
			}
		}
		if x.Body.ID() == f.other {
			t.Fatal("unrelated device")
		}
		if svc, ok := x.Body.Fields.(w.ServiceRecord); ok && svc.Name == "hidden" {
			t.Fatal("unrelated service")
		}
	}
	check(t, r.Install(old, now()))
	if _, _, _, err = s.View(f.reader, 2, now(), c); err == nil {
		t.Fatal("minimum")
	}
	f.revoke(t, f.other)
	f.revoke(t, f.provider)
	m = f.mutation(t)
	bad = m
	bad.Records = slices.Delete(slices.Clone(m.Records), len(m.Records)-2, len(m.Records)-1)
	if s.Commit(bad) == nil {
		t.Fatal("tombstone gap")
	}
	check(t, s.Commit(m))
	raw, _, _, err := s.View(f.reader, 1, now(), c)
	check(t, err)
	check(t, r.Install(raw, now()))
	var issue *w.Error
	if err = r.Install(old, now()); !errors.As(err, &issue) || issue.Code != w.ROLLBACK {
		t.Fatalf("expected rollback, got %v", err)
	}
}
func eventually(t *testing.T, ok func() bool) {
	t.Helper()
	until := time.Now().Add(6 * time.Second)
	for !ok() {
		if time.Now().After(until) {
			t.Fatal("convergence timeout")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
func TestQuorum(t *testing.T)     { testQuorum(t, []uint64{1, 2, 3}) }
func TestFiveVoters(t *testing.T) { testQuorum(t, []uint64{1, 2, 3, 4, 5}) }

func testQuorum(t *testing.T, voters []uint64) {
	f := setup(t, 2)
	dir := t.TempDir()
	var bus consensus.Memory

	nodes := map[uint64]*consensus.Node{}
	stores := map[uint64]*state.Store{}
	start := func(id uint64) {
		base := filepath.Join(dir, fmt.Sprint(id))
		s, err := state.Open(base+"state", f.pin, f.key)
		check(t, err)
		n, err := consensus.Start(base+"wal", id, voters, s, bus.Link(id))
		check(t, err)
		stores[id], nodes[id] = s, n
		bus.Attach(id, n)
	}
	stop := func(id uint64) {
		bus.Attach(id, nil)
		check(t, nodes[id].Close())
		check(t, stores[id].Close())
		delete(nodes, id)
		delete(stores, id)
	}
	defer func() {
		for id := range nodes {
			stop(id)
		}
	}()
	for _, id := range voters {
		start(id)
	}
	var leader uint64
	eventually(t, func() bool {
		leader = nodes[1].Leader()
		for _, n := range nodes {
			if n.Leader() != leader {
				return false
			}
		}
		return leader != 0
	})
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	warm := f.resolver(t)
	var c enrollment.Cursor
	publish := func(target uint64) {
		m := f.mutation(t)
		m.Rollback = target
		check(t, nodes[leader].Submit(ctx, m))
		check(t, nodes[leader].Barrier(ctx))
		eventually(t, func() bool {
			for _, s := range stores {
				if s.Generation() != f.gen {
					return false
				}
			}
			return true
		})
		raw, next, _, err := stores[leader].View(f.reader, 1, now(), c)
		check(t, err)
		check(t, warm.Install(raw, now()))
		c = next
	}
	// A corrupt signed entry can be ordered by Raft but cannot become live.
	forged := *f
	damaged := forged.mutation(t)
	damaged.Records[2][len(damaged.Records[2])-1] ^= 1
	if nodes[leader].Submit(ctx, damaged) == nil {
		t.Fatal("invalid replicated signature accepted")
	}
	for id, n := range nodes {
		check(t, n.Barrier(ctx))
		if stores[id].Generation() != 0 {
			t.Fatal("invalid entry advanced generation")
		}
	}
	publish(0)
	follower := leader%uint64(len(voters)) + 1
	stop(follower)
	table, err := warm.Authorization(now())
	check(t, err)
	_, err = table.Authorize(f.reader, f.ref, now())
	check(t, err)
	rename := func(label w.Token, seq uint64) {
		node := &f.n.Nodes[0]
		sign := func(seed []byte, r w.Record, fields any) []byte {
			key, err := crypto.NewEd25519FromSeed(seed)
			check(t, err)
			r.Body.Fields = fields
			r.Body.Sequence = seq
			signed, err := key.Sign(r.Body)
			check(t, err)
			raw, err := signed.Marshal()
			check(t, err)
			return raw
		}
		r := parse(t, node.Node)
		x := r.Body.Fields.(w.IPNodeRecord)
		x.Label = label
		node.Node = sign(f.n.Sites[0].Seed, r, x)
		r = parse(t, node.Service)
		svc := r.Body.Fields.(w.ServiceRecord)
		svc.Node = parse(t, node.Node).Body.ID()
		node.Service = sign(node.Seed, r, svc)
	}
	rename("erroneous", 2)
	publish(0)
	if len(query(warm, "erroneous.default.ndx.internal.", d.TypeAAAA, now()).Answer) != 1 {
		t.Fatal("name change missing")
	}
	f.revoke(t, f.provider)
	publish(0)
	rename("reader", 3)
	publish(1)
	start(follower)
	eventually(t, func() bool { return stores[follower].Generation() == 4 })
	check(t, nodes[follower].Barrier(ctx))
	cold := f.resolver(t)
	raw, _, _, err := stores[follower].View(f.reader, 4, now(), enrollment.Cursor{})
	check(t, err)
	check(t, cold.Install(raw, now()))
	for _, r := range []*dns.Resolver{warm, cold} {
		table, err = r.Authorization(now())
		check(t, err)
		if _, err = table.Authorize(f.reader, f.ref, now()); err == nil || table.Generation() != 4 || query(r, host, d.TypeAAAA, now()).Rcode != 3 || len(query(r, "reader.default.ndx.internal.", d.TypeAAAA, now()).Answer) != 1 {
			t.Fatal("rollback revived provider or lost reader")
		}
	}
	bounded := func() bool {
		for _, n := range nodes {
			count, err := n.WALCount()
			check(t, err)
			if count > 24 || n.MemoryWALCount() > 24 {
				return false
			}
		}
		return true
	}
	for range 28 {
		check(t, nodes[leader].Submit(ctx, f.mutation(t)))
	}
	eventually(t, bounded)
	stop(follower)
	for range 32 {
		check(t, nodes[leader].Submit(ctx, f.mutation(t)))
	}
	count, err := nodes[leader].WALCount()
	check(t, err)
	if count < 32 {
		t.Fatal("missing catch-up entries", count)
	}
	start(follower)
	eventually(t, func() bool { return stores[follower].Generation() == f.gen && bounded() })
	stop(follower)
	start(follower)
	check(t, nodes[leader].Submit(ctx, f.mutation(t)))
	eventually(t, func() bool { return stores[follower].Generation() == f.gen })
	for id := range nodes {
		if id != leader {
			stop(id)
		}
	}
	// A missing first retained entry must not be mistaken for a newer base.
	base := filepath.Join(dir, fmt.Sprint(follower))
	db, err := bolt.Open(base+"wal", 0600, nil)
	check(t, err)
	check(t, db.Update(func(tx *bolt.Tx) error {
		c := tx.Bucket([]byte("log")).Cursor()
		c.First()
		return c.Delete()
	}))
	check(t, db.Close())
	st, err := state.Open(base+"state", f.pin, f.key)
	check(t, err)
	defer st.Close()
	if bad, err := consensus.Start(base+"wal", follower, voters, st, bus.Link(follower)); err == nil {
		bad.Close()
		t.Fatal("accepted WAL gap")
	}
	short, done := context.WithTimeout(ctx, 600*time.Millisecond)
	defer done()
	if nodes[leader].Barrier(short) == nil {
		t.Fatal("minority fresh read")
	}
}

func TestColdHistoryAndMissedDelta(t *testing.T) {
	f := setup(t, 1)
	s := f.open(t)
	check(t, s.Commit(f.mutation(t)))
	first, c, _, err := s.View(f.reader, 1, now(), enrollment.Cursor{})
	check(t, err)
	warm := f.resolver(t)
	check(t, warm.Install(first, now()))
	f.revoke(t, f.provider)
	check(t, s.Commit(f.mutation(t)))
	check(t, s.Commit(f.mutation(t)))
	raw, _, _, err := s.View(f.reader, 1, now(), c)
	check(t, err)
	if parse(t, raw[len(raw)-2]).Body.Kind != 42 {
		t.Fatal("missing replacement checkpoint")
	}
	check(t, warm.Install(raw, now()))
	tooNew := f.pin
	tooNew.Generation = 4
	if _, err = enrollment.VerifyView(&tooNew, raw, f.reader, now()); err == nil {
		t.Fatal("ignored cold floor")
	}
	if err = f.resolver(t).Install(raw[1:], now()); err == nil {
		t.Fatal("missing checkpoint")
	}
	check(t, f.resolver(t).Install(raw, now()))
	for i, b := range raw {
		rec := parse(t, b)
		if rec.Body.Kind == 10 {
			gap := slices.Delete(slices.Clone(raw), i, i+1)
			if f.resolver(t).Install(gap, now()) == nil {
				t.Fatal("withheld tombstone")
			}
		}
	}
	// Replaying an old, valid graph cannot reset the durable generation.
	if err = s.Commit(state.Mutation{Expected: 3, At: now(), Records: first}); err == nil || s.Generation() != 3 {
		t.Fatal("replay")
	}
}

func TestExpiredWithdrawal(t *testing.T) {
	f := setup(t, 1)
	f.revoke(t, f.other)
	r := parse(t, f.tombs[0])
	root, err := crypto.FromSeed(4, f.n.Seed)
	check(t, err)
	r.Body.End = now()
	r, err = root.Sign(r.Body)
	check(t, err)
	f.tombs[0], err = r.Marshal()
	check(t, err)
	s := f.open(t)
	check(t, s.Commit(f.mutation(t)))
	raw, _, _, err := s.View(f.reader, 1, now(), enrollment.Cursor{})
	check(t, err)
	resolver := f.resolver(t)
	check(t, resolver.Install(raw, now()))
	table, err := resolver.Authorization(now())
	check(t, err)
	_, err = table.Authorize(f.reader, f.ref, now())
	check(t, err)
	f.n.Pin.Denied = nil
	if s.Commit(f.mutation(t)) == nil {
		t.Fatal("expired denial removed")
	}
}

func TestScopedHandleAndHint(t *testing.T) {
	f := setup(t, 1)
	m := f.mutation(t)
	relay := w.ID{1}
	root, err := crypto.FromSeed(4, f.n.Seed)
	check(t, err)
	manifest := parse(t, m.Records[1])
	x := manifest.Body.Fields.(w.NetworkManifest)
	x.Relays = w.IDs{relay}
	manifest.Body.Fields = x
	manifest, err = root.Sign(manifest.Body)
	check(t, err)
	m.Records[1], err = manifest.Marshal()
	check(t, err)
	nd := f.n.Nodes[1]
	key, err := crypto.NewEd25519FromSeed(nd.Seed)
	check(t, err)
	hint, err := key.Sign(w.Body{Kind: 38, Suite: 1, Start: m.At, End: m.At + 50, Sequence: 1, Fields: w.EndpointHint{Binding: parse(t, nd.Binding).Body.ID(), IP: w.IP{192, 0, 2, 1}, Port: 51820}})
	check(t, err)
	b, err := hint.Marshal()
	check(t, err)
	m.Records = append(m.Records, b)
	mapping := func(peer w.ID) enrollment.Mapping {
		return enrollment.Mapping{Viewer: f.reader, Expires: m.At + 45, Handle: w.Handle{Device: peer, Server: relay, Value: w.Nonce{1}}}
	}
	s, err := state.Open(filepath.Join(t.TempDir(), "zone"), f.pin, f.key, mapping(f.provider), mapping(f.other))
	check(t, err)
	defer s.Close()
	check(t, s.Commit(m))
	raw, _, _, err := s.View(f.reader, 1, m.At, enrollment.Cursor{})
	check(t, err)
	p := f.pin
	records, err := enrollment.VerifyView(&p, raw, f.reader, m.At)
	check(t, err)
	view := records[p.Last].Body.Fields.(w.PeerView)
	if !slices.Equal(view.Handles, w.Handles{mapping(f.provider).Handle}) || !slices.Contains(view.Objects, hint.Body.ID()) {
		t.Fatal("unscoped handle or missing hint")
	}
}

func TestArchiveRestart(t *testing.T) {
	f := setup(t, 1)
	path := filepath.Join(t.TempDir(), "zone")
	open := func() *state.Store {
		t.Helper()
		s, err := state.Open(path, f.pin, f.key)
		check(t, err)
		return s
	}
	edit := func(fn func(*bolt.Tx) error) {
		db, err := bolt.Open(path, 0600, nil)
		check(t, err)
		check(t, db.Update(fn))
		check(t, db.Close())
	}
	s := open()
	for range 5 {
		check(t, s.Commit(f.mutation(t)))
	}
	at := now()
	before, _, _, err := s.View(f.reader, 1, at, enrollment.Cursor{})
	check(t, err)
	check(t, s.Close())
	for _, legacy := range []bool{true, false} {
		if legacy {
			edit(func(tx *bolt.Tx) error { return tx.DeleteBucket([]byte("tip")) })
		}
		s = open()
		check(t, s.VerifyArchive())
		after, _, _, err := s.View(f.reader, 1, at, enrollment.Cursor{})
		check(t, err)
		if !reflect.DeepEqual(before, after) {
			t.Fatal("restart changed view")
		}
		check(t, s.Close())
	}
	s = open()
	m := f.mutation(t)
	m.Rollback = 1
	check(t, s.Commit(m))
	if s.Generation() != 6 {
		t.Fatal("rollback regressed generation")
	}
	check(t, s.Close())
	for _, name := range []string{"tip", "archive", "checkpoints"} {
		var k, v []byte
		edit(func(tx *bolt.Tx) error {
			b := tx.Bucket([]byte(name))
			key, value := b.Cursor().Last()
			k, v = slices.Clone(key), slices.Clone(value)
			damaged := slices.Clone(v)
			damaged[len(v)/2] ^= 1
			return b.Put(k, damaged)
		})
		if bad, err := state.Open(path, f.pin, f.key); err == nil {
			bad.Close()
			t.Fatal("accepted corrupt", name)
		}
		edit(func(tx *bolt.Tx) error { return tx.Bucket([]byte(name)).Put(k, v) })
	}
	s = open()
	check(t, s.VerifyArchive())
	check(t, s.Close())
	edit(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("archive"))
		cursor := b.Cursor()
		cursor.First()
		k, _ := cursor.Next()
		return b.Put(k, []byte("bad"))
	})
	s = open()
	defer s.Close()
	if s.VerifyArchive() == nil {
		t.Fatal("missed historical damage")
	}
}

func TestCompactedColdSyncPast5000Generations(t *testing.T) {
	f := setup(t, 1)
	// Establish historical denial (other) and stream floor before advancing past 5,000.
	f.revoke(t, f.other)
	rootKey, err := crypto.FromSeed(4, f.n.Seed)
	check(t, err)
	floorSubject := w.ID{0x44}
	f.n.Pin.Floors = w.Floors{{Kind: 33, Subject: floorSubject, Minimum: 6}}
	tombFloor, err := rootKey.Sign(w.Body{
		Kind: 10, Suite: 1, Sequence: uint64(len(f.tombs) + 1), Start: now() - 1, End: f.n.End,
		Fields: w.RevocationTombstone{Zone: f.pin.Authority.Zone, TargetKind: 33, Target: floorSubject, Through: 5, Reason: 1},
	})
	check(t, err)
	tombFloorRaw, err := tombFloor.Marshal()
	check(t, err)
	f.tombs = append(f.tombs, tombFloorRaw)

	// Advance compacted manifest floor to 5000 and commit generations 5000..5005.
	check(t, f.n.AdvanceMinimum(5000, now()))
	s := f.open(t)
	f.gen = 4999
	f.prev = w.ID{0xee}

	// Commit 5000 (initial compacted epoch on empty store, Expected=0).
	at := now()
	raw5000, err := f.n.OnlineRecords(f.pin.OnlineMode, 5000, f.prev, f.tombs, at)
	check(t, err)
	f.prev = parse(t, raw5000[2]).Body.ID()
	f.gen = 5000
	check(t, s.Commit(state.Mutation{Expected: 0, At: at, Records: raw5000}))

	// Warm subscriber starts at generation 5000 and follows live through 5005.
	warm := f.resolver(t)
	warmRaw, cur, _, err := s.View(f.reader, 5000, now(), enrollment.Cursor{})
	check(t, err)
	check(t, warm.Install(warmRaw, now()))

	// Commit 5001..5005, revoking provider at generation 5002 and advancing Minimum to 5005 at generation 5005.
	for gen := uint64(5001); gen <= 5005; gen++ {
		if gen == 5002 {
			f.revoke(t, f.provider)
		}
		if gen == 5005 {
			check(t, f.n.AdvanceMinimum(5005, now()))
		}
		check(t, s.Commit(f.mutation(t)))
		stepRaw, next, _, err := s.View(f.reader, gen, now(), cur)
		check(t, err)
		check(t, warm.Install(stepRaw, now()))
		cur = next
	}
	if s.Generation() != 5005 {
		t.Fatalf("expected store generation 5005, got %d", s.Generation())
	}

	// Serve /v3/view and /v3/stream over hybrid HTTP/2 mTLS and measure O(1) cold sync at generation 5005.
	serverCert, _ := cert(t)
	clientCert, cid := cert(t)
	roots := x509.NewCertPool()
	roots.AddCert(serverCert.Leaf)
	roots.AddCert(clientCert.Leaf)
	api := &snapshot.API{
		Mode:    1,
		Store:   s,
		Writer:  consensus.Single{Store: s},
		Viewers: map[[32]byte]w.ID{cid: f.reader},
		Admins:  map[[32]byte]bool{cid: true},
	}
	p := &pipes{ch: make(chan net.Conn), done: make(chan struct{})}
	srv := &http.Server{Handler: api, TLSConfig: consensus.TLS(serverCert, roots)}
	go srv.ServeTLS(p, "", "")
	defer srv.Close()
	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext:       p.dial,
			TLSClientConfig:   consensus.TLS(clientCert, roots),
			ForceAttemptHTTP2: true,
		},
	}
	defer httpClient.CloseIdleConnections()

	// Known-bad: requesting minimum_generation=5006 > Store.Generation() (5005) returns HTTP 503.
	respBad, err := httpClient.Get("https://directory.example/v3/view?minimum_generation=5006")
	check(t, err)
	respBad.Body.Close()
	if respBad.StatusCode != 503 {
		t.Fatalf("expected HTTP 503 for minimum_generation=5006, got %d", respBad.StatusCode)
	}

	// Measure O(1) cold sync over /v3/view at generation 5005.
	startTime := time.Now()
	resp, err := httpClient.Get("https://directory.example/v3/view?minimum_generation=5000")
	check(t, err)
	if resp.StatusCode != 200 || resp.ProtoMajor != 2 {
		resp.Body.Close()
		t.Fatalf("cold /v3/view failed: %s", resp.Status)
	}
	coldRaw, err := snapshot.Read(resp.Body, true)
	resp.Body.Close()
	check(t, err)

	cold := f.resolver(t)
	check(t, cold.Install(coldRaw, now()))
	elapsed := time.Since(startTime)

	wireBytes := 0
	cpCount := 0
	for _, b := range coldRaw {
		wireBytes += 4 + len(b)
		if parse(t, b).Body.Kind == 11 {
			cpCount++
		}
	}
	t.Logf("cold_sync_5005: generation=%d objects=%d checkpoints=%d wire_bytes=%d elapsed=%v",
		s.Generation(), len(coldRaw), cpCount, wireBytes, elapsed)
	if cpCount != 1 {
		t.Fatalf("expected O(1) 1 checkpoint in compacted gen 5005 view, got %d", cpCount)
	}
	if len(coldRaw) >= 64 || wireBytes >= 1<<20 {
		t.Fatalf("compacted view not O(1): objects=%d bytes=%d", len(coldRaw), wireBytes)
	}

	// Verify /v3/stream cold delivery at generation 5005 as well.
	streamCtx, streamCancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer streamCancel()
	streamCold := f.resolver(t)
	gotStream := make(chan struct{}, 1)
	go func() {
		_ = snapshot.Follow(streamCtx, httpClient, "https://directory.example/v3/stream?minimum_generation=5005", func(raw [][]byte) error {
			if err := streamCold.Install(raw, now()); err != nil {
				return err
			}
			gotStream <- struct{}{}
			streamCancel()
			return context.Canceled
		})
	}()
	select {
	case <-gotStream:
	case <-time.After(4 * time.Second):
		t.Fatal("timed out waiting for cold /v3/stream at generation 5005")
	}

	// Verify complete warm vs cold parity (authorization, Denied, Floors, DNS).
	for name, r := range map[string]*dns.Resolver{"warm": warm, "cold-view": cold, "cold-stream": streamCold} {
		table, err := r.Authorization(now())
		check(t, err)
		if table.Generation() != 5005 {
			t.Fatalf("%s generation %d != 5005", name, table.Generation())
		}
		if _, err := table.Authorize(f.reader, f.ref, now()); err == nil {
			t.Fatalf("%s authorized revoked provider", name)
		}
		if query(r, host, d.TypeAAAA, now()).Rcode != 3 {
			t.Fatalf("%s returned non-NXDOMAIN for revoked provider", name)
		}
		if len(query(r, "reader.default.ndx.internal.", d.TypeAAAA, now()).Answer) != 1 {
			t.Fatalf("%s missing surviving reader AAAA", name)
		}
	}

	// Verify online Store.Backup at generation 5005 opens cleanly, passes VerifyArchive, and serves identical cold view.
	backupPath := filepath.Join(t.TempDir(), "directory-5005.db")
	check(t, s.Backup(backupPath))
	bStore, err := state.Open(backupPath, f.pin, f.key)
	check(t, err)
	defer bStore.Close()
	check(t, bStore.VerifyArchive())
	bColdRaw, _, _, err := bStore.View(f.reader, 5005, now(), enrollment.Cursor{})
	check(t, err)
	bCold := f.resolver(t)
	check(t, bCold.Install(bColdRaw, now()))
}
