// SPDX-License-Identifier: Apache-2.0

package enrollment

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/ndx-au/ndx-ip/core/crypto"
	w "github.com/ndx-au/ndx-ip/core/wire"
)

func TestModeZero(t *testing.T) {
	const now = 1800000000
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	n, e := Init(now)
	check(e)
	p, s, e := n.Backup()
	check(e)
	seed := n.Seed
	n.Seed = nil
	if n.Recover(p, s[:1]) == nil {
		t.Fatal("single share")
	}
	for i := range s {
		pair := []crypto.Share{s[i], s[(i+1)%3]}
		check(n.Recover(p, pair))
		if !slices.Equal(seed, n.Seed) {
			t.Fatal("root mismatch")
		}
	}
	check(n.CreateSite("east", 42, now+1))
	if n.CreateSite("west", 42, now+1) == nil {
		t.Fatal("duplicate subnet")
	}
	_, e = n.Enroll("default", "reader", now+2)
	check(e)
	_, e = n.Enroll("east", "server", now+3)
	check(e)
	check(n.Grant("reader", "server", now+4))
	pin := n.Pin
	first, e := n.Build(now + 5)
	check(e)
	check(Verify(&pin, first, now+5))
	check(Verify(&pin, first, now+5))
	second, e := n.Build(now + 6)
	check(e)
	bad := slices.Clone(second)
	bad[len(bad)-1] ^= 1
	var reason *w.Error
	if e = Verify(&pin, bad, now+6); !errors.As(e, &reason) || reason.Code != w.SIGNATURE {
		t.Fatalf("tamper %v", e)
	}
	check(Verify(&pin, second, now+6))
	if e = Verify(&pin, first, now+6); !errors.As(e, &reason) || reason.Code != w.ROLLBACK {
		t.Fatalf("rollback %v", e)
	}
	if e = Verify(&pin, second, now+86406); !errors.As(e, &reason) || reason.Code != w.STALE {
		t.Fatalf("expiry %v", e)
	}
}

func TestPersistentQuarantine(t *testing.T) {
	const now = 1800000000
	n, e := Init(now)
	if e != nil {
		t.Fatal(e)
	}
	dev, e := n.Enroll("default", "reader", now)
	if e != nil {
		t.Fatal(e)
	}
	pin := n.Pin
	first, e := n.Build(now)
	if e != nil {
		t.Fatal(e)
	}
	if e = Verify(&pin, first, now); e != nil {
		t.Fatal(e)
	}
	// A second independently signed incarnation at the same position.
	node := &n.Nodes[0]
	r, e := w.Parse(node.Binding)
	if e != nil {
		t.Fatal(e)
	}
	b := r.Body.Fields.(w.TransportKeyBinding)
	b.Instance[0] ^= 1
	i := issuer{now, n.End, nil}
	node.Binding, _ = i.sign(node.Seed, 34, 1, b)
	node.Incarnation, _ = i.sign(node.Seed, 3, 1, w.DeviceIncarnation{Device: w.ID(dev), Instance: b.Instance, Binding: i.id(node.Binding)})
	r, e = w.Parse(node.Node)
	if e != nil {
		t.Fatal(e)
	}
	x := r.Body.Fields.(w.IPNodeRecord)
	x.Incarnation = i.id(node.Incarnation)
	node.Node, _ = i.sign(n.Sites[0].Seed, 33, 2, x)
	r, e = w.Parse(node.Service)
	if e != nil {
		t.Fatal(e)
	}
	s := r.Body.Fields.(w.ServiceRecord)
	s.Node = i.id(node.Node)
	node.Service, _ = i.sign(node.Seed, 35, 2, s)
	if i.err != nil {
		t.Fatal(i.err)
	}
	conflict, e := n.Build(now)
	if e != nil {
		t.Fatal(e)
	}
	if e = Verify(&pin, conflict, now); e == nil || pin.Conflicts[dev.String()] == nil || pin.Generation != 1 {
		t.Fatal("conflict accepted or evidence lost", e)
	}
	raw, e := json.Marshal(pin)
	if e != nil {
		t.Fatal(e)
	}
	var reloaded Pin
	if e = json.Unmarshal(raw, &reloaded); e != nil {
		t.Fatal(e)
	}
	if e = Verify(&reloaded, first, now); e == nil {
		t.Fatal("quarantine lost on restart")
	}
}

func TestServiceSpec(t *testing.T) {
	const now = 1800000000
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	n, err := Init(now)
	check(err)
	for _, label := range []w.Token{"client", "provider"} {
		_, err := n.Enroll("default", label, now)
		check(err)
	}
	actions := w.Verbs{"connect", "invoke"}
	reject := func(err error) {
		t.Helper()
		if err == nil {
			t.Fatal("invalid service specification accepted")
		}
	}
	reject(n.AddServiceSpec("provider", "jobs", 0, actions, 2, now))
	reject(n.AddServiceSpec("provider", "jobs", 8443, nil, 2, now))
	for _, class := range []w.Class{0, 3} {
		reject(n.AddServiceSpec("provider", "jobs", 8443, actions, class, now))
	}
	check(n.AddServiceSpec("provider", "jobs", 8443, actions, 2, now))
	reject(n.AddServiceSpec("provider", "other", 8443, actions, 2, now))
	reject(n.AddServiceSpec("provider", "jobs", 8444, actions, 2, now))
	grant := func(name w.Token, verbs w.Verbs, class w.Class) error {
		return n.GrantServiceSpec("client", "provider", name, verbs, class, now)
	}
	reject(grant("missing", actions, 2))
	reject(grant("jobs", nil, 2))
	reject(grant("jobs", w.Verbs{"connect", "write"}, 2))
	for _, class := range []w.Class{0, 1, 3} {
		reject(grant("jobs", actions, class))
	}
	reject(grant("inventory", w.Verbs{"read"}, 2))
	if len(n.Nodes[1].AdditionalServices) != 1 || len(n.Grants) != 0 {
		t.Fatal("rejected request mutated enrollment")
	}
	subset := w.Verbs{"invoke"}
	check(grant("jobs", subset, 2))
	reject(grant("jobs", subset, 2))
	g := n.Grants[0]
	record, err := w.Parse(g.Grant)
	check(err)
	capRecord, err := w.Parse(g.Capability)
	check(err)
	for _, scope := range []w.Scope{record.Body.Fields.(w.ServiceGrant).Limits, capRecord.Body.Fields.(w.IPCapability).Base.Limits} {
		if scope.Consequence != 2 || !slices.Equal(scope.Actions, subset) {
			t.Fatal("incorrect signed scope", scope)
		}
	}
	pin := n.Pin
	bundle, err := n.Build(now)
	check(err)
	check(Verify(&pin, bundle, now))
}
