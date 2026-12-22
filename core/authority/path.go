// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"crypto/sha256"
	"slices"

	"github.com/ndx-au/ndx-ip/core/crypto"
	w "github.com/ndx-au/ndx-ip/core/wire"
)

type Pin struct {
	Zone, Root w.ID
	Minimum    uint64
}

type Root struct {
	Pin  Pin
	Keys w.Keys
	Body w.Body
}

var trust = w.Fail(w.TRUST, "authority path")

func VerifyRoot(pin Pin, r w.Record, now uint64) (Root, error) {
	x, ok := r.Body.Fields.(w.RootZoneKey)
	if !ok {
		return Root{}, trust
	}
	if e := crypto.Verify(r, x.Anchors); e != nil {
		return Root{}, e
	}
	if pin.Root != r.Body.ID() || pin.Zone != x.Zone || pin.Minimum == 0 || r.Body.Sequence < pin.Minimum || (r.Body.Sequence == 1) != (x.Predecessor == w.Optional{}) {
		return Root{}, trust
	}
	if e := r.Body.ValidAt(now); e != nil {
		return Root{}, e
	}
	return Root{pin, x.Anchors, r.Body}, nil
}

func (root Root) Verify(r w.Record, now uint64) error {
	if e := root.Body.ValidAt(now); e != nil {
		return e
	}
	if e := crypto.Verify(r, root.Keys); e != nil {
		return e
	}
	return r.Body.ValidAt(now)
}

func (root Root) Recover(proof, next w.Record, receipt []byte, now uint64) (Root, error) {
	if e := root.Verify(proof, now); e != nil {
		return Root{}, e
	}
	p, ok := proof.Body.Fields.(w.RecoveryRecord)
	n, valid := next.Body.Fields.(w.RootZoneKey)
	if !ok || !valid || len(receipt) == 0 || p.Zone != root.Pin.Zone || p.Evidence != sha256.Sum256(receipt) || p.Successor != next.Body.ID() || n.Predecessor != w.Optional(root.Pin.Root) || next.Body.Sequence != root.Body.Sequence+1 {
		return Root{}, trust
	}
	return VerifyRoot(Pin{p.Zone, p.Successor, next.Body.Sequence}, next, now)
}

// Discontinuity creates an independent trust domain. Callers must isolate
// the retired zone and discard its sessions before activating this root.
func (root Root) Discontinuity(ack bool, pin Pin, next w.Record, now uint64) (Root, error) {
	if !ack || root.Pin.Zone == pin.Zone || next.Body.Sequence != 1 {
		return Root{}, trust
	}
	return VerifyRoot(pin, next, now)
}

type Path struct {
	Root     Root
	Operator w.SiteOpKey
	Cert     w.SiteAuthorityCert
	Lease    w.AuthorityLease
	ID       w.ID
	Interval w.Body
}

func (root Root) Delegate(op, cert, lease w.Record, now uint64) (Path, error) {
	o, ok := op.Body.Fields.(w.SiteOpKey)
	c, ok2 := cert.Body.Fields.(w.SiteAuthorityCert)
	l, ok3 := lease.Body.Fields.(w.AuthorityLease)
	if !ok || !ok2 || !ok3 || o.Zone != root.Pin.Zone || c.Zone != o.Zone || c.Subnet != o.Subnet || c.Operator != op.Body.ID() || l.Cert != cert.Body.ID() || op.Body.Issuer == root.Body.Issuer {
		return Path{}, trust
	}
	if e := crypto.Verify(op, o.Signing); e != nil {
		return Path{}, e
	}
	for _, r := range []w.Record{cert, lease} {
		if e := root.Verify(r, now); e != nil {
			return Path{}, e
		}
	}
	if !lease.Body.Within(op.Body) || !lease.Body.Within(cert.Body) || !lease.Body.Within(root.Body) {
		return Path{}, w.Fail(w.STALE, "lease interval")
	}
	if !c.Ceiling.Contains(l.Ceiling) {
		return Path{}, w.Fail(w.SCOPE, "lease ceiling")
	}
	for _, k := range l.Rights {
		switch k {
		case 9, 33, 36, 37, 39:
		default:
			return Path{}, w.Fail(w.SCOPE, "non-operator right")
		}
	}
	return Path{root, o, c, l, lease.Body.ID(), lease.Body}, nil
}

func (p Path) Verify(r w.Record, now uint64) error {
	if !slices.Contains(p.Lease.Rights, r.Body.Kind) {
		return w.Fail(w.SCOPE, "unleased kind")
	}
	if !r.Body.Within(p.Interval) {
		return w.Fail(w.STALE, "outside lease")
	}
	if e := crypto.Verify(r, p.Operator.Signing); e != nil {
		return e
	}
	switch x := r.Body.Fields.(type) {
	case w.IPNodeRecord:
		if x.Subnet != p.Operator.Subnet {
			return trust
		}
	case w.Capability:
		if x.Lease != p.ID || !p.Lease.Ceiling.Contains(x.Limits) {
			return w.Fail(w.SCOPE, "capability ceiling")
		}
	case w.IPCapability:
		if x.Base.Lease != p.ID || !p.Lease.Ceiling.Contains(x.Base.Limits) {
			return w.Fail(w.SCOPE, "IP capability ceiling")
		}
	case w.ServiceGrant:
		if x.Lease != p.ID || !p.Lease.Ceiling.Contains(x.Limits) {
			return w.Fail(w.SCOPE, "grant ceiling")
		}
	}
	return r.Body.ValidAt(now)
}
