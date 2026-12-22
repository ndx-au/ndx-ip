// SPDX-License-Identifier: Apache-2.0

package capability

import (
	"slices"

	"github.com/ndx-au/ndx-ip/core/authority"
	"github.com/ndx-au/ndx-ip/core/crypto"
	w "github.com/ndx-au/ndx-ip/core/wire"
)

type Scope = w.Scope
type CapID w.ID

var scope = w.Fail(w.SCOPE, "capability escalation")

func Attenuate(parent, child Scope) error {
	if !parent.Contains(child) || child.Hops >= parent.Hops {
		return scope
	}
	return nil
}

func Resource(network, provider w.ID, name w.Token) w.ID {
	return w.Digest("RESOURCE", []any{network, provider, name})
}

// VerifyGrant expects an independently authenticated provider node and current keys.
func VerifyGrant(path authority.Path, node, service, grant w.Record, keys w.Keys, now uint64) error {
	if e := crypto.Verify(node, path.Operator.Signing); e != nil {
		return e
	}
	if e := path.Verify(grant, now); e != nil {
		return e
	}
	if e := crypto.Verify(service, keys); e != nil {
		return e
	}
	if e := service.Body.ValidAt(now); e != nil {
		return e
	}
	n, ok := node.Body.Fields.(w.IPNodeRecord)
	s, ok2 := service.Body.Fields.(w.ServiceRecord)
	g, ok3 := grant.Body.Fields.(w.ServiceGrant)
	if !ok || !ok2 || !ok3 || n.Subnet != path.Operator.Subnet || node.Body.ValidAt(now) != nil || s.Node != node.Body.ID() || g.Service != service.Body.ID() || g.Limits.Audience != n.Device || g.Limits.Resource != Resource(n.Network, n.Device, s.Name) || g.Limits.Consequence < s.Class || !grant.Body.Within(service.Body) {
		return scope
	}
	for _, v := range g.Limits.Actions {
		if !slices.Contains(s.Actions, v) {
			return scope
		}
	}
	return nil
}

// Chain is ordered from initial issuance to the authenticated presenter.
// Keys must contain only live, non-quarantined devices. For IP pass the
// verified grant, otherwise pass nil.
func Chain(path authority.Path, records []w.Record, keys map[w.ID]w.Keys, holder w.ID, grant *w.Record, now uint64) (CapID, error) {
	if len(records) == 0 || len(records) > 9 || len(keys[holder]) == 0 {
		return CapID{}, w.Fail(w.TRUST, "incomplete chain")
	}
	var previous w.ID
	var parent w.Capability
	limits := path.Lease.Ceiling
	interval := path.Interval
	var g w.ServiceGrant
	if grant != nil {
		var ok bool
		g, ok = grant.Body.Fields.(w.ServiceGrant)
		if !ok {
			return CapID{}, scope
		}
		if e := path.Verify(*grant, now); e != nil {
			return CapID{}, e
		}
		limits = g.Limits
		interval = grant.Body
	}
	for i, r := range records {
		var c w.Capability
		switch x := r.Body.Fields.(type) {
		case w.Capability:
			if grant != nil {
				return CapID{}, scope
			}
			c = x
		case w.IPCapability:
			if grant == nil || x.Grant != grant.Body.ID() || x.Service != g.Service {
				return CapID{}, scope
			}
			c = x.Base
		default:
			return CapID{}, scope
		}
		if i == 0 {
			if e := path.Verify(r, now); e != nil {
				return CapID{}, e
			}
		} else {
			if e := crypto.Verify(r, keys[parent.Holder]); e != nil {
				return CapID{}, e
			}
			if e := Attenuate(limits, c.Limits); e != nil {
				return CapID{}, e
			}
		}
		if e := r.Body.ValidAt(now); e != nil {
			return CapID{}, e
		}
		if !r.Body.Within(interval) || !limits.Contains(c.Limits) || c.Parent != w.Optional(previous) || c.Lease != path.ID {
			return CapID{}, scope
		}
		previous = r.Body.ID()
		parent = c
		limits = c.Limits
		interval = r.Body
	}
	if holder != parent.Holder || grant != nil && holder != g.Client {
		return CapID{}, scope
	}
	return CapID(previous), nil
}

func Authorize(limits Scope, audience, resource w.ID, action w.Token, class w.Class, locality w.Locality) error {
	if !limits.Contains(Scope{Audience: audience, Resource: resource, Actions: w.Verbs{action}, Consequence: class, Locality: locality}) {
		return scope
	}
	return nil
}
