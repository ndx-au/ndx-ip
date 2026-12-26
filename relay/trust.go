// SPDX-License-Identifier: Apache-2.0

package relay

import (
	"bytes"
	"slices"

	"github.com/ndx-au/ndx-ip/core/authority"
	"github.com/ndx-au/ndx-ip/core/identity"
	w "github.com/ndx-au/ndx-ip/core/wire"
)

// Trust is public, independently provisioned control-plane state. Replace the
// whole snapshot through Server.SetTrust on renewal or revocation. No chain is
// accepted from the unauthenticated WebSocket connection.
type Trust struct {
	Pin       authority.Pin
	Root      []byte
	Operators []Operator
	Devices   []Enrollment
	Denied    w.IDs
}
type Operator struct{ Key, Cert, Lease []byte }
type Rotation struct{ Record, Incarnation, Binding []byte }
type Enrollment struct {
	Genesis, Node []byte
	Rotations     []Rotation `json:",omitempty"`
}

type compiledOperator struct {
	path authority.Path
}

type compiledDevice struct {
	keys       w.Keys
	start, end uint64
}

type compiledTrust struct {
	network, server w.ID
	denied          map[w.ID]struct{}
	rootValid       bool
	rootStart       uint64
	rootEnd         uint64
	grantOperators  map[w.ID][]compiledOperator
	devices         map[w.ID]compiledDevice
}

type verifiedGrant struct {
	start, end uint64
}

// compile parses and cryptographically verifies the entire Trust snapshot once
// into an immutable indexed representation so steady-state session checks run
// in O(1) without CBOR parsing or ML-DSA-87/Ed25519 verification under s.mu.
func (t Trust) compile(network, server w.ID) *compiledTrust {
	den := make(map[w.ID]struct{}, len(t.Denied))
	for _, id := range t.Denied {
		den[id] = struct{}{}
	}
	c := &compiledTrust{
		network:        network,
		server:         server,
		denied:         den,
		grantOperators: map[w.ID][]compiledOperator{},
		devices:        map[w.ID]compiledDevice{},
	}
	rootRecord, err := w.Parse(t.Root)
	if err != nil {
		return c
	}
	if _, ok := den[rootRecord.Body.ID()]; ok || rootRecord.Body.Start >= rootRecord.Body.End {
		return c
	}
	root, err := authority.VerifyRoot(t.Pin, rootRecord, rootRecord.Body.Start)
	if err != nil {
		return c
	}
	c.rootValid = true
	c.rootStart = rootRecord.Body.Start
	c.rootEnd = rootRecord.Body.End

	allPaths := make([]authority.Path, 0, len(t.Operators))
	for _, op := range t.Operators {
		key, err := w.Parse(op.Key)
		if err != nil {
			continue
		}
		cert, err := w.Parse(op.Cert)
		if err != nil {
			continue
		}
		lease, err := w.Parse(op.Lease)
		if err != nil {
			continue
		}
		if _, ok := den[key.Body.ID()]; ok {
			continue
		}
		if _, ok := den[cert.Body.ID()]; ok {
			continue
		}
		if _, ok := den[lease.Body.ID()]; ok {
			continue
		}
		if lease.Body.Start >= lease.Body.End {
			continue
		}
		path, err := root.Delegate(key, cert, lease, lease.Body.Start)
		if err != nil {
			continue
		}
		allPaths = append(allPaths, path)
		if slices.Contains(path.Lease.Rights, 39) {
			issuer := w.Digest("KEYS", path.Operator.Signing)
			c.grantOperators[issuer] = append(c.grantOperators[issuer], compiledOperator{path: path})
		}
	}

	seen := map[w.ID]bool{}
	ambiguous := map[w.ID]bool{}
	for _, en := range t.Devices {
		genesis, err := w.Parse(en.Genesis)
		if err != nil {
			continue
		}
		dev, err := identity.Genesis(genesis)
		if err != nil {
			continue
		}
		devID := w.ID(dev.ID)
		// Ambiguous provisioning must never revive an earlier key.
		if seen[devID] {
			ambiguous[devID] = true
			delete(c.devices, devID)
			continue
		}
		seen[devID] = true
		if _, ok := den[devID]; ok {
			continue
		}
		devStart, devEnd := uint64(0), ^uint64(0)
		rotOK := true
		for _, step := range en.Rotations {
			var chain [3]w.Record
			for i, raw := range [][]byte{step.Record, step.Incarnation, step.Binding} {
				rec, err := w.Parse(raw)
				if err != nil {
					rotOK = false
					break
				}
				if _, ok := den[rec.Body.ID()]; ok {
					rotOK = false
					break
				}
				chain[i] = rec
			}
			if !rotOK {
				break
			}
			binding, ok := chain[2].Body.Fields.(w.TransportKeyBinding)
			if !ok || binding.Network != network || chain[0].Body.Sequence != dev.Epoch+1 {
				rotOK = false
				break
			}
			stepStart := max(chain[1].Body.Start, chain[2].Body.Start)
			stepEnd := min(chain[1].Body.End, chain[2].Body.End)
			if stepStart >= stepEnd || dev.Rotate(chain[0], chain[1], chain[2], stepStart, true) != nil {
				rotOK = false
				break
			}
			devStart = max(devStart, stepStart)
			devEnd = min(devEnd, stepEnd)
		}
		if !rotOK || devStart >= devEnd {
			continue
		}
		node, err := w.Parse(en.Node)
		if err != nil {
			continue
		}
		n, ok := node.Body.Fields.(w.IPNodeRecord)
		if !ok || len(en.Rotations) > 0 && n.Incarnation != dev.Live.Body.ID() || n.Device != devID || n.Network != network || node.Body.Start >= node.Body.End {
			continue
		}
		if _, ok := den[node.Body.ID()]; ok {
			continue
		}
		enrolled := false
		for _, path := range allPaths {
			if path.Verify(node, node.Body.Start) == nil {
				enrolled = true
				break
			}
		}
		if !enrolled {
			continue
		}
		devStart = max(devStart, node.Body.Start)
		devEnd = min(devEnd, node.Body.End)
		if devStart < devEnd && !ambiguous[devID] {
			c.devices[devID] = compiledDevice{keys: dev.Keys, start: devStart, end: devEnd}
		}
	}
	return c
}

func (c *compiledTrust) checkBounds(r w.Record, now uint64) (verifiedGrant, []compiledOperator, error) {
	if c == nil || !c.rootValid || now < c.rootStart || now >= c.rootEnd {
		return verifiedGrant{}, nil, denied
	}
	g, ok := r.Body.Fields.(w.RelayGrant)
	if !ok || g.Network != c.network || g.Server != c.server || r.Body.ValidAt(now) != nil || r.Body.End-r.Body.Start > 60 {
		return verifiedGrant{}, nil, denied
	}
	if _, ok := c.denied[r.Body.ID()]; ok {
		return verifiedGrant{}, nil, denied
	}
	if _, ok := c.denied[g.Device]; ok {
		return verifiedGrant{}, nil, denied
	}
	dev, ok := c.devices[g.Device]
	if !ok || now < dev.start || now >= dev.end {
		return verifiedGrant{}, nil, denied
	}
	popOK := false
	for _, k := range dev.keys {
		if k.Algorithm == g.PoP.Algorithm && bytes.Equal(k.Data, g.PoP.Data) {
			popOK = true
			break
		}
	}
	if !popOK {
		return verifiedGrant{}, nil, denied
	}
	ops := c.grantOperators[r.Body.Issuer]
	if len(ops) == 0 {
		return verifiedGrant{}, nil, denied
	}
	within := false
	for _, op := range ops {
		if r.Body.Within(op.path.Interval) {
			within = true
			break
		}
	}
	if !within {
		return verifiedGrant{}, nil, denied
	}
	return verifiedGrant{
		start: max(r.Body.Start, c.rootStart, dev.start),
		end:   min(r.Body.End, c.rootEnd, dev.end),
	}, ops, nil
}

// authenticate verifies the RelayGrant signature against an authorized compiled
// operator path. Call outside Server.mu.
func (c *compiledTrust) authenticate(r w.Record, now uint64) (verifiedGrant, error) {
	vg, ops, err := c.checkBounds(r, now)
	if err != nil {
		return verifiedGrant{}, err
	}
	for _, op := range ops {
		if op.path.Verify(r, now) == nil {
			return vg, nil
		}
	}
	return verifiedGrant{}, denied
}

// revalidate checks an already signature-verified RelayGrant against a newly
// compiled trust snapshot in O(1) without cryptographic verification. Because
// r.Body.Issuer is cryptographically bound to the operator signing key set,
// matching compiled operator paths for r.Body.Issuer with r.Body.Within(interval)
// suffices once r's signature was verified at session establishment.
func (c *compiledTrust) revalidate(r w.Record, now uint64) (verifiedGrant, error) {
	vg, _, err := c.checkBounds(r, now)
	return vg, err
}

func (t Trust) Check(r w.Record, network, server w.ID, now uint64) error {
	_, err := t.compile(network, server).authenticate(r, now)
	return err
}

// Validate verifies that t contains a valid, non-denied, currently active root
// record matching t.Pin.
func (t Trust) Validate(network, server w.ID, now uint64) error {
	c := t.compile(network, server)
	if !c.rootValid || now < c.rootStart || now >= c.rootEnd {
		return w.Fail(w.DENIED, "invalid relay trust")
	}
	return nil
}
