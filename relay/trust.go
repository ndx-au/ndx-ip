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

func (t Trust) Check(r w.Record, network, server w.ID, now uint64) error {
	g, ok := r.Body.Fields.(w.RelayGrant)
	if !ok || g.Network != network || g.Server != server || slices.Contains(t.Denied, r.Body.ID()) || slices.Contains(t.Denied, g.Device) || r.Body.ValidAt(now) != nil || r.Body.End-r.Body.Start > 60 {
		return denied
	}
	rootRecord, e := w.Parse(t.Root)
	if e != nil {
		return denied
	}
	if slices.Contains(t.Denied, rootRecord.Body.ID()) {
		return denied
	}
	root, e := authority.VerifyRoot(t.Pin, rootRecord, now)
	if e != nil {
		return e
	}
	var paths []authority.Path
	grantAuthorized := false
	for _, op := range t.Operators {
		key, e := w.Parse(op.Key)
		if e != nil {
			continue
		}
		cert, e := w.Parse(op.Cert)
		if e != nil {
			continue
		}
		lease, e := w.Parse(op.Lease)
		if e != nil {
			continue
		}
		if slices.Contains(t.Denied, key.Body.ID()) || slices.Contains(t.Denied, cert.Body.ID()) || slices.Contains(t.Denied, lease.Body.ID()) {
			continue
		}
		path, e := root.Delegate(key, cert, lease, now)
		if e != nil {
			continue
		}
		paths = append(paths, path)
		if path.Verify(r, now) == nil {
			grantAuthorized = true
		}
	}
	if !grantAuthorized {
		return denied
	}
	matched, authorized := false, false
	for _, en := range t.Devices {
		genesis, e := w.Parse(en.Genesis)
		if e != nil {
			continue
		}
		dev, e := identity.Genesis(genesis)
		if e != nil || w.ID(dev.ID) != g.Device {
			continue
		}
		// Ambiguous provisioning must never revive an earlier key.
		if matched {
			return denied
		}
		matched = true
		for _, step := range en.Rotations {
			var chain [3]w.Record
			for i, raw := range [][]byte{step.Record, step.Incarnation, step.Binding} {
				rec, err := w.Parse(raw)
				if err != nil || slices.Contains(t.Denied, rec.Body.ID()) {
					return denied
				}
				chain[i] = rec
			}
			binding, ok := chain[2].Body.Fields.(w.TransportKeyBinding)
			if !ok || binding.Network != network || chain[0].Body.Sequence != dev.Epoch+1 || dev.Rotate(chain[0], chain[1], chain[2], now, true) != nil {
				return denied
			}
		}
		node, e := w.Parse(en.Node)
		if e != nil {
			continue
		}
		enrolled := false
		for _, path := range paths {
			if path.Verify(node, now) == nil {
				enrolled = true
				break
			}
		}
		if !enrolled {
			continue
		}
		n, ok := node.Body.Fields.(w.IPNodeRecord)
		if !ok || len(en.Rotations) > 0 && n.Incarnation != dev.Live.Body.ID() || n.Device != g.Device || n.Network != network || slices.Contains(t.Denied, node.Body.ID()) {
			continue
		}
		for _, k := range dev.Keys {
			if k.Algorithm == g.PoP.Algorithm && bytes.Equal(k.Data, g.PoP.Data) {
				authorized = true
			}
		}
	}
	if authorized {
		return nil
	}
	return denied
}
