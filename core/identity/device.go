// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"encoding/base32"
	"strings"

	"github.com/ndx-au/ndx-ip/core/crypto"
	w "github.com/ndx-au/ndx-ip/core/wire"
)

type DeviceID w.ID

var encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

func (d DeviceID) String() string { return "ndi:" + strings.ToLower(encoding.EncodeToString(d[:])) }
func ParseDeviceID(s string) (DeviceID, error) {
	if len(s) == 56 && strings.HasPrefix(s, "ndi:") {
		raw, e := encoding.DecodeString(strings.ToUpper(s[4:]))
		if e == nil && len(raw) == 32 {
			d := DeviceID(raw)
			if d.String() == s && d != (DeviceID{}) {
				return d, nil
			}
		}
	}
	return DeviceID{}, w.Fail(w.ENCODING, "device ID")
}

type Device struct {
	ID          DeviceID
	Epoch       uint64
	Previous    w.ID
	Keys        w.Keys
	Live        w.Record
	Quarantined bool
	Evidence    []w.Record
	history     map[w.ID]bool
	rotations   map[uint64]w.Record
	initial     w.Keys
}

var trust = w.Fail(w.TRUST, "device chain")

func Genesis(r w.Record) (*Device, error) {
	raw, e := r.Marshal()
	if e != nil {
		return nil, e
	}
	r, e = w.Parse(raw)
	if e != nil {
		return nil, e
	}
	g, ok := r.Body.Fields.(w.GenesisIdentityDoc)
	if !ok || r.Body.Sequence != 1 {
		return nil, trust
	}
	if e := crypto.Verify(r, g.Initial); e != nil {
		return nil, e
	}
	id := r.Body.ID()
	d := &Device{ID: DeviceID(id), Keys: g.Initial, initial: g.Initial, Previous: id, history: map[w.ID]bool{}, rotations: map[uint64]w.Record{}}
	for _, k := range d.Keys {
		d.history[w.Digest("KEYS", w.Keys{k})] = true
	}
	return d, nil
}

func (d *Device) conflict(a, b w.Record) error {
	d.Quarantined = true
	d.Evidence = []w.Record{a, b}
	return w.Fail(w.EQUIVOCATION, "device quarantined")
}

// Rotate requires proof of replacement possession via the new signed incarnation.
func (d *Device) Rotate(r, inc, binding w.Record, now uint64, retired bool) error {
	x, ok := r.Body.Fields.(w.KeyRotation)
	if !ok || r.Body.Sequence == 0 || x.Device != w.ID(d.ID) || x.Epoch != w.Positive(r.Body.Sequence) || d.Quarantined {
		return trust
	}
	if old, found := d.rotations[r.Body.Sequence]; found {

		if e := crypto.Verify(r, d.priorKeys(r.Body.Sequence)); e != nil {
			return e
		}
		if old.Body.ID() == r.Body.ID() {
			return nil
		}
		return d.conflict(old, r)
	}
	if r.Body.Sequence != d.Epoch+1 || x.Previous != d.Previous {
		return w.Fail(w.ROLLBACK, "rotation gap")
	}
	if e := crypto.Verify(r, d.Keys); e != nil {
		return e
	}
	if e := r.Body.ValidAt(inc.Body.Start); e != nil {
		return e
	}
	if len(x.Replacement) < len(d.Keys) || len(d.Keys) == 1 && len(x.Replacement) == 1 && x.Replacement[0].Algorithm < d.Keys[0].Algorithm {
		return w.Fail(w.POLICY, "key downgrade")
	}
	for _, k := range x.Replacement {
		if d.history[w.Digest("KEYS", w.Keys{k})] {
			return trust
		}
	}
	next := *d
	next.Epoch++
	next.Keys = x.Replacement
	next.Previous = r.Body.ID()
	if e := next.Accept(inc, binding, now, retired); e != nil {
		if next.Quarantined {
			return d.conflict(d.Live, inc)
		}
		return e
	}
	d.rotations[next.Epoch] = r
	for _, k := range next.Keys {
		d.history[w.Digest("KEYS", w.Keys{k})] = true
	}
	*d = next
	return nil
}

func (d *Device) priorKeys(seq uint64) w.Keys {
	if seq == 1 {
		return d.initial
	}
	return d.rotations[seq-1].Body.Fields.(w.KeyRotation).Replacement
}

func (d *Device) Accept(inc, binding w.Record, now uint64, retired bool) error {
	if d.Quarantined {
		return w.Fail(w.EQUIVOCATION, "quarantined")
	}
	for _, r := range []w.Record{inc, binding} {
		if e := crypto.Verify(r, d.Keys); e != nil {
			return e
		}
		if e := r.Body.ValidAt(now); e != nil {
			return e
		}
	}
	i, ok := inc.Body.Fields.(w.DeviceIncarnation)
	b, valid := binding.Body.Fields.(w.TransportKeyBinding)
	if !ok || !valid || i.Device != w.ID(d.ID) || i.Epoch != d.Epoch || i.Binding != binding.Body.ID() || i.Device != b.Device || i.Instance != b.Instance || i.Instance == (w.Nonce{}) {
		return trust
	}
	if d.Live.Body.Sequence != 0 {
		if d.Live.Body.ID() == inc.Body.ID() {
			return nil
		}
		if inc.Body.Sequence < d.Live.Body.Sequence {
			return w.Fail(w.ROLLBACK, "incarnation")
		}
		if inc.Body.Sequence == d.Live.Body.Sequence || !retired && now < d.Live.Body.End {
			return d.conflict(d.Live, inc)
		}
	}
	d.Live = inc
	return nil
}
