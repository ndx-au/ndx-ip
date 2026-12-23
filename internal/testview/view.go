// SPDX-License-Identifier: Apache-2.0

// Package testview issues signed online views for integration tests.
package testview

import (
	"testing"
	"time"

	"github.com/ndx-au/ndx-ip/core/crypto"
	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/enrollment"
	"github.com/ndx-au/ndx-ip/overlay/service"
)

type Pair struct {
	Network *enrollment.Network
	Reader  w.ID
	Ref     service.ServiceRef
	zone    *enrollment.Zone
	key     crypto.KeyPair
	cursors map[w.ID]enrollment.Cursor
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func New(t *testing.T) *Pair {
	at := uint64(time.Now().Unix()) - 120
	n, err := enrollment.Init(at)
	check(t, err)
	a, err := n.Enroll("default", "reader", at)
	check(t, err)
	b, err := n.Enroll("default", "provider", at)
	check(t, err)
	check(t, n.Grant("reader", "provider", at))
	n.Pin.OnlineMode = 1
	key, err := crypto.NewEd25519FromSeed(n.Offline)
	check(t, err)
	p := &Pair{cursors: make(map[w.ID]enrollment.Cursor), Network: n, Reader: w.ID(a), Ref: service.ServiceRef{Provider: w.ID(b), Name: "inventory", Action: "read", Class: 1, Protocol: 6, Port: 443}, key: key}
	p.Advance(t, at)
	return p
}

func (p *Pair) Advance(t *testing.T, at uint64) {
	pin := p.Network.Pin
	gen := uint64(1)
	if p.zone != nil {
		gen = p.zone.Pin.Generation + 1
		pin = p.zone.Pin
	}
	raw, err := p.Network.OnlineRecords(1, gen, pin.Checkpoint, nil, at)
	check(t, err)
	p.zone, err = enrollment.VerifyZone(raw, pin, at)
	check(t, err)
}

func (p *Pair) View(t *testing.T, dev w.ID, at uint64) [][]byte {
	raw, cursor, err := p.zone.Publish(p.key, dev, at, p.cursors[dev])
	p.cursors[dev] = cursor
	check(t, err)
	return raw
}
