// SPDX-License-Identifier: Apache-2.0

package resolver

import (
	"strings"
	"time"

	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/overlay/admission"
)

type Answer struct {
	admission.Peer
	Services []w.ServiceRecord
	Stale    bool
}

// Snapshot must return the current viewer table, or nil on quarantine.
// The draft manifest has no suffix field. Scope overrides to this network.
type Resolver struct {
	Snapshot      func() *admission.Table
	Suffix        string
	DNSStaleGrace time.Duration
}

func (r Resolver) Discover(name string, now uint64) (Answer, error) { return r.lookup(name, now, true) }
func (r Resolver) Lookup(name string, now uint64) (Answer, error)   { return r.lookup(name, now, false) }

const maxStaleGrace = 300 * time.Second

func (r Resolver) lookup(name string, now uint64, discovery bool) (Answer, error) {
	t := r.Snapshot()
	if t == nil {
		return Answer{}, w.Fail(w.UNAVAILABLE, "no view")
	}
	grace := r.DNSStaleGrace
	if grace < 0 || grace > maxStaleGrace {
		return Answer{}, w.Fail(w.POLICY, "DNS configuration")
	}
	if grace == 0 {
		grace = maxStaleGrace
	}
	stale := t.Current(now) != nil
	if stale && (!discovery || now < t.Expires() || now-t.Expires() >= uint64(grace/time.Second)) {
		return Answer{}, w.Fail(w.STALE, "expired view")
	}
	suffix := strings.TrimSuffix(r.Suffix, ".")
	if suffix == "" {
		suffix = "ndx.internal"
	}
	name = strings.TrimSuffix(name, ".")
	for _, p := range append(t.Peers(), t.Local()) {
		owner := string(p.Label) + "." + string(p.Site) + "." + suffix
		if strings.EqualFold(name, owner) {
			return Answer{p, t.Services(p.Device), stale}, nil
		}
	}
	return Answer{}, w.Fail(w.DENIED, "unknown owner")
}
