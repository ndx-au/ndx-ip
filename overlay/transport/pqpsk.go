// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"crypto/subtle"
	"time"

	w "github.com/ndx-au/ndx-ip/core/wire"
)

// PQPSKPeer identifies an admitted WireGuard peer requiring a post-quantum preshared key.
type PQPSKPeer struct {
	Device w.ID
	WGKey  w.ID
}

// PQPSKUpdate delivers a fresh 32-byte post-quantum WireGuard preshared key for Peer,
// or signals peer invalidation/unavailability when Active is false or Err is non-nil.
// An invalidating update with zero Peer invalidates all admitted peers.
type PQPSKUpdate struct {
	Peer      w.ID
	Key       [32]byte
	ExpiresAt time.Time
	Epoch     uint64
	Active    bool
	Err       error
}

// PQPSKProvider supplies externally negotiated post-quantum WireGuard preshared keys
// for the admitted peer set. Implementations must never fall back to classical WireGuard.
// Watch returns a channel that emits key activations, rotations, or invalidations and
// closes when ctx is canceled or the provider becomes unavailable.
type PQPSKProvider interface {
	Watch(ctx context.Context, peers []PQPSKPeer) (<-chan PQPSKUpdate, error)
}

var zeroPQPSK [32]byte

func isZeroPQPSK(key [32]byte) bool {
	return subtle.ConstantTimeCompare(key[:], zeroPQPSK[:]) == 1
}

// validatePQPSKUpdate enforces strict fail-closed invariants on an incoming PSK update.
func validatePQPSKUpdate(upd PQPSKUpdate, admitted bool, lastEpoch uint64, now time.Time) error {
	if upd.Peer == (w.ID{}) || !admitted {
		return w.Fail(w.DENIED, "unknown PQ-PSK peer")
	}
	if !upd.Active || upd.Err != nil {
		return w.Fail(w.UNAVAILABLE, "PQ-PSK unavailable")
	}
	if isZeroPQPSK(upd.Key) {
		return w.Fail(w.POLICY, "zero PQ-PSK")
	}
	if upd.ExpiresAt.IsZero() || !now.Before(upd.ExpiresAt) {
		return w.Fail(w.STALE, "expired PQ-PSK")
	}
	if upd.Epoch < lastEpoch {
		return w.Fail(w.ROLLBACK, "regressive PQ-PSK epoch")
	}
	return nil
}
