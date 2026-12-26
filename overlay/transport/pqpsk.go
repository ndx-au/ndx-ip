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
//
// Engine may restart Watch across generation bumps when the admitted peer set changes.
// Implementations must preserve monotonic per-peer Epoch values across Watch restarts:
// re-emitting an unchanged active peer's key at its current monotonic Epoch (never
// regressing below a previously emitted Epoch), advancing Epoch on actual key rotation,
// and immediately emitting an invalidating update (Active: false or non-nil Err) if a
// previously active peer's key becomes missing, invalid, stale, or zero.
type PQPSKProvider interface {
	Watch(ctx context.Context, peers []PQPSKPeer) (<-chan PQPSKUpdate, error)
}

var zeroPQPSK [32]byte

func isZeroPQPSK(key [32]byte) bool {
	return subtle.ConstantTimeCompare(key[:], zeroPQPSK[:]) == 1
}

func samePQPSK(a, b [32]byte) bool {
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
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
