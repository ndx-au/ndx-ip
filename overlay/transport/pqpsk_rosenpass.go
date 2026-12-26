// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"maps"
	"os"
	"sync"
	"syscall"
	"time"

	w "github.com/ndx-au/ndx-ip/core/wire"
)

const (
	// DefaultRosenpassPollInterval is the default polling cadence for atomic
	// Rosenpass key_out file updates.
	DefaultRosenpassPollInterval = 1 * time.Second
	// DefaultRosenpassMaxAge bounds how long a Rosenpass key_out file remains
	// fresh past its modification timestamp.
	DefaultRosenpassMaxAge = 5 * time.Minute

	maxRosenpassKeyFileBytes = 128
)

// RosenpassFileProvider supplies post-quantum WireGuard preshared keys from
// atomic per-peer key_out files written by an audited external Rosenpass daemon
// (such as the Rust rosenpass daemon or standalone go-rosenpass process).
//
// Each file is opened without following symlinks, verified to be a regular file
// owned by the effective UID with private (0600 or stricter) permissions,
// decoded as either a 32-byte raw PSK or standard base64-encoded 32-byte PSK
// (optional trailing newline), checked non-zero, and bounded by MaxAge.
//
// Per-peer monotonic epoch and file metadata persist across Watch restarts so
// live generation diffing re-emits unchanged active keys at their current epoch
// without regressing to epoch 1, advances epoch on actual rotation, and
// immediately invalidates peers whose key file becomes missing, stale, invalid,
// or zero.
type RosenpassFileProvider struct {
	Files        map[w.ID]string
	PollInterval time.Duration
	MaxAge       time.Duration
	Clock        func() time.Time

	mu    sync.Mutex
	state map[w.ID]*rosenpassPeerMeta
}

var _ PQPSKProvider = (*RosenpassFileProvider)(nil)

type rosenpassPeerMeta struct {
	active  bool
	key     [32]byte
	modTime time.Time
	dev     uint64
	ino     uint64
	epoch   uint64
}

type rosenpassWatcherView struct {
	emitted bool
	active  bool
	epoch   uint64
}

func (p *RosenpassFileProvider) peerStateLocked(id w.ID) *rosenpassPeerMeta {
	if p.state == nil {
		p.state = make(map[w.ID]*rosenpassPeerMeta)
	}
	st, ok := p.state[id]
	if !ok {
		st = &rosenpassPeerMeta{}
		p.state[id] = st
	}
	return st
}

func (p *RosenpassFileProvider) Watch(ctx context.Context, peers []PQPSKPeer) (<-chan PQPSKUpdate, error) {
	p.mu.Lock()
	files := maps.Clone(p.Files)
	p.mu.Unlock()
	interval := p.PollInterval
	if interval <= 0 {
		interval = DefaultRosenpassPollInterval
	}
	maxAge := p.MaxAge
	if maxAge <= 0 {
		maxAge = DefaultRosenpassMaxAge
	}
	clock := p.Clock
	if clock == nil {
		clock = time.Now
	}
	watched := make([]w.ID, len(peers))
	for i, peer := range peers {
		watched[i] = peer.Device
	}
	bufSize := len(watched) * 2
	if bufSize < 2 {
		bufSize = 2
	}
	out := make(chan PQPSKUpdate, bufSize)
	go func() {
		defer close(out)
		views := make(map[w.ID]*rosenpassWatcherView, len(watched))
		for _, id := range watched {
			views[id] = &rosenpassWatcherView{}
		}
		emit := func(upd PQPSKUpdate) bool {
			select {
			case out <- upd:
				return true
			case <-ctx.Done():
				return false
			}
		}
		pollOnce := func() bool {
			at := clock()
			for _, id := range watched {
				if ctx.Err() != nil {
					return false
				}
				view := views[id]
				path := files[id]
				if path == "" {
					p.mu.Lock()
					if ctx.Err() != nil {
						p.mu.Unlock()
						return false
					}
					st := p.peerStateLocked(id)
					wasActive := st.active
					hadPrior := st.epoch > 0
					st.active = false
					p.mu.Unlock()
					needInvalidate := view.active || wasActive || (!view.emitted && hadPrior)
					view.emitted = true
					view.active = false
					if needInvalidate {
						if !emit(PQPSKUpdate{Peer: id, Active: false, Err: w.Fail(w.UNAVAILABLE, "missing Rosenpass key_out path")}) {
							return false
						}
					}
					continue
				}
				key, modTime, dev, ino, err := readRosenpassKeyFile(path, maxAge, at)
				if err != nil {
					p.mu.Lock()
					if ctx.Err() != nil {
						p.mu.Unlock()
						return false
					}
					st := p.peerStateLocked(id)
					wasActive := st.active
					hadPrior := st.epoch > 0
					st.active = false
					p.mu.Unlock()
					needInvalidate := view.active || wasActive || (!view.emitted && hadPrior)
					view.emitted = true
					view.active = false
					if needInvalidate {
						if !emit(PQPSKUpdate{Peer: id, Active: false, Err: err}) {
							return false
						}
					}
					continue
				}
				p.mu.Lock()
				if ctx.Err() != nil {
					p.mu.Unlock()
					return false
				}
				st := p.peerStateLocked(id)
				if st.active && modTime.Before(st.modTime) && at.Before(st.modTime.Add(maxAge)) {
					// Another concurrent Watch already observed a newer key file;
					// avoid regressing persisted state to a stale read.
				} else {
					changed := !st.active || key != st.key || !modTime.Equal(st.modTime) || dev != st.dev || ino != st.ino
					if changed {
						st.epoch++
						st.active = true
						st.key = key
						st.modTime = modTime
						st.dev = dev
						st.ino = ino
					}
				}
				emitEpoch := st.epoch
				emitKey := st.key
				emitExp := st.modTime.Add(maxAge)
				p.mu.Unlock()

				if !view.emitted || !view.active || view.epoch != emitEpoch {
					view.emitted = true
					view.active = true
					view.epoch = emitEpoch
					if !emit(PQPSKUpdate{
						Peer:      id,
						Key:       emitKey,
						ExpiresAt: emitExp,
						Epoch:     emitEpoch,
						Active:    true,
					}) {
						return false
					}
				}
			}
			return true
		}
		if !pollOnce() {
			return
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if !pollOnce() {
					return
				}
			}
		}
	}()
	return out, nil
}

func readRosenpassKeyFile(path string, maxAge time.Duration, at time.Time) (key [32]byte, modTime time.Time, dev uint64, ino uint64, err error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return key, modTime, 0, 0, w.Fail(w.UNAVAILABLE, "open Rosenpass key file: "+err.Error())
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return key, modTime, 0, 0, w.Fail(w.UNAVAILABLE, "stat Rosenpass key file: "+err.Error())
	}
	if !info.Mode().IsRegular() {
		return key, modTime, 0, 0, w.Fail(w.POLICY, "Rosenpass key file must be a regular file")
	}
	if info.Mode().Perm()&0077 != 0 {
		return key, modTime, 0, 0, w.Fail(w.POLICY, "Rosenpass key file must not grant group or other permissions")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		return key, modTime, 0, 0, w.Fail(w.POLICY, "Rosenpass key file owner UID mismatch")
	}
	if info.Size() <= 0 || info.Size() > maxRosenpassKeyFileBytes {
		return key, modTime, 0, 0, w.Fail(w.POLICY, "invalid Rosenpass key file size")
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxRosenpassKeyFileBytes+1))
	if err != nil {
		return key, modTime, 0, 0, w.Fail(w.UNAVAILABLE, "read Rosenpass key file: "+err.Error())
	}
	key, err = decodeRosenpassKey(raw)
	if err != nil {
		return [32]byte{}, modTime, 0, 0, err
	}
	modTime = info.ModTime()
	if !at.Before(modTime.Add(maxAge)) {
		return [32]byte{}, modTime, 0, 0, w.Fail(w.STALE, "stale Rosenpass key file")
	}
	return key, modTime, uint64(st.Dev), uint64(st.Ino), nil
}

func decodeRosenpassKey(raw []byte) ([32]byte, error) {
	var key [32]byte
	if len(raw) == 32 {
		copy(key[:], raw)
	} else {
		trimmed := bytes.TrimRight(raw, "\r\n")
		if len(trimmed) != base64.StdEncoding.EncodedLen(32) {
			return [32]byte{}, w.Fail(w.POLICY, "malformed Rosenpass PSK length")
		}
		decoded, err := base64.StdEncoding.DecodeString(string(trimmed))
		if err != nil || len(decoded) != 32 {
			return [32]byte{}, w.Fail(w.POLICY, "malformed base64 Rosenpass PSK")
		}
		copy(key[:], decoded)
	}
	if isZeroPQPSK(key) {
		return [32]byte{}, w.Fail(w.POLICY, "zero Rosenpass PSK")
	}
	return key, nil
}
