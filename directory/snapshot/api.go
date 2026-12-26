// SPDX-License-Identifier: Apache-2.0

package snapshot

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/directory/consensus"
	"github.com/ndx-au/ndx-ip/directory/state"
	"github.com/ndx-au/ndx-ip/enrollment"
	"github.com/ndx-au/ndx-ip/internal/telemetry"
)

var malformed = errors.New("invalid directory transfer")

// Read stages one transfer. PeerView terminates a stream update. Submissions
// end at EOF, including the mandatory AuthorityCheckpoint.
func Read(r io.Reader, stream bool) ([][]byte, error) {
	var out [][]byte
	total := 0
	for {
		var size uint32
		err := binary.Read(r, binary.BigEndian, &size)
		if err == io.EOF && !stream && len(out) > 0 {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		total += 4 + int(size)
		if size == 0 || size > w.MaxWire || len(out) >= 4096 || total > enrollment.MaxBundle {
			return nil, malformed
		}
		raw := make([]byte, size)
		if _, err = io.ReadFull(r, raw); err != nil {
			return nil, err
		}
		rec, err := w.Parse(raw)
		if err != nil {
			return nil, err
		}
		out = append(out, raw)
		if stream && rec.Body.Kind == 40 {
			return out, nil
		}
	}
}
func Write(dst io.Writer, raw [][]byte) error {
	total := 0
	for _, b := range raw {
		total += len(b) + 4
		if len(raw) > 4096 || len(b) == 0 || len(b) > w.MaxWire || total > enrollment.MaxBundle {
			return malformed
		}
		if err := binary.Write(dst, binary.BigEndian, uint32(len(b))); err != nil {
			return err
		}
		if _, err := dst.Write(b); err != nil {
			return err
		}
	}
	return nil
}

type API struct {
	mu                sync.RWMutex
	Mode              w.Mode
	RaftID            uint64
	Leader            func() uint64
	AppliedIndex      func() uint64
	CertExpiry        func() int64
	Logger            *slog.Logger
	Store             *state.Store
	Writer            consensus.Writer
	Viewers           map[[32]byte]w.ID
	Admins            map[[32]byte]bool
	authFailures      atomic.Uint64
	submissionsFailed atomic.Uint64
}

const maxControlBody = 1 << 20

func decodeStrictJSON(dst http.ResponseWriter, body io.ReadCloser, out any) error {
	dec := json.NewDecoder(http.MaxBytesReader(dst, body, maxControlBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return malformed
	}
	return nil
}

func parseSPKIDigest(s string) ([32]byte, error) {
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != 32 || [32]byte(raw) == ([32]byte{}) {
		return [32]byte{}, malformed
	}
	return [32]byte(raw), nil
}

func (a *API) isAdmin(id [32]byte) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.Admins[id]
}

func (a *API) adminCount() int {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return len(a.Admins)
}

// SetAdmins atomically replaces the active admin SPKI set after validating that
// the list is non-empty and contains distinct non-zero 32-byte digests.
func (a *API) SetAdmins(admins [][32]byte) error {
	if len(admins) == 0 {
		return malformed
	}
	next := make(map[[32]byte]bool, len(admins))
	for _, id := range admins {
		if id == ([32]byte{}) || next[id] {
			return malformed
		}
		next[id] = true
	}
	a.mu.Lock()
	a.Admins = next
	a.mu.Unlock()
	return nil
}

// resolveViewer checks dynamic verified IPNodeRecord viewers in Store first,
// falling back to optional static API.Viewers only when not denied in Store.
func (a *API) resolveViewer(id [32]byte) (w.ID, bool) {
	if a.Store != nil {
		if dev, ok := a.Store.Viewer(id); ok {
			return dev, true
		}
	}
	a.mu.RLock()
	dev, ok := a.Viewers[id]
	a.mu.RUnlock()
	if !ok {
		return w.ID{}, false
	}
	if a.Store != nil && a.Store.Denied(dev) {
		return w.ID{}, false
	}
	return dev, true
}

func (a *API) viewerCount() int {
	seen := map[[32]byte]bool{}
	if a.Store != nil {
		for spki := range a.Store.Viewers() {
			seen[spki] = true
		}
	}
	a.mu.RLock()
	for spki, dev := range a.Viewers {
		if a.Store == nil || !a.Store.Denied(dev) {
			seen[spki] = true
		}
	}
	a.mu.RUnlock()
	return len(seen)
}

func (a *API) logWarn(msg string, attrs ...any) {
	if a.Logger != nil {
		a.Logger.Warn(msg, attrs...)
	}
}

func (a *API) metricsFamilies() []telemetry.Family {
	var leader uint64
	var applied uint64
	var expiry int64
	var generation uint64
	if a.Leader != nil {
		leader = a.Leader()
	}
	if a.AppliedIndex != nil {
		applied = a.AppliedIndex()
	}
	if a.CertExpiry != nil {
		expiry = a.CertExpiry()
	}
	if a.Store != nil {
		generation = a.Store.Generation()
	}
	isLeader := a.Mode == 2 && a.RaftID != 0 && leader == a.RaftID
	return []telemetry.Family{
		{
			Name:    "ndx_ipd_mode",
			Help:    "Configured ndx-ipd online mode (1=single-node, 2=Raft HA).",
			Type:    telemetry.GaugeType,
			Samples: []telemetry.Sample{telemetry.UintSample(uint64(a.Mode))},
		},
		{
			Name:    "ndx_ipd_generation",
			Help:    "Current committed signed authority generation.",
			Type:    telemetry.GaugeType,
			Samples: []telemetry.Sample{telemetry.UintSample(generation)},
		},
		{
			Name:    "ndx_ipd_raft_leader_id",
			Help:    "Observed Raft leader voter ID (0 if single-node or no leader).",
			Type:    telemetry.GaugeType,
			Samples: []telemetry.Sample{telemetry.UintSample(leader)},
		},
		{
			Name:    "ndx_ipd_raft_is_leader",
			Help:    "1 if this Mode 2 voter is currently the Raft leader, 0 otherwise.",
			Type:    telemetry.GaugeType,
			Samples: []telemetry.Sample{telemetry.BoolSample(isLeader)},
		},
		{
			Name:    "ndx_ipd_raft_applied_index",
			Help:    "Latest Raft log index applied to the directory store.",
			Type:    telemetry.GaugeType,
			Samples: []telemetry.Sample{telemetry.UintSample(applied)},
		},
		{
			Name:    "ndx_ipd_viewers",
			Help:    "Current number of authorized directory viewer SPKIs.",
			Type:    telemetry.GaugeType,
			Samples: []telemetry.Sample{telemetry.IntSample(int64(a.viewerCount()))},
		},
		{
			Name:    "ndx_ipd_admins",
			Help:    "Current number of authorized directory admin SPKIs.",
			Type:    telemetry.GaugeType,
			Samples: []telemetry.Sample{telemetry.IntSample(int64(a.adminCount()))},
		},
		{
			Name:    "ndx_ipd_cert_not_after_unix",
			Help:    "Unix timestamp when the active TLS server certificate expires.",
			Type:    telemetry.GaugeType,
			Samples: []telemetry.Sample{telemetry.IntSample(expiry)},
		},
		{
			Name:    "ndx_ipd_auth_failures_total",
			Help:    "Total directory HTTP API authentication or authorization rejections.",
			Type:    telemetry.CounterType,
			Samples: []telemetry.Sample{telemetry.UintSample(a.authFailures.Load())},
		},
		{
			Name:    "ndx_ipd_submissions_failed_total",
			Help:    "Total failed directory mutation or control submissions.",
			Type:    telemetry.CounterType,
			Samples: []telemetry.Sample{telemetry.UintSample(a.submissionsFailed.Load())},
		},
	}
}

func (a *API) ServeHTTP(dst http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || r.ProtoMajor != 2 || consensus.Hybrid(*r.TLS) != nil {
		a.authFailures.Add(1)
		dst.WriteHeader(403)
		return
	}
	id := sha256.Sum256(r.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)
	dst.Header().Set("Cache-Control", "no-store")
	q := r.URL.Query()
	switch r.Method + " " + r.URL.Path {
	case "GET /v3/diagnostics":
		if _, ok := a.resolveViewer(id); !ok && !a.isAdmin(id) {
			a.authFailures.Add(1)
			dst.WriteHeader(403)
			return
		}
		var leader uint64
		var expiry int64
		if a.Leader != nil {
			leader = a.Leader()
		}
		if a.CertExpiry != nil {
			expiry = a.CertExpiry()
		}
		dst.Header().Set("Content-Type", "application/json")
		json.NewEncoder(dst).Encode(map[string]any{"mode": a.Mode, "generation": a.Store.Generation(), "raft_id": a.RaftID, "raft_leader": leader, "admin_count": a.adminCount(), "viewer_count": a.viewerCount(), "cert_not_after_unix": expiry})
	case "GET /v3/metrics":
		if _, ok := a.resolveViewer(id); !ok && !a.isAdmin(id) {
			a.authFailures.Add(1)
			dst.WriteHeader(403)
			return
		}
		telemetry.WriteHTTP(dst, a.metricsFamilies())
	case "POST /v3/records", "POST /v3/rollback":
		if !a.isAdmin(id) {
			a.authFailures.Add(1)
			dst.WriteHeader(403)
			return
		}
		prior, err := strconv.ParseUint(q.Get("expected_generation"), 10, 64)
		var target uint64
		if r.URL.Path == "/v3/rollback" && err == nil {
			target, err = strconv.ParseUint(q.Get("target"), 10, 64)
			if target == 0 {
				err = malformed
			}
		}
		if err != nil {
			a.submissionsFailed.Add(1)
			a.logWarn("submission rejected", slog.String("path", r.URL.Path), slog.String("reason", "invalid_query"))
			dst.WriteHeader(400)
			return
		}
		raw, err := Read(r.Body, false)
		if err != nil {
			a.submissionsFailed.Add(1)
			a.logWarn("submission rejected", slog.String("path", r.URL.Path), slog.String("reason", "invalid_body"))
			dst.WriteHeader(400)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		err = a.Writer.Submit(ctx, state.Mutation{Expected: prior, At: uint64(time.Now().Unix()), Rollback: target, Records: raw})
		if err != nil {
			a.submissionsFailed.Add(1)
			a.logWarn("submission failed", slog.String("path", r.URL.Path), slog.String("error", err.Error()))
			dst.WriteHeader(409)
			return
		}
		dst.WriteHeader(204)
	case "POST /v3/mappings":
		if !a.isAdmin(id) {
			a.authFailures.Add(1)
			dst.WriteHeader(403)
			return
		}
		var req struct {
			Mappings *[]enrollment.Mapping `json:"mappings"`
		}
		if err := decodeStrictJSON(dst, r.Body, &req); err != nil || req.Mappings == nil {
			a.submissionsFailed.Add(1)
			dst.WriteHeader(400)
			return
		}
		if err := state.ValidateMappings(*req.Mappings); err != nil {
			a.submissionsFailed.Add(1)
			dst.WriteHeader(400)
			return
		}
		now := uint64(time.Now().Unix())
		if rw, ok := a.Writer.(consensus.RuntimeWriter); ok {
			ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
			defer cancel()
			if err := rw.SubmitMappings(ctx, *req.Mappings, now); err != nil {
				a.submissionsFailed.Add(1)
				a.logWarn("mappings submission failed", slog.String("error", err.Error()))
				dst.WriteHeader(409)
				return
			}
		} else if a.Store != nil {
			if err := a.Store.SetMappings(*req.Mappings, now); err != nil {
				a.submissionsFailed.Add(1)
				dst.WriteHeader(400)
				return
			}
		}
		dst.WriteHeader(204)
	case "POST /v3/admins":
		if !a.isAdmin(id) {
			a.authFailures.Add(1)
			dst.WriteHeader(403)
			return
		}
		var req struct {
			Admins []string `json:"admins"`
		}
		if err := decodeStrictJSON(dst, r.Body, &req); err != nil || len(req.Admins) == 0 {
			a.submissionsFailed.Add(1)
			dst.WriteHeader(400)
			return
		}
		parsed := make([][32]byte, 0, len(req.Admins))
		seen := make(map[[32]byte]bool, len(req.Admins))
		for _, s := range req.Admins {
			d, err := parseSPKIDigest(s)
			if err != nil || seen[d] {
				a.submissionsFailed.Add(1)
				dst.WriteHeader(400)
				return
			}
			seen[d] = true
			parsed = append(parsed, d)
		}
		if rw, ok := a.Writer.(consensus.RuntimeWriter); ok {
			ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
			defer cancel()
			if err := rw.SubmitAdmins(ctx, parsed); err != nil {
				a.submissionsFailed.Add(1)
				a.logWarn("admin rotation failed", slog.String("error", err.Error()))
				dst.WriteHeader(409)
				return
			}
		} else if err := a.SetAdmins(parsed); err != nil {
			a.submissionsFailed.Add(1)
			dst.WriteHeader(400)
			return
		}
		dst.WriteHeader(204)
	case "POST /v3/voters":
		if !a.isAdmin(id) {
			a.authFailures.Add(1)
			dst.WriteHeader(403)
			return
		}
		if a.Mode != 2 {
			a.submissionsFailed.Add(1)
			dst.WriteHeader(400)
			return
		}
		mw, ok := a.Writer.(consensus.MembershipWriter)
		if !ok {
			a.submissionsFailed.Add(1)
			dst.WriteHeader(400)
			return
		}
		var req struct {
			Action string `json:"action"`
			ID     uint64 `json:"id"`
			Host   string `json:"host"`
			Pin    string `json:"pin"`
		}
		if err := decodeStrictJSON(dst, r.Body, &req); err != nil || req.ID == 0 {
			a.submissionsFailed.Add(1)
			dst.WriteHeader(400)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		switch req.Action {
		case "add":
			pin, err := parseSPKIDigest(req.Pin)
			if err != nil || req.Host == "" {
				a.submissionsFailed.Add(1)
				dst.WriteHeader(400)
				return
			}
			if err := mw.AddVoter(ctx, consensus.Voter{ID: req.ID, Host: req.Host, Pin: pin}); err != nil {
				a.submissionsFailed.Add(1)
				a.logWarn("voter add failed", slog.Uint64("voter_id", req.ID), slog.String("error", err.Error()))
				dst.WriteHeader(409)
				return
			}
		case "remove":
			if req.Host != "" || req.Pin != "" {
				a.submissionsFailed.Add(1)
				dst.WriteHeader(400)
				return
			}
			if err := mw.RemoveVoter(ctx, req.ID); err != nil {
				a.submissionsFailed.Add(1)
				a.logWarn("voter remove failed", slog.Uint64("voter_id", req.ID), slog.String("error", err.Error()))
				dst.WriteHeader(409)
				return
			}
		default:
			a.submissionsFailed.Add(1)
			dst.WriteHeader(400)
			return
		}
		dst.WriteHeader(204)
	case "GET /v3/view", "GET /v3/stream":
		dev, ok := a.resolveViewer(id)
		if !ok {
			a.authFailures.Add(1)
			dst.WriteHeader(403)
			return
		}
		var minimum uint64
		if q.Has("minimum_generation") {
			n, err := strconv.ParseUint(q.Get("minimum_generation"), 10, 64)
			if err != nil {
				dst.WriteHeader(400)
				return
			}
			minimum = n
		}
		dst.Header().Set("Content-Type", "application/octet-stream")
		started := false
		err := a.Subscribe(r.Context(), dev, minimum, func(raw [][]byte) error {
			started = true
			if err := Write(dst, raw); err != nil {
				return err
			}
			if r.URL.Path == "/v3/view" {
				return io.EOF
			}
			return http.NewResponseController(dst).Flush()
		})
		if !started && err != nil && err != io.EOF && !errors.Is(err, context.Canceled) {
			a.logWarn("view stream failed", slog.String("path", r.URL.Path), slog.String("error", err.Error()))
			dst.WriteHeader(503)
		}
	default:
		dst.WriteHeader(404)
	}
}

func (a *API) Subscribe(ctx context.Context, dev w.ID, minimum uint64, apply func([][]byte) error) error {
	var c enrollment.Cursor
	for {
		read, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := a.Writer.Barrier(read)
		cancel()
		if err != nil {
			return err
		}
		raw, next, changed, err := a.Store.View(dev, minimum, uint64(time.Now().Unix()), c)
		if err != nil {
			return err
		}
		if err = apply(raw); err != nil {
			return err
		}
		c = next
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		case <-time.After(30 * time.Second):
		}
	}
}

// Follow feeds complete transfers to an independently verifying consumer.
func Follow(ctx context.Context, client *http.Client, url string, apply func([][]byte) error) error {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnauthorized {
		return w.Fail(w.TRUST, "directory stream authorization")
	}
	if resp.ProtoMajor != 2 || resp.TLS == nil || consensus.Hybrid(*resp.TLS) != nil {
		return w.Fail(w.TRUST, "directory stream TLS")
	}
	if resp.StatusCode != 200 {
		return malformed
	}
	for {
		raw, err := Read(resp.Body, true)
		if err != nil {
			return err
		}
		if err = apply(raw); err != nil {
			return err
		}
	}
}
