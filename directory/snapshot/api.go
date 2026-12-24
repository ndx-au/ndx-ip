// SPDX-License-Identifier: Apache-2.0

package snapshot

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/directory/consensus"
	"github.com/ndx-au/ndx-ip/directory/state"
	"github.com/ndx-au/ndx-ip/enrollment"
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
	Mode       w.Mode
	RaftID     uint64
	Leader     func() uint64
	CertExpiry func() int64
	Store      *state.Store
	Writer     consensus.Writer
	Viewers    map[[32]byte]w.ID
	Admins     map[[32]byte]bool
}

func (a *API) ServeHTTP(dst http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || r.ProtoMajor != 2 || consensus.Hybrid(*r.TLS) != nil {
		dst.WriteHeader(403)
		return
	}
	id := sha256.Sum256(r.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)
	dst.Header().Set("Cache-Control", "no-store")
	q := r.URL.Query()
	switch r.Method + " " + r.URL.Path {
	case "GET /v3/diagnostics":
		if _, ok := a.Viewers[id]; !ok && !a.Admins[id] {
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
		json.NewEncoder(dst).Encode(map[string]any{"mode": a.Mode, "generation": a.Store.Generation(), "raft_id": a.RaftID, "raft_leader": leader, "admin_count": len(a.Admins), "viewer_count": len(a.Viewers), "cert_not_after_unix": expiry})
	case "POST /v3/records", "POST /v3/rollback":
		if !a.Admins[id] {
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
			dst.WriteHeader(400)
			return
		}
		raw, err := Read(r.Body, false)
		if err != nil {
			dst.WriteHeader(400)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		err = a.Writer.Submit(ctx, state.Mutation{Expected: prior, At: uint64(time.Now().Unix()), Rollback: target, Records: raw})
		if err != nil {
			dst.WriteHeader(409)
			return
		}
		dst.WriteHeader(204)
	case "GET /v3/view", "GET /v3/stream":
		dev, ok := a.Viewers[id]
		if !ok {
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
