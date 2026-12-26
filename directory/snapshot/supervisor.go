// SPDX-License-Identifier: Apache-2.0

package snapshot

import (
	"context"
	"crypto/tls"
	"errors"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	w "github.com/ndx-au/ndx-ip/core/wire"
)

type Status struct {
	ActiveStream                                  string
	Generation                                    uint64
	LastUpdateUnix                                int64
	Stale                                         bool
	Failovers, ConsecutiveErrors, RenewalFailures uint64
	LastError                                     string
}

// Supervisor follows a fixed list of trusted origins. Configure before Run.
// Seed MinimumGeneration from the durable pin. Apply must verify and persist
// each view before returning success, including on the first connection.
type Supervisor struct {
	Streams           []string
	MinimumGeneration uint64
	StallTimeout      time.Duration
	After             func(time.Duration) <-chan time.Time
	mu                sync.Mutex
	status            Status
	expires           uint64
}

func (s *Supervisor) Diagnostics() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.status
	d.Stale = uint64(time.Now().Unix()) >= s.expires
	return d
}

func (s *Supervisor) endpoints() ([]*url.URL, uint64, error) {
	floor := max(s.MinimumGeneration, s.Diagnostics().Generation)
	if len(s.Streams) == 0 || s.StallTimeout < 0 {
		return nil, 0, malformed
	}
	var urls []*url.URL
	for _, raw := range s.Streams {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || strings.HasSuffix(u.Host, ":") {
			return nil, 0, malformed
		}
		if u.Port() != "" {
			p, err := strconv.ParseUint(u.Port(), 10, 16)
			if err != nil || p == 0 {
				return nil, 0, malformed
			}
		}
		q, err := url.ParseQuery(u.RawQuery)
		if err != nil {
			return nil, 0, malformed
		}
		for _, v := range q["minimum_generation"] {
			n, err := strconv.ParseUint(v, 10, 64)
			if err != nil {
				return nil, 0, malformed
			}
			floor = max(floor, n)
		}
		urls = append(urls, u)
	}
	return urls, floor, nil
}

func terminal(err error) bool {
	if x, ok := errors.AsType[*w.Error](err); ok {
		switch x.Code {
		case w.ROLLBACK, w.REVOKED, w.EQUIVOCATION, w.TRUST:
			return true
		}
	}
	_, bad := errors.AsType[*tls.CertificateVerificationError](err)
	return bad
}

// Run stops on any rejected update or trust failure. Only one Run may be
// active. Cancellation returns nil. Diagnostics never include query strings.
func (s *Supervisor) Run(ctx context.Context, client *http.Client, apply func([][]byte) error) error {
	urls, floor, err := s.endpoints()
	if err != nil {
		return err
	}
	if client == nil || apply == nil {
		return malformed
	}
	hc := *client
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	timeout := s.StallTimeout
	if timeout == 0 {
		timeout = 50 * time.Second
	}
	after := s.After
	if after == nil {
		after = time.After
	}
	const initial = 250 * time.Millisecond
	delay := initial
	for i := 0; ctx.Err() == nil; i = (i + 1) % len(urls) {
		u := urls[i]
		q := u.Query()
		q.Set("minimum_generation", strconv.FormatUint(floor, 10))
		u.RawQuery = q.Encode()
		attempt, cancel := context.WithCancel(ctx)
		timer := time.AfterFunc(timeout, cancel)
		rejected := false
		err = Follow(attempt, &hc, u.String(), func(raw [][]byte) error {
			if !timer.Stop() {
				return context.DeadlineExceeded
			}
			rejected = true
			rec, e := w.Parse(raw[len(raw)-1])
			if e != nil {
				return e
			}
			view, ok := rec.Body.Fields.(w.PeerView)
			if !ok {
				return malformed
			}
			if uint64(view.Generation) < floor {
				return w.Fail(w.ROLLBACK, "directory generation")
			}
			if e = apply(raw); e != nil {
				return e
			}
			rejected = false
			floor = uint64(view.Generation)
			delay = initial
			s.mu.Lock()
			s.status = Status{ActiveStream: u.Scheme + "://" + u.Host + u.EscapedPath(), Generation: floor, LastUpdateUnix: time.Now().Unix(), Failovers: s.status.Failovers, RenewalFailures: s.status.RenewalFailures}
			s.expires = rec.Body.End
			s.mu.Unlock()
			timer.Reset(timeout)
			return nil
		})
		timer.Stop()
		cancel()
		fatal := rejected || terminal(err)
		s.mu.Lock()
		s.status.ActiveStream = ""
		if fatal || ctx.Err() == nil {
			s.status.ConsecutiveErrors++
			s.status.RenewalFailures++
			s.status.LastError = "directory stream interrupted"
			if fatal {
				s.status.LastError = "directory trust or activation failure"
				s.expires = 0
			}
		}
		s.mu.Unlock()
		if fatal {
			return err
		}
		if ctx.Err() != nil {
			break
		}
		select {
		case <-ctx.Done():
			return nil
		case <-after(delay - rand.N(delay/5)):
			delay = min(2*delay, 15*time.Second)
			if len(urls) > 1 {
				s.mu.Lock()
				s.status.Failovers++
				s.mu.Unlock()
			}
		}
	}
	return nil
}
