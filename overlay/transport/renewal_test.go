// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/internal/testview"
	"github.com/ndx-au/ndx-ip/overlay/service"
)

type helloConn struct {
	net.Conn
	started chan struct{}
	once    sync.Once
}

func (c *helloConn) Write(p []byte) (int, error) {
	c.once.Do(func() { close(c.started) })
	return c.Conn.Write(p)
}

func TestHandshakeAcrossViewUpdate(t *testing.T) {
	p := testview.New(t)
	at := now()
	initial := p.View(t, p.Reader, at-57)
	fresh := p.View(t, p.Reader, at)
	open := func(i int, dev w.ID, view [][]byte) *Engine {
		a, b, err := os.Pipe()
		check(t, err)
		n := p.Network.Nodes[i]
		e, err := OpenView(Config{Device: dev, WG: n.WG, TLS: n.TLS, Pin: p.Network.Pin, Bind: PipeBind(a, b)}, view)
		check(t, err)
		t.Cleanup(func() { e.Close() })
		return e
	}
	server := open(1, p.Ref.Provider, p.View(t, p.Ref.Provider, at))
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	type attempt struct {
		engine   *Engine
		right    net.Conn
		done     chan error
		lifetime context.Context
	}
	start := func() attempt {
		e := open(0, p.Reader, initial)
		view, life := e.SnapshotWithLifetime()
		v, err := view.Authorize(p.Reader, p.Ref, now())
		check(t, err)
		a, b := net.Pipe()
		t.Cleanup(func() { a.Close(); b.Close() })
		left := &helloConn{Conn: a, started: make(chan struct{})}
		done := make(chan error, 1)
		go func() {
			_, err := e.secure(ctx, left, life, &v, false, http2ALPN)
			if err == nil && v.Expires != at+60 {
				t.Error("stale handshake decision")
			}
			done <- err
		}()
		select {
		case <-left.started:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		return attempt{e, b, done, life}
	}
	renewed, gap, bump := start(), start(), start()
	check(t, renewed.engine.ApplyView(fresh))
	p.Advance(t, at)
	check(t, bump.engine.ApplyView(p.View(t, p.Reader, at)))
	if err := <-bump.done; err == nil || bump.lifetime.Err() == nil {
		t.Fatal("handshake survived generation change")
	}
	select {
	case <-gap.lifetime.Done():
	case <-ctx.Done():
		t.Fatal("no expiry")
	}
	_, err := gap.engine.Verify(p.Ref)
	requireCode(t, err, w.STALE)
	check(t, gap.engine.ApplyView(fresh))
	_, err = gap.engine.Verify(p.Ref)
	check(t, err)
	if err := <-gap.done; err == nil {
		t.Fatal("expired handshake recovered")
	}
	table, life := server.SnapshotWithLifetime()
	v, err := table.Incoming(renewed.engine.local.Address, p.Ref, now())
	check(t, err)
	_, err = server.secure(ctx, renewed.right, life, &v, true, http2ALPN)
	check(t, err)
	check(t, <-renewed.done)
}

func TestSameAuthority(t *testing.T) {
	var v service.VerifiedService
	other := v
	other.Expires++
	if !v.SameAuthority(other) {
		t.Fatal("expiry changed authority")
	}
	for _, change := range []func(*service.VerifiedService){
		func(s *service.VerifiedService) { s.Ref.Port++ },
		func(s *service.VerifiedService) { s.Peer.Device[0]++ },
		func(s *service.VerifiedService) { s.Peer.Incarnation[0]++ },
		func(s *service.VerifiedService) { s.Peer.SPKI[0]++ },
		func(s *service.VerifiedService) { s.Peer.Address = netip.IPv6Loopback() },
		func(s *service.VerifiedService) { s.Network[0]++ },
		func(s *service.VerifiedService) { s.Capability[0]++ },
		func(s *service.VerifiedService) { s.Grant[0]++ },
		func(s *service.VerifiedService) { s.Generation++ },
	} {
		other = v
		change(&other)
		if v.SameAuthority(other) {
			t.Fatalf("accepted changed authority: %+v", other)
		}
	}
}
