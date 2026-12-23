// SPDX-License-Identifier: Apache-2.0

package broker

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"os"
	"testing"
	"time"

	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/internal/testview"
	"github.com/ndx-au/ndx-ip/overlay/transport"
)

func TestCallAcrossViewUpdate(t *testing.T) {
	p := testview.New(t)
	a, b, err := os.Pipe()
	check(t, err)
	c, d, err := os.Pipe()
	check(t, err)
	at := uint64(time.Now().Unix())
	open := func(i int, dev, peer w.ID, bind *transport.LocalBind) *transport.Engine {
		v := p.Network.Nodes[i]
		e, err := transport.OpenView(transport.Config{Device: dev, WG: v.WG, TLS: v.TLS, Pin: p.Network.Pin, Bind: bind, Endpoints: map[w.ID]netip.AddrPort{peer: bind.Endpoint()}}, p.View(t, dev, at-20))
		check(t, err)
		t.Cleanup(func() { e.Close() })
		return e
	}
	e := open(0, p.Reader, p.Ref.Provider, transport.PipeBind(a, d))
	peer := open(1, p.Ref.Provider, p.Reader, transport.PipeBind(c, b))
	l, err := peer.Listen(p.Ref)
	check(t, err)
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		select {
		case <-release:
			w.Write([]byte("complete"))
		case <-r.Context().Done():
		}
	})}
	defer srv.Close()
	go srv.Serve(l)
	s := New(e)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	ipc := &injected{ctx: ctx, cancel: cancel, ch: make(chan net.Conn)}
	go s.Serve(ctx, ipc)
	client := NewClientDialer(ipc.dial)
	defer client.Close()
	for _, bump := range []bool{false, true} {
		done := make(chan error, 1)
		go func() {
			r, err := client.Call(ctx, inventory)
			if err == nil && string(r.Body) != "complete" {
				t.Error("incomplete response")
			}
			done <- err
		}()
		select {
		case <-started:
		case err := <-done:
			t.Fatal("early return", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		if bump {
			p.Advance(t, at)
		}
		before := e.Snapshot()
		check(t, e.ApplyView(p.View(t, p.Reader, at)))
		if !bump {
			if e.Snapshot().Expires() <= before.Expires() {
				t.Fatal("no renewal")
			}
			release <- struct{}{}
			check(t, <-done)
		} else {
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("call survived generation change")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("call still active")
			}
		}
	}
}
