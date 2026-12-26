// SPDX-License-Identifier: Apache-2.0

package broker

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/enrollment"
	"github.com/ndx-au/ndx-ip/overlay/service"
	"github.com/ndx-au/ndx-ip/overlay/transport"
)

type countingListener struct {
	service.Listener
	accepts atomic.Uint64
}

func (l *countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.accepts.Add(1)
	}
	return c, err
}

func TestBrokerPoolReuseIsolationEvictionAndBounds(t *testing.T) {
	start := uint64(time.Now().Unix()) - 10
	n, err := enrollment.Init(start)
	check(t, err)
	readerID, err := n.Enroll("default", "reader", start)
	check(t, err)
	provID, err := n.Enroll("default", "provider", start)
	check(t, err)

	// Register three distinct services on provider:
	// 1. inventory:443 (C1 read) — default service
	// 2. metrics:8443 (C1 read)
	// 3. control:8444 (C2 invoke)
	check(t, n.AddService("provider", "metrics", 8443, start))
	check(t, n.AddServiceSpec("provider", "control", 8444, w.Verbs{"invoke"}, 2, start))
	check(t, n.Grant("reader", "provider", start))                                             // grant[0]: inventory
	check(t, n.GrantService("reader", "provider", "metrics", start))                           // grant[1]: metrics
	check(t, n.GrantServiceSpec("reader", "provider", "control", w.Verbs{"invoke"}, 2, start)) // grant[2]: control

	initPin := n.Pin
	bundle1, err := n.Build(start)
	check(t, err)

	a, b, err := os.Pipe()
	check(t, err)
	c, d, err := os.Pipe()
	check(t, err)
	readerBind := transport.PipeBind(a, d)
	provBind := transport.PipeBind(c, b)

	readerEng, err := transport.Open(transport.Config{
		Device: w.ID(readerID), WG: n.Nodes[0].WG, TLS: n.Nodes[0].TLS, Pin: initPin,
		Bind: readerBind, Endpoints: map[w.ID]netip.AddrPort{w.ID(provID): readerBind.Endpoint()},
	}, bundle1)
	check(t, err)
	t.Cleanup(func() { readerEng.Close() })

	provEng, err := transport.Open(transport.Config{
		Device: w.ID(provID), WG: n.Nodes[1].WG, TLS: n.Nodes[1].TLS, Pin: initPin,
		Bind: provBind, Endpoints: map[w.ID]netip.AddrPort{w.ID(readerID): provBind.Endpoint()},
	}, bundle1)
	check(t, err)
	t.Cleanup(func() { provEng.Close() })

	invRef := service.ServiceRef{Provider: w.ID(provID), Name: "inventory", Action: "read", Protocol: 6, Port: 443, Class: 1}
	metRef := service.ServiceRef{Provider: w.ID(provID), Name: "metrics", Action: "read", Protocol: 6, Port: 8443, Class: 1}
	ctlRef := service.ServiceRef{Provider: w.ID(provID), Name: "control", Action: "invoke", Protocol: 6, Port: 8444, Class: 2}

	startSvc := func(ref service.ServiceRef, reply string) *countingListener {
		l, err := provEng.Listen(ref)
		check(t, err)
		cl := &countingListener{Listener: l}
		srv := &http.Server{Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			_, _ = rw.Write([]byte(reply))
		})}
		go srv.Serve(cl)
		t.Cleanup(func() { srv.Close(); l.Close() })
		return cl
	}
	invL := startSvc(invRef, "inv-ok")
	metL := startSvc(metRef, "met-ok")
	ctlL := startSvc(ctlRef, "ctl-ok")

	s := New(readerEng)
	s.Pool = PoolConfig{MaxEntries: 2, MaxIdleConnsPerEntry: 2, IdleTimeout: 30 * time.Second}

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	ipc := &injected{ctx: ctx, cancel: cancel, ch: make(chan net.Conn, 8)}
	go s.Serve(ctx, ipc)
	client := NewClientDialer(ipc.dial)
	defer client.Close()

	invCall := Call{Name: owner, ServiceName: "inventory", Action: "read", Consequence: 1}
	metCall := Call{Name: owner, ServiceName: "metrics", Action: "read", Consequence: 1}
	ctlCall := Call{Name: owner, ServiceName: "control", Action: "invoke", Consequence: 2, Method: "POST", OperationID: "op-1", Path: "/run", Body: []byte(`{"ok":true}`)}

	// 1. Same (capability, generation, ref) reuses ONE pooled HTTP/2 connection across sequential + concurrent RPCs!
	for range 4 {
		res, err := client.Call(ctx, invCall)
		check(t, err)
		if res.Status != 200 || string(res.Body) != "inv-ok" {
			t.Fatalf("unexpected inv response: %+v", res)
		}
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := client.Call(ctx, invCall)
			if err != nil || res.Status != 200 || string(res.Body) != "inv-ok" {
				t.Errorf("concurrent inv call failed: err=%v res=%+v", err, res)
			}
		}()
	}
	wg.Wait()
	if got := s.poolDials.Load(); got != 1 {
		t.Fatalf("expected 1 pooled dial across 8 same-capability calls, got %d", got)
	}
	if got := invL.accepts.Load(); got != 1 {
		t.Fatalf("expected 1 overlay TLS accept on inventory server, got %d", got)
	}
	if got := s.poolSize(); got != 1 {
		t.Fatalf("expected pool size 1, got %d", got)
	}

	// 2. Cross-capability / cross-service / cross-class isolation: metrics (C1) and control (C2) MUST NEVER reuse inventory's connection!
	res, err := client.Call(ctx, metCall)
	check(t, err)
	if res.Status != 200 || string(res.Body) != "met-ok" {
		t.Fatalf("unexpected met response: %+v", res)
	}
	if got := s.poolDials.Load(); got != 2 || metL.accepts.Load() != 1 || s.poolSize() != 2 {
		t.Fatalf("metrics did not open isolated transport: dials=%d metAccepts=%d pool=%d", s.poolDials.Load(), metL.accepts.Load(), s.poolSize())
	}
	// Repeat metrics -> reuses metrics transport (still 2 total dials).
	res, err = client.Call(ctx, metCall)
	check(t, err)
	if s.poolDials.Load() != 2 || metL.accepts.Load() != 1 {
		t.Fatalf("metrics repeat call did not reuse its own transport: dials=%d metAccepts=%d", s.poolDials.Load(), metL.accepts.Load())
	}

	// 3. Bounded pool capacity (MaxEntries=2): calling C2 control opens a 3rd isolated transport and evicts oldest (inventory)!
	res, err = client.Call(ctx, ctlCall)
	check(t, err)
	if res.Status != 200 || string(res.Body) != "ctl-ok" {
		t.Fatalf("unexpected ctl response: %+v", res)
	}
	if got := s.poolDials.Load(); got != 3 || ctlL.accepts.Load() != 1 {
		t.Fatalf("control C2 did not open isolated transport: dials=%d ctlAccepts=%d", got, ctlL.accepts.Load())
	}
	if got := s.poolSize(); got != 2 {
		t.Fatalf("pool exceeded MaxEntries=2: got %d", got)
	}

	// 4. Generation bump revoking metrics capability MUST immediately evict ALL gen-1 pooled transports,
	// fail closed on revoked metrics, and force a fresh gen-2 transport for surviving inventory!
	metCapRec, err := w.Parse(n.Grants[1].Capability)
	check(t, err)
	n.Grants = []enrollment.Grant{n.Grants[0], n.Grants[2]}
	n.Pin.Denied = append(slices.Clone(n.Pin.Denied), metCapRec.Body.ID())
	slices.SortFunc(n.Pin.Denied, func(x, y w.ID) int { return bytes.Compare(x[:], y[:]) })
	bundle2, err := n.Build(start + 1)
	check(t, err)

	check(t, provEng.ApplyBundle(bundle2))
	check(t, readerEng.ApplyBundle(bundle2))

	// context.AfterFunc(lifetime, ...) must evict all gen-1 entries immediately!
	deadline := time.Now().Add(2 * time.Second)
	for s.poolSize() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := s.poolSize(); got != 0 {
		t.Fatalf("gen-1 pool entries not evicted on generation bump: pool=%d", got)
	}

	// Revoked metrics call must fail closed (DENIED / 403).
	if _, err := client.Call(ctx, metCall); err == nil {
		t.Fatal("revoked metrics call succeeded after generation bump")
	}

	// Surviving inventory call in gen 2 must open a FRESH gen-2 transport (dials 3 -> 4), then reuse it (stays 4)!
	dialsBeforeGen2 := s.poolDials.Load()
	res, err = client.Call(ctx, invCall)
	check(t, err)
	if res.Status != 200 || string(res.Body) != "inv-ok" {
		t.Fatalf("gen-2 inventory call failed: %+v", res)
	}
	if got := s.poolDials.Load(); got != dialsBeforeGen2+1 {
		t.Fatalf("gen-2 call reused old-generation transport instead of fresh gen-2 dial: dials=%d want %d", got, dialsBeforeGen2+1)
	}
	res, err = client.Call(ctx, invCall)
	check(t, err)
	if got := s.poolDials.Load(); got != dialsBeforeGen2+1 {
		t.Fatalf("second gen-2 call did not reuse gen-2 pooled transport: dials=%d", got)
	}

	// 5. Pool.Disable control: when disabled, every call opens a fresh transport/connection.
	s2 := New(readerEng)
	s2.Pool.Disable = true
	ipc2 := &injected{ctx: ctx, cancel: cancel, ch: make(chan net.Conn, 4)}
	go s2.Serve(ctx, ipc2)
	client2 := NewClientDialer(ipc2.dial)
	defer client2.Close()
	for range 3 {
		res, err := client2.Call(ctx, invCall)
		check(t, err)
		if res.Status != 200 {
			t.Fatalf("disabled-pool call failed: %+v", res)
		}
	}
	if got := s2.poolDials.Load(); got != 3 || s2.poolSize() != 0 {
		t.Fatalf("disabled pool unexpectedly pooled connections: dials=%d pool=%d", got, s2.poolSize())
	}

	// 6. Server.Close() immediately evicts and closes all pooled entries.
	check(t, s.Close())
	if got := s.poolSize(); got != 0 {
		t.Fatalf("Server.Close() left %d pooled entries", got)
	}
}
