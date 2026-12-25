// SPDX-License-Identifier: Apache-2.0

package broker

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/ndx-au/ndx-ip/core/crypto"
	"github.com/ndx-au/ndx-ip/core/identity"
	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/enrollment"
	"github.com/ndx-au/ndx-ip/internal/testview"
	"github.com/ndx-au/ndx-ip/overlay/service"
	"github.com/ndx-au/ndx-ip/overlay/transport"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

const owner = "provider.default.ndx.internal"

var inventory = Call{Name: owner, ServiceName: "inventory", Action: "read", Consequence: 1}

type injected struct {
	ch     chan net.Conn
	ctx    context.Context
	cancel context.CancelFunc
}

func (l *injected) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.ctx.Done():
		return nil, net.ErrClosed
	}
}
func (l *injected) Close() error   { l.cancel(); return nil }
func (l *injected) Addr() net.Addr { return &net.UnixAddr{Net: "unix"} }
func (l *injected) dial(ctx context.Context) (net.Conn, error) {
	a, b := net.Pipe()
	select {
	case l.ch <- a:
		return b, nil
	case <-ctx.Done():
		a.Close()
		b.Close()
		return nil, ctx.Err()
	}
}

// Use the socket descriptor directly in sandboxes that restrict getsockopt.
type ipcConn struct{ *os.File }

func (c ipcConn) Read(p []byte) (int, error) {
	n, e := c.File.Read(p)
	if errors.Is(e, os.ErrDeadlineExceeded) {
		return n, os.ErrDeadlineExceeded
	}
	return n, e
}

func (ipcConn) LocalAddr() net.Addr  { return &net.UnixAddr{Net: "unix"} }
func (ipcConn) RemoteAddr() net.Addr { return &net.UnixAddr{Net: "unix"} }

// The child receives only one connected Unix descriptor. It has no enrollment state.
func TestIsolatedClient(t *testing.T) {
	if os.Getenv("NDX_TEST_CLIENT") != "1" {
		return
	}
	check(t, syscall.SetNonblock(3, true))
	conn := ipcConn{os.NewFile(3, "ipc")}
	var used atomic.Bool
	c := NewClientDialer(func(context.Context) (net.Conn, error) {
		if used.Swap(true) {
			return nil, net.ErrClosed
		}
		return conn, nil
	})
	defer c.Close()
	me, err := c.Identity()
	check(t, err)
	a, err := c.Resolve(t.Context(), owner)
	check(t, err)
	if me.Device == (w.ID{}) || a.Stale || len(a.Services) != 1 || a.Services[0].Name != "inventory" {
		t.Fatal("discovery")
	}
	id, err := identity.ParseDeviceID(a.DeviceID)
	check(t, err)
	ref := service.ServiceRef{Provider: w.ID(id), Name: "inventory", Action: "read", Protocol: 6, Port: 443, Class: 1}
	v, err := c.Verify(ref)
	check(t, err)
	if v.Capability == (w.ID{}) || v.Grant == (w.ID{}) || v.Ref != ref || v.Generation != 1 {
		t.Fatal("decision")
	}
	if conn, _, err := c.Dial(t.Context(), ref); conn != nil || err == nil {
		t.Fatal("raw stream")
	}
	result, err := c.Call(t.Context(), inventory)
	check(t, err)
	if result.Status != 200 || result.Headers.Get("X-Service") != "inventory" || string(result.Body) != "inventory" {
		t.Fatal(result)
	}
}

func TestBroker(t *testing.T)      { testBroker(t, false) }
func TestBrokerWrite(t *testing.T) { testBroker(t, true) }

func writeGrant(t *testing.T, n *enrollment.Network) {
	provider := &n.Nodes[1]
	g := &n.Grants[0]
	sign := func(raw *[]byte, seed []byte, policy w.Policy, change func(any) any) w.ID {
		r, err := w.Parse(*raw)
		check(t, err)
		r.Body.Fields = change(r.Body.Fields)
		key, err := crypto.FromSeed(policy, seed)
		check(t, err)
		r, err = key.Sign(r.Body)
		check(t, err)
		*raw, err = r.Marshal()
		check(t, err)
		return r.Body.ID()
	}
	svc := sign(&provider.Service, provider.Seed, 1, func(x any) any {
		s := x.(w.ServiceRecord)
		s.Class = 2
		s.Actions = w.Verbs{"invoke"}
		return s
	})
	var limits w.Scope
	cert := sign(&g.Cert, n.Seed, 4, func(x any) any {
		c := x.(w.SiteAuthorityCert)
		c.Ceiling.Actions = w.Verbs{"invoke"}
		c.Ceiling.Consequence = 2
		limits = c.Ceiling
		return c
	})
	lease := sign(&g.Lease, n.Seed, 4, func(x any) any {
		l := x.(w.AuthorityLease)
		l.Cert = cert
		l.Ceiling = limits
		return l
	})
	grant := sign(&g.Grant, n.Sites[0].Seed, 1, func(x any) any {
		r := x.(w.ServiceGrant)
		r.Lease = lease
		r.Service = svc
		r.Limits = limits
		return r
	})
	sign(&g.Capability, n.Sites[0].Seed, 1, func(x any) any {
		c := x.(w.IPCapability)
		c.Base.Lease = lease
		c.Base.Limits = limits
		c.Service = svc
		c.Grant = grant
		return c
	})
}

func testBroker(t *testing.T, write bool) {
	start := uint64(time.Now().Unix()) - 10
	n, err := enrollment.Init(start)
	check(t, err)
	reader, err := n.Enroll("default", "reader", start)
	check(t, err)
	provider, err := n.Enroll("default", "provider", start)
	check(t, err)
	check(t, n.Grant("reader", "provider", start))
	if write {
		writeGrant(t, n)
	}
	bundle, err := n.Build(start)
	check(t, err)
	a, b, err := os.Pipe()
	check(t, err)
	c, d, err := os.Pipe()
	check(t, err)
	open := func(i int, id, peer identity.DeviceID, bind *transport.LocalBind) *transport.Engine {
		node := n.Nodes[i]
		e, err := transport.Open(transport.Config{Device: w.ID(id), WG: node.WG, TLS: node.TLS, Pin: n.Pin, Bind: bind, Endpoints: map[w.ID]netip.AddrPort{w.ID(peer): bind.Endpoint()}}, bundle)
		check(t, err)
		t.Cleanup(func() { e.Close() })
		return e
	}
	e := open(0, reader, provider, transport.PipeBind(a, d))
	peer := open(1, provider, reader, transport.PipeBind(c, b))
	ref := service.ServiceRef{Provider: w.ID(provider), Name: "inventory", Action: "read", Protocol: 6, Port: 443, Class: 1}
	op := Call{Name: owner, ServiceName: "inventory", Action: "invoke", Consequence: 2, Method: "POST", OperationID: "job:1", Path: "/ops/v1/invocations", Body: []byte(`{"value":1}`)}
	if write {
		ref.Action, ref.Class = op.Action, op.Consequence
	}
	pl, err := peer.Listen(ref)
	check(t, err)
	active := make(chan struct{}, 1)
	var count atomic.Int32
	srv := &http.Server{Handler: http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
		if write {
			body, err := io.ReadAll(r.Body)
			if err != nil || r.ProtoMajor != 2 || r.TLS == nil || r.TLS.CurveID != tls.X25519MLKEM768 || r.Method != "POST" || r.URL.Path != op.Path || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-Ndx-Operation-Id") != op.OperationID {
				t.Error("write transport or headers")
			}
			count.Add(1)
			out.Write(body)
			return
		}
		if r.ProtoMajor != 2 || r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || r.TLS.CurveID != tls.X25519MLKEM768 || r.URL.Path != "/inventory" || r.Method != "GET" {
			t.Error("transport or route")
			return
		}
		out.Header().Set("X-Service", "inventory")
		switch count.Add(1) {
		case 1:
			io.WriteString(out, "inventory")
		case 2:
			out.Write(make([]byte, maxBody+1))
		default:
			io.WriteString(out, "partial")
			out.(http.Flusher).Flush()
			active <- struct{}{}
			<-r.Context().Done()
		}
	})}
	defer srv.Close()
	go srv.Serve(pl)
	s := New(e)
	s.Diagnostics = func() Status { return Status{Generation: 8, RelayConnected: true, GrantExpiresUnix: 99} }
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	l := &injected{ch: make(chan net.Conn, 2)}
	l.ctx, l.cancel = context.WithCancel(ctx)
	go s.Serve(ctx, l)
	client := NewClientDialer(l.dial)
	if d, err := client.Diagnostics(ctx); err != nil || d.Generation != 8 || !d.RelayConnected || d.GrantExpiresUnix != 99 {
		t.Fatal(d, err)
	}
	defer client.Close()

	reject := func(c Call) {
		t.Helper()
		raw, err := json.Marshal(c)
		check(t, err)
		req := httptest.NewRequest("POST", prefix+"call", bytes.NewReader(raw))
		req.Header.Set(nonceHeader, s.issue())
		out := httptest.NewRecorder()
		s.ServeHTTP(out, req)
		if out.Code != 403 {
			t.Fatal("unexpected status", out.Code, c.Path)
		}
	}
	if write {
		for _, change := range []func(*Call){
			func(c *Call) { c.OperationID = "" }, func(c *Call) { c.OperationID = "a b" }, func(c *Call) { c.OperationID = strings.Repeat("a", 129) },
			func(c *Call) { c.Method = "GET" }, func(c *Call) { c.Method = "PUT" }, func(c *Call) { c.ContentType = "text/plain" },
			func(c *Call) { c.Body = make([]byte, 256<<10+1) }, func(c *Call) { c.Action = "read" }, func(c *Call) { c.Action = "delete" },
			func(c *Call) { c.Consequence = 3 }, func(c *Call) { c.Consequence = 0 },
		} {
			bad := op
			change(&bad)
			reject(bad)
		}
		for _, path := range []string{"relative", "/", "/../x", "/./x", "/x//y", "/x?a=1", "/x#y", "/%2e", "/x/", strings.Repeat("/x", 9), "/" + strings.Repeat("a", 256)} {
			bad := op
			bad.Path = path
			reject(bad)
		}
		if count.Load() != 0 {
			t.Fatal("unauthorized write")
		}
		for _, body := range [][]byte{op.Body, bytes.Repeat([]byte(" "), 256<<10)} {
			call := op
			call.Body = body
			result, err := client.Call(ctx, call)
			check(t, err)
			if result.Status != 200 || !bytes.Equal(result.Body, body) {
				t.Fatal("write response")
			}
		}
		return
	}
	reject(op)
	t.Run("signed-evidence", func(t *testing.T) {
		for _, raw := range [][]byte{n.Grants[0].Capability, n.Grants[0].Grant} {
			_, err := client.VerifyEvidence(ctx, ref, raw)
			check(t, err)
			bad := bytes.Clone(raw)
			bad[len(bad)-1] ^= 1
			if _, err = client.VerifyEvidence(ctx, ref, bad); err == nil {
				t.Fatal("modified signature accepted")
			}
		}
	})
	t.Run("public-identity", func(t *testing.T) {
		out := httptest.NewRecorder()
		s.ServeHTTP(out, httptest.NewRequest("GET", prefix+"identity", nil))
		var summary Summary
		dec := json.NewDecoder(bytes.NewReader(out.Body.Bytes()))
		dec.DisallowUnknownFields()
		check(t, dec.Decode(&summary))
		if summary.DeviceID != reader.String() || summary.Peers != 1 || summary.Generation != 1 || summary.Incarnation != e.Snapshot().Local().Incarnation {
			t.Fatal("identity")
		}
		for _, key := range [][]byte{n.Nodes[0].WG, n.Nodes[0].TLS, n.Nodes[0].Seed} {
			for _, repr := range []string{string(key), base64.StdEncoding.EncodeToString(key), hex.EncodeToString(key)} {
				if strings.Contains(out.Body.String(), repr) {
					t.Fatal("private material")
				}
			}
		}
	})
	t.Run("denials", func(t *testing.T) {
		for _, change := range []func(*Call){
			func(c *Call) { c.Action = "write" }, func(c *Call) { c.ServiceName = "admin" }, func(c *Call) { c.Consequence = 2 }, func(c *Call) { c.Name = "127.0.0.1" }, func(c *Call) { c.Name = "https://example.com" }, func(c *Call) { c.Name = "unknown.default.ndx.internal" }, func(c *Call) { c.TargetDeviceID = provider.String() },
		} {
			op := inventory
			change(&op)
			_, err := client.Call(ctx, op)
			if x, ok := errors.AsType[*w.Error](err); !ok || x.Code != w.DENIED {
				t.Fatal(op, err)
			}
		}
		for _, path := range []string{"dial", "sign", "call"} {
			out := httptest.NewRecorder()
			req := httptest.NewRequest("POST", prefix+path, strings.NewReader(`{"url":"https://example.com","payload":"sign"}`))
			req.Header.Set(nonceHeader, s.issue())
			s.ServeHTTP(out, req)
			if out.Code != 403 {
				t.Fatal(path, out.Code)
			}
		}
		id := s.issue()
		raw, _ := json.Marshal(ref)
		for _, expected := range []int{200, 403} {
			req := httptest.NewRequest("POST", prefix+"verify", bytes.NewReader(raw))
			req.Header.Set(nonceHeader, id)
			out := httptest.NewRecorder()
			s.ServeHTTP(out, req)
			if out.Code != expected {
				t.Fatal(out.Code)
			}
		}
		if count.Load() != 0 {
			t.Fatal("denied traffic reached provider")
		}
	})
	pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	check(t, err)
	check(t, syscall.SetNonblock(pair[0], true))
	parent := os.NewFile(uintptr(pair[0]), "parent")
	child := os.NewFile(uintptr(pair[1]), "child")
	defer child.Close()
	conn := ipcConn{parent}
	defer conn.Close()
	l.ch <- conn
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestIsolatedClient$")
	cmd.ExtraFiles = []*os.File{child}
	cmd.Env = []string{"NDX_TEST_CLIENT=1", "TMPDIR=" + os.TempDir(), "TMP=" + os.TempDir(), "TEMP=" + os.TempDir()}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("client: %v %s", err, out)
	}
	byID := inventory
	byID.Name = ""
	byID.TargetDeviceID = provider.String()
	_, err = client.Call(ctx, byID)
	if x, ok := errors.AsType[*w.Error](err); !ok || x.Code != w.LIMIT {
		t.Fatal("oversized response", err)
	}
	done := make(chan error, 1)
	go func() { _, err := client.Call(ctx, byID); done <- err }()
	select {
	case <-active:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	check(t, n.Revoke(w.ID(provider)))
	update, err := n.Build(start + 1)
	check(t, err)
	check(t, e.ApplyRevocation(update))
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("partial response accepted")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("call survived revocation")
	}
	if _, err = client.Call(ctx, byID); err == nil {
		t.Fatal("reconnected")
	}
	if _, err = client.Verify(ref); err == nil {
		t.Fatal("verified revoked grant")
	}
}

func TestSocket(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ipc")
	check(t, os.WriteFile(path, []byte("keep"), 0600))
	if _, err := ListenUnix(path, os.Geteuid()); err == nil {
		t.Fatal("replaced file")
	}
	check(t, os.Remove(path))
	l, err := ListenUnix(path, os.Geteuid())
	if errors.Is(err, syscall.EPERM) {
		t.Skip("sandbox forbids Unix bind")
	}
	check(t, err)
	defer l.Close()
	info, err := os.Stat(path)
	check(t, err)
	if info.Mode().Perm() != 0600 || info.Mode()&os.ModeSocket == 0 {
		t.Fatal(info.Mode())
	}
	client, err := net.Dial("unix", path)
	check(t, err)
	defer client.Close()
	// Bound Accept if credential verification rejects the local client.
	check(t, l.(*socket).SetDeadline(time.Now().Add(5*time.Second)))
	conn, err := l.Accept()
	check(t, err)
	defer conn.Close()
	t.Run("peer-credentials", func(t *testing.T) {
		peer := conn.(*net.UnixConn)
		uid := os.Geteuid()
		if !allowed(peer, uid) {
			t.Fatal("rejected matching UID")
		}
		if allowed(peer, uid+1) {
			t.Fatal("accepted mismatched UID")
		}
		switch runtime.GOOS {
		case "linux", "openbsd", "freebsd":
			check(t, peer.Close())
			if allowed(peer, uid) {
				t.Fatal("accepted closed socket without peer credentials")
			}
		}
	})
	if _, err = ListenUnix(path, os.Geteuid()); err == nil {
		t.Fatal("replaced active socket")
	}
	check(t, l.Close())
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	check(t, err)
	stale.SetUnlinkOnClose(false)
	check(t, stale.Close())
	l, err = ListenUnix(path, os.Geteuid())
	check(t, err)
	check(t, l.Close())
}

func TestBrokerHTTPStatusDifferentiation(t *testing.T) {
	start := uint64(time.Now().Unix()) - 10
	n, err := enrollment.Init(start)
	check(t, err)
	reader, err := n.Enroll("default", "reader", start)
	check(t, err)
	provider, err := n.Enroll("default", "provider", start)
	check(t, err)
	check(t, n.Grant("reader", "provider", start))
	bundle, err := n.Build(start)
	check(t, err)
	a, b, err := os.Pipe()
	check(t, err)
	c, d, err := os.Pipe()
	check(t, err)
	open := func(i int, id, peer identity.DeviceID, bind *transport.LocalBind) *transport.Engine {
		node := n.Nodes[i]
		e, err := transport.Open(transport.Config{
			Device: w.ID(id), WG: node.WG, TLS: node.TLS, Pin: n.Pin, Bind: bind,
			Endpoints: map[w.ID]netip.AddrPort{w.ID(peer): bind.Endpoint()},
		}, bundle)
		check(t, err)
		t.Cleanup(func() { e.Close() })
		return e
	}
	e := open(0, reader, provider, transport.PipeBind(a, d))
	peer := open(1, provider, reader, transport.PipeBind(c, b))
	ref := service.ServiceRef{Provider: w.ID(provider), Name: "inventory", Action: "read", Protocol: 6, Port: 443, Class: 1}

	pl, err := peer.Listen(ref)
	check(t, err)
	var mode atomic.Int32 // 1=oversized, 2=hang-until-ctx-timeout
	srv := &http.Server{Handler: http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case 1:
			_, _ = out.Write(make([]byte, maxBody+1))
		case 2:
			<-r.Context().Done()
		default:
			_, _ = io.WriteString(out, "ok")
		}
	})}
	defer srv.Close()
	go srv.Serve(pl)

	s := New(e)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	inj := &injected{ch: make(chan net.Conn, 4)}
	inj.ctx, inj.cancel = context.WithCancel(ctx)
	go s.Serve(ctx, inj)
	client := NewClientDialer(inj.dial)
	defer client.Close()

	assertHTTP := func(t *testing.T, req *http.Request, wantStatus int, wantCode w.Code) {
		t.Helper()
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != wantStatus || strings.TrimSpace(rec.Body.String()) != wantCode.String() {
			t.Fatalf("got HTTP %d %q, want HTTP %d %q", rec.Code, strings.TrimSpace(rec.Body.String()), wantStatus, wantCode.String())
		}
	}
	assertWireCode := func(t *testing.T, err error, want w.Code) {
		t.Helper()
		x, ok := errors.AsType[*w.Error](err)
		if !ok || x.Code != want {
			t.Fatalf("got error %v, want wire code %s", err, want)
		}
	}

	t.Run("413-limit-oversized-response", func(t *testing.T) {
		mode.Store(1)
		raw, err := json.Marshal(inventory)
		check(t, err)
		req := httptest.NewRequest("POST", prefix+"call", bytes.NewReader(raw))
		req.Header.Set(nonceHeader, s.issue())
		assertHTTP(t, req, http.StatusRequestEntityTooLarge, w.LIMIT)
		_, err = client.Call(ctx, inventory)
		assertWireCode(t, err, w.LIMIT)
	})

	t.Run("502-upstream-timeout-and-transport-failure", func(t *testing.T) {
		mode.Store(2)
		raw, err := json.Marshal(inventory)
		check(t, err)
		callCtx, callCancel := context.WithTimeout(ctx, 200*time.Millisecond)
		defer callCancel()
		req := httptest.NewRequest("POST", prefix+"call", bytes.NewReader(raw)).WithContext(callCtx)
		req.Header.Set(nonceHeader, s.issue())
		assertHTTP(t, req, http.StatusBadGateway, w.UNAVAILABLE)

		// Also verify broker.Client decodes 502 UNAVAILABLE cleanly.
		// Give the client request enough budget to receive the 502 from a dropped upstream.
		pl.Close()
		srv.Close()
		_, err = client.Call(ctx, inventory)
		assertWireCode(t, err, w.UNAVAILABLE)
	})

	t.Run("413-limit-request-id-cap-and-429-slots", func(t *testing.T) {
		// Saturate pending request IDs (1024).
		s.mu.Lock()
		savedPending := s.pending
		s.pending = make(map[string]time.Time, 1024)
		future := time.Now().Add(time.Minute)
		for i := range 1024 {
			s.pending[hex.EncodeToString([]byte{byte(i >> 8), byte(i)})] = future
		}
		s.mu.Unlock()
		assertHTTP(t, httptest.NewRequest("GET", prefix+"identity", nil), http.StatusRequestEntityTooLarge, w.LIMIT)
		_, err := client.Summary(ctx)
		assertWireCode(t, err, w.LIMIT)
		s.mu.Lock()
		s.pending = savedPending
		s.mu.Unlock()

		// Saturate concurrency slots -> 429 LIMIT.
		for range cap(s.slots) {
			s.slots <- struct{}{}
		}
		assertHTTP(t, httptest.NewRequest("GET", prefix+"identity", nil), http.StatusTooManyRequests, w.LIMIT)
		for range cap(s.slots) {
			<-s.slots
		}
	})

	t.Run("403-security-errors-preserved", func(t *testing.T) {
		// POLICY on raw path
		req := httptest.NewRequest("GET", prefix+"identity", nil)
		req.URL.RawPath = prefix + "%69dentity"
		assertHTTP(t, req, http.StatusForbidden, w.POLICY)

		// REPLAY on missing/reused nonce
		rawRef, err := json.Marshal(ref)
		check(t, err)
		req = httptest.NewRequest("POST", prefix+"verify", bytes.NewReader(rawRef))
		req.Header.Set(nonceHeader, "nonexistent")
		assertHTTP(t, req, http.StatusForbidden, w.REPLAY)

		// DENIED on unknown service
		badCall := inventory
		badCall.ServiceName = "admin"
		rawCall, err := json.Marshal(badCall)
		check(t, err)
		req = httptest.NewRequest("POST", prefix+"call", bytes.NewReader(rawCall))
		req.Header.Set(nonceHeader, s.issue())
		assertHTTP(t, req, http.StatusForbidden, w.DENIED)
		_, err = client.Call(ctx, badCall)
		assertWireCode(t, err, w.DENIED)

		// REVOKED after revoking provider
		check(t, n.Revoke(w.ID(provider)))
		revBundle, err := n.Build(start + 1)
		check(t, err)
		check(t, e.ApplyRevocation(revBundle))
		req = httptest.NewRequest("POST", prefix+"verify", bytes.NewReader(rawRef))
		req.Header.Set(nonceHeader, s.issue())
		assertHTTP(t, req, http.StatusForbidden, w.REVOKED)
		_, err = client.Verify(ref)
		assertWireCode(t, err, w.REVOKED)
	})

	t.Run("503-unavailable-when-inactive", func(t *testing.T) {
		check(t, e.Close())
		req := httptest.NewRequest("GET", prefix+"resolve?name="+owner, nil)
		assertHTTP(t, req, http.StatusServiceUnavailable, w.UNAVAILABLE)
		_, err := client.Resolve(ctx, owner)
		assertWireCode(t, err, w.UNAVAILABLE)
	})

	t.Run("503-stale-when-view-expired", func(t *testing.T) {
		p := testview.New(t)
		at := uint64(time.Now().Unix())
		// View valid for 2s (60s window starting at-58).
		shortView := p.View(t, p.Reader, at-58)
		r1, w1, err := os.Pipe()
		check(t, err)
		staleEngine, err := transport.OpenView(transport.Config{
			Device: p.Reader, WG: p.Network.Nodes[0].WG, TLS: p.Network.Nodes[0].TLS,
			Pin: p.Network.Pin, Bind: transport.PipeBind(r1, w1),
		}, shortView)
		check(t, err)
		defer staleEngine.Close()

		for uint64(time.Now().Unix()) < staleEngine.Snapshot().Expires() {
			time.Sleep(50 * time.Millisecond)
		}

		staleSrv := New(staleEngine)
		rec := httptest.NewRecorder()
		staleSrv.ServeHTTP(rec, httptest.NewRequest("GET", prefix+"identity", nil))
		if rec.Code != http.StatusServiceUnavailable || strings.TrimSpace(rec.Body.String()) != w.STALE.String() {
			t.Fatalf("stale identity got HTTP %d %q, want 503 STALE", rec.Code, strings.TrimSpace(rec.Body.String()))
		}

		// Verify broker.Client preserves w.STALE across HTTP 503.
		staleInj := &injected{ch: make(chan net.Conn, 2)}
		staleInj.ctx, staleInj.cancel = context.WithCancel(ctx)
		go staleSrv.Serve(ctx, staleInj)
		staleCli := NewClientDialer(staleInj.dial)
		defer staleCli.Close()
		_, err = staleCli.Summary(ctx)
		assertWireCode(t, err, w.STALE)
	})
}
