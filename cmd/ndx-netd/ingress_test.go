// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/ndx-au/ndx-ip/broker"
	"github.com/ndx-au/ndx-ip/core/identity"
	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/directory/snapshot"
	"github.com/ndx-au/ndx-ip/enrollment"
	"github.com/ndx-au/ndx-ip/ingress"
	"github.com/ndx-au/ndx-ip/ingress/phc"
	"github.com/ndx-au/ndx-ip/internal/testview"
	"github.com/ndx-au/ndx-ip/overlay/service"
	"github.com/ndx-au/ndx-ip/overlay/transport"
)

type providerTest struct {
	dir         string
	n           *enrollment.Network
	a, b        identity.DeviceID
	at          uint64
	read, write service.ServiceRef
	target      *net.UnixListener
	routes      []ingress.Route
}

func setupProvider(t *testing.T) *providerTest {
	dir, err := os.MkdirTemp(os.TempDir(), "nx")
	check(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	target, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "target"), Net: "unix"})
	check(t, err)
	t.Cleanup(func() { target.Close() })
	at := uint64(time.Now().Unix()) - 10
	n, err := enrollment.Init(at)
	check(t, err)
	a, err := n.Enroll("default", "reader", at)
	check(t, err)
	b, err := n.Enroll("default", "provider", at)
	check(t, err)
	check(t, n.AddServiceSpec("provider", "jobs", 8443, w.Verbs{"invoke"}, 2, at))
	f := &providerTest{dir: dir, n: n, a: a, b: b, at: at, target: target}
	f.read = service.ServiceRef{Provider: w.ID(b), Name: "inventory", Action: "read", Class: 1, Port: 443, Protocol: 6}
	f.write = service.ServiceRef{Provider: w.ID(b), Name: "jobs", Action: "invoke", Class: 2, Port: 8443, Protocol: 6}
	uid := uint32(os.Geteuid())
	for _, ref := range []service.ServiceRef{f.read, f.write} {
		f.routes = append(f.routes, ingress.Route{Service: phc.Service{Name: ref.Name, Action: ref.Action, Consequence: ref.Class, Port: ref.Port, Protocol: 6}, Target: target.Addr().String(), ExpectedTargetUID: &uid})
	}
	return f
}

func (f *providerTest) accept(t *testing.T) *net.UnixConn {
	t.Helper()
	check(t, f.target.SetDeadline(time.Now().Add(5*time.Second)))
	c, err := f.target.AcceptUnix()
	check(t, err)
	t.Cleanup(func() { c.Close() })
	check(t, c.SetDeadline(time.Now().Add(3*time.Second)))
	return c
}

func openClient(t *testing.T, ctx context.Context, e *transport.Engine, ref service.ServiceRef) *http.Transport {
	t.Helper()
	// The first authorized listener may still be waiting for a view update.
	// Retry connection establishment only, before sending any request.
	var conn net.Conn
	var err error
	for ctx.Err() == nil {
		attempt, cancel := context.WithTimeout(ctx, time.Second)
		conn, _, err = e.Dial(attempt, ref)
		cancel()
		if err == nil {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if conn == nil {
		t.Fatal("dial listener", err)
	}
	tr := &http.Transport{ForceAttemptHTTP2: true, DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
		if conn == nil {
			return nil, errors.New("expected one persistent session")
		}
		c := conn
		conn = nil
		return c, nil
	}}
	t.Cleanup(tr.CloseIdleConnections)
	return tr
}

type outcome struct {
	code int
	body string
	err  error
}

func submit(t *testing.T, ctx context.Context, tr *http.Transport, method, path, body string) <-chan outcome {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, method, "https://service.example"+path, strings.NewReader(body))
	check(t, err)
	req.Header.Set("X-Request-Id", "forward-me")
	for _, k := range []string{"X-Forwarded-For", "X-Phc-Peer", "PHC-NDX-Device", "Authorization", "Cookie"} {
		req.Header.Set(k, "spoof")
	}
	if method == "POST" {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Ndx-Operation-Id", "op:1")
	}
	done := make(chan outcome, 1)
	go func() {
		resp, err := tr.RoundTrip(req)
		if err != nil {
			done <- outcome{err: err}
			return
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if resp.ProtoMajor != 2 || resp.TLS == nil || resp.TLS.NegotiatedProtocol != "h2" {
			err = errors.New("missing HTTP/2")
		}
		if resp.StatusCode == 200 && resp.Header.Get("Etag") != "result" {
			err = errors.New("lost response headers")
		}
		done <- outcome{resp.StatusCode, string(b), err}
	}()
	return done
}

func expect(t *testing.T, ch <-chan outcome, status int) {
	t.Helper()
	select {
	case got := <-ch:
		if got.err != nil || got.code != status || status == 200 && got.body != "ok" {
			t.Fatal(got.code, got.body, got.err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("no HTTP/2 response")
	}
}

func expectEOF(t *testing.T, c *net.UnixConn) {
	t.Helper()
	check(t, c.SetReadDeadline(time.Now().Add(2*time.Second)))
	if n, err := c.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatalf("expected EOF, got %d, %v", n, err)
	}
}

func TestIngressDaemon(t *testing.T) {
	for _, mode := range []string{"broker", "ingress", "both"} {
		t.Run(mode, func(t *testing.T) {
			f := setupProvider(t)
			check(t, f.n.Grant("reader", "provider", f.at))
			check(t, f.n.GrantServiceSpec("reader", "provider", "jobs", w.Verbs{"invoke"}, 2, f.at))
			bundle, err := f.n.Build(f.at)
			check(t, err)
			reserve, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			check(t, err)
			addr := reserve.LocalAddr().(*net.UDPAddr).AddrPort()
			check(t, reserve.Close())
			provider := f.n.Nodes[1]
			statePath := filepath.Join(f.dir, "state")
			check(t, save(statePath, state{DeviceID: f.b.String(), WG: provider.WG, TLS: provider.TLS, Pin: f.n.Pin, Port: addr.Port()}))
			origStateBytes, err := os.ReadFile(statePath)
			check(t, err)
			origStateInfo, err := os.Stat(statePath)
			check(t, err)
			origStateIno := origStateInfo.Sys().(*syscall.Stat_t).Ino
			file := filepath.Join(f.dir, "bundle")
			check(t, os.WriteFile(file, bundle, 0600))
			args := []string{"serve", "--state", statePath, "--bundle", file}
			sock := filepath.Join(f.dir, "broker")
			if mode != "ingress" {
				args = append(args, "--socket", sock)
			}
			if mode != "broker" {
				cfg, err := json.Marshal(map[string]any{"services": f.routes})
				check(t, err)
				name := filepath.Join(f.dir, "routes")
				check(t, os.WriteFile(name, cfg, 0600))
				args = append(args, "--ingress", name)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			done := make(chan error, 1)
			go func() { done <- run(ctx, args) }()
			defer func() {
				cancel()
				select {
				case err := <-done:
					check(t, err)
				case <-time.After(3 * time.Second):
					t.Error("daemon did not stop")
				}
				if _, err := os.Lstat(sock); !os.IsNotExist(err) {
					t.Error("broker socket survived shutdown")
				}
			}()
			if mode != "ingress" {
				for {
					if _, err := os.Stat(sock); err == nil {
						break
					} else if !os.IsNotExist(err) {
						t.Fatal(err)
					}
					select {
					case err := <-done:
						done <- err
						t.Fatal("daemon exited before publishing broker", err)
					case <-ctx.Done():
						t.Fatal("broker did not start")
					case <-time.After(20 * time.Millisecond):
					}
				}
				client := broker.NewClient(sock)
				defer client.Close()
				me, err := client.Identity()
				check(t, err)
				if me.Device != w.ID(f.b) {
					t.Fatal("wrong broker identity")
				}
			}
			if mode == "broker" {
				return
			}
			if mode == "ingress" {
				// Wait for the persisted pin in sibling pin.json before initiating the first UDP handshake.
				pinPath := pinFilePath(statePath)
				for {
					raw, err := os.ReadFile(pinPath)
					if err == nil {
						var current enrollment.Pin
						check(t, json.Unmarshal(raw, &current))
						if current.Last != (w.ID{}) {
							break
						}
					} else if !os.IsNotExist(err) {
						t.Fatal(err)
					}
					select {
					case <-ctx.Done():
						t.Fatal("pin not persisted")
					case <-time.After(10 * time.Millisecond):
					}
				}
				// Verify --state remained untouched while pin.json persisted.
				afterBytes, err := os.ReadFile(statePath)
				check(t, err)
				afterInfo, err := os.Stat(statePath)
				check(t, err)
				if string(afterBytes) != string(origStateBytes) ||
					!afterInfo.ModTime().Equal(origStateInfo.ModTime()) ||
					afterInfo.Sys().(*syscall.Stat_t).Ino != origStateIno {
					t.Fatal("--state file modified during ingress startup")
				}
			}
			reader := f.n.Nodes[0]
			e, err := transport.Open(transport.Config{Device: w.ID(f.a), Pin: f.n.Pin, WG: reader.WG, TLS: reader.TLS, Endpoints: map[w.ID]netip.AddrPort{w.ID(f.b): addr}}, bundle)
			check(t, err)
			defer e.Close()
			read := openClient(t, ctx, e, f.read)
			write := openClient(t, ctx, e, f.write)
			expect(t, submit(t, ctx, read, "POST", "/jobs", "{}"), 400)
			expect(t, submit(t, ctx, read, "GET", "/inventory?bad=1", ""), 400)
			expect(t, submit(t, ctx, read, "GET", "/inventory", "x"), 400)
			expect(t, submit(t, ctx, write, "GET", "/jobs", ""), 400)
			for i, tr := range []*http.Transport{read, write} {
				method, path, body := "GET", "/inventory", ""
				if i == 1 {
					method, path, body = "POST", "/jobs/1", "{}"
				}
				result := submit(t, ctx, tr, method, path, body)
				c := f.accept(t)
				m, b, err := phc.ReadRequest(c)
				check(t, err)
				if m.Service != f.routes[i].Service || m.Request.Path != path || m.Request.Method != method || string(b) != body || m.Peer.DeviceID != f.a.String() || m.Peer.Generation != "1" || m.RemainingMS > 30000 {
					t.Fatal("incorrect forwarded metadata", m)
				}
				if i == 1 && m.Request.OperationID != "op:1" {
					t.Fatal("lost operation ID")
				}
				if h := m.Request.Headers; len(h) != i+1 || len(h["x-request-id"]) != 1 || h["x-request-id"][0] != "forward-me" {
					t.Fatal("unexpected headers", h)
				}
				check(t, phc.WriteResponse(c, phc.ResponseMeta{Status: 200, Headers: phc.Headers{"etag": {"result"}}}, []byte("ok")))
				check(t, c.Close())
				expect(t, result, 200)
			}
			result := submit(t, ctx, read, "GET", "/inventory", "")
			c := f.accept(t)
			_, _, err = phc.ReadRequest(c)
			check(t, err)
			check(t, phc.WriteResponse(c, phc.ResponseMeta{Status: 200, Headers: phc.Headers{}}, []byte("partial")))
			_, err = c.Write([]byte("trailing"))
			check(t, err)
			check(t, c.Close())
			expect(t, result, 502)
			child, stop := context.WithCancel(ctx)
			result = submit(t, child, write, "POST", "/jobs/1", "{}")
			c = f.accept(t)
			_, _, err = phc.ReadRequest(c)
			check(t, err)
			check(t, c.SetReadDeadline(time.Now().Add(60*time.Millisecond)))
			if _, err = c.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal("premature write EOF", err)
			}
			stop()
			expectEOF(t, c)
			if got := <-result; got.err == nil {
				t.Fatal("canceled request succeeded")
			}
		})
	}
}

func TestIngressLateGrantAndRevocation(t *testing.T) {
	f := setupProvider(t)
	initial, err := f.n.Build(f.at)
	check(t, err)
	bind := &transport.LocalBind{}
	a, b := f.n.Nodes[0], f.n.Nodes[1]
	provider, err := transport.Open(transport.Config{Device: w.ID(f.b), Pin: f.n.Pin, WG: b.WG, TLS: b.TLS, Bind: bind}, initial)
	check(t, err)
	defer provider.Close()
	client, err := transport.Open(transport.Config{Device: w.ID(f.a), Pin: f.n.Pin, WG: a.WG, TLS: a.TLS, Endpoints: map[w.ID]netip.AddrPort{w.ID(f.b): bind.Endpoint()}}, initial)
	check(t, err)
	defer client.Close()
	if len(provider.Snapshot().Peers()) != 0 {
		t.Fatal("unexpected caller")
	}
	wrong := uint32(os.Geteuid() + 1)
	f.routes[1].ExpectedTargetUID = &wrong
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	done := make(chan error, 1)
	go func() { done <- new(managed).serveServices(ctx, provider, "", 0, f.routes) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			check(t, err)
		case <-time.After(2 * time.Second):
			t.Error("listeners did not stop")
		}
	}()
	select {
	case err := <-done:
		done <- err
		t.Fatal("no callers stopped ingress", err)
	case <-time.After(300 * time.Millisecond):
	}
	check(t, f.n.Grant("reader", "provider", f.at+1))
	check(t, f.n.GrantServiceSpec("reader", "provider", "jobs", w.Verbs{"invoke"}, 2, f.at+1))
	fresh, err := f.n.Build(f.at + 1)
	check(t, err)
	check(t, provider.ApplyBundle(fresh))
	check(t, client.ApplyBundle(fresh))
	write := openClient(t, ctx, client, f.write)
	result := submit(t, ctx, write, "POST", "/jobs", "{}")
	expectEOF(t, f.accept(t))
	expect(t, result, 502)
	read := openClient(t, ctx, client, f.read)
	result = submit(t, ctx, read, "GET", "/inventory", "")
	c := f.accept(t)
	m, _, err := phc.ReadRequest(c)
	check(t, err)
	if m.Peer.Generation != "2" {
		t.Fatal("wrong generation")
	}
	check(t, f.n.Revoke(w.ID(f.a)))
	revoke, err := f.n.Build(f.at + 2)
	check(t, err)
	check(t, provider.ApplyRevocation(revoke))
	expectEOF(t, c)
	if x, ok := errors.AsType[*w.Error](client.ApplyRevocation(revoke)); !ok || x.Code != w.REVOKED {
		t.Fatal("local revocation not reported", x)
	}
	if got := <-result; got.err == nil && got.code == 200 {
		t.Fatal("revoked request succeeded")
	}
	if _, err := provider.Listen(f.read); err == nil {
		t.Fatal("revoked grant admitted")
	}
}

func TestIngressConfig(t *testing.T) {
	const route = `{"name":"inventory","port":443,"protocol":6,"action":"read","consequence":1,"target":"/run/target"}`
	for _, raw := range []string{
		"", route + "," + route, strings.Replace(route, "443", "0", 1), strings.Replace(route, "/run/", "", 1),
		strings.Replace(route, "read", "invoke", 1), strings.Replace(route, "target\":", "other\":", 1),
		strings.Replace(route, "443", "443,\"port\":444", 1), strings.Replace(route, "443", "443,\"expected_target_uid\":-1", 1),
		strings.Replace(route, "443", "443,\"expected_target_uid\":null", 1),
	} {
		if _, err := ingress.ParseConfig([]byte(`{"services":[` + raw + `]}`)); err == nil {
			t.Fatal("accepted invalid config", raw)
		}
	}
	if err := run(t.Context(), []string{"serve", "--state", "unused"}); err == nil || !strings.Contains(err.Error(), "--ingress") {
		t.Fatal("accepted no listeners", err)
	}
}

func TestIngressSharedTrustFailure(t *testing.T) {
	f := setupProvider(t)
	p := testview.New(t)
	at := uint64(time.Now().Unix())
	first := p.View(t, p.Ref.Provider, at-10)
	renewed := p.View(t, p.Ref.Provider, at)
	var s state
	var calls atomic.Int32
	dial := directoryStream(t, &s, func(w http.ResponseWriter, r *http.Request) {
		switch calls.Add(1) {
		case 1:
			if err := snapshot.Write(w, first); err != nil {
				t.Error(err)
			}
		case 2:
			if err := snapshot.Write(w, renewed); err != nil {
				t.Error(err)
			}
		default:
			w.WriteHeader(http.StatusForbidden)
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	bind := &transport.LocalBind{}
	a, b := p.Network.Nodes[0], p.Network.Nodes[1]
	cfg := transport.Config{Device: p.Ref.Provider, Pin: p.Network.Pin, WG: b.WG, TLS: b.TLS, Bind: bind}
	var m managed
	sock := filepath.Join(f.dir, "broker")
	serve := func(ctx context.Context, e *transport.Engine) error {
		return m.serveServices(ctx, e, sock, os.Geteuid(), f.routes[:1])
	}
	ready := make(chan struct{}, 2)
	next := make(chan time.Time)
	after := func(time.Duration) <-chan time.Time { ready <- struct{}{}; return next }
	done := make(chan error, 1)
	go func() { done <- m.followStream(ctx, s, cfg, serve, dial, after) }()
	wait := func() {
		select {
		case <-ready:
		case err := <-done:
			t.Fatal("early termination", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	wait()
	client, err := transport.OpenView(transport.Config{Device: p.Reader, Pin: p.Network.Pin, WG: a.WG, TLS: a.TLS, Endpoints: map[w.ID]netip.AddrPort{p.Ref.Provider: bind.Endpoint()}}, p.View(t, p.Reader, at))
	check(t, err)
	defer client.Close()
	read := openClient(t, ctx, client, p.Ref)
	ipc := broker.NewClient(sock)
	defer ipc.Close()
	d, err := ipc.Diagnostics(ctx)
	check(t, err)
	if d.Generation != 1 || d.LastUpdateUnix == 0 || d.CertNotAfterUnix <= time.Now().Unix() || d.Stale {
		t.Fatal(d)
	}
	_, err = ipc.Identity()
	check(t, err)
	for i := range 2 {
		result := submit(t, ctx, read, "GET", "/inventory", "")
		c := f.accept(t)
		m, _, err := phc.ReadRequest(c)
		check(t, err)
		if m.Peer.ExpiresAt != at+50+uint64(i)*10 {
			t.Fatal("request used stale authority", m.Peer.ExpiresAt)
		}
		select {
		case next <- time.Now():
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		if i == 0 {
			wait()
			check(t, phc.WriteResponse(c, phc.ResponseMeta{Status: 200, Headers: phc.Headers{"etag": {"result"}}}, []byte("ok")))
			check(t, c.Close())
			expect(t, result, 200)
		} else {
			expectEOF(t, c)
			select {
			case err := <-done:
				if x, ok := errors.AsType[*w.Error](err); !ok || x.Code != w.TRUST {
					t.Fatal("lost trust failure", err)
				}
			case <-ctx.Done():
				t.Fatal("failed to stop on trust error")
			}
			if _, err := ipc.Identity(); err == nil {
				t.Fatal("outbound broker survived trust failure")
			}
			if _, err := os.Lstat(sock); !os.IsNotExist(err) {
				t.Fatal("broker socket still published")
			}
		}
	}
}
