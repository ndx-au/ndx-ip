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
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/ndx-au/ndx-ip/core/identity"
	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/enrollment"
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

func TestBroker(t *testing.T) {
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
		e, err := transport.Open(transport.Config{Device: w.ID(id), WG: node.WG, TLS: node.TLS, Pin: n.Pin, Bind: bind, Endpoints: map[w.ID]netip.AddrPort{w.ID(peer): bind.Endpoint()}}, bundle)
		check(t, err)
		t.Cleanup(func() { e.Close() })
		return e
	}
	e := open(0, reader, provider, transport.PipeBind(a, d))
	peer := open(1, provider, reader, transport.PipeBind(c, b))
	ref := service.ServiceRef{Provider: w.ID(provider), Name: "inventory", Action: "read", Protocol: 6, Port: 443, Class: 1}
	pl, err := peer.Listen(ref)
	check(t, err)
	active := make(chan struct{}, 1)
	var count atomic.Int32
	srv := &http.Server{Handler: http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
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
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	l := &injected{ch: make(chan net.Conn, 2)}
	l.ctx, l.cancel = context.WithCancel(ctx)
	go s.Serve(ctx, l)
	client := NewClientDialer(l.dial)
	defer client.Close()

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
	conn, err := l.Accept()
	check(t, err)
	defer conn.Close()
	if !allowed(conn.(*net.UnixConn), os.Geteuid()) || allowed(conn.(*net.UnixConn), os.Geteuid()+1) {
		t.Fatal("peer UID")
	}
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
