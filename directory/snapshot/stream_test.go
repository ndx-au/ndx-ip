// SPDX-License-Identifier: Apache-2.0

package snapshot_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/directory/consensus"
	"github.com/ndx-au/ndx-ip/directory/snapshot"
	"github.com/ndx-au/ndx-ip/directory/state"
	"github.com/ndx-au/ndx-ip/enrollment"
	"github.com/ndx-au/ndx-ip/overlay/transport"
)

type pipes struct {
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

func (p *pipes) Accept() (net.Conn, error) {
	select {
	case c := <-p.ch:
		return c, nil
	case <-p.done:
		return nil, net.ErrClosed
	}
}
func (p *pipes) Close() error   { p.once.Do(func() { close(p.done) }); return nil }
func (p *pipes) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv6loopback} }
func (p *pipes) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	a, b := net.Pipe()
	select {
	case p.ch <- a:
		return b, nil
	case <-ctx.Done():
		a.Close()
		b.Close()
		return nil, ctx.Err()
	}
}

func cert(t *testing.T) (tls.Certificate, [32]byte) {
	pub, key, err := ed25519.GenerateKey(nil)
	check(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"directory.example"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(nil, tmpl, tmpl, pub, key)
	check(t, err)
	leaf, err := x509.ParseCertificate(der)
	check(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, Leaf: leaf, PrivateKey: key}, sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
}

func TestStreamingRevocation(t *testing.T) {
	f := setup(t, 1)
	s := f.open(t)
	check(t, s.Commit(f.mutation(t)))
	exerciseStream(t, f, s, consensus.Single{Store: s})
}

func exerciseStream(t *testing.T, f *fixture, s *state.Store, writer consensus.Writer) {
	serverCert, _ := cert(t)
	clientCert, id := cert(t)
	roots := x509.NewCertPool()
	roots.AddCert(serverCert.Leaf)
	roots.AddCert(clientCert.Leaf)
	api := &snapshot.API{Store: s, Writer: writer, Viewers: map[[32]byte]w.ID{id: f.provider}, Admins: map[[32]byte]bool{id: true}}
	p := &pipes{ch: make(chan net.Conn), done: make(chan struct{})}
	srv := &http.Server{Handler: api, TLSConfig: consensus.TLS(serverCert, roots)}
	go srv.ServeTLS(p, "", "")
	defer srv.Close()
	cfg := consensus.TLS(clientCert, roots)
	client := func(c *tls.Config) *http.Client {
		return &http.Client{Transport: &http.Transport{DialContext: p.dial, TLSClientConfig: c, ForceAttemptHTTP2: true}}
	}
	const url = "https://directory.example/v3/"
	classical := cfg.Clone()
	classical.CurvePreferences = []tls.CurveID{tls.X25519}
	classical.VerifyConnection = nil
	if resp, err := client(classical).Get(url + "view"); err == nil {
		resp.Body.Close()
		t.Fatal("classical client accepted")
	}
	httpClient := client(cfg)
	defer httpClient.CloseIdleConnections()
	resp, err := httpClient.Get(url + "view?minimum_generation=2")
	check(t, err)
	resp.Body.Close()
	if resp.StatusCode != 503 {
		t.Fatal("stale cold bootstrap accepted")
	}
	resp, err = httpClient.Get(url + "view?minimum_generation=1")
	check(t, err)
	if resp.StatusCode != 200 || resp.ProtoMajor != 2 {
		t.Fatal(resp.Status)
	}
	serverView, err := snapshot.Read(resp.Body, true)
	check(t, err)
	resp.Body.Close()
	clientView, _, _, err := s.View(f.reader, 1, now(), enrollment.Cursor{})
	check(t, err)
	a, b, err := os.Pipe()
	check(t, err)
	c, d, err := os.Pipe()
	check(t, err)
	open := func(i int, dev, peer w.ID, bind *transport.LocalBind, view [][]byte) *transport.Engine {
		v := f.n.Nodes[i]
		e, err := transport.OpenView(transport.Config{Device: dev, WG: v.WG, TLS: v.TLS, Pin: f.pin, Bind: bind, Endpoints: map[w.ID]netip.AddrPort{peer: bind.Endpoint()}}, view)
		check(t, err)
		t.Cleanup(func() { e.Close() })
		return e
	}
	reader := open(0, f.reader, f.provider, transport.PipeBind(a, d), clientView)
	server := open(1, f.provider, f.reader, transport.PipeBind(c, b), serverView)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	updates := make(chan w.Kind, 4)
	errs := make(chan error, 2)
	go func() {
		errs <- snapshot.Follow(ctx, httpClient, url+"stream", func(raw [][]byte) error {
			r, err := w.Parse(raw[len(raw)-2])
			if err != nil {
				return err
			}
			if err = server.ApplyView(raw); err != nil {
				return err
			}
			updates <- r.Body.Kind
			return nil
		})
	}()
	wait := func(kind w.Kind) {
		t.Helper()
		select {
		case got := <-updates:
			if got != kind {
				t.Fatalf("kind %d", got)
			}
		case err := <-errs:
			t.Fatal(err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	wait(42)
	l, err := server.Listen(f.ref)
	check(t, err)
	defer l.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			errs <- err
			return
		}
		accepted <- conn
	}()
	conn, _, err := reader.Dial(ctx, f.ref)
	check(t, err)
	defer conn.Close()
	var active net.Conn
	select {
	case active = <-accepted:
	case err = <-errs:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	defer active.Close()
	if active.(*tls.Conn).ConnectionState().CurveID != tls.X25519MLKEM768 || !server.Snapshot().Local().Address.Is6() {
		t.Fatal("hybrid IPv6")
	}
	_, err = conn.Write([]byte("x"))
	check(t, err)
	var buf [1]byte
	_, err = io.ReadFull(active, buf[:])
	check(t, err)
	f.revoke(t, f.reader)
	m := f.mutation(t)
	var body bytes.Buffer
	check(t, snapshot.Write(&body, m.Records))
	start := time.Now()
	resp, err = httpClient.Post(url+"records?expected_generation=1", "application/octet-stream", &body)
	check(t, err)
	resp.Body.Close()
	if resp.StatusCode != 204 {
		t.Fatal(resp.Status)
	}
	wait(41)
	active.SetReadDeadline(start.Add(time.Second))
	if _, err = active.Read(buf[:]); err == nil || time.Since(start) >= time.Second {
		t.Fatal("session survived revocation", err)
	}
	t.Logf("submission through session closure %v", time.Since(start))
	if _, err = server.Listen(f.ref); err == nil {
		t.Fatal("reopened service")
	}
	short, stop := context.WithTimeout(ctx, 180*time.Millisecond)
	defer stop()
	if _, _, err = reader.Dial(short, f.ref); err == nil {
		t.Fatal("reconnected")
	}
}

func TestRaftHTTP2(t *testing.T) {
	f := setup(t, 2)
	ids := []uint64{1, 2, 3}
	certs := map[uint64]tls.Certificate{}
	pins := map[uint64][32]byte{}
	hosts := map[uint64]string{}
	listeners := map[string]*pipes{}
	roots := x509.NewCertPool()
	for _, id := range ids {
		certs[id], pins[id] = cert(t)
		roots.AddCert(certs[id].Leaf)
		hosts[id] = fmt.Sprintf("directory.example:%d", 9000+id)
		listeners[hosts[id]] = &pipes{ch: make(chan net.Conn), done: make(chan struct{})}
	}
	nodes := map[uint64]*consensus.Node{}
	stores := map[uint64]*state.Store{}
	for _, id := range ids {
		cfg := consensus.TLS(certs[id], roots)
		h := &consensus.HTTPS{ID: id, Hosts: hosts, Pins: pins, Config: cfg.Clone(), DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return listeners[addr].dial(ctx, network, addr)
		}}
		stores[id] = f.open(t)
		n, err := consensus.Start(filepath.Join(t.TempDir(), "raft"), id, ids, stores[id], h)
		check(t, err)
		h.Node = n
		nodes[id] = n
		t.Cleanup(func() { check(t, n.Close()) })
		srv := &http.Server{Handler: h, TLSConfig: cfg.Clone()}
		go srv.ServeTLS(listeners[hosts[id]], "", "")
		t.Cleanup(func() { srv.Close() })
	}
	eventually(t, func() bool { return nodes[1].Leader() != 0 })
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	check(t, nodes[1].Submit(ctx, f.mutation(t)))
	for _, id := range ids {
		check(t, nodes[id].Barrier(ctx))
		if stores[id].Generation() != 1 {
			t.Fatal("follower lag after read")
		}
	}
	// Exercise submission, quorum read, push and live teardown on a follower.
	follower := nodes[1].Leader()%3 + 1
	exerciseStream(t, f, stores[follower], nodes[follower])
}

func TestFollowerBarrierUnderWriteBurst(t *testing.T) {
	f := setup(t, 2)
	ids := []uint64{1, 2, 3}
	certs := map[uint64]tls.Certificate{}
	pins := map[uint64][32]byte{}
	hosts := map[uint64]string{}
	listeners := map[string]*pipes{}
	roots := x509.NewCertPool()
	for _, id := range ids {
		certs[id], pins[id] = cert(t)
		roots.AddCert(certs[id].Leaf)
		hosts[id] = fmt.Sprintf("directory.example:%d", 9100+id)
		listeners[hosts[id]] = &pipes{ch: make(chan net.Conn), done: make(chan struct{})}
	}
	nodes := map[uint64]*consensus.Node{}
	stores := map[uint64]*state.Store{}
	for _, id := range ids {
		cfg := consensus.TLS(certs[id], roots)
		h := &consensus.HTTPS{ID: id, Hosts: hosts, Pins: pins, Config: cfg.Clone(), DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return listeners[addr].dial(ctx, network, addr)
		}}
		stores[id] = f.open(t)
		n, err := consensus.Start(filepath.Join(t.TempDir(), "raft"), id, ids, stores[id], h)
		check(t, err)
		h.Node = n
		nodes[id] = n
		t.Cleanup(func() { check(t, n.Close()) })
		srv := &http.Server{Handler: h, TLSConfig: cfg.Clone()}
		go srv.ServeTLS(listeners[hosts[id]], "", "")
		t.Cleanup(func() { srv.Close() })
	}
	eventually(t, func() bool { return nodes[1].Leader() != 0 })
	leader := nodes[1].Leader()
	follower := leader%3 + 1

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	check(t, nodes[leader].Submit(ctx, f.mutation(t)))

	// Serve /v3/view directly from the follower while concurrently bursting writes on the leader.
	serverCert, _ := cert(t)
	clientCert, cid := cert(t)
	apiRoots := x509.NewCertPool()
	apiRoots.AddCert(serverCert.Leaf)
	apiRoots.AddCert(clientCert.Leaf)
	api := &snapshot.API{
		Store:   stores[follower],
		Writer:  nodes[follower],
		Viewers: map[[32]byte]w.ID{cid: f.provider},
		Admins:  map[[32]byte]bool{cid: true},
	}
	apiPipe := &pipes{ch: make(chan net.Conn), done: make(chan struct{})}
	apiSrv := &http.Server{Handler: api, TLSConfig: consensus.TLS(serverCert, apiRoots)}
	go apiSrv.ServeTLS(apiPipe, "", "")
	defer apiSrv.Close()
	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext:       apiPipe.dial,
			TLSClientConfig:   consensus.TLS(clientCert, apiRoots),
			ForceAttemptHTTP2: true,
		},
	}
	defer httpClient.CloseIdleConnections()

	const burst = 12
	writeErr := make(chan error, 1)
	go func() {
		for range burst {
			if err := nodes[leader].Submit(ctx, f.mutation(t)); err != nil {
				writeErr <- err
				return
			}
		}
		writeErr <- nil
	}()

	// Hammer follower Barrier() and /v3/view concurrently during the write burst.
	for i := range 20 {
		bctx, bstop := context.WithTimeout(ctx, 2*time.Second)
		err := nodes[follower].Barrier(bctx)
		bstop()
		if err != nil {
			t.Fatalf("follower Barrier %d stalled under write burst: %v", i, err)
		}
		if i%4 == 0 {
			req, err := http.NewRequestWithContext(ctx, "GET", "https://directory.example/v3/view?minimum_generation=1", nil)
			check(t, err)
			resp, err := httpClient.Do(req)
			check(t, err)
			if resp.StatusCode != 200 {
				resp.Body.Close()
				t.Fatalf("follower /v3/view returned %d under write burst", resp.StatusCode)
			}
			_, err = snapshot.Read(resp.Body, true)
			resp.Body.Close()
			check(t, err)
		}
	}
	check(t, <-writeErr)
	check(t, nodes[follower].Barrier(ctx))
	if stores[follower].Generation() != uint64(burst+1) {
		t.Fatalf("follower generation %d != %d after final Barrier", stores[follower].Generation(), burst+1)
	}
}

func TestFraming(t *testing.T) {
	for _, data := range [][]byte{{}, {0, 0}, {0, 0, 0, 0}, {0, 0, 0, 4, 1}, {0, 16, 0, 1}} {
		if _, err := snapshot.Read(bytes.NewReader(data), false); err == nil {
			t.Fatal("accepted invalid transfer")
		}
	}
}

func TestSupervisor(t *testing.T) {
	f := setup(t, 1)
	store := f.open(t)
	check(t, store.Commit(f.mutation(t)))
	first, _, _, err := store.View(f.provider, 1, now(), enrollment.Cursor{})
	check(t, err)
	f.revoke(t, f.reader)
	check(t, store.Commit(f.mutation(t)))
	second, _, _, err := store.View(f.provider, 2, now(), enrollment.Cursor{})
	check(t, err)
	pair, _ := cert(t)
	roots := x509.NewCertPool()
	roots.AddCert(pair.Leaf)
	for _, scenario := range []string{"drop", "stall", "revoked", "bad-cert"} {
		t.Run(scenario, func(t *testing.T) {
			p := &pipes{ch: make(chan net.Conn), done: make(chan struct{})}
			var calls atomic.Int32
			handler := http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
				i := calls.Add(1)
				if i > 3 {
					t.Error("retried terminal error")
					out.WriteHeader(403)
					return
				}
				if r.URL.Path != []string{"/one", "/two", "/one"}[i-1] || r.URL.Query().Get("minimum_generation") != []string{"1", "1", "2"}[i-1] {
					t.Error(r.URL)
				}
				raw := first
				if i == 2 {
					raw = second
				}
				if err := snapshot.Write(out, raw); err != nil {
					t.Error(err)
				}
				if i == 1 && scenario == "stall" {
					http.NewResponseController(out).Flush()
					<-r.Context().Done()
				}
			})
			srv := &http.Server{Handler: handler, TLSConfig: consensus.TLS(pair, roots)}
			go srv.ServeTLS(p, "", "")
			defer srv.Close()
			cfg := consensus.TLS(pair, roots)
			if scenario == "bad-cert" {
				cfg.ServerName = "untrusted.example"
			}
			client := &http.Client{Transport: &http.Transport{DialContext: p.dial, TLSClientConfig: cfg, ForceAttemptHTTP2: true}}
			defer client.CloseIdleConnections()
			sup := snapshot.Supervisor{Streams: []string{"https://directory.example/one", "https://directory.example/two"}, MinimumGeneration: 1, StallTimeout: 500 * time.Millisecond, After: func(time.Duration) <-chan time.Time { return time.After(0) }}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			pin := f.pin
			accepted := 0
			err := sup.Run(ctx, client, func(raw [][]byte) error {
				if scenario == "revoked" {
					return w.Fail(w.REVOKED, "viewer")
				}
				_, e := enrollment.VerifyView(&pin, raw, f.provider, now())
				if e == nil {
					accepted++
				}
				return e
			})
			d := sup.Diagnostics()
			if scenario == "bad-cert" {
				if _, ok := errors.AsType[*tls.CertificateVerificationError](err); !ok || calls.Load() != 0 || d.Failovers != 0 {
					t.Fatal(err, d)
				}
				return
			}
			cause, ok := errors.AsType[*w.Error](err)
			if !ok {
				t.Fatal(err)
			}
			if scenario == "revoked" {
				if cause.Code != w.REVOKED || calls.Load() != 1 {
					t.Fatal(err, d)
				}
				return
			}
			if cause.Code != w.ROLLBACK || accepted != 2 || d.Generation != 2 || d.Failovers != 2 || !d.Stale || len(pin.Tombstones) == 0 || calls.Load() != 3 {
				t.Fatal(err, d, accepted, len(pin.Tombstones))
			}
		})
	}
}

func TestSupervisorRejectsStreams(t *testing.T) {
	for _, streams := range [][]string{nil, {"http://directory.example"}, {"https://user@directory.example"}, {"https://:443"}, {"https://directory.example?minimum_generation=bad"}} {
		s := snapshot.Supervisor{Streams: streams}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if s.Run(ctx, http.DefaultClient, func([][]byte) error { return nil }) == nil {
			t.Fatal(streams)
		}
	}
}

func TestDirectoryReloadAndDiagnostics(t *testing.T) {
	pair, id := cert(t)
	dir := t.TempDir()
	path, key := filepath.Join(dir, "cert"), filepath.Join(dir, "key")
	save := func(path, kind string, data []byte) {
		check(t, os.WriteFile(path+".next", pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data}), 0600))
		check(t, os.Rename(path+".next", path))
	}
	pk, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	check(t, err)
	save(key, "PRIVATE KEY", pk)
	save(path, "CERTIFICATE", pair.Certificate[0])
	roots := x509.NewCertPool()
	roots.AddCert(pair.Leaf)
	cfg, provider, err := consensus.ReloadingTLS(path, key, roots)
	check(t, err)
	save(path, "CERTIFICATE", []byte("partial"))
	old, err := cfg.GetCertificate(nil)
	check(t, err)
	if !old.Leaf.Equal(pair.Leaf) {
		t.Fatal("lost old certificate")
	}
	tmpl := *pair.Leaf
	tmpl.NotAfter = tmpl.NotAfter.Add(time.Hour)
	der, err := x509.CreateCertificate(nil, &tmpl, &tmpl, pair.Leaf.PublicKey, pair.PrivateKey)
	check(t, err)
	save(path, "CERTIFICATE", der)
	next, err := cfg.GetClientCertificate(nil)
	check(t, err)
	server, err := cfg.GetCertificate(nil)
	check(t, err)
	if next != server || next == old || provider.NotAfterUnix() != tmpl.NotAfter.Unix() {
		t.Fatal("reload")
	}
	roots.AddCert(next.Leaf)
	f := setup(t, 1)
	store := f.open(t)
	check(t, store.Commit(f.mutation(t)))
	api := &snapshot.API{Store: store, Mode: 1, CertExpiry: provider.NotAfterUnix, Admins: map[[32]byte]bool{id: true}}
	other, _ := cert(t)
	roots.AddCert(other.Leaf)
	p := &pipes{ch: make(chan net.Conn), done: make(chan struct{})}
	srv := &http.Server{Handler: api, TLSConfig: cfg.Clone()}
	go srv.ServeTLS(p, "", "")
	defer srv.Close()
	for _, allowed := range []bool{true, false} {
		c := cfg.Clone()
		if !allowed {
			c = consensus.TLS(other, roots)
		}
		client := &http.Client{Transport: &http.Transport{DialContext: p.dial, TLSClientConfig: c, ForceAttemptHTTP2: true}, Timeout: 3 * time.Second}
		defer client.CloseIdleConnections()
		resp, err := client.Get("https://directory.example/v3/diagnostics")
		check(t, err)
		defer resp.Body.Close()
		if !allowed {
			if resp.StatusCode != 403 {
				t.Fatal(resp.Status)
			}
			continue
		}
		var data map[string]int64
		check(t, json.NewDecoder(resp.Body).Decode(&data))
		if resp.Header.Get("Cache-Control") != "no-store" || len(data) != 7 || data["generation"] != 1 || data["mode"] != 1 || data["admin_count"] != 1 || data["cert_not_after_unix"] != tmpl.NotAfter.Unix() {
			t.Fatal(data)
		}
	}
}
