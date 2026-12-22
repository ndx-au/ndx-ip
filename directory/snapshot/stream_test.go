// SPDX-License-Identifier: Apache-2.0

package snapshot_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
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
		h := &consensus.HTTPS{ID: id, Hosts: hosts, Pins: pins, Config: cfg, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return listeners[addr].dial(ctx, network, addr)
		}}
		stores[id] = f.open(t)
		n, err := consensus.Start(filepath.Join(t.TempDir(), "raft"), id, ids, stores[id], h)
		check(t, err)
		h.Node = n
		nodes[id] = n
		t.Cleanup(func() { check(t, n.Close()) })
		srv := &http.Server{Handler: h, TLSConfig: cfg}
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

func TestFraming(t *testing.T) {
	for _, data := range [][]byte{{}, {0, 0}, {0, 0, 0, 0}, {0, 0, 0, 4, 1}, {0, 16, 0, 1}} {
		if _, err := snapshot.Read(bytes.NewReader(data), false); err == nil {
			t.Fatal("accepted invalid transfer")
		}
	}
}
