// SPDX-License-Identifier: Apache-2.0

package snapshot_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ndx-au/ndx-ip/core/crypto"
	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/directory/consensus"
	"github.com/ndx-au/ndx-ip/directory/snapshot"
	"github.com/ndx-au/ndx-ip/directory/state"
	"github.com/ndx-au/ndx-ip/enrollment"
	"github.com/ndx-au/ndx-ip/overlay/transport"
	bolt "go.etcd.io/bbolt"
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

func certForSeed(t *testing.T, seed []byte) (tls.Certificate, [32]byte) {
	t.Helper()
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		DNSNames:     []string{"directory.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(nil, tmpl, tmpl, pub, priv)
	check(t, err)
	leaf, err := x509.ParseCertificate(der)
	check(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, Leaf: leaf, PrivateKey: priv}, sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
}

func TestDynamicViewersMappingsAndAdminRotation(t *testing.T) {
	for _, mode := range []w.Mode{1, 2} {
		t.Run(fmt.Sprintf("mode-%d", mode), func(t *testing.T) {
			f := setup(t, mode)
			relayID := w.ID{0x91}

			// Helper to sign records with Relay configured in manifest so PeerView.Handles are permitted.
			mutateWithRelay := func() state.Mutation {
				m := f.mutation(t)
				rootKey, err := crypto.FromSeed(4, f.n.Seed)
				check(t, err)
				manifest := parse(t, m.Records[1])
				mf := manifest.Body.Fields.(w.NetworkManifest)
				mf.Relays = w.IDs{relayID}
				manifest.Body.Fields = mf
				manifest, err = rootKey.Sign(manifest.Body)
				check(t, err)
				m.Records[1], err = manifest.Marshal()
				check(t, err)
				return m
			}

			// Build TLS identities: admin1, admin2, outsider, enrolled reader, and late-enrolled device.
			serverCert, _ := cert(t)
			admin1Cert, admin1SPKI := cert(t)
			admin2Cert, admin2SPKI := cert(t)
			outsiderCert, _ := cert(t)
			readerCert, _ := certForSeed(t, f.n.Nodes[0].TLS)

			roots := x509.NewCertPool()
			for _, c := range []tls.Certificate{serverCert, admin1Cert, admin2Cert, outsiderCert, readerCert} {
				roots.AddCert(c.Leaf)
			}

			// Enroll a new device AFTER startup (so initially absent from Store).
			// Prepare its cert pool entry upfront by enrolling on a scratch step after gen 1.
			var leaderAPI, followerAPI *snapshot.API
			var leaderPipe, followerPipe *pipes
			var barrierAll func(context.Context)

			if mode == 1 {
				s := f.open(t)
				check(t, s.Commit(mutateWithRelay()))
				leaderAPI = &snapshot.API{
					Mode:   1,
					Store:  s,
					Writer: consensus.Single{Store: s},
					// Intentionally EMPTY static Viewers map!
					Admins: map[[32]byte]bool{admin1SPKI: true},
				}
				leaderPipe = &pipes{ch: make(chan net.Conn), done: make(chan struct{})}
				srv := &http.Server{Handler: leaderAPI, TLSConfig: consensus.TLS(serverCert, roots)}
				go srv.ServeTLS(leaderPipe, "", "")
				t.Cleanup(func() { srv.Close() })
				followerAPI = leaderAPI
				followerPipe = leaderPipe
				barrierAll = func(context.Context) {}
			} else {
				ids := []uint64{1, 2, 3}
				raftCerts := map[uint64]tls.Certificate{}
				raftPins := map[uint64][32]byte{}
				raftHosts := map[uint64]string{}
				raftPipes := map[string]*pipes{}
				raftRoots := x509.NewCertPool()
				for _, id := range ids {
					raftCerts[id], raftPins[id] = cert(t)
					raftRoots.AddCert(raftCerts[id].Leaf)
					raftHosts[id] = fmt.Sprintf("directory.example:%d", 9200+id)
					raftPipes[raftHosts[id]] = &pipes{ch: make(chan net.Conn), done: make(chan struct{})}
				}
				nodes := map[uint64]*consensus.Node{}
				stores := map[uint64]*state.Store{}
				apis := map[uint64]*snapshot.API{}
				apiPipes := map[uint64]*pipes{}
				for _, id := range ids {
					rcfg := consensus.TLS(raftCerts[id], raftRoots)
					h := &consensus.HTTPS{
						ID:     id,
						Hosts:  raftHosts,
						Pins:   raftPins,
						Config: rcfg.Clone(),
						DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
							return raftPipes[addr].dial(ctx, network, addr)
						},
					}
					stores[id] = f.open(t)
					n, err := consensus.Start(filepath.Join(t.TempDir(), "raft"), id, ids, stores[id], h)
					check(t, err)
					h.Node = n
					nodes[id] = n
					t.Cleanup(func() { check(t, n.Close()) })
					rsrv := &http.Server{Handler: h, TLSConfig: rcfg.Clone()}
					go rsrv.ServeTLS(raftPipes[raftHosts[id]], "", "")
					t.Cleanup(func() { rsrv.Close() })

					api := &snapshot.API{
						Mode:   2,
						RaftID: id,
						Leader: n.Leader,
						Store:  stores[id],
						Writer: n,
						// Intentionally EMPTY static Viewers map!
						Admins: map[[32]byte]bool{admin1SPKI: true},
					}
					n.SetAdminHandler(func(admins [][32]byte) {
						_ = api.SetAdmins(admins)
					})
					apis[id] = api
					ap := &pipes{ch: make(chan net.Conn), done: make(chan struct{})}
					apiPipes[id] = ap
					asrv := &http.Server{Handler: api, TLSConfig: consensus.TLS(serverCert, roots)}
					go asrv.ServeTLS(ap, "", "")
					t.Cleanup(func() { asrv.Close() })
				}
				eventually(t, func() bool { return nodes[1].Leader() != 0 })
				leaderID := nodes[1].Leader()
				followerID := leaderID%3 + 1
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
				defer cancel()
				check(t, nodes[leaderID].Submit(ctx, mutateWithRelay()))
				for _, id := range ids {
					check(t, nodes[id].Barrier(ctx))
				}
				leaderAPI = apis[leaderID]
				leaderPipe = apiPipes[leaderID]
				followerAPI = apis[followerID]
				followerPipe = apiPipes[followerID]
				barrierAll = func(bctx context.Context) {
					for _, id := range ids {
						check(t, nodes[id].Barrier(bctx))
					}
				}
			}

			makeClient := func(c tls.Certificate, pipe *pipes) *http.Client {
				hc := &http.Client{
					Transport: &http.Transport{
						DialContext:       pipe.dial,
						TLSClientConfig:   consensus.TLS(c, roots),
						ForceAttemptHTTP2: true,
					},
					Timeout: 5 * time.Second,
				}
				t.Cleanup(hc.CloseIdleConnections)
				return hc
			}

			admin1Leader := makeClient(admin1Cert, leaderPipe)
			admin2Follower := makeClient(admin2Cert, followerPipe)
			outsiderFollower := makeClient(outsiderCert, followerPipe)
			readerFollower := makeClient(readerCert, followerPipe)

			const baseURL = "https://directory.example"

			// Known-bad: unknown/outsider SPKI fails closed with HTTP 403 on view, stream, diagnostics.
			for _, path := range []string{"/v3/view", "/v3/stream", "/v3/diagnostics"} {
				resp, err := outsiderFollower.Get(baseURL + path)
				check(t, err)
				resp.Body.Close()
				if resp.StatusCode != 403 {
					t.Fatalf("outsider GET %s returned %d, want 403", path, resp.StatusCode)
				}
			}

			// Known-bad: valid dynamically-derived viewer (non-admin) succeeds on GET /v3/view & /v3/diagnostics,
			// but fails closed with HTTP 403 on POST /v3/mappings, /v3/admins, /v3/records.
			resp, err := readerFollower.Get(baseURL + "/v3/diagnostics")
			check(t, err)
			resp.Body.Close()
			if resp.StatusCode != 200 {
				t.Fatalf("dynamic reader GET /v3/diagnostics returned %d, want 200", resp.StatusCode)
			}
			for _, path := range []string{"/v3/mappings", "/v3/admins", "/v3/records?expected_generation=1"} {
				r2, err := readerFollower.Post(baseURL+path, "application/json", strings.NewReader("{}"))
				check(t, err)
				r2.Body.Close()
				if r2.StatusCode != 403 {
					t.Fatalf("non-admin viewer POST %s returned %d, want 403", path, r2.StatusCode)
				}
			}

			// 1. Live enrollment of a brand-new device without restarting ndx-ipd!
			lateID, err := f.n.Enroll("default", "latejoin", now())
			check(t, err)
			check(t, f.n.Grant("latejoin", "provider", now()))
			lateNode := f.n.Nodes[len(f.n.Nodes)-1]
			lateCert, _ := certForSeed(t, lateNode.TLS)
			roots.AddCert(lateCert.Leaf)
			lateFollower := makeClient(lateCert, followerPipe)

			// Before committing gen 2, latejoin is unknown -> 403.
			resp, err = lateFollower.Get(baseURL + "/v3/view")
			check(t, err)
			resp.Body.Close()
			if resp.StatusCode != 403 {
				t.Fatalf("uncommitted latejoin GET /v3/view returned %d, want 403", resp.StatusCode)
			}

			// Admin posts gen 2 enrolling latejoin.
			m2 := mutateWithRelay()
			var buf2 bytes.Buffer
			check(t, snapshot.Write(&buf2, m2.Records))
			resp, err = admin1Leader.Post(baseURL+"/v3/records?expected_generation=1", "application/octet-stream", &buf2)
			check(t, err)
			resp.Body.Close()
			if resp.StatusCode != 204 {
				t.Fatalf("POST /v3/records gen 2 returned %d", resp.StatusCode)
			}
			barrierAll(t.Context())

			// Immediately after gen 2, latejoin authenticates on follower /v3/view and /v3/diagnostics (HTTP 200) without restart!
			resp, err = lateFollower.Get(baseURL + "/v3/diagnostics")
			check(t, err)
			var diag map[string]int64
			check(t, json.NewDecoder(resp.Body).Decode(&diag))
			resp.Body.Close()
			if resp.StatusCode != 200 || diag["viewer_count"] != 4 {
				t.Fatalf("latejoin diagnostics status=%d data=%v", resp.StatusCode, diag)
			}
			resp, err = lateFollower.Get(baseURL + "/v3/view?minimum_generation=2")
			check(t, err)
			if resp.StatusCode != 200 {
				resp.Body.Close()
				t.Fatalf("latejoin GET /v3/view returned %d, want 200", resp.StatusCode)
			}
			lateViewRaw, err := snapshot.Read(resp.Body, true)
			resp.Body.Close()
			check(t, err)
			latePin := f.pin
			if _, err := enrollment.VerifyView(&latePin, lateViewRaw, w.ID(lateID), now()); err != nil {
				t.Fatalf("latejoin VerifyView failed: %v", err)
			}

			// 2. Live relay Mappings propagation to an active /v3/stream subscriber (on follower in Mode 2) without restart!
			streamCtx, streamCancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer streamCancel()
			gotHandle := make(chan w.Handles, 4)
			streamPin := f.pin
			streamStarted := make(chan struct{}, 1)
			var streamOnce sync.Once
			streamClient := &http.Client{
				Transport: &http.Transport{
					DialContext:       followerPipe.dial,
					TLSClientConfig:   consensus.TLS(readerCert, roots),
					ForceAttemptHTTP2: true,
				},
			}
			defer streamClient.CloseIdleConnections()
			go func() {
				_ = snapshot.Follow(streamCtx, streamClient, baseURL+"/v3/stream?minimum_generation=2", func(raw [][]byte) error {
					recs, err := enrollment.VerifyView(&streamPin, raw, f.reader, now())
					if err != nil {
						return err
					}
					streamOnce.Do(func() { close(streamStarted) })
					v := recs[streamPin.Last].Body.Fields.(w.PeerView)
					if len(v.Handles) > 0 {
						gotHandle <- v.Handles
					}
					return nil
				})
			}()
			select {
			case <-streamStarted:
			case <-time.After(4 * time.Second):
				t.Fatal("timed out waiting for initial /v3/stream view")
			}

			// Known-bad mappings payloads -> HTTP 400 leaving state intact.
			for _, badJSON := range []string{
				`{}`,
				`{"mappings":[],"unknown":1}`,
				`{"mappings":[{"Viewer":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]}]}`,
			} {
				rBad, err := admin1Leader.Post(baseURL+"/v3/mappings", "application/json", strings.NewReader(badJSON))
				check(t, err)
				rBad.Body.Close()
				if rBad.StatusCode != 400 {
					t.Fatalf("invalid POST /v3/mappings %s returned %d, want 400", badJSON, rBad.StatusCode)
				}
			}

			wantHandle := w.Handle{Device: f.provider, Server: relayID, Value: w.Nonce{7, 8, 9}}
			payload, err := json.Marshal(map[string]any{
				"mappings": []enrollment.Mapping{{Viewer: f.reader, Handle: wantHandle, Expires: now() + 45}},
			})
			check(t, err)
			genBefore := leaderAPI.Store.Generation()
			resp, err = admin1Leader.Post(baseURL+"/v3/mappings", "application/json", bytes.NewReader(payload))
			check(t, err)
			resp.Body.Close()
			if resp.StatusCode != 204 {
				t.Fatalf("POST /v3/mappings returned %d, want 204", resp.StatusCode)
			}
			if leaderAPI.Store.Generation() != genBefore {
				t.Fatalf("POST /v3/mappings advanced Generation from %d to %d", genBefore, leaderAPI.Store.Generation())
			}
			select {
			case handles := <-gotHandle:
				if !slices.Equal(handles, w.Handles{wantHandle}) {
					t.Fatalf("stream received handles %+v, want %+v", handles, wantHandle)
				}
			case <-time.After(4 * time.Second):
				t.Fatal("active /v3/stream subscriber did not receive updated PeerView.Handles")
			}
			streamCancel()

			// 3. Revoking latejoin via POST /v3/records immediately rejects its SPKI with HTTP 403!
			f.revoke(t, w.ID(lateID))
			m3 := mutateWithRelay()
			var buf3 bytes.Buffer
			check(t, snapshot.Write(&buf3, m3.Records))
			resp, err = admin1Leader.Post(baseURL+"/v3/records?expected_generation=2", "application/octet-stream", &buf3)
			check(t, err)
			resp.Body.Close()
			if resp.StatusCode != 204 {
				t.Fatalf("POST /v3/records gen 3 returned %d", resp.StatusCode)
			}
			barrierAll(t.Context())
			for _, path := range []string{"/v3/view", "/v3/stream", "/v3/diagnostics"} {
				rRev, err := lateFollower.Get(baseURL + path)
				check(t, err)
				rRev.Body.Close()
				if rRev.StatusCode != 403 {
					t.Fatalf("revoked latejoin GET %s returned %d, want 403", path, rRev.StatusCode)
				}
			}

			// 4. Live admin SPKI rotation via POST /v3/admins!
			// Known-bad admin payloads -> HTTP 400 leaving admin1 active.
			admin2Hex := hex.EncodeToString(admin2SPKI[:])
			for _, badAdmins := range []string{
				`{"admins":[]}`,
				`{"admins":["` + strings.Repeat("0", 64) + `"]}`,
				`{"admins":["` + admin2Hex + `","` + strings.ToUpper(admin2Hex) + `"]}`,
				`{"admins":["` + admin2Hex + `"],"extra":true}`,
			} {
				rBad, err := admin1Leader.Post(baseURL+"/v3/admins", "application/json", strings.NewReader(badAdmins))
				check(t, err)
				rBad.Body.Close()
				if rBad.StatusCode != 400 {
					t.Fatalf("invalid POST /v3/admins %s returned %d, want 400", badAdmins, rBad.StatusCode)
				}
			}

			// Rotate admin set from [admin1] to [admin2].
			rotBody, err := json.Marshal(map[string]any{"admins": []string{admin2Hex}})
			check(t, err)
			resp, err = admin1Leader.Post(baseURL+"/v3/admins", "application/json", bytes.NewReader(rotBody))
			check(t, err)
			resp.Body.Close()
			if resp.StatusCode != 204 {
				t.Fatalf("POST /v3/admins returned %d, want 204", resp.StatusCode)
			}
			barrierAll(t.Context())

			// Removed admin1 is immediately rejected with HTTP 403 on both /v3/mappings and /v3/admins!
			for _, path := range []string{"/v3/mappings", "/v3/admins"} {
				rOld, err := admin1Leader.Post(baseURL+path, "application/json", strings.NewReader(`{"mappings":[]}`))
				check(t, err)
				rOld.Body.Close()
				if rOld.StatusCode != 403 {
					t.Fatalf("removed admin1 POST %s returned %d, want 403", path, rOld.StatusCode)
				}
			}

			// New admin2 is immediately authorized (even on follower in Mode 2)!
			resp, err = admin2Follower.Post(baseURL+"/v3/mappings", "application/json", strings.NewReader(`{"mappings":[]}`))
			check(t, err)
			resp.Body.Close()
			if resp.StatusCode != 204 {
				t.Fatalf("rotated admin2 POST /v3/mappings on follower returned %d, want 204", resp.StatusCode)
			}
			if mode == 1 {
				rVoters, err := admin2Follower.Post(baseURL+"/v3/voters", "application/json", strings.NewReader(`{"action":"remove","id":1}`))
				check(t, err)
				rVoters.Body.Close()
				if rVoters.StatusCode != 400 {
					t.Fatalf("Mode 1 POST /v3/voters returned %d, want 400", rVoters.StatusCode)
				}
			}
			_ = followerAPI
		})
	}
}

type orderedRuntimeWriter struct {
	store        *state.Store
	mu           sync.Mutex
	calls        int
	onAdmins     func([][32]byte)
	firstApplied chan struct{}
	releaseFirst chan struct{}
}

func (w *orderedRuntimeWriter) Submit(ctx context.Context, m state.Mutation) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return w.store.Commit(m)
}

func (w *orderedRuntimeWriter) Barrier(ctx context.Context) error { return ctx.Err() }

func (w *orderedRuntimeWriter) SubmitMappings(ctx context.Context, mappings []enrollment.Mapping, now uint64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return w.store.SetMappings(mappings, now)
}

func (w *orderedRuntimeWriter) SubmitAdmins(ctx context.Context, admins [][32]byte) error {
	w.mu.Lock()
	w.calls++
	call := w.calls
	w.onAdmins(slices.Clone(admins))
	w.mu.Unlock()
	if call == 1 {
		close(w.firstApplied)
		select {
		case <-w.releaseFirst:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func TestConcurrentAdminRotationPreservesCommitOrder(t *testing.T) {
	t.Run("delayed-runtime-writer", func(t *testing.T) {
		f := setup(t, 2)
		s := f.open(t)
		check(t, s.Commit(f.mutation(t)))

		serverCert, _ := cert(t)
		admin1Cert, admin1SPKI := cert(t)
		admin2Cert, admin2SPKI := cert(t)
		roots := x509.NewCertPool()
		for _, c := range []tls.Certificate{serverCert, admin1Cert, admin2Cert} {
			roots.AddCert(c.Leaf)
		}

		rw := &orderedRuntimeWriter{
			store:        s,
			firstApplied: make(chan struct{}),
			releaseFirst: make(chan struct{}),
		}
		api := &snapshot.API{
			Mode:   2,
			Store:  s,
			Writer: rw,
			Admins: map[[32]byte]bool{admin1SPKI: true},
		}
		rw.onAdmins = func(admins [][32]byte) {
			_ = api.SetAdmins(admins)
		}
		p := &pipes{ch: make(chan net.Conn), done: make(chan struct{})}
		srv := &http.Server{Handler: api, TLSConfig: consensus.TLS(serverCert, roots)}
		go srv.ServeTLS(p, "", "")
		t.Cleanup(func() { srv.Close() })

		makeClient := func(c tls.Certificate) *http.Client {
			hc := &http.Client{
				Transport: &http.Transport{
					DialContext:       p.dial,
					TLSClientConfig:   consensus.TLS(c, roots),
					ForceAttemptHTTP2: true,
				},
				Timeout: 5 * time.Second,
			}
			t.Cleanup(hc.CloseIdleConnections)
			return hc
		}
		admin1 := makeClient(admin1Cert)
		admin2 := makeClient(admin2Cert)

		const baseURL = "https://directory.example"
		admin1Hex := hex.EncodeToString(admin1SPKI[:])
		admin2Hex := hex.EncodeToString(admin2SPKI[:])
		body1, err := json.Marshal(map[string]any{"admins": []string{admin1Hex, admin2Hex}})
		check(t, err)
		body2, err := json.Marshal(map[string]any{"admins": []string{admin2Hex}})
		check(t, err)

		// Request #1 commits [admin1, admin2], applies via onAdmins, then pauses before returning.
		req1Done := make(chan int, 1)
		req1Err := make(chan error, 1)
		go func() {
			resp, err := admin1.Post(baseURL+"/v3/admins", "application/json", bytes.NewReader(body1))
			if err != nil {
				req1Err <- err
				return
			}
			resp.Body.Close()
			req1Done <- resp.StatusCode
		}()

		select {
		case <-rw.firstApplied:
		case err := <-req1Err:
			t.Fatalf("request #1 failed early: %v", err)
		case <-time.After(4 * time.Second):
			t.Fatal("timed out waiting for commit #1")
		}

		// Request #2 commits [admin2] (revoking admin1) and completes while request #1 is still in flight.
		resp2, err := admin2.Post(baseURL+"/v3/admins", "application/json", bytes.NewReader(body2))
		check(t, err)
		resp2.Body.Close()
		if resp2.StatusCode != 204 {
			t.Fatalf("request #2 POST /v3/admins returned %d, want 204", resp2.StatusCode)
		}

		// Resume request #1; its late return MUST NOT overwrite API.Admins with stale [admin1, admin2].
		close(rw.releaseFirst)
		select {
		case code := <-req1Done:
			if code != 204 {
				t.Fatalf("request #1 POST /v3/admins returned %d, want 204", code)
			}
		case err := <-req1Err:
			t.Fatalf("request #1 failed: %v", err)
		case <-time.After(4 * time.Second):
			t.Fatal("timed out waiting for request #1 completion")
		}

		// Revoked admin1 must receive HTTP 403; active admin2 must receive HTTP 204 and admin_count == 1.
		for _, path := range []string{"/v3/mappings", "/v3/admins"} {
			rRevoked, err := admin1.Post(baseURL+path, "application/json", strings.NewReader(`{"mappings":[]}`))
			check(t, err)
			rRevoked.Body.Close()
			if rRevoked.StatusCode != 403 {
				t.Fatalf("revoked admin1 POST %s returned %d after late-resuming commit #1, want 403", path, rRevoked.StatusCode)
			}
		}
		rActive, err := admin2.Post(baseURL+"/v3/mappings", "application/json", strings.NewReader(`{"mappings":[]}`))
		check(t, err)
		rActive.Body.Close()
		if rActive.StatusCode != 204 {
			t.Fatalf("active admin2 POST /v3/mappings returned %d, want 204", rActive.StatusCode)
		}
		rDiag, err := admin2.Get(baseURL + "/v3/diagnostics")
		check(t, err)
		var diag map[string]int64
		check(t, json.NewDecoder(rDiag.Body).Decode(&diag))
		rDiag.Body.Close()
		if rDiag.StatusCode != 200 || diag["admin_count"] != 1 {
			t.Fatalf("unexpected diagnostics after concurrent rotation: status=%d diag=%v", rDiag.StatusCode, diag)
		}
	})

	t.Run("mode2-raft-convergence", func(t *testing.T) {
		f := setup(t, 2)
		serverCert, _ := cert(t)
		admin1Cert, admin1SPKI := cert(t)
		admin2Cert, admin2SPKI := cert(t)
		roots := x509.NewCertPool()
		for _, c := range []tls.Certificate{serverCert, admin1Cert, admin2Cert} {
			roots.AddCert(c.Leaf)
		}

		ids := []uint64{1, 2, 3}
		raftCerts := map[uint64]tls.Certificate{}
		raftPins := map[uint64][32]byte{}
		raftHosts := map[uint64]string{}
		raftPipes := map[string]*pipes{}
		raftRoots := x509.NewCertPool()
		for _, id := range ids {
			raftCerts[id], raftPins[id] = cert(t)
			raftRoots.AddCert(raftCerts[id].Leaf)
			raftHosts[id] = fmt.Sprintf("directory.example:%d", 9600+id)
			raftPipes[raftHosts[id]] = &pipes{ch: make(chan net.Conn), done: make(chan struct{})}
		}
		nodes := map[uint64]*consensus.Node{}
		stores := map[uint64]*state.Store{}
		apis := map[uint64]*snapshot.API{}
		apiPipes := map[uint64]*pipes{}
		for _, id := range ids {
			rcfg := consensus.TLS(raftCerts[id], raftRoots)
			h := &consensus.HTTPS{
				ID:     id,
				Hosts:  raftHosts,
				Pins:   raftPins,
				Config: rcfg.Clone(),
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					return raftPipes[addr].dial(ctx, network, addr)
				},
			}
			stores[id] = f.open(t)
			n, err := consensus.Start(filepath.Join(t.TempDir(), "raft"), id, ids, stores[id], h)
			check(t, err)
			h.Node = n
			nodes[id] = n
			t.Cleanup(func() { check(t, n.Close()) })
			rsrv := &http.Server{Handler: h, TLSConfig: rcfg.Clone()}
			go rsrv.ServeTLS(raftPipes[raftHosts[id]], "", "")
			t.Cleanup(func() { rsrv.Close() })

			api := &snapshot.API{
				Mode:   2,
				RaftID: id,
				Leader: n.Leader,
				Store:  stores[id],
				Writer: n,
				Admins: map[[32]byte]bool{admin1SPKI: true, admin2SPKI: true},
			}
			n.SetAdminHandler(func(admins [][32]byte) {
				_ = api.SetAdmins(admins)
			})
			apis[id] = api
			ap := &pipes{ch: make(chan net.Conn), done: make(chan struct{})}
			apiPipes[id] = ap
			asrv := &http.Server{Handler: api, TLSConfig: consensus.TLS(serverCert, roots)}
			go asrv.ServeTLS(ap, "", "")
			t.Cleanup(func() { asrv.Close() })
		}
		eventually(t, func() bool { return nodes[1].Leader() != 0 })
		leaderID := nodes[1].Leader()
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		check(t, nodes[leaderID].Submit(ctx, f.mutation(t)))
		for _, id := range ids {
			check(t, nodes[id].Barrier(ctx))
		}

		makeClient := func(c tls.Certificate, pipe *pipes) *http.Client {
			hc := &http.Client{
				Transport: &http.Transport{
					DialContext:       pipe.dial,
					TLSClientConfig:   consensus.TLS(c, roots),
					ForceAttemptHTTP2: true,
				},
				Timeout: 5 * time.Second,
			}
			t.Cleanup(hc.CloseIdleConnections)
			return hc
		}

		const baseURL = "https://directory.example"
		admin1Hex := hex.EncodeToString(admin1SPKI[:])
		admin2Hex := hex.EncodeToString(admin2SPKI[:])
		bothBody, err := json.Marshal(map[string]any{"admins": []string{admin1Hex, admin2Hex}})
		check(t, err)
		only2Body, err := json.Marshal(map[string]any{"admins": []string{admin2Hex}})
		check(t, err)

		// Concurrently fire overlapping rotations (both [admin1,admin2] and [admin2]) on the leader.
		leaderAdmin2 := makeClient(admin2Cert, apiPipes[leaderID])
		var wg sync.WaitGroup
		for i := range 8 {
			body := bothBody
			if i%2 == 1 {
				body = only2Body
			}
			wg.Add(1)
			go func(payload []byte) {
				defer wg.Done()
				resp, err := leaderAdmin2.Post(baseURL+"/v3/admins", "application/json", bytes.NewReader(payload))
				if err != nil {
					t.Errorf("concurrent POST /v3/admins failed: %v", err)
					return
				}
				resp.Body.Close()
				if resp.StatusCode != 204 {
					t.Errorf("concurrent POST /v3/admins returned %d, want 204", resp.StatusCode)
				}
			}(body)
		}
		wg.Wait()
		for _, id := range ids {
			check(t, nodes[id].Barrier(ctx))
		}

		// Every voter's in-memory API.Admins must agree strictly with the final Raft-committed node.Admins().
		committed := nodes[leaderID].Admins()
		wantAdmin1Allowed := slices.Contains(committed, admin1SPKI)
		for _, id := range ids {
			if !slices.Equal(nodes[id].Admins(), committed) {
				t.Fatalf("voter %d Admins()=%x != leader %x", id, nodes[id].Admins(), committed)
			}
			c1 := makeClient(admin1Cert, apiPipes[id])
			c2 := makeClient(admin2Cert, apiPipes[id])
			r1, err := c1.Post(baseURL+"/v3/mappings", "application/json", strings.NewReader(`{"mappings":[]}`))
			check(t, err)
			r1.Body.Close()
			wantStatus := 403
			if wantAdmin1Allowed {
				wantStatus = 204
			}
			if r1.StatusCode != wantStatus {
				t.Fatalf("voter %d admin1 status=%d, want %d (committed=%d admins)", id, r1.StatusCode, wantStatus, len(committed))
			}
			r2, err := c2.Post(baseURL+"/v3/mappings", "application/json", strings.NewReader(`{"mappings":[]}`))
			check(t, err)
			r2.Body.Close()
			if r2.StatusCode != 204 {
				t.Fatalf("voter %d admin2 status=%d, want 204", id, r2.StatusCode)
			}
		}

		// Final explicit revocation to [admin2] ensures admin1 is rejected across all 3 voters.
		resp, err := leaderAdmin2.Post(baseURL+"/v3/admins", "application/json", bytes.NewReader(only2Body))
		check(t, err)
		resp.Body.Close()
		if resp.StatusCode != 204 {
			t.Fatalf("final POST /v3/admins returned %d, want 204", resp.StatusCode)
		}
		for _, id := range ids {
			check(t, nodes[id].Barrier(ctx))
			c1 := makeClient(admin1Cert, apiPipes[id])
			r1, err := c1.Post(baseURL+"/v3/mappings", "application/json", strings.NewReader(`{"mappings":[]}`))
			check(t, err)
			r1.Body.Close()
			if r1.StatusCode != 403 {
				t.Fatalf("voter %d revoked admin1 status=%d, want 403", id, r1.StatusCode)
			}
		}
	})
}

func TestMode2VoterReplacementAfterCompactionAndRestart(t *testing.T) {
	f := setup(t, 2)
	dir := t.TempDir()

	adminCert, adminSPKI := cert(t)
	readerCert, _ := certForSeed(t, f.n.Nodes[0].TLS)
	serverCert, _ := cert(t)

	allIDs := []uint64{1, 2, 3, 4}
	raftCerts := map[uint64]tls.Certificate{}
	raftPins := map[uint64][32]byte{}
	raftHosts := map[uint64]string{}
	raftRoots := x509.NewCertPool()
	for _, id := range allIDs {
		raftCerts[id], raftPins[id] = cert(t)
		raftRoots.AddCert(raftCerts[id].Leaf)
		raftHosts[id] = fmt.Sprintf("directory.example:%d", 9400+id)
	}
	apiRoots := x509.NewCertPool()
	apiRoots.AddCert(serverCert.Leaf)
	apiRoots.AddCert(adminCert.Leaf)
	apiRoots.AddCert(readerCert.Leaf)

	var pipeMu sync.RWMutex
	raftPipes := map[string]*pipes{}
	dialRaft := func(ctx context.Context, network, addr string) (net.Conn, error) {
		pipeMu.RLock()
		p := raftPipes[addr]
		pipeMu.RUnlock()
		if p == nil {
			return nil, errors.New("peer offline")
		}
		return p.dial(ctx, network, addr)
	}

	type runningVoter struct {
		store   *state.Store
		node    *consensus.Node
		link    *consensus.HTTPS
		raftSrv *http.Server
		api     *snapshot.API
		apiPipe *pipes
		apiSrv  *http.Server
		raftDir string
		dbPath  string
	}
	running := map[uint64]*runningVoter{}

	startVoter := func(id uint64, voterIDs []uint64, join bool, peerIDs []uint64) {
		vDir := filepath.Join(dir, fmt.Sprintf("voter-%d", id))
		check(t, os.MkdirAll(vDir, 0700))
		dbPath := filepath.Join(vDir, "directory.db")
		raftPath := filepath.Join(vDir, "raft.db")

		st, err := state.Open(dbPath, f.pin, f.key)
		check(t, err)

		hosts := map[uint64]string{}
		pins := map[uint64][32]byte{}
		for _, pid := range peerIDs {
			hosts[pid] = raftHosts[pid]
			pins[pid] = raftPins[pid]
		}
		rcfg := consensus.TLS(raftCerts[id], raftRoots)
		link := &consensus.HTTPS{
			ID:          id,
			Hosts:       hosts,
			Pins:        pins,
			Config:      rcfg.Clone(),
			DialContext: dialRaft,
		}
		var n *consensus.Node
		if join {
			n, err = consensus.StartJoin(raftPath, id, voterIDs, st, link)
		} else {
			n, err = consensus.Start(raftPath, id, voterIDs, st, link)
		}
		check(t, err)
		link.Node = n

		rp := &pipes{ch: make(chan net.Conn), done: make(chan struct{})}
		pipeMu.Lock()
		raftPipes[raftHosts[id]] = rp
		pipeMu.Unlock()
		rsrv := &http.Server{Handler: link, TLSConfig: rcfg.Clone()}
		go rsrv.ServeTLS(rp, "", "")

		api := &snapshot.API{
			Mode:   2,
			RaftID: id,
			Leader: n.Leader,
			Store:  st,
			Writer: n,
			Admins: map[[32]byte]bool{adminSPKI: true},
		}
		n.SetAdminHandler(func(admins [][32]byte) { _ = api.SetAdmins(admins) })
		ap := &pipes{ch: make(chan net.Conn), done: make(chan struct{})}
		asrv := &http.Server{Handler: api, TLSConfig: consensus.TLS(serverCert, apiRoots)}
		go asrv.ServeTLS(ap, "", "")

		running[id] = &runningVoter{
			store: st, node: n, link: link, raftSrv: rsrv,
			api: api, apiPipe: ap, apiSrv: asrv, raftDir: vDir, dbPath: dbPath,
		}
	}

	stopVoter := func(id uint64) {
		rv, ok := running[id]
		if !ok {
			return
		}
		pipeMu.Lock()
		delete(raftPipes, raftHosts[id])
		pipeMu.Unlock()
		_ = rv.apiSrv.Close()
		_ = rv.apiPipe.Close()
		_ = rv.raftSrv.Close()
		check(t, rv.node.Close())
		check(t, rv.store.Close())
		delete(running, id)
	}
	defer func() {
		for id := range running {
			stopVoter(id)
		}
	}()

	// 1. Start initial 3-voter cluster {1, 2, 3}.
	initIDs := []uint64{1, 2, 3}
	for _, id := range initIDs {
		startVoter(id, initIDs, false, initIDs)
	}
	eventually(t, func() bool {
		l := running[1].node.Leader()
		return l != 0 && running[2].node.Leader() == l && running[3].node.Leader() == l
	})

	opCtx := func(d time.Duration) (context.Context, context.CancelFunc) {
		return context.WithTimeout(t.Context(), d)
	}
	currentLeader := func(ids ...uint64) uint64 {
		var leader uint64
		eventually(t, func() bool {
			l := running[ids[0]].node.Leader()
			if l == 0 || !slices.Contains(ids, l) {
				return false
			}
			for _, id := range ids[1:] {
				if running[id].node.Leader() != l {
					return false
				}
			}
			leader = l
			return true
		})
		return leader
	}

	// Commit 30 generations so Raft WAL compacts past index 1 on all 3 voters.
	commitCtx, cancelCommit := opCtx(45 * time.Second)
	defer cancelCommit()
	for range 30 {
		l := currentLeader(initIDs...)
		check(t, running[l].node.Submit(commitCtx, f.mutation(t)))
	}
	eventually(t, func() bool {
		for _, id := range initIDs {
			if running[id].store.Generation() != 30 {
				return false
			}
			c, err := running[id].node.WALCount()
			if err != nil || c > 24 {
				return false
			}
		}
		return true
	})

	// Pick a non-leader voter (or stop voter 3 and wait for leader among {1,2}).
	stopVoter(3)
	leaderID := currentLeader(1, 2)

	// 2. Take a hot Store.Backup from healthy leader, verify with Store.VerifyArchive(), and seed voter 4.
	v4Dir := filepath.Join(dir, "voter-4")
	check(t, os.MkdirAll(v4Dir, 0700))
	v4DB := filepath.Join(v4Dir, "directory.db")
	check(t, running[leaderID].store.Backup(v4DB))

	// Verify backup independently via Store.Open + VerifyArchive before starting voter 4.
	verifyStore, err := state.Open(v4DB, f.pin, f.key)
	check(t, err)
	check(t, verifyStore.VerifyArchive())
	if verifyStore.Generation() != 30 {
		t.Fatalf("backup generation %d != 30", verifyStore.Generation())
	}
	check(t, verifyStore.Close())

	// Known-bad controls: deterministically corrupting an interior checkpoint
	// must pass Open (tip-only) and fail VerifyArchive; corrupting tip/mac must
	// fail Open immediately. Avoid raw midpoint file flips, which can land in
	// bbolt free pages or unused page slack.
	badCheckpointBackup := filepath.Join(t.TempDir(), "corrupt-checkpoint.db")
	check(t, running[leaderID].store.Backup(badCheckpointBackup))
	bdb, err := bolt.Open(badCheckpointBackup, 0600, &bolt.Options{Timeout: time.Second})
	check(t, err)
	check(t, bdb.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("checkpoints"))
		if b == nil {
			return errors.New("missing checkpoints bucket")
		}
		key := binary.BigEndian.AppendUint64(nil, 15)
		orig := b.Get(key)
		if len(orig) == 0 {
			return errors.New("missing checkpoint 15")
		}
		tampered := bytes.Clone(orig)
		tampered[len(tampered)/2] ^= 0xff
		return b.Put(key, tampered)
	}))
	check(t, bdb.Close())
	bs, err := state.Open(badCheckpointBackup, f.pin, f.key)
	if err != nil {
		t.Fatalf("interior checkpoint corruption should pass tip-only Open, got %v", err)
	}
	errV := bs.VerifyArchive()
	check(t, bs.Close())
	if errV == nil {
		t.Fatal("corrupted interior checkpoint backup passed VerifyArchive")
	}

	badTipBackup := filepath.Join(t.TempDir(), "corrupt-tip.db")
	check(t, running[leaderID].store.Backup(badTipBackup))
	bdb, err = bolt.Open(badTipBackup, 0600, &bolt.Options{Timeout: time.Second})
	check(t, err)
	check(t, bdb.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("tip"))
		if b == nil {
			return errors.New("missing tip bucket")
		}
		orig := b.Get([]byte("mac"))
		if len(orig) == 0 {
			return errors.New("missing tip mac")
		}
		tampered := bytes.Clone(orig)
		tampered[0] ^= 0xff
		return b.Put([]byte("mac"), tampered)
	}))
	check(t, bdb.Close())
	if bs, err := state.Open(badTipBackup, f.pin, f.key); err == nil {
		bs.Close()
		t.Fatal("corrupted tip MAC backup passed Open")
	}

	// Start replacement voter 4 via StartJoin with seeded directory.db.
	startVoter(4, initIDs, true, allIDs)

	makeAPIClient := func(c tls.Certificate, pipe *pipes) *http.Client {
		hc := &http.Client{
			Transport: &http.Transport{
				DialContext:       pipe.dial,
				TLSClientConfig:   consensus.TLS(c, apiRoots),
				ForceAttemptHTTP2: true,
			},
			Timeout: 10 * time.Second,
		}
		t.Cleanup(hc.CloseIdleConnections)
		return hc
	}
	adminClient := makeAPIClient(adminCert, running[leaderID].apiPipe)
	viewerClient := makeAPIClient(readerCert, running[leaderID].apiPipe)

	// Known-bad controls on POST /v3/voters:
	// - Non-admin viewer -> HTTP 403
	resp, err := viewerClient.Post("https://directory.example/v3/voters", "application/json", strings.NewReader(`{"action":"remove","id":3}`))
	check(t, err)
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("non-admin POST /v3/voters returned %d, want 403", resp.StatusCode)
	}
	// - Removing below 3 voters -> HTTP 409
	resp, err = adminClient.Post("https://directory.example/v3/voters", "application/json", strings.NewReader(`{"action":"remove","id":3}`))
	check(t, err)
	resp.Body.Close()
	if resp.StatusCode != 409 {
		t.Fatalf("sub-quorum remove returned %d, want 409", resp.StatusCode)
	}
	// - Duplicate voter ID or duplicate SPKI pin -> HTTP 409
	pin1 := raftPins[1]
	pin4 := raftPins[4]
	dupIDBody, _ := json.Marshal(map[string]any{"action": "add", "id": 1, "host": raftHosts[4], "pin": hex.EncodeToString(pin4[:])})
	resp, err = adminClient.Post("https://directory.example/v3/voters", "application/json", bytes.NewReader(dupIDBody))
	check(t, err)
	resp.Body.Close()
	if resp.StatusCode != 409 {
		t.Fatalf("duplicate ID add returned %d, want 409", resp.StatusCode)
	}
	dupPinBody, _ := json.Marshal(map[string]any{"action": "add", "id": 4, "host": raftHosts[4], "pin": hex.EncodeToString(pin1[:])})
	resp, err = adminClient.Post("https://directory.example/v3/voters", "application/json", bytes.NewReader(dupPinBody))
	check(t, err)
	resp.Body.Close()
	if resp.StatusCode != 409 {
		t.Fatalf("duplicate SPKI add returned %d, want 409", resp.StatusCode)
	}

	// 3. Add replacement voter 4 via POST /v3/voters (3 -> 4).
	addBody, _ := json.Marshal(map[string]any{
		"action": "add",
		"id":     4,
		"host":   raftHosts[4],
		"pin":    hex.EncodeToString(pin4[:]),
	})
	resp, err = adminClient.Post("https://directory.example/v3/voters", "application/json", bytes.NewReader(addBody))
	check(t, err)
	resp.Body.Close()
	if resp.StatusCode != 204 {
		t.Fatalf("POST /v3/voters add 4 returned %d, want 204", resp.StatusCode)
	}

	// Wait for voter 4 to install authenticated MsgSnap, join {1,2,3,4}, and pass Barrier().
	eventually(t, func() bool {
		return slices.Equal(running[4].node.Voters(), []uint64{1, 2, 3, 4})
	})
	barrierCtx, cancelBarrier := opCtx(15 * time.Second)
	defer cancelBarrier()
	check(t, running[4].node.Barrier(barrierCtx))
	if running[4].store.Generation() != 30 {
		t.Fatalf("voter 4 generation %d != 30 after join", running[4].store.Generation())
	}

	// 4. Remove failed voter 3 via POST /v3/voters (4 -> 3).
	leaderID = currentLeader(1, 2, 4)
	adminClient = makeAPIClient(adminCert, running[leaderID].apiPipe)
	resp, err = adminClient.Post("https://directory.example/v3/voters", "application/json", strings.NewReader(`{"action":"remove","id":3}`))
	check(t, err)
	resp.Body.Close()
	if resp.StatusCode != 204 {
		t.Fatalf("POST /v3/voters remove 3 returned %d, want 204", resp.StatusCode)
	}

	activeIDs := []uint64{1, 2, 4}
	eventually(t, func() bool {
		for _, id := range activeIDs {
			if !slices.Equal(running[id].node.Voters(), activeIDs) {
				return false
			}
		}
		return true
	})

	// Known-bad control: removed voter 3 attempting to send /raft traffic is rejected with HTTP 403!
	leaderID = currentLeader(activeIDs...)
	voter3Client := &http.Client{
		Transport: &http.Transport{
			DialContext:       dialRaft,
			TLSClientConfig:   consensus.TLS(raftCerts[3], raftRoots),
			ForceAttemptHTTP2: true,
		},
		Timeout: 3 * time.Second,
	}
	defer voter3Client.CloseIdleConnections()
	req3, err := http.NewRequest("POST", "https://"+raftHosts[leaderID]+"/raft", bytes.NewReader([]byte("x")))
	check(t, err)
	req3.Header.Set("Raft-From", "3")
	resp3, err := voter3Client.Do(req3)
	check(t, err)
	resp3.Body.Close()
	if resp3.StatusCode != 403 {
		t.Fatalf("removed voter 3 /raft request returned %d, want 403", resp3.StatusCode)
	}
	postRemoveCtx, cancelPostRemove := opCtx(15 * time.Second)
	defer cancelPostRemove()
	if err := running[leaderID].node.Receive(postRemoveCtx, 3, []byte("x")); err == nil {
		t.Fatal("leader Node.Receive accepted message from removed voter 3")
	}

	// 5. Commit new generations on {1, 2, 4} and verify Barrier() on all 3 active voters.
	check(t, running[currentLeader(activeIDs...)].node.Submit(postRemoveCtx, f.mutation(t)))
	check(t, running[currentLeader(activeIDs...)].node.Submit(postRemoveCtx, f.mutation(t)))
	for _, id := range activeIDs {
		check(t, running[id].node.Barrier(postRemoveCtx))
		if running[id].store.Generation() != 32 {
			t.Fatalf("voter %d generation %d != 32 before restart", id, running[id].store.Generation())
		}
	}

	// 6. Full restart of ALL 3 remaining voters {1, 2, 4} (persisted ConfState & peers recover cleanly).
	for _, id := range activeIDs {
		stopVoter(id)
	}
	for _, id := range activeIDs {
		// Start with initial peer IDs to verify persisted raft.db ConfState & peers take precedence!
		startVoter(id, activeIDs, false, activeIDs)
	}
	leaderAfter := currentLeader(activeIDs...)
	postRestartCtx, cancelPostRestart := opCtx(15 * time.Second)
	defer cancelPostRestart()
	check(t, running[leaderAfter].node.Submit(postRestartCtx, f.mutation(t)))
	for _, id := range activeIDs {
		check(t, running[id].node.Barrier(postRestartCtx))
		if running[id].store.Generation() != 33 || !slices.Equal(running[id].node.Voters(), activeIDs) {
			t.Fatalf("voter %d post-restart state mismatch: gen=%d voters=%v", id, running[id].store.Generation(), running[id].node.Voters())
		}
	}
}

func TestMode2VoterReplacementUncompacted(t *testing.T) {
	f := setup(t, 2)
	dir := t.TempDir()
	var bus consensus.Memory

	stores := map[uint64]*state.Store{}
	nodes := map[uint64]*consensus.Node{}
	start := func(id uint64, voters []uint64, join bool) {
		base := filepath.Join(dir, fmt.Sprintf("u-%d", id))
		s, err := state.Open(base+"-state", f.pin, f.key)
		check(t, err)
		var n *consensus.Node
		if join {
			n, err = consensus.StartJoin(base+"-raft", id, voters, s, bus.Link(id))
		} else {
			n, err = consensus.Start(base+"-raft", id, voters, s, bus.Link(id))
		}
		check(t, err)
		stores[id], nodes[id] = s, n
		bus.Attach(id, n)
	}
	stop := func(id uint64) {
		bus.Attach(id, nil)
		check(t, nodes[id].Close())
		check(t, stores[id].Close())
		delete(nodes, id)
		delete(stores, id)
	}
	defer func() {
		for id := range nodes {
			stop(id)
		}
	}()

	initVoters := []uint64{1, 2, 3}
	for _, id := range initVoters {
		start(id, initVoters, false)
	}
	leaderFor := func(ids ...uint64) uint64 {
		var leader uint64
		eventually(t, func() bool {
			l := nodes[ids[0]].Leader()
			if l == 0 || !slices.Contains(ids, l) {
				return false
			}
			for _, id := range ids[1:] {
				if nodes[id].Leader() != l {
					return false
				}
			}
			leader = l
			return true
		})
		return leader
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	// Commit 3 generations (WAL remains uncompacted, retaining index 1).
	for range 3 {
		check(t, nodes[leaderFor(initVoters...)].Submit(ctx, f.mutation(t)))
	}
	for _, id := range initVoters {
		check(t, nodes[id].Barrier(ctx))
	}

	// Start voter 4 from an EMPTY directory.db and add it via AddVoter -> catches up via pure log replay!
	start(4, initVoters, true)
	check(t, nodes[leaderFor(initVoters...)].AddVoter(ctx, consensus.Voter{ID: 4}))
	eventually(t, func() bool {
		return stores[4].Generation() == 3 && slices.Equal(nodes[4].Voters(), []uint64{1, 2, 3, 4})
	})
	check(t, nodes[4].Barrier(ctx))

	// Remove voter 3 (4 -> 3) and commit generation 4 on {1, 2, 4}.
	leader := leaderFor(1, 2, 3, 4)
	if leader == 3 {
		stop(3)
		leader = leaderFor(1, 2, 4)
	}
	check(t, nodes[leader].RemoveVoter(ctx, 3))
	if _, alive := nodes[3]; alive {
		stop(3)
	}
	check(t, nodes[leaderFor(1, 2, 4)].Submit(ctx, f.mutation(t)))
	for _, id := range []uint64{1, 2, 4} {
		check(t, nodes[id].Barrier(ctx))
		if stores[id].Generation() != 4 || !slices.Equal(nodes[id].Voters(), []uint64{1, 2, 4}) {
			t.Fatalf("voter %d mismatch after uncompacted replacement: gen=%d voters=%v", id, stores[id].Generation(), nodes[id].Voters())
		}
	}
}
