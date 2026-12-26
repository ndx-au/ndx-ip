// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ndx-au/ndx-ip/core/crypto"
	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/enrollment"
	"github.com/ndx-au/ndx-ip/overlay/service"
)

func randomNonZeroPSK(t *testing.T) [32]byte {
	t.Helper()
	var k [32]byte
	for {
		if _, err := rand.Read(k[:]); err != nil {
			t.Fatal(err)
		}
		if !isZeroPQPSK(k) {
			return k
		}
	}
}

func writeAtomicKeyFile(t *testing.T, dir, path string, data []byte, perm os.FileMode) {
	t.Helper()
	tmp, err := os.CreateTemp(dir, ".psk-*.tmp")
	check(t, err)
	tmpName := tmp.Name()
	_, err = tmp.Write(data)
	check(t, err)
	check(t, tmp.Chmod(perm))
	check(t, tmp.Close())
	check(t, os.Rename(tmpName, path))
}

func exchangeStreamFrame(t *testing.T, a, b net.Conn, payload []byte) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	check(t, a.SetDeadline(deadline))
	check(t, b.SetDeadline(deadline))
	errCh := make(chan error, 1)
	go func() {
		_, err := a.Write(payload)
		errCh <- err
	}()
	got := make([]byte, len(payload))
	_, err := io.ReadFull(b, got)
	check(t, err)
	check(t, <-errCh)
	if !bytes.Equal(got, payload) {
		t.Fatalf("stream frame mismatch: got %x want %x", got, payload)
	}
}

func openStreamPair(t *testing.T, client, server *Engine, ref service.ServiceRef) (clientConn, serverConn net.Conn, closeAll func()) {
	t.Helper()
	l, err := server.ListenStream(ref)
	check(t, err)
	type acceptRes struct {
		conn net.Conn
		v    service.VerifiedService
		err  error
	}
	accepted := make(chan acceptRes, 1)
	go func() {
		c, v, err := l.AcceptVerified()
		accepted <- acceptRes{c, v, err}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cc, cv, err := client.DialStream(ctx, ref)
	check(t, err)
	var res acceptRes
	select {
	case res = <-accepted:
		check(t, res.err)
	case <-ctx.Done():
		cc.Close()
		l.Close()
		t.Fatal(ctx.Err())
	}
	if cv.Capability == (w.ID{}) || cv.Capability != res.v.Capability {
		t.Fatal("capability mismatch across PQ_STRICT stream")
	}
	for _, side := range []net.Conn{cc, res.conn} {
		cs := side.(*tls.Conn).ConnectionState()
		if cs.Version != tls.VersionTLS13 || cs.DidResume || cs.NegotiatedProtocol != StreamALPN ||
			(cs.CurveID != tls.X25519MLKEM768 && cs.CurveID != tls.SecP384r1MLKEM1024) {
			t.Fatalf("unexpected TLS state under PQ_STRICT: %+v", cs)
		}
	}
	cleanup := func() {
		cc.Close()
		res.conn.Close()
		l.Close()
	}
	return cc, res.conn, cleanup
}

func assertStreamClosed(t *testing.T, conn net.Conn, desc string) {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		var b [1]byte
		_, err := conn.Read(b[:])
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatalf("expected %s to close stream, but Read succeeded", desc)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("stream stayed open after %s", desc)
	}
}

func TestPQStrictEndToEndActivationAndRotation(t *testing.T) {
	t.Run("mode0-pipe-activation-and-three-rotations", func(t *testing.T) {
		start := now() - 10
		n, err := enrollment.InitProfile(start, w.ProfilePQStrict)
		check(t, err)
		aID, err := n.Enroll("default", "reader", start)
		check(t, err)
		bID, err := n.Enroll("default", "provider", start)
		check(t, err)
		check(t, n.Grant("reader", "provider", start))
		check(t, n.AddServiceSpec("provider", "stream", 5432, w.Verbs{"connect"}, 1, start))
		check(t, n.GrantServiceSpec("reader", "provider", "stream", w.Verbs{"connect"}, 1, start))
		bundle, err := n.Build(start)
		check(t, err)

		httpRef := service.ServiceRef{Provider: w.ID(bID), Name: "inventory", Action: "read", Protocol: 6, Port: 443, Class: 1}
		streamRef := service.ServiceRef{Provider: w.ID(bID), Name: "stream", Action: "connect", Protocol: 6, Port: 5432, Class: 1}

		pA, pB := newMemPQPSKProvider(), newMemPQPSKProvider()
		a, b, err := os.Pipe()
		check(t, err)
		c, d, err := os.Pipe()
		check(t, err)
		bindA, bindB := PipeBind(a, d), PipeBind(c, b)

		client, err := Open(Config{
			Device:    w.ID(aID),
			WG:        n.Nodes[0].WG,
			TLS:       n.Nodes[0].TLS,
			Pin:       n.Pin,
			Bind:      bindA,
			Endpoints: map[w.ID]netip.AddrPort{w.ID(bID): bindA.Endpoint()},
			PQPSK:     pA,
		}, bundle)
		check(t, err)
		defer client.Close()

		server, err := Open(Config{
			Device:    w.ID(bID),
			WG:        n.Nodes[1].WG,
			TLS:       n.Nodes[1].TLS,
			Pin:       n.Pin,
			Bind:      bindB,
			Endpoints: map[w.ID]netip.AddrPort{w.ID(aID): bindB.Endpoint()},
			PQPSK:     pB,
		}, bundle)
		check(t, err)
		defer server.Close()
		<-pA.started
		<-pB.started

		// Gate 1: Zero traffic before PQ-PSK delivery.
		if state, err := client.dev.IpcGet(); err != nil || strings.Contains(state, "public_key=") {
			t.Fatalf("client WireGuard must have zero peers before PSK activation: err=%v state=%s", err, state)
		}
		if state, err := server.dev.IpcGet(); err != nil || strings.Contains(state, "public_key=") {
			t.Fatalf("server WireGuard must have zero peers before PSK activation: err=%v state=%s", err, state)
		}
		if client.gate.allow(makeTCP6Packet(netip.AddrPortFrom(client.local.Address, 40000), netip.AddrPortFrom(server.local.Address, 443), 2), false) {
			t.Fatal("filter allowed outbound SYN before PQ-PSK delivery")
		}
		_, _, err = client.Dial(context.Background(), httpRef)
		requireCode(t, err, w.UNAVAILABLE)
		_, _, err = client.DialStream(context.Background(), streamRef)
		requireCode(t, err, w.UNAVAILABLE)

		// Gate 2: Deliver matching PSK #1 and verify IpcGet, HTTP/2, and DialStream.
		deliverBoth := func(epoch uint64) [32]byte {
			psk := randomNonZeroPSK(t)
			exp := time.Now().Add(2 * time.Minute)
			pA.send(PQPSKUpdate{Peer: w.ID(bID), Key: psk, ExpiresAt: exp, Epoch: epoch, Active: true})
			pB.send(PQPSKUpdate{Peer: w.ID(aID), Key: psk, ExpiresAt: exp, Epoch: epoch, Active: true})
			wantHex := hex.EncodeToString(psk[:])
			waitCondition(t, 2*time.Second, "client PSK update", func() bool {
				got, ok := ipcPeerPSK(t, client, server.local.Key)
				return ok && got == wantHex
			})
			waitCondition(t, 2*time.Second, "server PSK update", func() bool {
				got, ok := ipcPeerPSK(t, server, client.local.Key)
				return ok && got == wantHex
			})
			return psk
		}

		psk1 := deliverBoth(1)
		t.Logf("initial PQ-PSK installed on both WireGuard peers: %s", hex.EncodeToString(psk1[:])[:16]+"...")

		// Open active HTTP/2 server + transport and bidirectional DialStream.
		httpL, err := server.Listen(httpRef)
		check(t, err)
		defer httpL.Close()
		httpSrv := &http.Server{Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			rw.WriteHeader(http.StatusOK)
			_, _ = rw.Write([]byte("pong:" + r.URL.Path))
		})}
		httpDone := make(chan struct{})
		go func() { defer close(httpDone); _ = httpSrv.Serve(httpL) }()
		defer func() {
			httpSrv.Close()
			httpL.Close()
			<-httpDone
		}()
		httpTr := &http.Transport{
			ForceAttemptHTTP2: true,
			DialTLSContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
				conn, _, err := client.Dial(dctx, httpRef)
				return conn, err
			},
		}
		defer httpTr.CloseIdleConnections()
		checkHTTP2 := func(path string) {
			t.Helper()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://overlay.ndx.internal"+path, nil)
			check(t, err)
			resp, err := httpTr.RoundTrip(req)
			check(t, err)
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			check(t, err)
			if resp.ProtoMajor != 2 || resp.StatusCode != http.StatusOK || string(body) != "pong:"+path {
				t.Fatalf("unexpected HTTP/2 response for %s: proto=%s status=%d body=%q", path, resp.Proto, resp.StatusCode, body)
			}
		}

		checkHTTP2("/epoch-1")
		cc, sc, stopStream := openStreamPair(t, client, server, streamRef)
		defer stopStream()

		exchangeStreamFrame(t, cc, sc, []byte("epoch-1-c2s"))
		exchangeStreamFrame(t, sc, cc, []byte("epoch-1-s2c"))

		// Gate 3: Rotate PSK 3 consecutive times without dropping healthy streams.
		for epoch := uint64(2); epoch <= 4; epoch++ {
			rotated := deliverBoth(epoch)
			t.Logf("rotated WireGuard PQ-PSK epoch=%d hex=%s...", epoch, hex.EncodeToString(rotated[:])[:16])
			exchangeStreamFrame(t, cc, sc, []byte{byte(epoch), 'c', '2', 's', 0x01})
			exchangeStreamFrame(t, sc, cc, []byte{byte(epoch), 's', '2', 'c', 0x02})
			checkHTTP2("/epoch-" + string(rune('0'+epoch)))
		}
	})

	t.Run("mode0-loopback-udp-with-rosenpass-file-rotations", func(t *testing.T) {
		start := now() - 10
		n, err := enrollment.InitProfile(start, w.ProfilePQStrict)
		check(t, err)
		aID, err := n.Enroll("default", "reader", start)
		check(t, err)
		bID, err := n.Enroll("default", "provider", start)
		check(t, err)
		check(t, n.AddServiceSpec("provider", "stream", 5432, w.Verbs{"connect"}, 1, start))
		check(t, n.GrantServiceSpec("reader", "provider", "stream", w.Verbs{"connect"}, 1, start))
		bundle, err := n.Build(start)
		check(t, err)

		dir := t.TempDir()
		keyFileA := filepath.Join(dir, "peer-b.psk")
		keyFileB := filepath.Join(dir, "peer-a.psk")

		provA := &RosenpassFileProvider{
			Files:        map[w.ID]string{w.ID(bID): keyFileA},
			PollInterval: 20 * time.Millisecond,
			MaxAge:       time.Minute,
		}
		provB := &RosenpassFileProvider{
			Files:        map[w.ID]string{w.ID(aID): keyFileB},
			PollInterval: 20 * time.Millisecond,
			MaxAge:       time.Minute,
		}

		bindServer := &LocalBind{}
		server, err := Open(Config{
			Device: w.ID(bID),
			WG:     n.Nodes[1].WG,
			TLS:    n.Nodes[1].TLS,
			Pin:    n.Pin,
			Bind:   bindServer,
			PQPSK:  provB,
		}, bundle)
		check(t, err)
		defer server.Close()

		bindClient := &LocalBind{}
		client, err := Open(Config{
			Device:    w.ID(aID),
			WG:        n.Nodes[0].WG,
			TLS:       n.Nodes[0].TLS,
			Pin:       n.Pin,
			Bind:      bindClient,
			Endpoints: map[w.ID]netip.AddrPort{w.ID(bID): bindServer.Endpoint()},
			PQPSK:     provA,
		}, bundle)
		check(t, err)
		defer client.Close()

		ref := service.ServiceRef{Provider: w.ID(bID), Name: "stream", Action: "connect", Protocol: 6, Port: 5432, Class: 1}
		_, _, err = client.DialStream(context.Background(), ref)
		requireCode(t, err, w.UNAVAILABLE)

		rotateFiles := func(rawFormat bool) [32]byte {
			psk := randomNonZeroPSK(t)
			var data []byte
			if rawFormat {
				data = psk[:]
			} else {
				data = []byte(base64.StdEncoding.EncodeToString(psk[:]) + "\n")
			}
			writeAtomicKeyFile(t, dir, keyFileA, data, 0600)
			writeAtomicKeyFile(t, dir, keyFileB, data, 0600)
			wantHex := hex.EncodeToString(psk[:])
			waitCondition(t, 2*time.Second, "UDP client Rosenpass PSK", func() bool {
				got, ok := ipcPeerPSK(t, client, server.local.Key)
				return ok && got == wantHex
			})
			waitCondition(t, 2*time.Second, "UDP server Rosenpass PSK", func() bool {
				got, ok := ipcPeerPSK(t, server, client.local.Key)
				return ok && got == wantHex
			})
			return psk
		}

		// Initial activation using base64 format (official Rosenpass wg key_out format).
		rotateFiles(false)
		cc, sc, stopStream := openStreamPair(t, client, server, ref)
		defer stopStream()
		exchangeStreamFrame(t, cc, sc, []byte("udp-initial"))

		// 3 consecutive atomic rotations alternating raw 32-byte and base64 formats.
		for i, rawFmt := range []bool{true, false, true} {
			psk := rotateFiles(rawFmt)
			t.Logf("loopback UDP Rosenpass rotation #%d (raw=%v) hex=%s...", i+1, rawFmt, hex.EncodeToString(psk[:])[:16])
			exchangeStreamFrame(t, cc, sc, []byte{byte(i + 1), 'u', 'd', 'p'})
			exchangeStreamFrame(t, sc, cc, []byte{byte(i + 1), 'o', 'k', '!'})
		}
	})

	t.Run("online-openview-and-applyview-pqstrict", func(t *testing.T) {
		start := now() - 10
		n, err := enrollment.InitProfile(start, w.ProfilePQStrict)
		check(t, err)
		aID, err := n.Enroll("default", "reader", start)
		check(t, err)
		bID, err := n.Enroll("default", "provider", start)
		check(t, err)
		check(t, n.Grant("reader", "provider", start))
		check(t, n.AddServiceSpec("provider", "stream", 5432, w.Verbs{"connect"}, 1, start))
		check(t, n.GrantServiceSpec("reader", "provider", "stream", w.Verbs{"connect"}, 1, start))
		n.Pin.OnlineMode = 1
		dirKey, err := crypto.NewEd25519FromSeed(n.Offline)
		check(t, err)
		raw1, err := n.OnlineRecords(1, 1, w.ID{}, nil, start)
		check(t, err)
		z1, err := enrollment.VerifyZone(raw1, n.Pin, start)
		check(t, err)
		vA1, curA, err := z1.Publish(dirKey, w.ID(aID), start, enrollment.Cursor{})
		check(t, err)
		vB1, curB, err := z1.Publish(dirKey, w.ID(bID), start, enrollment.Cursor{})
		check(t, err)

		pA, pB := newMemPQPSKProvider(), newMemPQPSKProvider()
		a, b, err := os.Pipe()
		check(t, err)
		c, d, err := os.Pipe()
		check(t, err)
		bindA, bindB := PipeBind(a, d), PipeBind(c, b)

		client, err := OpenView(Config{
			Device: w.ID(aID), WG: n.Nodes[0].WG, TLS: n.Nodes[0].TLS, Pin: n.Pin,
			Bind: bindA, Endpoints: map[w.ID]netip.AddrPort{w.ID(bID): bindA.Endpoint()}, PQPSK: pA,
		}, vA1)
		check(t, err)
		defer client.Close()
		server, err := OpenView(Config{
			Device: w.ID(bID), WG: n.Nodes[1].WG, TLS: n.Nodes[1].TLS, Pin: n.Pin,
			Bind: bindB, Endpoints: map[w.ID]netip.AddrPort{w.ID(aID): bindB.Endpoint()}, PQPSK: pB,
		}, vB1)
		check(t, err)
		defer server.Close()
		<-pA.started
		<-pB.started

		streamRef := service.ServiceRef{Provider: w.ID(bID), Name: "stream", Action: "connect", Protocol: 6, Port: 5432, Class: 1}
		_, _, err = client.DialStream(context.Background(), streamRef)
		requireCode(t, err, w.UNAVAILABLE)

		psk1 := randomNonZeroPSK(t)
		exp := time.Now().Add(2 * time.Minute)
		pA.send(PQPSKUpdate{Peer: w.ID(bID), Key: psk1, ExpiresAt: exp, Epoch: 1, Active: true})
		pB.send(PQPSKUpdate{Peer: w.ID(aID), Key: psk1, ExpiresAt: exp, Epoch: 1, Active: true})
		wantHex := hex.EncodeToString(psk1[:])
		waitCondition(t, 2*time.Second, "online client PSK", func() bool {
			got, ok := ipcPeerPSK(t, client, server.local.Key)
			return ok && got == wantHex
		})
		waitCondition(t, 2*time.Second, "online server PSK", func() bool {
			got, ok := ipcPeerPSK(t, server, client.local.Key)
			return ok && got == wantHex
		})

		cc, sc, stopStream := openStreamPair(t, client, server, streamRef)
		defer stopStream()
		exchangeStreamFrame(t, cc, sc, []byte("online-gen1"))

		// Same-generation ApplyView renewal preserves both PQ-PSK and active stream.
		vA2, _, err := z1.Publish(dirKey, w.ID(aID), start+5, curA)
		check(t, err)
		vB2, _, err := z1.Publish(dirKey, w.ID(bID), start+5, curB)
		check(t, err)
		check(t, client.ApplyView(vA2))
		check(t, server.ApplyView(vB2))
		exchangeStreamFrame(t, cc, sc, []byte("online-after-renew"))
	})
}

func TestRosenpassFileProviderSecurityChecks(t *testing.T) {
	dir := t.TempDir()
	nowTime := time.Now()
	validKey := randomNonZeroPSK(t)

	t.Run("valid-raw-and-base64", func(t *testing.T) {
		rawPath := filepath.Join(dir, "raw.psk")
		writeAtomicKeyFile(t, dir, rawPath, validKey[:], 0600)
		got, _, _, _, err := readRosenpassKeyFile(rawPath, time.Minute, nowTime)
		check(t, err)
		if got != validKey {
			t.Fatal("raw PSK mismatch")
		}

		b64Path := filepath.Join(dir, "b64.psk")
		writeAtomicKeyFile(t, dir, b64Path, []byte(base64.StdEncoding.EncodeToString(validKey[:])+"\n"), 0600)
		got, _, _, _, err = readRosenpassKeyFile(b64Path, time.Minute, nowTime)
		check(t, err)
		if got != validKey {
			t.Fatal("base64 PSK mismatch")
		}
	})

	t.Run("reject-0644-permissions", func(t *testing.T) {
		p := filepath.Join(dir, "world.psk")
		writeAtomicKeyFile(t, dir, p, validKey[:], 0644)
		_, _, _, _, err := readRosenpassKeyFile(p, time.Minute, nowTime)
		requireCode(t, err, w.POLICY)
	})

	t.Run("reject-symlink", func(t *testing.T) {
		realPath := filepath.Join(dir, "target.psk")
		writeAtomicKeyFile(t, dir, realPath, validKey[:], 0600)
		linkPath := filepath.Join(dir, "link.psk")
		check(t, os.Symlink(realPath, linkPath))
		_, _, _, _, err := readRosenpassKeyFile(linkPath, time.Minute, nowTime)
		requireCode(t, err, w.UNAVAILABLE)
	})

	t.Run("reject-directory", func(t *testing.T) {
		subDir := filepath.Join(dir, "dir.psk")
		check(t, os.Mkdir(subDir, 0700))
		_, _, _, _, err := readRosenpassKeyFile(subDir, time.Minute, nowTime)
		requireCode(t, err, w.POLICY)
	})

	t.Run("reject-all-zero-raw-and-base64", func(t *testing.T) {
		var zero [32]byte
		p1 := filepath.Join(dir, "zero-raw.psk")
		writeAtomicKeyFile(t, dir, p1, zero[:], 0600)
		_, _, _, _, err := readRosenpassKeyFile(p1, time.Minute, nowTime)
		requireCode(t, err, w.POLICY)

		p2 := filepath.Join(dir, "zero-b64.psk")
		writeAtomicKeyFile(t, dir, p2, []byte(base64.StdEncoding.EncodeToString(zero[:])+"\n"), 0600)
		_, _, _, _, err = readRosenpassKeyFile(p2, time.Minute, nowTime)
		requireCode(t, err, w.POLICY)
	})

	t.Run("reject-corrupt-and-truncated", func(t *testing.T) {
		for name, payload := range map[string][]byte{
			"short":        []byte("short-key"),
			"bad-base64":   []byte("!!!not-valid-base64-at-all-44-chars-long!!!!"),
			"wrong-len-31": make([]byte, 31),
			"wrong-len-33": make([]byte, 33),
		} {
			p := filepath.Join(dir, name+".psk")
			writeAtomicKeyFile(t, dir, p, payload, 0600)
			_, _, _, _, err := readRosenpassKeyFile(p, time.Minute, nowTime)
			requireCode(t, err, w.POLICY)
		}
	})

	t.Run("reject-stale-mtime", func(t *testing.T) {
		p := filepath.Join(dir, "stale.psk")
		writeAtomicKeyFile(t, dir, p, validKey[:], 0600)
		old := nowTime.Add(-2 * time.Minute)
		check(t, os.Chtimes(p, old, old))
		_, _, _, _, err := readRosenpassKeyFile(p, time.Minute, nowTime)
		requireCode(t, err, w.STALE)
	})
}

func TestPQStrictKnownBadControls(t *testing.T) {
	setupPair := func(t *testing.T, provA, provB PQPSKProvider) (n *enrollment.Network, aID, bID w.ID, client, server *Engine, ref service.ServiceRef) {
		t.Helper()
		start := now() - 10
		var err error
		n, err = enrollment.InitProfile(start, w.ProfilePQStrict)
		check(t, err)
		ra, err := n.Enroll("default", "reader", start)
		check(t, err)
		rb, err := n.Enroll("default", "provider", start)
		check(t, err)
		aID, bID = w.ID(ra), w.ID(rb)
		check(t, n.AddServiceSpec("provider", "stream", 5432, w.Verbs{"connect"}, 1, start))
		check(t, n.GrantServiceSpec("reader", "provider", "stream", w.Verbs{"connect"}, 1, start))
		bundle, err := n.Build(start)
		check(t, err)

		a, b, err := os.Pipe()
		check(t, err)
		c, d, err := os.Pipe()
		check(t, err)
		bindA, bindB := PipeBind(a, d), PipeBind(c, b)

		client, err = Open(Config{
			Device: aID, WG: n.Nodes[0].WG, TLS: n.Nodes[0].TLS, Pin: n.Pin,
			Bind: bindA, Endpoints: map[w.ID]netip.AddrPort{bID: bindA.Endpoint()}, PQPSK: provA,
		}, bundle)
		check(t, err)
		t.Cleanup(func() { client.Close() })

		server, err = Open(Config{
			Device: bID, WG: n.Nodes[1].WG, TLS: n.Nodes[1].TLS, Pin: n.Pin,
			Bind: bindB, Endpoints: map[w.ID]netip.AddrPort{aID: bindB.Endpoint()}, PQPSK: provB,
		}, bundle)
		check(t, err)
		t.Cleanup(func() { server.Close() })

		ref = service.ServiceRef{Provider: bID, Name: "stream", Action: "connect", Protocol: 6, Port: 5432, Class: 1}
		return n, aID, bID, client, server, ref
	}

	t.Run("1-missing-nil-provider", func(t *testing.T) {
		start := now() - 10
		n, err := enrollment.InitProfile(start, w.ProfilePQStrict)
		check(t, err)
		aID, err := n.Enroll("default", "reader", start)
		check(t, err)
		_, err = n.Enroll("default", "provider", start)
		check(t, err)
		check(t, n.Grant("reader", "provider", start))
		bundle, err := n.Build(start)
		check(t, err)

		r, wr, err := os.Pipe()
		check(t, err)
		defer r.Close()
		defer wr.Close()
		_, err = Open(Config{Device: w.ID(aID), WG: n.Nodes[0].WG, TLS: n.Nodes[0].TLS, Pin: n.Pin, Bind: PipeBind(r, wr)}, bundle)
		requireCode(t, err, w.POLICY)
	})

	t.Run("2-disabled-provider-and-deleted-rosenpass-file", func(t *testing.T) {
		dir := t.TempDir()
		pathA := filepath.Join(dir, "a.psk")
		pathB := filepath.Join(dir, "b.psk")
		psk := randomNonZeroPSK(t)
		data := []byte(base64.StdEncoding.EncodeToString(psk[:]) + "\n")
		writeAtomicKeyFile(t, dir, pathA, data, 0600)
		writeAtomicKeyFile(t, dir, pathB, data, 0600)

		var aID, bID w.ID
		start := now() - 10
		n, err := enrollment.InitProfile(start, w.ProfilePQStrict)
		check(t, err)
		ra, err := n.Enroll("default", "reader", start)
		check(t, err)
		rb, err := n.Enroll("default", "provider", start)
		check(t, err)
		aID, bID = w.ID(ra), w.ID(rb)
		check(t, n.AddServiceSpec("provider", "stream", 5432, w.Verbs{"connect"}, 1, start))
		check(t, n.GrantServiceSpec("reader", "provider", "stream", w.Verbs{"connect"}, 1, start))
		bundle, err := n.Build(start)
		check(t, err)

		provA := &RosenpassFileProvider{Files: map[w.ID]string{bID: pathA}, PollInterval: 20 * time.Millisecond, MaxAge: time.Minute}
		provB := &RosenpassFileProvider{Files: map[w.ID]string{aID: pathB}, PollInterval: 20 * time.Millisecond, MaxAge: time.Minute}

		a, b, err := os.Pipe()
		check(t, err)
		c, d, err := os.Pipe()
		check(t, err)
		bindA, bindB := PipeBind(a, d), PipeBind(c, b)

		client, err := Open(Config{Device: aID, WG: n.Nodes[0].WG, TLS: n.Nodes[0].TLS, Pin: n.Pin, Bind: bindA, Endpoints: map[w.ID]netip.AddrPort{bID: bindA.Endpoint()}, PQPSK: provA}, bundle)
		check(t, err)
		defer client.Close()
		server, err := Open(Config{Device: bID, WG: n.Nodes[1].WG, TLS: n.Nodes[1].TLS, Pin: n.Pin, Bind: bindB, Endpoints: map[w.ID]netip.AddrPort{aID: bindB.Endpoint()}, PQPSK: provB}, bundle)
		check(t, err)
		defer server.Close()

		waitCondition(t, 2*time.Second, "client Rosenpass ready", func() bool {
			_, ok := ipcPeerPSK(t, client, server.local.Key)
			return ok
		})
		waitCondition(t, 2*time.Second, "server Rosenpass ready", func() bool {
			_, ok := ipcPeerPSK(t, server, client.local.Key)
			return ok
		})

		ref := service.ServiceRef{Provider: bID, Name: "stream", Action: "connect", Protocol: 6, Port: 5432, Class: 1}
		cc, sc, stop := openStreamPair(t, client, server, ref)
		defer stop()
		exchangeStreamFrame(t, cc, sc, []byte("before-delete"))

		// Delete Rosenpass key_out file -> must tear down active stream and remove WireGuard peer.
		check(t, os.Remove(pathA))
		assertStreamClosed(t, cc, "Rosenpass key file deletion")
		waitCondition(t, 2*time.Second, "client WG peer removed after file deletion", func() bool {
			_, ok := ipcPeerPSK(t, client, server.local.Key)
			return !ok
		})
		_, _, err = client.DialStream(context.Background(), ref)
		requireCode(t, err, w.UNAVAILABLE)
	})

	t.Run("3-poisoned-psk-mid-session", func(t *testing.T) {
		for _, poison := range []string{"zero-psk", "corrupt-base64", "chmod-0644", "symlink", "stale-mtime"} {
			t.Run(poison, func(t *testing.T) {
				dir := t.TempDir()
				pathA := filepath.Join(dir, "a.psk")
				pathB := filepath.Join(dir, "b.psk")
				psk := randomNonZeroPSK(t)
				data := []byte(base64.StdEncoding.EncodeToString(psk[:]) + "\n")
				writeAtomicKeyFile(t, dir, pathA, data, 0600)
				writeAtomicKeyFile(t, dir, pathB, data, 0600)

				start := now() - 10
				n, err := enrollment.InitProfile(start, w.ProfilePQStrict)
				check(t, err)
				ra, err := n.Enroll("default", "reader", start)
				check(t, err)
				rb, err := n.Enroll("default", "provider", start)
				check(t, err)
				aID, bID := w.ID(ra), w.ID(rb)
				check(t, n.AddServiceSpec("provider", "stream", 5432, w.Verbs{"connect"}, 1, start))
				check(t, n.GrantServiceSpec("reader", "provider", "stream", w.Verbs{"connect"}, 1, start))
				bundle, err := n.Build(start)
				check(t, err)

				provA := &RosenpassFileProvider{Files: map[w.ID]string{bID: pathA}, PollInterval: 20 * time.Millisecond, MaxAge: time.Minute}
				provB := &RosenpassFileProvider{Files: map[w.ID]string{aID: pathB}, PollInterval: 20 * time.Millisecond, MaxAge: time.Minute}

				a, b, err := os.Pipe()
				check(t, err)
				c, d, err := os.Pipe()
				check(t, err)
				bindA, bindB := PipeBind(a, d), PipeBind(c, b)

				client, err := Open(Config{Device: aID, WG: n.Nodes[0].WG, TLS: n.Nodes[0].TLS, Pin: n.Pin, Bind: bindA, Endpoints: map[w.ID]netip.AddrPort{bID: bindA.Endpoint()}, PQPSK: provA}, bundle)
				check(t, err)
				defer client.Close()
				server, err := Open(Config{Device: bID, WG: n.Nodes[1].WG, TLS: n.Nodes[1].TLS, Pin: n.Pin, Bind: bindB, Endpoints: map[w.ID]netip.AddrPort{aID: bindB.Endpoint()}, PQPSK: provB}, bundle)
				check(t, err)
				defer server.Close()

				waitCondition(t, 2*time.Second, "client ready", func() bool {
					_, ok := ipcPeerPSK(t, client, server.local.Key)
					return ok
				})
				waitCondition(t, 2*time.Second, "server ready", func() bool {
					_, ok := ipcPeerPSK(t, server, client.local.Key)
					return ok
				})

				ref := service.ServiceRef{Provider: bID, Name: "stream", Action: "connect", Protocol: 6, Port: 5432, Class: 1}
				cc, sc, stop := openStreamPair(t, client, server, ref)
				defer stop()
				exchangeStreamFrame(t, cc, sc, []byte("healthy"))

				switch poison {
				case "zero-psk":
					var zero [32]byte
					writeAtomicKeyFile(t, dir, pathA, zero[:], 0600)
				case "corrupt-base64":
					writeAtomicKeyFile(t, dir, pathA, []byte("truncated-garbage"), 0600)
				case "chmod-0644":
					check(t, os.Chmod(pathA, 0644))
				case "symlink":
					target := filepath.Join(dir, "other.psk")
					writeAtomicKeyFile(t, dir, target, data, 0600)
					linkTmp := filepath.Join(dir, "link.tmp")
					check(t, os.Symlink(target, linkTmp))
					check(t, os.Rename(linkTmp, pathA))
				case "stale-mtime":
					old := time.Now().Add(-5 * time.Minute)
					check(t, os.Chtimes(pathA, old, old))
				}

				assertStreamClosed(t, cc, "poison "+poison)
				waitCondition(t, 2*time.Second, "WG peer removed after "+poison, func() bool {
					_, ok := ipcPeerPSK(t, client, server.local.Key)
					return !ok
				})
				_, _, err = client.DialStream(context.Background(), ref)
				requireCode(t, err, w.UNAVAILABLE)
			})
		}
	})

	t.Run("4-expired-ttl-teardown-and-fresh-recovery", func(t *testing.T) {
		pA, pB := newMemPQPSKProvider(), newMemPQPSKProvider()
		_, aID, bID, client, server, ref := setupPair(t, pA, pB)
		<-pA.started
		<-pB.started

		psk1 := randomNonZeroPSK(t)
		shortExp := time.Now().Add(350 * time.Millisecond)
		pA.send(PQPSKUpdate{Peer: bID, Key: psk1, ExpiresAt: shortExp, Epoch: 1, Active: true})
		pB.send(PQPSKUpdate{Peer: aID, Key: psk1, ExpiresAt: time.Now().Add(time.Minute), Epoch: 1, Active: true})
		waitCondition(t, 2*time.Second, "initial short-TTL PSK", func() bool {
			_, okA := ipcPeerPSK(t, client, server.local.Key)
			_, okB := ipcPeerPSK(t, server, client.local.Key)
			return okA && okB
		})

		l, err := server.ListenStream(ref)
		check(t, err)
		defer l.Close()
		dialAndAccept := func() (net.Conn, net.Conn) {
			type acceptRes struct {
				conn net.Conn
				err  error
			}
			accepted := make(chan acceptRes, 1)
			go func() {
				c, _, aerr := l.AcceptVerified()
				accepted <- acceptRes{c, aerr}
			}()
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			cc, _, derr := client.DialStream(ctx, ref)
			check(t, derr)
			select {
			case res := <-accepted:
				check(t, res.err)
				return cc, res.conn
			case <-ctx.Done():
				cc.Close()
				t.Fatal(ctx.Err())
				return nil, nil
			}
		}

		cc, sc := dialAndAccept()
		exchangeStreamFrame(t, cc, sc, []byte("before-ttl-expiry"))

		// Wait for client PSK TTL to expire without rotation.
		assertStreamClosed(t, cc, "PSK TTL expiry")
		cc.Close()
		sc.Close()
		waitCondition(t, 2*time.Second, "client peer removal on TTL expiry", func() bool {
			_, ok := ipcPeerPSK(t, client, server.local.Key)
			return !ok
		})
		_, _, err = client.DialStream(context.Background(), ref)
		requireCode(t, err, w.UNAVAILABLE)

		// Deliver fresh rotated PSK #2 -> cleanly restores connectivity.
		psk2 := randomNonZeroPSK(t)
		freshExp := time.Now().Add(time.Minute)
		pA.send(PQPSKUpdate{Peer: bID, Key: psk2, ExpiresAt: freshExp, Epoch: 2, Active: true})
		pB.send(PQPSKUpdate{Peer: aID, Key: psk2, ExpiresAt: freshExp, Epoch: 2, Active: true})
		wantHex := hex.EncodeToString(psk2[:])
		waitCondition(t, 2*time.Second, "fresh recovery PSK", func() bool {
			gA, okA := ipcPeerPSK(t, client, server.local.Key)
			gB, okB := ipcPeerPSK(t, server, client.local.Key)
			return okA && okB && gA == wantHex && gB == wantHex
		})

		cc2, sc2 := dialAndAccept()
		defer cc2.Close()
		defer sc2.Close()
		exchangeStreamFrame(t, cc2, sc2, []byte("recovered-after-fresh-psk"))
	})

	t.Run("5-profile-downgrade-rejected-without-relaxing-pqstrict", func(t *testing.T) {
		pA, pB := newMemPQPSKProvider(), newMemPQPSKProvider()
		n, _, _, client, server, ref := setupPair(t, pA, pB)
		<-pA.started
		<-pB.started

		// Signed higher-sequence downgrade bundle to ProfileStandard must fail closed.
		check(t, n.SetProfile(w.ProfileStandard, now()))
		downgradeBundle, err := n.Build(now())
		check(t, err)
		requireCode(t, client.ApplyBundle(downgradeBundle), w.POLICY)
		if !client.Snapshot().PQStrict() {
			t.Fatal("PQStrict relaxed after rejected downgrade bundle")
		}
		// Still blocked without PSK (zero classical fallback).
		_, _, err = client.DialStream(context.Background(), ref)
		requireCode(t, err, w.UNAVAILABLE)
		if _, found := ipcPeerPSK(t, client, server.local.Key); found {
			t.Fatal("WireGuard peer installed classically after rejected downgrade")
		}

		// Also verify online ApplyView profile downgrade fails closed without relaxing PQ_STRICT.
		start := now() - 10
		on, err := enrollment.InitProfile(start, w.ProfilePQStrict)
		check(t, err)
		ra, err := on.Enroll("default", "reader", start)
		check(t, err)
		_, err = on.Enroll("default", "provider", start)
		check(t, err)
		check(t, on.Grant("reader", "provider", start))
		on.Pin.OnlineMode = 1
		dirKey, err := crypto.NewEd25519FromSeed(on.Offline)
		check(t, err)
		raw1, err := on.OnlineRecords(1, 1, w.ID{}, nil, start)
		check(t, err)
		z1, err := enrollment.VerifyZone(raw1, on.Pin, start)
		check(t, err)
		v1, cur, err := z1.Publish(dirKey, w.ID(ra), start, enrollment.Cursor{})
		check(t, err)
		rp, wp, err := os.Pipe()
		check(t, err)
		onlineClient, err := OpenView(Config{
			Device: w.ID(ra), WG: on.Nodes[0].WG, TLS: on.Nodes[0].TLS, Pin: on.Pin,
			Bind: PipeBind(rp, wp), PQPSK: newMemPQPSKProvider(),
		}, v1)
		check(t, err)
		defer onlineClient.Close()

		check(t, on.SetProfile(w.ProfileStandard, start+1))
		raw2, err := on.OnlineRecords(1, 2, z1.Pin.Checkpoint, nil, start+1)
		check(t, err)
		pubPin := z1.Pin
		pubPin.Profile = w.ProfileStandard
		z2, err := enrollment.VerifyZone(raw2, pubPin, start+1)
		check(t, err)
		downgradeView, _, err := z2.Publish(dirKey, w.ID(ra), start+1, cur)
		check(t, err)
		requireCode(t, onlineClient.ApplyView(downgradeView), w.POLICY)
		if !onlineClient.Snapshot().PQStrict() {
			t.Fatal("online PQStrict relaxed after rejected downgrade view")
		}
	})
}
