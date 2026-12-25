// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/ndx-au/ndx-ip/core/crypto"
	"github.com/ndx-au/ndx-ip/core/identity"
	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/enrollment"
	"github.com/ndx-au/ndx-ip/overlay/admission"
	"github.com/ndx-au/ndx-ip/overlay/service"
	"golang.zx2c4.com/wireguard/device"
)

type onlineFixture struct {
	n       *enrollment.Network
	reader  w.ID
	prov    w.ID
	dirKey  crypto.KeyPair
	zone    *enrollment.Zone
	cursors map[w.ID]enrollment.Cursor
	tombs   [][]byte
	ref     service.ServiceRef
	start   uint64
}

func newOnlineFixture(t *testing.T) *onlineFixture {
	t.Helper()
	at := now() - 10
	n, err := enrollment.Init(at)
	check(t, err)
	a, err := n.Enroll("default", "reader", at)
	check(t, err)
	b, err := n.Enroll("default", "provider", at)
	check(t, err)
	check(t, n.Grant("reader", "provider", at))
	n.Pin.OnlineMode = 1
	dirKey, err := crypto.NewEd25519FromSeed(n.Offline)
	check(t, err)
	f := &onlineFixture{
		n:       n,
		reader:  w.ID(a),
		prov:    w.ID(b),
		dirKey:  dirKey,
		cursors: map[w.ID]enrollment.Cursor{},
		ref:     service.ServiceRef{Provider: w.ID(b), Name: "inventory", Action: "read", Class: 1, Protocol: 6, Port: 443},
		start:   at,
	}
	f.advance(t, at)
	return f
}

func (f *onlineFixture) advance(t *testing.T, at uint64) {
	t.Helper()
	pin := f.n.Pin
	gen := uint64(1)
	if f.zone != nil {
		gen = f.zone.Pin.Generation + 1
		pin = f.zone.Pin
	}
	raw, err := f.n.OnlineRecords(1, gen, pin.Checkpoint, f.tombs, at)
	check(t, err)
	f.zone, err = enrollment.VerifyZone(raw, pin, at)
	check(t, err)
}

func (f *onlineFixture) view(t *testing.T, dev w.ID, at uint64) [][]byte {
	t.Helper()
	raw, cur, err := f.zone.Publish(f.dirKey, dev, at, f.cursors[dev])
	check(t, err)
	f.cursors[dev] = cur
	return raw
}

func (f *onlineFixture) revoke(t *testing.T, dev w.ID, at uint64) {
	t.Helper()
	check(t, f.n.Revoke(dev))
	rootKey, err := crypto.FromSeed(4, f.n.Seed)
	check(t, err)
	tomb, err := rootKey.Sign(w.Body{
		Kind: 10, Suite: 1, Sequence: uint64(len(f.tombs) + 1), Start: at - 1, End: f.n.End,
		Fields: w.RevocationTombstone{Zone: f.n.Pin.Authority.Zone, TargetKind: 1, Target: dev, Reason: 1},
	})
	check(t, err)
	raw, err := tomb.Marshal()
	check(t, err)
	f.tombs = append(f.tombs, raw)
}

func openOnlinePair(t *testing.T, f *onlineFixture, clientPersist func(enrollment.Pin) error) (client, server *Engine, clientView, serverView [][]byte) {
	t.Helper()
	clientView = f.view(t, f.reader, f.start)
	serverView = f.view(t, f.prov, f.start)
	a, b, err := os.Pipe()
	check(t, err)
	c, d, err := os.Pipe()
	check(t, err)
	bindA := PipeBind(a, d)
	bindB := PipeBind(c, b)
	clientNode := f.n.Nodes[0]
	serverNode := f.n.Nodes[1]
	client, err = OpenView(Config{
		Device:    f.reader,
		WG:        clientNode.WG,
		TLS:       clientNode.TLS,
		Pin:       f.n.Pin,
		Persist:   clientPersist,
		Bind:      bindA,
		Endpoints: map[w.ID]netip.AddrPort{f.prov: bindA.Endpoint()},
	}, clientView)
	check(t, err)
	t.Cleanup(func() { client.Close() })
	server, err = OpenView(Config{
		Device:    f.prov,
		WG:        serverNode.WG,
		TLS:       serverNode.TLS,
		Pin:       f.n.Pin,
		Bind:      bindB,
		Endpoints: map[w.ID]netip.AddrPort{f.reader: bindB.Endpoint()},
	}, serverView)
	check(t, err)
	t.Cleanup(func() { server.Close() })
	return client, server, clientView, serverView
}

func startOverlayHTTP2(t *testing.T, client, server *Engine, ref service.ServiceRef) (streamResp *http.Response, cancel func(), closeServer func()) {
	t.Helper()
	l, err := server.Listen(ref)
	check(t, err)
	ready := make(chan struct{})
	release := make(chan struct{})
	srv := &http.Server{Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/octet-stream")
		rw.WriteHeader(http.StatusOK)
		_, _ = rw.Write([]byte("ok\n"))
		if fl, ok := rw.(http.Flusher); ok {
			fl.Flush()
		}
		select {
		case <-ready:
		default:
			close(ready)
		}
		select {
		case <-r.Context().Done():
		case <-release:
		}
	})}
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.Serve(l) }()

	ctx, stop := context.WithTimeout(t.Context(), 10*time.Second)
	tr := &http.Transport{
		ForceAttemptHTTP2: true,
		DialTLSContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
			conn, _, err := client.Dial(dctx, ref)
			return conn, err
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://overlay.ndx.internal/stream", nil)
	check(t, err)
	resp, err := tr.RoundTrip(req)
	check(t, err)
	if resp.ProtoMajor != 2 || resp.StatusCode != http.StatusOK {
		t.Fatalf("unexpected HTTP/2 response: %s %d", resp.Proto, resp.StatusCode)
	}
	var head [3]byte
	_, err = io.ReadFull(resp.Body, head[:])
	check(t, err)
	if string(head[:]) != "ok\n" {
		t.Fatalf("unexpected stream header %q", head[:])
	}
	<-ready
	cleanup := func() {
		close(release)
		resp.Body.Close()
		tr.CloseIdleConnections()
		stop()
		srv.Close()
		l.Close()
		<-done
	}
	return resp, stop, cleanup
}

func TestOnlineEquivocationQuarantinePersistence(t *testing.T) {
	for _, kind := range []string{"checkpoint-conflict", "continuity-conflict"} {
		t.Run(kind, func(t *testing.T) {
			f := newOnlineFixture(t)
			var saved enrollment.Pin
			persistCount := 0
			client, server, validView, _ := openOnlinePair(t, f, func(p enrollment.Pin) error {
				saved = p
				persistCount++
				return nil
			})
			unquarantinedPin := saved

			resp, _, cleanup := startOverlayHTTP2(t, client, server, f.ref)
			defer cleanup()

			var conflictView [][]byte
			switch kind {
			case "checkpoint-conflict":
				rawConflict, err := f.n.OnlineRecords(1, 1, w.ID{}, nil, f.start+1)
				check(t, err)
				zConflict, err := enrollment.VerifyZone(rawConflict, f.n.Pin, f.start+1)
				check(t, err)
				conflictView, _, err = zConflict.Publish(f.dirKey, f.reader, f.start+1, enrollment.Cursor{})
				check(t, err)
			case "continuity-conflict":
				// Fork node incarnation at the same sequence/validity.
				node := &f.n.Nodes[0]
				r, err := w.Parse(node.Binding)
				check(t, err)
				b := r.Body.Fields.(w.TransportKeyBinding)
				b.Instance[0] ^= 1
				devKey, err := crypto.NewEd25519FromSeed(node.Seed)
				check(t, err)
				opKey, err := crypto.NewEd25519FromSeed(f.n.Sites[0].Seed)
				check(t, err)
				bindRec, err := devKey.Sign(w.Body{Kind: 34, Suite: 1, Sequence: 1, Start: f.start, End: f.n.End, Fields: b})
				check(t, err)
				node.Binding, err = bindRec.Marshal()
				check(t, err)
				incRec, err := devKey.Sign(w.Body{Kind: 3, Suite: 1, Sequence: 1, Start: f.start, End: f.n.End, Fields: w.DeviceIncarnation{Device: f.reader, Instance: b.Instance, Binding: bindRec.Body.ID()}})
				check(t, err)
				node.Incarnation, err = incRec.Marshal()
				check(t, err)
				r, err = w.Parse(node.Node)
				check(t, err)
				nr := r.Body.Fields.(w.IPNodeRecord)
				nr.Incarnation = incRec.Body.ID()
				nodeRec, err := opKey.Sign(w.Body{Kind: 33, Suite: 1, Sequence: 2, Start: f.start, End: f.n.End, Fields: nr})
				check(t, err)
				node.Node, err = nodeRec.Marshal()
				check(t, err)
				r, err = w.Parse(node.Service)
				check(t, err)
				sr := r.Body.Fields.(w.ServiceRecord)
				sr.Node = nodeRec.Body.ID()
				svcRec, err := devKey.Sign(w.Body{Kind: 35, Suite: 1, Sequence: 2, Start: f.start, End: f.n.End, Fields: sr})
				check(t, err)
				node.Service, err = svcRec.Marshal()
				check(t, err)

				raw2, err := f.n.OnlineRecords(1, 2, f.zone.Pin.Checkpoint, nil, f.start+1)
				check(t, err)
				freshPin := f.n.Pin
				freshPin.Generation = 1
				freshPin.Checkpoint = f.zone.Pin.Checkpoint
				freshPin.ManifestID = f.zone.Pin.ManifestID
				freshPin.Manifest = f.zone.Pin.Manifest
				z2, err := enrollment.VerifyZone(raw2, freshPin, f.start+1)
				check(t, err)
				conflictView, _, err = z2.Publish(f.dirKey, f.reader, f.start+1, f.cursors[f.reader])
				check(t, err)
			}

			beforePersist := persistCount
			requireCode(t, client.ApplyView(conflictView), w.EQUIVOCATION)
			if persistCount <= beforePersist || !saved.Quarantined {
				t.Fatalf("quarantine pin not persisted: calls=%d saved.Quarantined=%v", persistCount-beforePersist, saved.Quarantined)
			}
			if kind == "continuity-conflict" && len(saved.Conflicts[identity.DeviceID(f.reader).String()]) == 0 {
				t.Fatal("continuity conflict evidence not persisted in Pin.Conflicts")
			}
			if client.Snapshot() != nil || client.dev.LookupPeer(device.NoisePublicKey(server.local.Key)) != nil {
				t.Fatal("active snapshot or WireGuard peer retained after online equivocation")
			}

			// Active HTTP/2 stream must tear down immediately.
			readErr := make(chan error, 1)
			go func() {
				var buf [1]byte
				_, err := resp.Body.Read(buf[:])
				readErr <- err
			}()
			select {
			case err := <-readErr:
				if err == nil {
					t.Fatal("HTTP/2 stream remained readable after equivocation")
				}
			case <-time.After(time.Second):
				t.Fatal("HTTP/2 stream stayed open after online equivocation")
			}

			// Subsequent ApplyView even with a valid view must fail closed.
			requireCode(t, client.ApplyView(validView), w.EQUIVOCATION)

			// Simulate daemon restart via JSON serialization of the persisted pin.
			rawPin, err := json.Marshal(saved)
			check(t, err)
			var restarted enrollment.Pin
			check(t, json.Unmarshal(rawPin, &restarted))
			rPipe, wPipe, err := os.Pipe()
			check(t, err)
			defer rPipe.Close()
			defer wPipe.Close()
			_, err = OpenView(Config{
				Device: f.reader,
				WG:     f.n.Nodes[0].WG,
				TLS:    f.n.Nodes[0].TLS,
				Pin:    restarted,
				Bind:   PipeBind(rPipe, wPipe),
			}, validView)
			requireCode(t, err, w.EQUIVOCATION)

			// Known-bad control: without persisting Quarantined: true, OpenView with the
			// un-quarantined pin succeeds (proving the post-restart assertion detects regression).
			ctrlR, ctrlW, err := os.Pipe()
			check(t, err)
			ctrlEngine, err := OpenView(Config{
				Device: f.reader,
				WG:     f.n.Nodes[0].WG,
				TLS:    f.n.Nodes[0].TLS,
				Pin:    unquarantinedPin,
				Bind:   PipeBind(ctrlR, ctrlW),
			}, validView)
			if err != nil {
				t.Fatalf("known-bad control expected un-quarantined reopen to succeed, got %v", err)
			}
			ctrlEngine.Close()
		})
	}
}

func TestOnlineLocalRevocationTeardown(t *testing.T) {
	f := newOnlineFixture(t)
	var saved enrollment.Pin
	persistCalls := 0
	client, server, _, _ := openOnlinePair(t, f, func(p enrollment.Pin) error {
		saved = p
		persistCalls++
		return nil
	})
	oldPin := saved
	readerWG, readerTLS := slices.Clone(f.n.Nodes[0].WG), slices.Clone(f.n.Nodes[0].TLS)

	resp, _, cleanup := startOverlayHTTP2(t, client, server, f.ref)
	defer cleanup()

	// Known-bad control: verify the active HTTP/2 stream stays open while e.block() is not called.
	stayOpen := make(chan error, 1)
	go func() {
		var buf [1]byte
		_, err := resp.Body.Read(buf[:])
		stayOpen <- err
	}()
	select {
	case err := <-stayOpen:
		t.Fatalf("known-bad control failed: active HTTP/2 stream closed prematurely before revocation: %v", err)
	case <-time.After(150 * time.Millisecond):
	}

	// Revoke the local device (reader), advance zone, and deliver the online revocation view.
	at := now()
	f.revoke(t, f.reader, at)
	f.advance(t, at)
	revView := f.view(t, f.reader, at)

	// Verify CompileView directly updates Pin on local revocation.
	checkPin := oldPin
	_, err := admission.CompileView(&checkPin, revView, f.reader, at)
	requireCode(t, err, w.REVOKED)
	if checkPin.Generation != 2 || checkPin.Checkpoint != f.zone.Pin.Checkpoint || !slices.Contains(checkPin.Denied, f.reader) || checkPin.Last == oldPin.Last {
		t.Fatalf("CompileView did not advance Pin on local revocation: %+v", checkPin)
	}

	beforePersist := persistCalls
	requireCode(t, client.ApplyView(revView), w.REVOKED)

	// Active HTTP/2 stream must terminate promptly once ApplyView calls e.block().
	select {
	case err := <-stayOpen:
		if err == nil {
			t.Fatal("HTTP/2 stream returned data instead of closing after local revocation")
		}
	case <-time.After(time.Second):
		t.Fatal("HTTP/2 stream stayed open after online local-device revocation")
	}

	if client.Snapshot() != nil || client.dev.LookupPeer(device.NoisePublicKey(server.local.Key)) != nil {
		t.Fatal("snapshot or WireGuard peer retained after online local revocation")
	}
	if persistCalls <= beforePersist || saved.Generation != 2 || saved.Checkpoint != f.zone.Pin.Checkpoint || !slices.Contains(saved.Denied, f.reader) || saved.Last == oldPin.Last {
		t.Fatalf("revoking Pin not persisted: calls=%d pin=%+v", persistCalls-beforePersist, saved)
	}

	// OpenView must also persist mutated Pin on error when Config.Persist != nil.
	t.Run("openview-persists-on-revoked-and-equivocation", func(t *testing.T) {
		var openSaved enrollment.Pin
		openPersistCalls := 0
		r1, w1, err := os.Pipe()
		check(t, err)
		defer r1.Close()
		defer w1.Close()
		_, err = OpenView(Config{
			Device: f.reader,
			WG:     readerWG,
			TLS:    readerTLS,
			Pin:    oldPin,
			Persist: func(p enrollment.Pin) error {
				openSaved = p
				openPersistCalls++
				return nil
			},
			Bind: PipeBind(r1, w1),
		}, revView)
		requireCode(t, err, w.REVOKED)
		if openPersistCalls != 1 || openSaved.Generation != 2 || !slices.Contains(openSaved.Denied, f.reader) {
			t.Fatalf("OpenView did not persist revoking pin: calls=%d pin=%+v", openPersistCalls, openSaved)
		}

		// Persistence failure must be surfaced.
		saveBoom := errors.New("disk full")
		_, err = OpenView(Config{
			Device:  f.reader,
			WG:      readerWG,
			TLS:     readerTLS,
			Pin:     oldPin,
			Persist: func(enrollment.Pin) error { return saveBoom },
		}, revView)
		if !errors.Is(err, saveBoom) {
			t.Fatalf("expected persist error %v, got %v", saveBoom, err)
		}

		// OpenView persists quarantine on equivocation as well.
		f2 := newOnlineFixture(t)
		pin2 := f2.n.Pin
		valid2 := f2.view(t, f2.reader, f2.start)
		_, err = admission.CompileView(&pin2, valid2, f2.reader, f2.start)
		check(t, err)
		rawConflict, err := f2.n.OnlineRecords(1, 1, w.ID{}, nil, f2.start+1)
		check(t, err)
		zConflict, err := enrollment.VerifyZone(rawConflict, f2.n.Pin, f2.start+1)
		check(t, err)
		conflict2, _, err := zConflict.Publish(f2.dirKey, f2.reader, f2.start+1, enrollment.Cursor{})
		check(t, err)
		var qSaved enrollment.Pin
		qCalls := 0
		_, err = OpenView(Config{
			Device: f2.reader,
			WG:     f2.n.Nodes[0].WG,
			TLS:    f2.n.Nodes[0].TLS,
			Pin:    pin2,
			Persist: func(p enrollment.Pin) error {
				qSaved = p
				qCalls++
				return nil
			},
		}, conflict2)
		requireCode(t, err, w.EQUIVOCATION)
		if qCalls != 1 || !qSaved.Quarantined {
			t.Fatalf("OpenView did not persist quarantine pin: calls=%d pin=%+v", qCalls, qSaved)
		}
	})
}
