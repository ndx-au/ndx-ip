// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/enrollment"
	"github.com/ndx-au/ndx-ip/overlay/resolver"
	"github.com/ndx-au/ndx-ip/overlay/service"
	"golang.zx2c4.com/wireguard/device"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestModeZeroEnforcement(t *testing.T) {
	start := now() - 10
	n, err := enrollment.Init(start)
	check(t, err)
	var ids []w.ID
	for _, label := range []w.Token{"reader", "provider", "outsider"} {
		id, err := n.Enroll("default", label, start)
		check(t, err)
		ids = append(ids, w.ID(id))
	}
	check(t, n.AddService("provider", "metrics", 8443, start))
	check(t, n.Grant("reader", "provider", start))
	fork := *n
	bundle, err := n.Build(start)
	check(t, err)
	open := func(i int) *Engine {
		r, writer, err := os.Pipe()
		check(t, err)
		node := n.Nodes[i]
		e, err := Open(Config{Device: ids[i], WG: node.WG, TLS: node.TLS, Pin: n.Pin, Bind: PipeBind(r, writer)}, bundle)
		check(t, err)
		t.Cleanup(func() { e.Close() })
		return e
	}
	client, server, other := open(0), open(1), open(2)
	ref := service.ServiceRef{Provider: ids[1], Name: "inventory", Action: "read", Protocol: 6, Port: 443, Class: 1}
	t.Run("third-device", func(t *testing.T) {
		if len(other.Snapshot().Peers()) != 0 || server.dev.LookupPeer(device.NoisePublicKey(other.local.Key)) != nil || server.dev.LookupPeer(device.NoisePublicKey(client.local.Key)) == nil {
			t.Fatal("WireGuard peer set")
		}
		_, _, err := other.Dial(context.Background(), ref)
		requireCode(t, err, w.DENIED)
		_, err = server.Snapshot().Incoming(other.local.Address, ref, now())
		requireCode(t, err, w.DENIED)
	})
	t.Run("scope", func(t *testing.T) {
		v, err := client.Verify(ref)
		check(t, err)
		if v.Peer != server.local.PeerIdentity ||
			v.Capability == (w.ID{}) ||
			v.Grant == (w.ID{}) {
			t.Fatal("decision")
		}
		for i := 0; i < 6; i++ {
			bad := ref
			switch i {
			case 0:
				bad.Name = "admin"
			case 1:
				bad.Port++
			case 2:
				bad.Protocol = 17
			case 3:
				bad.Action = "write"
			case 4:
				bad.Class++
			case 5:
				bad.Class--
			}
			_, err := client.Verify(bad)
			requireCode(t, err, w.DENIED)
			_, err = server.Listen(bad)
			requireCode(t, err, w.DENIED)
		}
		second := ref
		second.Name = "metrics"
		second.Port = 8443
		_, err = client.Verify(second)
		requireCode(t, err, w.DENIED)
		reverse := ref
		reverse.Provider = ids[0]
		_, err = server.Verify(reverse)
		requireCode(t, err, w.DENIED)
	})
	t.Run("tcp-state", func(t *testing.T) {
		a := netip.AddrPortFrom(client.local.Address, 50000)
		b := netip.AddrPortFrom(server.local.Address, 443)
		send := func(src, dst netip.AddrPort, flags byte, in, allowed bool) {
			t.Helper()
			p := make([]byte, 60)
			p[0], p[5], p[6], p[52], p[53] = 0x60, 20, 6, 0x50, flags
			copy(p[8:], src.Addr().AsSlice())
			copy(p[24:], dst.Addr().AsSlice())
			binary.BigEndian.PutUint16(p[40:], src.Port())
			binary.BigEndian.PutUint16(p[42:], dst.Port())
			if server.gate.allow(p, in) != allowed {
				t.Fatal(src, dst, flags)
			}
		}
		send(b, a, 2, false, false)
		send(a, b, 16, true, false)
		send(a, netip.AddrPortFrom(b.Addr(), 444), 2, true, false)
		send(a, b, 2, true, true)
		send(b, a, 18, false, true)
		send(a, b, 16, true, true)
		send(b, a, 16, false, true)
		send(a, b, 4, true, true)
		send(b, a, 16, false, false)
	})
	r := resolver.Resolver{Snapshot: client.Snapshot}
	t.Run("split-expiry", func(t *testing.T) {
		const name = "Provider.DEFAULT.ndx.internal."
		ans, err := r.Lookup(name, now())
		check(t, err)
		if ans.Device != ids[1] || ans.SPKI != server.local.SPKI || len(ans.Services) != 1 || ans.AllowedIP.Bits() != 128 {
			t.Fatal(ans)
		}
		for _, s := range []string{"outsider.default.ndx.internal", name + "invalid", "*.default.ndx.internal"} {
			_, err = r.Discover(s, now())
			requireCode(t, err, w.DENIED)
		}
		end := client.Snapshot().Expires()
		_, err = r.Lookup(name, end)
		requireCode(t, err, w.STALE)
		_, err = client.Snapshot().Authorize(ids[0], ref, end)
		requireCode(t, err, w.STALE)
		ans, err = r.Discover(name, end+299)
		if err != nil || !ans.Stale {
			t.Fatal(err)
		}
		_, err = r.Discover(name, end+300)
		requireCode(t, err, w.STALE)
		_, err = r.Discover(name, end+301)
		requireCode(t, err, w.STALE)
		badGrace := r
		badGrace.DNSStaleGrace = 301 * time.Second
		_, err = badGrace.Discover(name, end+1)
		requireCode(t, err, w.POLICY)
		custom := r
		custom.Suffix = "test.example"
		custom.DNSStaleGrace = time.Second
		_, err = custom.Lookup("provider.default.test.example", now())
		check(t, err)
		_, err = custom.Discover("provider.default.test.example", end+1)
		requireCode(t, err, w.STALE)
	})
	t.Run("quarantine", func(t *testing.T) {
		var saved enrollment.Pin
		server.persist = func(pin enrollment.Pin) error { saved = pin; return nil }
		conflict, err := fork.Build(start + 1)
		check(t, err)
		requireCode(t, server.ApplyBundle(conflict), w.EQUIVOCATION)
		requireCode(t, server.ApplyBundle(bundle), w.EQUIVOCATION)
		_, err = Open(Config{Pin: saved, Device: ids[1]}, bundle)
		requireCode(t, err, w.EQUIVOCATION)
		if server.Snapshot() != nil || server.dev.LookupPeer(device.NoisePublicKey(client.local.Key)) != nil {
			t.Fatal("quarantine failed")
		}
	})
	t.Run("grant-update", func(t *testing.T) {
		check(t, n.GrantService("reader", "provider", "metrics", start+1))
		next, err := n.Build(start + 1)
		check(t, err)
		check(t, client.ApplyBundle(next))
		second := ref
		second.Name = "metrics"
		second.Port = 8443
		v, err := client.Verify(second)
		check(t, err)
		if v.Generation != 2 || len(client.Snapshot().Peers()) != 1 || len(client.Snapshot().Services(ids[1])) != 2 {
			t.Fatal("incorrect updated view")
		}
		before := client.Snapshot()
		check(t, client.ApplyBundle(next))
		if client.Snapshot() != before {
			t.Fatal("duplicate reload replaced current generation")
		}
	})
	t.Run("withdrawal", func(t *testing.T) {
		check(t, n.Revoke(ids[1]))
		next, err := n.Build(start + 2)
		check(t, err)
		check(t, client.ApplyBundle(next))
		_, err = client.Verify(ref)
		requireCode(t, err, w.REVOKED)
		_, err = r.Discover("provider.default.ndx.internal", now())
		requireCode(t, err, w.DENIED)
		requireCode(t, client.ApplyBundle(bundle), w.ROLLBACK)
		if client.dev.LookupPeer(device.NoisePublicKey(server.local.Key)) != nil {
			t.Fatal("retained peer")
		}
	})
}

func TestStreamOverlay(t *testing.T) {
	start := now() - 10
	n, err := enrollment.Init(start)
	check(t, err)
	var ids []w.ID
	for _, label := range []w.Token{"client", "provider", "outsider"} {
		id, err := n.Enroll("default", label, start)
		check(t, err)
		ids = append(ids, w.ID(id))
	}
	actions := w.Verbs{"connect"}
	check(t, n.AddServiceSpec("provider", "postgres", 5432, actions, 1, start))
	check(t, n.GrantServiceSpec("client", "provider", "postgres", actions, 1, start))
	check(t, n.Grant("client", "provider", start))
	bundle, err := n.Build(start)
	check(t, err)
	open := func(i int, peer w.ID, bind *LocalBind) *Engine {
		node := n.Nodes[i]
		e, err := Open(Config{Device: ids[i], WG: node.WG, TLS: node.TLS, Pin: n.Pin, Bind: bind, Endpoints: map[w.ID]netip.AddrPort{peer: bind.Endpoint()}}, bundle)
		check(t, err)
		t.Cleanup(func() { e.Close() })
		return e
	}
	a, b, err := os.Pipe()
	check(t, err)
	c, d, err := os.Pipe()
	check(t, err)
	client := open(0, ids[1], PipeBind(a, d))
	server := open(1, ids[0], PipeBind(c, b))
	r, writer, err := os.Pipe()
	check(t, err)
	outsider := open(2, ids[1], PipeBind(r, writer))
	ref := service.ServiceRef{Provider: ids[1], Name: "postgres", Port: 5432, Protocol: 6, Action: "connect", Class: 1}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	_, _, err = outsider.DialStream(ctx, ref)
	requireCode(t, err, w.DENIED)
	reverse := ref
	reverse.Provider = ids[0]
	_, _, err = server.DialStream(ctx, reverse)
	requireCode(t, err, w.DENIED)
	udp := ref
	udp.Protocol = 17
	_, _, err = client.DialStream(ctx, udp)
	requireCode(t, err, w.DENIED)
	_, err = server.ListenStream(udp)
	requireCode(t, err, w.DENIED)

	type result struct {
		conn     net.Conn
		verified service.VerifiedService
		err      error
	}
	accept := func(l service.Listener) <-chan result {
		done := make(chan result, 1)
		go func() {
			conn, v, err := l.AcceptVerified()
			done <- result{conn, v, err}
		}()
		return done
	}
	httpRef := service.ServiceRef{Provider: ids[1], Name: "inventory", Port: 443, Protocol: 6, Action: "read", Class: 1}
	httpListener, err := server.Listen(httpRef)
	check(t, err)
	defer httpListener.Close()
	rejected := accept(httpListener)
	_, _, err = client.DialStream(ctx, httpRef)
	requireCode(t, err, w.POLICY)
	check(t, ctx.Err())
	httpListener.Close()
	if res := <-rejected; res.err == nil {
		t.Fatal("HTTP listener accepted stream")
	}

	l, err := server.ListenStream(ref)
	check(t, err)
	defer l.Close()
	accepted := accept(l)
	_, _, err = client.Dial(ctx, ref)
	requireCode(t, err, w.POLICY)
	check(t, ctx.Err())
	conn, v, err := client.DialStream(ctx, ref)
	check(t, err)
	defer conn.Close()
	var peer result
	select {
	case peer = <-accepted:
		check(t, peer.err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	defer peer.conn.Close()
	if v.Peer.Device != ids[1] || peer.verified.Peer.Device != ids[0] ||
		v.Capability == (w.ID{}) || peer.verified.Capability != v.Capability ||
		v.Grant == (w.ID{}) || peer.verified.Grant != v.Grant {
		t.Fatal("invalid service binding")
	}
	deadline, _ := ctx.Deadline()
	for _, side := range []net.Conn{conn, peer.conn} {
		check(t, side.SetDeadline(deadline))
		cs := side.(*tls.Conn).ConnectionState()
		if cs.NegotiatedProtocol != StreamALPN || cs.CurveID != tls.X25519MLKEM768 || cs.Version != tls.VersionTLS13 || cs.DidResume {
			t.Fatalf("unexpected TLS negotiation: %q %v version %x resumed %v", cs.NegotiatedProtocol, cs.CurveID, cs.Version, cs.DidResume)
		}
	}
	exchange := func(src, dst net.Conn, data []byte) {
		t.Helper()
		_, err := src.Write(data)
		check(t, err)
		got := make([]byte, len(data))
		_, err = io.ReadFull(dst, got)
		check(t, err)
		if !bytes.Equal(got, data) {
			t.Fatal("stream bytes changed")
		}
	}
	exchange(conn, peer.conn, []byte{0, 0xff, 1, 13, 10, 0})
	exchange(peer.conn, conn, []byte{0x80, 0, 2, 0xfe})

	check(t, n.Revoke(ids[1]))
	next, err := n.Build(start + 1)
	check(t, err)
	check(t, client.ApplyBundle(next))
	if client.Snapshot().Generation() != v.Generation+1 {
		t.Fatal("wrong replacement generation")
	}
	closed := make(chan error, 1)
	go func() {
		_, err := conn.Read(make([]byte, 1))
		closed <- err
	}()
	select {
	case err := <-closed:
		if err == nil {
			t.Fatal("read succeeded after revocation")
		}
	case <-time.After(time.Second):
		t.Fatal("stream remained open after revocation")
	}
	_, _, err = client.DialStream(ctx, ref)
	requireCode(t, err, w.REVOKED)
}
