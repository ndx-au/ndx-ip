// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/ndx-au/ndx-ip/core/crypto"
	"github.com/ndx-au/ndx-ip/core/identity"
	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/directory/consensus"
	"github.com/ndx-au/ndx-ip/directory/snapshot"
	dirstate "github.com/ndx-au/ndx-ip/directory/state"
	"github.com/ndx-au/ndx-ip/enrollment"
	"github.com/ndx-au/ndx-ip/overlay/transport"
	"github.com/ndx-au/ndx-ip/relay"
)

func save(path string, s state) error {
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	f, err := os.CreateTemp(dir.Name(), ".state-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0600); err == nil {
		if err = json.NewEncoder(f).Encode(s); err == nil {
			err = f.Sync()
		}
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	return dir.Sync()
}

// An occupied path stops startup after pin persistence even on hosts that
// allow UDP. The next invocation must reject the previous signed generation.
func TestRestartFloor(t *testing.T) {
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	check(os.Chmod(dir, 0700))
	path := filepath.Join(dir, "state")
	pinPath := pinFilePath(path)
	bundle := filepath.Join(dir, "bundle")
	socket := filepath.Join(dir, "occupied")
	check(os.WriteFile(socket, nil, 0600))
	now := uint64(time.Now().Unix()) - 5
	n, err := enrollment.Init(now)
	check(err)
	id, err := n.Enroll("default", "reader", now)
	check(err)
	_, err = n.Enroll("default", "provider", now)
	check(err)
	check(n.Grant("reader", "provider", now))
	check(save(path, state{DeviceID: id.String(), WG: n.Nodes[0].WG, TLS: n.Nodes[0].TLS, Pin: n.Pin, RelaySeed: n.Nodes[0].Seed}))
	origStateBytes, err := os.ReadFile(path)
	check(err)
	origStateInfo, err := os.Stat(path)
	check(err)
	origIno := origStateInfo.Sys().(*syscall.Stat_t).Ino

	first, err := n.Build(now)
	check(err)
	next, err := n.Build(now + 1)
	check(err)
	start := func(raw []byte) error {
		check(os.WriteFile(bundle, raw, 0600))
		return run(t.Context(), []string{"serve", "--state", path, "--bundle", bundle, "--socket", socket})
	}
	for i, raw := range [][]byte{first, next} {
		err := start(raw)
		pinBytes, e := os.ReadFile(pinPath)
		check(e)
		var current enrollment.Pin
		check(json.Unmarshal(pinBytes, &current))
		if err == nil || current.Generation != uint64(i+1) {
			t.Fatalf("pin generation %d, startup returned %v", current.Generation, err)
		}
		pinInfo, e := os.Stat(pinPath)
		check(e)
		if pinInfo.Mode().Perm() != 0600 {
			t.Fatalf("pin.json mode %v, want 0600", pinInfo.Mode())
		}
		// pin.json must never contain WG, TLS, or RelaySeed private key material.
		pinText := string(pinBytes)
		for _, secret := range [][]byte{n.Nodes[0].WG, n.Nodes[0].TLS, n.Nodes[0].Seed} {
			for _, repr := range []string{base64.StdEncoding.EncodeToString(secret), hex.EncodeToString(secret)} {
				if strings.Contains(pinText, repr) {
					t.Fatal("private key material leaked into pin.json")
				}
			}
		}
		// --state must remain byte-for-byte untouched (content, mode, mtime, inode).
		afterBytes, e := os.ReadFile(path)
		check(e)
		afterInfo, e := os.Stat(path)
		check(e)
		if string(afterBytes) != string(origStateBytes) ||
			afterInfo.Mode().Perm() != 0600 ||
			!afterInfo.ModTime().Equal(origStateInfo.ModTime()) ||
			afterInfo.Sys().(*syscall.Stat_t).Ino != origIno {
			t.Fatal("--state file was modified during pin persistence")
		}
	}
	// Known-bad control: legacy state still holds initial Pin, but pin.json is at generation 2.
	// Restarting with generation 1 must fail closed with ROLLBACK.
	if x, ok := errors.AsType[*w.Error](start(first)); !ok || x.Code != w.ROLLBACK {
		t.Fatal("rollback not rejected", x)
	}
}

func TestPinSeparationQuarantineAndSecurity(t *testing.T) {
	now := uint64(time.Now().Unix()) - 5
	n, err := enrollment.Init(now)
	check(t, err)
	id, err := n.Enroll("default", "reader", now)
	check(t, err)
	_, err = n.Enroll("default", "provider", now)
	check(t, err)
	check(t, n.Grant("reader", "provider", now))
	fork := *n
	first, err := n.Build(now)
	check(t, err)
	conflict, err := fork.Build(now + 1)
	check(t, err)

	makeEnv := func(t *testing.T) (dir, statePath, pinPath, bundlePath, sockPath string) {
		t.Helper()
		dir = t.TempDir()
		check(t, os.Chmod(dir, 0700))
		statePath = filepath.Join(dir, "state")
		pinPath = pinFilePath(statePath)
		bundlePath = filepath.Join(dir, "bundle")
		sockPath = filepath.Join(dir, "occupied")
		check(t, os.WriteFile(sockPath, nil, 0600))
		check(t, save(statePath, state{DeviceID: id.String(), WG: n.Nodes[0].WG, TLS: n.Nodes[0].TLS, Pin: n.Pin}))
		return
	}

	t.Run("post-quarantine-restart-fails-closed", func(t *testing.T) {
		_, statePath, pinPath, bundlePath, sockPath := makeEnv(t)
		origBytes, err := os.ReadFile(statePath)
		check(t, err)
		// Boot gen 1 into pin.json.
		check(t, os.WriteFile(bundlePath, first, 0600))
		_ = run(t.Context(), []string{"serve", "--state", statePath, "--bundle", bundlePath, "--socket", sockPath})
		// Feed conflicting bundle -> persists Quarantined: true into pin.json.
		check(t, os.WriteFile(bundlePath, conflict, 0600))
		err = run(t.Context(), []string{"serve", "--state", statePath, "--bundle", bundlePath, "--socket", sockPath})
		if x, ok := errors.AsType[*w.Error](err); !ok || x.Code != w.EQUIVOCATION {
			t.Fatalf("expected EQUIVOCATION on conflict, got %v", err)
		}
		var savedPin enrollment.Pin
		rawPin, err := os.ReadFile(pinPath)
		check(t, err)
		check(t, json.Unmarshal(rawPin, &savedPin))
		if !savedPin.Quarantined {
			t.Fatal("pin.json did not persist Quarantined=true")
		}
		// state.json still untouched (Quarantined: false).
		afterBytes, err := os.ReadFile(statePath)
		check(t, err)
		if string(afterBytes) != string(origBytes) {
			t.Fatal("state.json modified during quarantine")
		}
		// Restarting with the original valid bundle must fail closed with EQUIVOCATION.
		check(t, os.WriteFile(bundlePath, first, 0600))
		err = run(t.Context(), []string{"serve", "--state", statePath, "--bundle", bundlePath, "--socket", sockPath})
		if x, ok := errors.AsType[*w.Error](err); !ok || x.Code != w.EQUIVOCATION {
			t.Fatalf("post-quarantine restart expected EQUIVOCATION, got %v", err)
		}
	})

	t.Run("insecure-and-malformed-pin-rejected-before-engine", func(t *testing.T) {
		for _, perm := range []os.FileMode{0644, 0640, 0604} {
			t.Run("perm-"+perm.String(), func(t *testing.T) {
				_, statePath, pinPath, bundlePath, sockPath := makeEnv(t)
				check(t, savePin(pinPath, n.Pin))
				check(t, os.Chmod(pinPath, perm))
				check(t, os.WriteFile(bundlePath, first, 0600))
				err := run(t.Context(), []string{"serve", "--state", statePath, "--bundle", bundlePath, "--socket", sockPath})
				if !errors.Is(err, errPrivatePin) {
					t.Fatalf("expected errPrivatePin for mode %v, got %v", perm, err)
				}
			})
		}

		t.Run("symlink", func(t *testing.T) {
			dir, statePath, pinPath, bundlePath, sockPath := makeEnv(t)
			target := filepath.Join(dir, "real-pin.json")
			check(t, savePin(target, n.Pin))
			check(t, os.Symlink(target, pinPath))
			check(t, os.WriteFile(bundlePath, first, 0600))
			err := run(t.Context(), []string{"serve", "--state", statePath, "--bundle", bundlePath, "--socket", sockPath})
			if err == nil {
				t.Fatal("accepted symlinked pin.json")
			}
		})

		t.Run("uid-mismatch", func(t *testing.T) {
			_, _, pinPath, _, _ := makeEnv(t)
			check(t, savePin(pinPath, n.Pin))
			_, _, err := loadPin(pinPath, n.Pin, os.Geteuid()+1)
			if !errors.Is(err, errPrivatePin) {
				t.Fatalf("expected errPrivatePin on UID mismatch, got %v", err)
			}
		})

		t.Run("corrupted-json", func(t *testing.T) {
			_, statePath, pinPath, bundlePath, sockPath := makeEnv(t)
			check(t, os.WriteFile(pinPath, []byte("{corrupt"), 0600))
			check(t, os.WriteFile(bundlePath, first, 0600))
			err := run(t.Context(), []string{"serve", "--state", statePath, "--bundle", bundlePath, "--socket", sockPath})
			if !errors.Is(err, errInvalidPin) {
				t.Fatalf("expected errInvalidPin on corrupt JSON, got %v", err)
			}
		})

		t.Run("unknown-json-field", func(t *testing.T) {
			_, statePath, pinPath, bundlePath, sockPath := makeEnv(t)
			raw, err := json.Marshal(n.Pin)
			check(t, err)
			var m map[string]any
			check(t, json.Unmarshal(raw, &m))
			m["unexpected"] = 1
			bad, err := json.Marshal(m)
			check(t, err)
			check(t, os.WriteFile(pinPath, bad, 0600))
			check(t, os.WriteFile(bundlePath, first, 0600))
			err = run(t.Context(), []string{"serve", "--state", statePath, "--bundle", bundlePath, "--socket", sockPath})
			if !errors.Is(err, errInvalidPin) {
				t.Fatalf("expected errInvalidPin on unknown field, got %v", err)
			}
		})

		t.Run("trailing-json-token", func(t *testing.T) {
			_, statePath, pinPath, bundlePath, sockPath := makeEnv(t)
			raw, err := json.Marshal(n.Pin)
			check(t, err)
			check(t, os.WriteFile(pinPath, append(raw, []byte(" {}")...), 0600))
			check(t, os.WriteFile(bundlePath, first, 0600))
			err = run(t.Context(), []string{"serve", "--state", statePath, "--bundle", bundlePath, "--socket", sockPath})
			if !errors.Is(err, errInvalidPin) {
				t.Fatalf("expected errInvalidPin on trailing token, got %v", err)
			}
		})

		t.Run("mismatched-network-or-authority", func(t *testing.T) {
			_, statePath, pinPath, bundlePath, sockPath := makeEnv(t)
			wrong := n.Pin
			wrong.Network[0] ^= 1
			check(t, savePin(pinPath, wrong))
			check(t, os.WriteFile(bundlePath, first, 0600))
			err := run(t.Context(), []string{"serve", "--state", statePath, "--bundle", bundlePath, "--socket", sockPath})
			if !errors.Is(err, errInvalidPin) {
				t.Fatalf("expected errInvalidPin on network mismatch, got %v", err)
			}
		})

		t.Run("pin-lower-than-state-rejected", func(t *testing.T) {
			_, statePath, pinPath, bundlePath, sockPath := makeEnv(t)
			higher := n.Pin
			higher.Generation = 5
			check(t, save(statePath, state{DeviceID: id.String(), WG: n.Nodes[0].WG, TLS: n.Nodes[0].TLS, Pin: higher}))
			lower := n.Pin
			lower.Generation = 2
			check(t, savePin(pinPath, lower))
			check(t, os.WriteFile(bundlePath, first, 0600))
			err := run(t.Context(), []string{"serve", "--state", statePath, "--bundle", bundlePath, "--socket", sockPath})
			if x, ok := errors.AsType[*w.Error](err); !ok || x.Code != w.ROLLBACK {
				t.Fatalf("expected ROLLBACK when pin.json lags state.json, got %v", err)
			}
		})
	})
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// Exercise TLS, HTTP/2 and WSS even on builders without host sockets.
type pipes struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func newPipes(t *testing.T) *pipes {
	p := &pipes{conns: make(chan net.Conn), done: make(chan struct{})}
	t.Cleanup(func() { p.Close() })
	return p
}
func (p *pipes) Accept() (net.Conn, error) {
	select {
	case c := <-p.conns:
		return c, nil
	case <-p.done:
		return nil, net.ErrClosed
	}
}
func (p *pipes) Close() error   { p.once.Do(func() { close(p.done) }); return nil }
func (p *pipes) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv6loopback, Port: 443} }
func (p *pipes) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	a, b := net.Pipe()
	select {
	case p.conns <- a:
		return b, nil
	case <-ctx.Done():
		a.Close()
		b.Close()
		return nil, ctx.Err()
	}
}

func testCert(t *testing.T) tls.Certificate {
	pub, key, err := ed25519.GenerateKey(nil)
	check(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"directory.example"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(nil, template, template, pub, key)
	check(t, err)
	leaf, err := x509.ParseCertificate(der)
	check(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, Leaf: leaf, PrivateKey: key}
}

func directoryStream(t *testing.T, s *state, handler http.HandlerFunc) dialFunc {
	cert := testCert(t)
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	check(t, err)
	dir := t.TempDir()
	s.Streams = []string{"https://directory.example/v3/stream?keep=yes"}
	s.Cert = filepath.Join(dir, "cert")
	s.CA = s.Cert
	s.Key = filepath.Join(dir, "key")
	check(t, os.WriteFile(s.Cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0600))
	check(t, os.WriteFile(s.Key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600))
	roots := x509.NewCertPool()
	roots.AddCert(cert.Leaf)
	p := newPipes(t)
	server := &http.Server{Handler: handler, TLSConfig: consensus.TLS(cert, roots)}
	go server.ServeTLS(p, "", "")
	t.Cleanup(func() { server.Close() })
	return p.dial
}

func TestFollowBackoffAndCancel(t *testing.T) {
	var s state
	var calls atomic.Int32
	dial := directoryStream(t, &s, func(dst http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		dst.WriteHeader(http.StatusServiceUnavailable)
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	want := []time.Duration{250 * time.Millisecond, 500 * time.Millisecond, time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 15 * time.Second, 15 * time.Second}
	i := 0
	after := func(d time.Duration) <-chan time.Time {
		if d > want[i] || d < want[i]*4/5 {
			t.Fatalf("retry %d delay %v", i, d)
		}
		i++
		if i == len(want) {
			cancel()
			return nil
		}
		return time.After(0)
	}
	check(t, new(managed).followStream(ctx, s, transport.Config{}, nil, dial, after))
	if int(calls.Load()) != len(want) || i != len(want) {
		t.Fatalf("requests %d, delays %d", calls.Load(), i)
	}
}

func testRelay(t *testing.T, ctx context.Context, n *enrollment.Network, ids [2]w.ID, s *state, cfg *transport.Config) (*relay.HybridBind, *relay.Client, w.ID) {
	cert := testCert(t)
	pin := w.ID(sha256.Sum256(cert.Leaf.RawSubjectPublicKeyInfo))
	root, err := crypto.FromSeed(4, n.Seed)
	check(t, err)
	site := n.Sites[0]
	op, err := crypto.NewEd25519FromSeed(site.Seed)
	check(t, err)
	auth, err := w.Parse(site.Cert)
	check(t, err)
	now := uint64(time.Now().Unix()) - 1
	lease, err := root.Sign(w.Body{Kind: 6, Suite: 1, Sequence: 1, Start: auth.Body.Start, End: n.End, Fields: w.AuthorityLease{Cert: auth.Body.ID(), Rights: w.Rights{33, 39}, Ceiling: auth.Body.Fields.(w.SiteAuthorityCert).Ceiling}})
	check(t, err)
	raw, err := lease.Marshal()
	check(t, err)
	trust := relay.Trust{Pin: n.Pin.Authority, Root: n.Root, Operators: []relay.Operator{{Key: site.Operator, Cert: site.Cert, Lease: raw}}}
	var clients [2]relay.ClientConfig
	p := newPipes(t)
	for i, node := range n.Nodes {
		trust.Devices = append(trust.Devices, relay.Enrollment{Genesis: node.Genesis, Node: node.Node})
		key, err := crypto.NewEd25519FromSeed(node.Seed)
		check(t, err)
		grant, err := op.Sign(w.Body{Kind: 39, Suite: 1, Sequence: 1, Start: now, End: now + 60, Fields: w.RelayGrant{Network: n.Pin.Network, Device: ids[i], Server: pin, PoP: key.Public()[0], Peers: w.IDs{ids[1-i]}, Rate: 2000}})
		check(t, err)
		clients[i] = relay.ClientConfig{URL: "wss://relay.example/v1/relay", Pin: pin, Key: key, DialContext: p.dial, Grant: func(context.Context) (w.Record, error) { return grant, nil }}
	}
	server, err := relay.NewServer(relay.ServerConfig{Network: n.Pin.Network, Pin: pin, Trust: trust})
	check(t, err)
	go server.Serve(p, cert)
	t.Cleanup(func() { server.Close() })
	remote, err := relay.NewClient(clients[1])
	check(t, err)
	check(t, remote.Connect(ctx))
	t.Cleanup(func() { remote.Close() })
	s.RelayURL = clients[0].URL
	s.RelayPin = hex.EncodeToString(pin[:])
	s.RelaySeed = n.Nodes[0].Seed
	s.RelayGrantFile = filepath.Join(t.TempDir(), "grant")
	addr := netip.MustParseAddrPort("[fd00::42]:51820")
	initial := w.Nonce{1}
	s.RelayPeers = map[string]relayPeer{identity.DeviceID(ids[1]).String(): {Address: addr, Handle: initial[:]}}
	grant, err := clients[0].Grant(ctx)
	check(t, err)
	raw, err = grant.Marshal()
	check(t, err)
	check(t, os.WriteFile(s.RelayGrantFile, raw, 0600))
	dual := *s
	dual.RelayDirect = true
	dual.RelayPeers = map[string]relayPeer{identity.DeviceID(ids[1]).String(): {Address: addr, Handle: initial[:], Direct: "192.0.2.1:51820"}}
	dualCfg := *cfg
	both, err := configureRelay(ctx, dual, &dualCfg, p.dial)
	check(t, err)
	check(t, both.Client.Close())
	if both.Direct == nil || dualCfg.Bind != both {
		t.Fatal("missing direct UDP bind")
	}
	for _, bad := range []struct {
		name   string
		mutate func(*state)
	}{
		{"bad pin", func(v *state) { v.RelayPin = "00" }},
		{"short seed", func(v *state) { v.RelaySeed = v.RelaySeed[:31] }},
		{"reused key", func(v *state) { v.RelaySeed = v.WG }},
		{"missing grant", func(v *state) { v.RelayGrantFile += ".missing" }},
		{"empty grant path", func(v *state) { v.RelayGrantFile = "" }},
		{"bad handle", func(v *state) {
			v.RelayPeers = map[string]relayPeer{identity.DeviceID(ids[1]).String(): {Address: addr, Handle: initial[:15]}}
		}},
		{"direct disabled", func(v *state) { v.RelayPeers = dual.RelayPeers }},
	} {
		t.Run(bad.name, func(t *testing.T) {
			input := *s
			bad.mutate(&input)
			rejectDial := func(context.Context, string, string) (net.Conn, error) {
				t.Error("dialed with invalid configuration")
				return nil, net.ErrClosed
			}
			if _, err := configureRelay(ctx, input, cfg, rejectDial); err == nil {
				t.Fatal("accepted invalid configuration")
			}
		})
	}
	hb, err := configureRelay(ctx, *s, cfg, p.dial)
	check(t, err)
	t.Cleanup(func() { hb.Client.Close() })
	if hb.Direct != nil || cfg.Bind != hb || cfg.Endpoints[ids[1]] != addr {
		t.Fatal("relay-only mapping")
	}
	// A cached grant would let this second handshake succeed.
	check(t, hb.Client.Close())
	check(t, os.Chmod(s.RelayGrantFile, 0644))
	if hb.Client.Connect(ctx) == nil {
		t.Fatal("accepted public grant on reconnect")
	}
	check(t, os.WriteFile(s.RelayGrantFile+".new", raw, 0600))
	check(t, os.Rename(s.RelayGrantFile+".new", s.RelayGrantFile))
	check(t, hb.Client.Connect(ctx))
	return hb, remote, pin
}

func TestFollowReconnectRelayAndRollback(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	now := uint64(time.Now().Unix()) - 5
	n, err := enrollment.Init(now)
	check(t, err)
	reader, err := n.Enroll("default", "reader", now)
	check(t, err)
	provider, err := n.Enroll("default", "provider", now)
	check(t, err)
	check(t, n.Grant("reader", "provider", now))
	s := state{DeviceID: reader.String(), Pin: n.Pin, WG: n.Nodes[0].WG, TLS: n.Nodes[0].TLS}
	s.Pin.OnlineMode = 1
	cfg := transport.Config{Device: w.ID(reader), Pin: s.Pin, WG: s.WG, TLS: s.TLS}
	hb, remote, pin := testRelay(t, ctx, n, [2]w.ID{w.ID(reader), w.ID(provider)}, &s, &cfg)
	root, err := crypto.FromSeed(4, n.Seed)
	check(t, err)
	manifest, err := w.Parse(n.Manifest)
	check(t, err)
	m := manifest.Body.Fields.(w.NetworkManifest)
	m.Relays = w.IDs{pin}
	manifest.Body.Fields = m
	manifest, err = root.Sign(manifest.Body)
	check(t, err)
	n.Manifest, err = manifest.Marshal()
	check(t, err)
	key, err := crypto.NewEd25519FromSeed(n.Offline)
	check(t, err)
	mapping := enrollment.Mapping{Viewer: w.ID(reader), Expires: now + 60, Handle: w.Handle{Device: w.ID(provider), Server: pin, Value: remote.Handle()}}
	store, err := dirstate.Open(filepath.Join(t.TempDir(), "zone"), s.Pin, key, mapping)
	check(t, err)
	t.Cleanup(func() { store.Close() })
	records, err := n.OnlineRecords(1, 1, w.ID{}, nil, now)
	check(t, err)
	check(t, store.Commit(dirstate.Mutation{At: now, Records: records}))
	zone, err := enrollment.VerifyZone(records, s.Pin, now)
	check(t, err)
	first, _, err := zone.Publish(key, w.ID(reader), now, enrollment.Cursor{})
	check(t, err)
	var requests atomic.Int32
	dial := directoryStream(t, &s, func(dst http.ResponseWriter, r *http.Request) {
		i := requests.Add(1)
		if i > 3 {
			t.Error("retried rollback")
			return
		}
		q := r.URL.Query()
		if q.Get("keep") != "yes" || q.Get("minimum_generation") != []string{"1", "1", "2"}[i-1] {
			t.Errorf("request %d: %v", i, q)
		}
		raw := first
		if i == 2 {
			view, _, _, err := store.View(w.ID(reader), 1, now+1, enrollment.Cursor{})
			if err != nil {
				t.Error(err)
				return
			}
			raw = view
		}
		if err := snapshot.Write(dst, raw); err != nil {
			t.Error(err)
		}
		// End this HTTP/2 stream after one complete view.
	})
	serving := make(chan *transport.Engine, 1)
	stopped := make(chan struct{})
	serve := func(ctx context.Context, e *transport.Engine) error {
		serving <- e
		<-ctx.Done()
		close(stopped)
		return ctx.Err()
	}
	var engine *transport.Engine
	after := func(d time.Duration) <-chan time.Time {
		if d > 250*time.Millisecond || d < 200*time.Millisecond {
			t.Fatalf("delay after successful update %v", d)
		}
		switch requests.Load() {
		case 1:
			select {
			case engine = <-serving:
			case <-ctx.Done():
				t.Fatal("broker did not start")
			}
			if engine.Snapshot().Generation() != 1 {
				t.Fatal("missing generation 1")
			}
			next, err := n.OnlineRecords(1, 2, zone.Pin.Checkpoint, nil, now+1)
			check(t, err)
			check(t, store.Commit(dirstate.Mutation{At: now + 1, Expected: 1, Records: next}))
		case 2:
			if engine.Snapshot().Generation() != 2 {
				t.Fatal("engine did not advance")
			}
			select {
			case <-stopped:
				t.Fatal("broker stopped during reconnect")
			default:
			}
			ep, err := hb.ParseEndpoint(cfg.Endpoints[w.ID(provider)].String())
			check(t, err)
			check(t, hb.Send([][]byte{[]byte("updated")}, ep))
			h, payload, err := remote.Receive(ctx)
			check(t, err)
			if h != hb.Client.Handle() || string(payload) != "updated" {
				t.Fatal("wrong relay delivery")
			}
		default:
			t.Fatal("backoff after rollback")
		}
		return time.After(0)
	}
	err = new(managed).followStream(ctx, s, cfg, serve, dial, after)
	if x, ok := errors.AsType[*w.Error](err); !ok || x.Code != w.ROLLBACK || requests.Load() != 3 {
		t.Fatalf("requests %d, error %v", requests.Load(), err)
	}
	select {
	case <-stopped:
	default:
		t.Fatal("broker still serving")
	}
	if engine.Snapshot() != nil {
		t.Fatal("engine still active")
	}
}

func TestFollowRefused(t *testing.T) {
	var s state
	dial := directoryStream(t, &s, func(dst http.ResponseWriter, r *http.Request) {
		dst.WriteHeader(http.StatusForbidden)
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	err := new(managed).followStream(ctx, s, transport.Config{}, nil, dial, func(time.Duration) <-chan time.Time {
		t.Fatal("retried authorization failure")
		return nil
	})
	if x, ok := errors.AsType[*w.Error](err); !ok || x.Code != w.TRUST {
		t.Fatal(err)
	}
}

func TestOnlineRequiresStreams(t *testing.T) {
	dir := t.TempDir()
	check(t, os.Chmod(dir, 0700))
	path := filepath.Join(dir, "state")
	for _, mode := range []w.Mode{1, 2} {
		check(t, save(path, state{DeviceID: identity.DeviceID{1}.String(), Pin: enrollment.Pin{OnlineMode: mode}}))
		err := run(t.Context(), []string{"serve", "--state", path, "--socket", filepath.Join(dir, "sock")})
		if err == nil || !strings.Contains(err.Error(), "use serve") {
			t.Fatal(mode, err)
		}
	}
}
