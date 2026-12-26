// SPDX-License-Identifier: Apache-2.0

// Command ndx-netd serves one enrolled principal over local IPC.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/ndx-au/ndx-ip/broker"
	"github.com/ndx-au/ndx-ip/core/crypto"
	"github.com/ndx-au/ndx-ip/core/identity"
	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/directory/consensus"
	"github.com/ndx-au/ndx-ip/directory/snapshot"
	"github.com/ndx-au/ndx-ip/enrollment"
	"github.com/ndx-au/ndx-ip/ingress"
	"github.com/ndx-au/ndx-ip/internal/version"
	"github.com/ndx-au/ndx-ip/overlay/admission"
	"github.com/ndx-au/ndx-ip/overlay/transport"
	"github.com/ndx-au/ndx-ip/relay"
)

type state struct {
	DeviceID           string
	WG, TLS            []byte
	Pin                enrollment.Pin
	Endpoints          map[string]netip.AddrPort
	Port               uint16
	Streams            []string
	CA, Cert, Key      string
	RelayURL, RelayPin string               `json:",omitempty"`
	RelaySeed          []byte               `json:",omitempty"`
	RelayGrantFile     string               `json:",omitempty"`
	RelayDirect        bool                 `json:",omitempty"`
	RelayPeers         map[string]relayPeer `json:",omitempty"`
}

type relayPeer struct {
	Address netip.AddrPort
	Handle  []byte
	Direct  string `json:",omitempty"`
}

type dialFunc func(context.Context, string, string) (net.Conn, error)

func readGrant(path string) (w.Record, error) {
	// Check the opened file on every exchange, including after atomic rotation.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return w.Record{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return w.Record{}, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&^0600 != 0 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return w.Record{}, errors.New("private relay grant file required")
	}
	raw, err := io.ReadAll(io.LimitReader(f, w.MaxWire+1))
	if err != nil {
		return w.Record{}, err
	}
	return w.Parse(raw)
}

func (s state) relayServer() (w.ID, error) {
	var pin w.ID
	if len(s.RelayPin) != hex.EncodedLen(len(pin)) {
		return pin, errors.New("invalid relay pin")
	}
	_, err := hex.Decode(pin[:], []byte(s.RelayPin))
	return pin, err
}

func configureRelay(ctx context.Context, s state, cfg *transport.Config, dial dialFunc) (*relay.HybridBind, error) {
	pin, err := s.relayServer()
	if err != nil {
		return nil, err
	}
	if s.RelayGrantFile == "" {
		return nil, errors.New("relay grant file required")
	}
	key, err := crypto.NewEd25519FromSeed(s.RelaySeed)
	if err != nil || bytes.Equal(s.RelaySeed, s.TLS) || bytes.Equal(s.RelaySeed, s.WG) {
		return nil, errors.New("invalid relay seed")
	}
	device, network := cfg.Device, cfg.Pin.Network
	grant := func(context.Context) (w.Record, error) {
		r, err := readGrant(s.RelayGrantFile)
		if err != nil {
			return w.Record{}, err
		}
		g, ok := r.Body.Fields.(w.RelayGrant)
		if !ok || g.Device != device || g.Network != network || g.Server != pin || !bytes.Equal(g.PoP.Data, key.Public()[0].Data) {
			return w.Record{}, errors.New("relay grant identity mismatch")
		}
		return r, nil
	}
	client, err := relay.NewClient(relay.ClientConfig{URL: s.RelayURL, Pin: pin, Key: key, Grant: grant, DialContext: dial})
	if err != nil {
		return nil, err
	}
	paths := make([]relay.PeerPath, 0, len(s.RelayPeers))
	endpoints := make(map[w.ID]netip.AddrPort, len(s.RelayPeers))
	for name, p := range s.RelayPeers {
		id, err := identity.ParseDeviceID(name)
		if err != nil || w.ID(id) == cfg.Device || len(p.Handle) != len(w.Nonce{}) || !p.Address.IsValid() || !p.Address.Addr().Is6() || p.Address.Port() == 0 || p.Address.Addr().Zone() != "" || p.Address.Addr().Is4In6() {
			return nil, errors.New("invalid relay peer")
		}
		if p.Direct != "" {
			ep, err := netip.ParseAddrPort(p.Direct)
			if err != nil || ep.Port() == 0 {
				return nil, errors.New("invalid direct endpoint")
			}
		}
		paths = append(paths, relay.PeerPath{Address: p.Address, Handle: w.Nonce(p.Handle), Direct: p.Direct})
		endpoints[w.ID(id)] = p.Address
	}
	hb, err := relay.NewDefaultHybridBind(client, s.RelayDirect, paths)
	if err != nil {
		return nil, err
	}
	if _, err = grant(ctx); err != nil {
		return nil, err
	}
	if err = client.Connect(ctx); err != nil {
		return nil, err
	}
	if cfg.Endpoints == nil {
		cfg.Endpoints = make(map[w.ID]netip.AddrPort)
	}
	for id, ep := range endpoints {
		cfg.Endpoints[id] = ep
	}
	cfg.Bind = hb
	return hb, nil
}

// deriveRelayAddr returns a deterministic, collision-free synthetic IPv6
// AddrPort (in fc00:0000:ffff::/48, distinct from RFC 4193 fd00::/8 overlay
// addresses and any existing static/dynamic peer addresses) used solely as a
// per-peer HybridBind identity per ADR 0001.
func deriveRelayAddr(pin, dev w.ID, used map[netip.Addr]bool) netip.AddrPort {
	const synthPort = 51820
	for counter := uint32(0); ; counter++ {
		h := sha256.New()
		h.Write([]byte("ndx-relay-bind-v1"))
		h.Write(pin[:])
		h.Write(dev[:])
		var ctr [4]byte
		binary.BigEndian.PutUint32(ctr[:], counter)
		h.Write(ctr[:])
		sum := h.Sum(nil)
		var ip [16]byte
		ip[0] = 0xfc
		ip[1] = 0x00
		ip[2] = 0x00
		ip[3] = 0x00
		ip[4] = 0xff
		ip[5] = 0xff
		copy(ip[6:], sum[:10])
		addr := netip.AddrFrom16(ip)
		if !used[addr] {
			used[addr] = true
			return netip.AddrPortFrom(addr, synthPort)
		}
	}
}

var (
	errInvalidPin = errors.New("invalid pin")
	errPrivatePin = errors.New("private owner-only 0600 regular pin.json file required")
)

func pinFilePath(statePath string) string {
	return filepath.Join(filepath.Dir(statePath), "pin.json")
}

func loadPin(pinPath string, base enrollment.Pin, expectedUID int) (enrollment.Pin, bool, error) {
	f, err := os.OpenFile(pinPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return base, false, nil
		}
		return enrollment.Pin{}, false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return enrollment.Pin{}, false, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || !ok || int(stat.Uid) != expectedUID {
		return enrollment.Pin{}, false, errPrivatePin
	}
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	var loaded enrollment.Pin
	if err := dec.Decode(&loaded); err != nil {
		return enrollment.Pin{}, false, errInvalidPin
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return enrollment.Pin{}, false, errInvalidPin
	}
	if loaded.Network != base.Network ||
		loaded.Authority != base.Authority ||
		loaded.OnlineMode != base.OnlineMode ||
		loaded.Prefix != base.Prefix ||
		loaded.Directory != base.Directory {
		return enrollment.Pin{}, false, errInvalidPin
	}
	if loaded.Generation < base.Generation ||
		loaded.Manifest < base.Manifest ||
		loaded.ViewSequence < base.ViewSequence ||
		(base.Quarantined && !loaded.Quarantined) ||
		(loaded.Generation == base.Generation && base.Last != (w.ID{}) && loaded.Last == (w.ID{})) {
		return enrollment.Pin{}, false, w.Fail(w.ROLLBACK, "pin regression")
	}
	return loaded, true, nil
}

func savePin(path string, p enrollment.Pin) error {
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	f, err := os.CreateTemp(dir.Name(), ".pin-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0600); err == nil {
		if err = json.NewEncoder(f).Encode(p); err == nil {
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

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "ndx-netd:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 1 && args[0] == "--version" {
		fmt.Println("ndx-netd", version.Version)
		return nil
	}
	usage := errors.New("use serve --state FILE [--bundle FILE] [--socket PATH [--uid UID]] [--ingress FILE]")
	if len(args) == 0 || args[0] != "serve" {
		return usage
	}
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	ingressFile := flags.String("ingress", "", "optional PNX1 routing file")
	socket := flags.String("socket", "", "absolute socket path")
	path := flags.String("state", "", "private device state")
	bundle := flags.String("bundle", "", "signed Mode 0 bundle")
	uid := flags.Int("uid", os.Geteuid(), "authorized client UID")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if *path == "" || (*socket == "" && *ingressFile == "") || flags.NArg() != 0 {
		return usage
	}
	var routes []ingress.Route
	if *ingressFile != "" {
		data, err := os.ReadFile(*ingressFile)
		if err != nil {
			return err
		}
		routes, err = ingress.ParseConfig(data)
		if err != nil {
			return err
		}
	}
	for _, name := range []string{filepath.Dir(*path), *path} {
		info, err := os.Lstat(name)
		if err != nil {
			return err
		}
		if info.Mode().Perm()&0077 != 0 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() || (name == *path && !info.Mode().IsRegular()) {
			return errors.New("private state file and directory required")
		}
	}
	lock, err := os.OpenFile(*path+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err
	}
	raw, err := os.ReadFile(*path)
	if err != nil {
		return err
	}
	var s state
	if json.Unmarshal(raw, &s) != nil {
		return errors.New("invalid state")
	}
	id, err := identity.ParseDeviceID(s.DeviceID)
	if err != nil {
		return err
	}
	pinPath := pinFilePath(*path)
	pin, _, err := loadPin(pinPath, s.Pin, os.Geteuid())
	if err != nil {
		return err
	}
	cfg := transport.Config{
		Device: w.ID(id), WG: s.WG, TLS: s.TLS, Pin: pin, Port: s.Port,
		Endpoints: map[w.ID]netip.AddrPort{},
		Persist: func(p enrollment.Pin) error {
			return savePin(pinPath, p)
		},
	}
	for peer, ep := range s.Endpoints {
		dev, err := identity.ParseDeviceID(peer)
		if err != nil {
			return err
		}
		cfg.Endpoints[w.ID(dev)] = ep
	}
	if (s.Pin.OnlineMode == 0 && (*bundle == "" || len(s.Streams) != 0)) || (s.Pin.OnlineMode != 0 && (*bundle != "" || len(s.Streams) == 0)) {
		return usage
	}
	if s.RelayURL != "" {
		hb, err := configureRelay(ctx, s, &cfg, nil)
		if err != nil {
			return err
		}
		defer hb.Client.Close()
	}
	var lifecycle managed
	lifecycle.relay, _ = cfg.Bind.(*relay.HybridBind)
	serve := func(ctx context.Context, e *transport.Engine) error {
		return lifecycle.serveServices(ctx, e, *socket, *uid, routes)
	}
	if s.Pin.OnlineMode == 0 {
		data, err := os.ReadFile(*bundle)
		if err != nil {
			return err
		}
		e, err := transport.Open(cfg, data)
		if err != nil {
			return err
		}
		defer e.Close()
		return serve(ctx, e)
	}
	return lifecycle.followStream(ctx, s, cfg, serve, nil, time.After)
}

type managed struct {
	supervisor snapshot.Supervisor
	certs      *consensus.Certificates
	relay      *relay.HybridBind
}

// All listeners share a trust lifetime. Stop siblings on the first exit
// and wait for each listener to release its resources before returning.
func (m *managed) serveServices(ctx context.Context, e *transport.Engine, socket string, uid int, routes []ingress.Route) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	count := len(routes)
	done := make(chan error, count+1)
	if socket != "" {
		l, err := broker.ListenUnix(socket, uid)
		if err != nil {
			return err
		}
		count++
		server := broker.New(e)
		server.Diagnostics = func() broker.Status {
			d := m.supervisor.Diagnostics()
			v := broker.Status{ActiveStream: d.ActiveStream, LastUpdateUnix: d.LastUpdateUnix, Stale: true}
			if t := e.Snapshot(); t != nil {
				v.Generation = t.Generation()
				v.Stale = t.Current(uint64(time.Now().Unix())) != nil
			}
			if m.certs != nil {
				v.CertNotAfterUnix = m.certs.NotAfterUnix()
			}
			if m.relay != nil {
				r := m.relay.Diagnostics()
				v.RelayConnected = r.Connected
				v.GrantExpiresUnix = r.GrantExpiresUnix
			}
			return v
		}
		go func() { done <- server.Serve(ctx, l) }()
	}
	for _, r := range routes {
		go func() { done <- r.Serve(ctx, e) }()
	}
	var first error
	for range count {
		if err := <-done; first == nil && err != nil {
			first = err
		}
		cancel()
	}
	return first
}

// filterRelayHandles keeps only non-zero verified handles targeting pin for
// admitted remote peers, ignoring mismatched server pins, zero handles, self,
// and unadmitted or revoked devices.
func filterRelayHandles(raw w.Handles, local, pin w.ID, admitted map[w.ID]admission.Peer) map[w.ID]w.Nonce {
	out := make(map[w.ID]w.Nonce)
	for _, h := range raw {
		if h.Server != pin || h.Value == (w.Nonce{}) || h.Device == local {
			continue
		}
		if _, ok := admitted[h.Device]; !ok {
			continue
		}
		out[h.Device] = h.Value
	}
	return out
}

func (m *managed) followStream(ctx context.Context, s state, cfg transport.Config, serve func(context.Context, *transport.Engine) error, dial dialFunc, after func(time.Duration) <-chan time.Time) error {
	roots := x509.NewCertPool()
	pem, err := os.ReadFile(s.CA)
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		return errors.New("invalid CA")
	}
	tlsConfig, certs, err := consensus.ReloadingTLS(s.Cert, s.Key, roots)
	if err != nil {
		return err
	}
	m.certs = certs
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: tlsConfig, ForceAttemptHTTP2: true,
			DialContext: dial, ResponseHeaderTimeout: 15 * time.Second,
		},
	}
	defer client.CloseIdleConnections()
	stream, cancel := context.WithCancel(ctx)
	defer cancel()
	var done chan error
	var engine *transport.Engine
	hb, _ := cfg.Bind.(*relay.HybridBind)
	var pin w.ID
	staticRelay := make(map[w.ID]relayPeer, len(s.RelayPeers))
	managedRelay := make(map[w.ID]netip.AddrPort, len(s.RelayPeers))
	staticEndpoints := make(map[w.ID]netip.AddrPort, len(s.Endpoints))
	for peerName, ep := range s.Endpoints {
		dev, err := identity.ParseDeviceID(peerName)
		if err != nil {
			return err
		}
		staticEndpoints[w.ID(dev)] = ep
	}
	if hb != nil {
		if pin, err = s.relayServer(); err != nil {
			return err
		}
		for peerName, rp := range s.RelayPeers {
			dev, err := identity.ParseDeviceID(peerName)
			if err != nil {
				return err
			}
			staticRelay[w.ID(dev)] = rp
			managedRelay[w.ID(dev)] = rp.Address
		}
	}
	reconcileRelay := func(eng *transport.Engine) error {
		if hb == nil {
			return nil
		}
		table := eng.Snapshot()
		if table == nil {
			return nil
		}
		peers := table.Peers()
		admitted := make(map[w.ID]admission.Peer, len(peers))
		usedAddrs := make(map[netip.Addr]bool, len(peers)+len(staticRelay)+len(managedRelay)+1)
		usedAddrs[table.Local().Address] = true
		for _, p := range peers {
			admitted[p.Device] = p
			usedAddrs[p.Address] = true
		}
		for _, rp := range staticRelay {
			if rp.Address.IsValid() {
				usedAddrs[rp.Address.Addr()] = true
			}
		}
		for dev, addr := range managedRelay {
			if _, ok := admitted[dev]; ok {
				usedAddrs[addr.Addr()] = true
			}
		}

		// Collect verified handles targeting this relay pin for admitted peers only.
		handles := filterRelayHandles(table.Handles(uint64(time.Now().Unix())), cfg.Device, pin, admitted)

		desiredEndpoints := make(map[w.ID]netip.AddrPort, len(admitted))
		maps.Copy(desiredEndpoints, staticEndpoints)

		// Prune revoked or departed peers from HybridBind immediately.
		for dev, addr := range managedRelay {
			if _, ok := admitted[dev]; !ok {
				hb.RemovePeer(addr)
				delete(managedRelay, dev)
				delete(desiredEndpoints, dev)
			}
		}

		// Upsert admitted peers that have verified handles (or static relay mappings).
		for dev := range admitted {
			hVal, hasHandle := handles[dev]
			sp, hasStatic := staticRelay[dev]
			if hasHandle {
				var addr netip.AddrPort
				var direct string
				if hasStatic {
					addr = sp.Address
					direct = sp.Direct
				} else if existing, ok := managedRelay[dev]; ok {
					addr = existing
				} else {
					addr = deriveRelayAddr(pin, dev, usedAddrs)
				}
				if err := hb.UpsertPeer(relay.PeerPath{Address: addr, Handle: hVal, Direct: direct}); err != nil {
					return err
				}
				managedRelay[dev] = addr
				desiredEndpoints[dev] = addr
			} else if hasStatic {
				// Preserve initial static relay entry until a view handle arrives.
				managedRelay[dev] = sp.Address
				desiredEndpoints[dev] = sp.Address
			}
		}

		return eng.SetEndpoints(desiredEndpoints)
	}
	apply := func(view [][]byte) error {
		first := engine == nil
		if first {
			e, err := transport.OpenView(cfg, view)
			if err != nil {
				return err
			}
			engine = e
		} else if err := engine.ApplyView(view); err != nil {
			return err
		}
		if err := reconcileRelay(engine); err != nil {
			return err
		}
		if first {
			done = make(chan error, 1)
			go func() { done <- serve(stream, engine); cancel() }()
		}
		return nil
	}
	m.supervisor.Streams = s.Streams
	m.supervisor.MinimumGeneration = cfg.Pin.Generation
	m.supervisor.After = after
	terminal := m.supervisor.Run(stream, client, apply)
	cancel()
	if engine != nil {
		engine.Close()
	}
	if done != nil {
		if serveErr := <-done; terminal == nil && ctx.Err() == nil {
			return serveErr
		}
	}
	return terminal
}
