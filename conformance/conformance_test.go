// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strconv"
	"testing"

	"github.com/ndx-au/ndx-ip/core/authority"
	"github.com/ndx-au/ndx-ip/core/capability"
	"github.com/ndx-au/ndx-ip/core/crypto"
	"github.com/ndx-au/ndx-ip/core/identity"
	"github.com/ndx-au/ndx-ip/core/revocation"
	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/enrollment"
)

type vector struct {
	Signer, Wire, Type, ID, Reason, Display, Address string
	Input                                            string `json:"signing_input"`
	Keys, Signatures                                 []string
	Now, Floor                                       uint64
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, e := hex.DecodeString(s)
	if e != nil {
		t.Fatal(e)
	}
	return b
}

func check(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}

func assert(t *testing.T, ok bool) {
	t.Helper()
	if !ok {
		t.Fatal("fixture mismatch")
	}
}

func load(t *testing.T, file string) map[string]json.RawMessage {
	b, e := os.ReadFile("testdata/v3/" + file + ".json")
	check(t, e)
	var m map[string]json.RawMessage
	check(t, json.Unmarshal(b, &m))
	return m
}

func compare(t *testing.T, v vector, r w.Record) {
	t.Helper()
	body, e := w.Encode(r.Body)
	check(t, e)
	assert(t, r.Body.Kind.String() == v.Type && bytes.Equal(w.SigningInput(r.Body.Kind, body), unhex(t, v.Input)))
	id := r.Body.ID()
	assert(t, bytes.Equal(id[:], unhex(t, v.ID)))
	var keys w.Keys
	assert(t, len(v.Keys) == len(r.Signatures) && len(v.Signatures) == len(v.Keys))
	for i, s := range r.Signatures {
		assert(t, bytes.Equal(s.Data, unhex(t, v.Signatures[i])))
		keys = append(keys, w.PublicKey{Algorithm: s.Algorithm, Data: unhex(t, v.Keys[i])})
	}
	check(t, crypto.Verify(r, keys))
	seed := fixtureSeed(v.Signer)
	material := seed[:]
	if v.Signer == "root" {
		pq := fixtureSeed("root/87")
		material = append(material, pq[:]...)
	}
	key, e := crypto.FromSeed(r.Body.Policy, material)
	check(t, e)
	assert(t, reflect.DeepEqual(keys, key.Public()))
}

const now = 1800000000

func fixtureSeed(name string) w.ID { return sha256.Sum256([]byte("fixture/" + name)) }

type scenario struct {
	r              map[string]w.Record
	root           authority.Root
	path           authority.Path
	client, server *identity.Device
	keys           map[w.ID]w.Keys
	state          *revocation.State
}

func (s scenario) id(name string) w.ID { return s.r[name].Body.ID() }
func TestVectors(t *testing.T) {
	s := scenario{r: map[string]w.Record{}}
	var frames map[string]string
	for _, file := range []string{"core", "ip"} {
		m := load(t, file)
		assert(t, file == "core" && len(m) == 14 || file == "ip" && len(m) == 25)
		for name, data := range m {
			if name == "frames" {
				check(t, json.Unmarshal(data, &frames))
				continue
			}
			var v vector
			check(t, json.Unmarshal(data, &v))
			r, e := w.Parse(unhex(t, v.Wire))
			check(t, e)
			s.r[name] = r
			t.Run(file+"/"+name, func(t *testing.T) {
				compare(t, v, r)
				check(t, r.Body.ValidAt(now))
				if v.Display != "" {
					d, e := identity.ParseDeviceID(v.Display)
					check(t, e)
					assert(t, w.ID(d) == r.Body.ID())
				}
				if v.Address != "" {
					assert(t, netip.AddrFrom16(r.Body.Fields.(w.IPNodeRecord).Address).String() == v.Address)
				}
			})
		}
	}
	s.authenticate(t)
	t.Run("ip/frames", func(t *testing.T) { s.frames(t, frames) })
	negative := load(t, "negative")
	assert(t, len(negative) == 15)
	for name, data := range negative {
		t.Run("negative/"+name, func(t *testing.T) {
			var v vector
			check(t, json.Unmarshal(data, &v))
			e := s.reject(t, name, v)
			var reason *w.Error
			if !errors.As(e, &reason) || reason.Code.String() != v.Reason {
				t.Fatalf("want %s, got %v", v.Reason, e)
			}
		})
	}
}

func (s *scenario) authenticate(t *testing.T) {
	r, id := s.r, s.id
	var e error
	zone := fixtureSeed("zone")
	s.root, e = authority.VerifyRoot(authority.Pin{Zone: zone, Root: id("RootZoneKey"), Minimum: 1}, r["RootZoneKey"], now)
	check(t, e)
	s.path, e = s.root.Delegate(r["SiteOpKey"], r["SiteAuthorityCert"], r["AuthorityLease"], now)
	check(t, e)
	check(t, s.root.Verify(r["RecoveryRecord"], now))
	recovery := r["RecoveryRecord"].Body.Fields.(w.RecoveryRecord)
	assert(t, recovery.Zone == zone && recovery.Method == 1 && recovery.Successor == fixtureSeed("next") && recovery.Evidence == fixtureSeed("receipt"))
	_, expired := s.root.Delegate(r["SiteOpKey"], r["SiteAuthorityCert"], r["AuthorityLease"], r["AuthorityLease"].Body.End)
	var reason *w.Error
	assert(t, errors.As(expired, &reason) && reason.Code == w.STALE)
	s.client, e = identity.Genesis(r["GenesisIdentityDoc"])
	check(t, e)
	check(t, s.client.Rotate(r["KeyRotation"], r["DeviceIncarnation"], r["TransportKeyBinding"], now, false))
	s.server, e = identity.Genesis(r["ServerGenesis"])
	check(t, e)
	check(t, s.server.Accept(r["ServerDeviceIncarnation"], r["ServerTransportKeyBinding"], now, false))
	client, server := w.ID(s.client.ID), w.ID(s.server.ID)
	s.keys = map[w.ID]w.Keys{client: s.client.Keys, server: s.server.Keys}
	_, e = capability.Chain(s.path, []w.Record{r["Capability"], r["Delegated"]}, s.keys, server, nil, now)
	check(t, e)
	s.state = revocation.New(zone)
	check(t, s.state.Apply(s.root, r["RevocationTombstone"], now))
	check(t, s.state.Apply(s.root, r["AuthorityCheckpoint"], now))
	assert(t, s.state.Denied[id("Delegated")] && s.state.Floors[revocation.Stream{Kind: 2, Subject: client}] == 1)
	check(t, s.state.CheckSession(now, revocation.Dependency{Body: r["Capability"].Body, Subject: r["Capability"].Body.Issuer}))
	grant := r["ServiceGrant"]
	check(t, capability.VerifyGrant(s.path, r["ServerIPNodeRecord"], r["ServiceRecord"], grant, s.server.Keys, now))
	for _, chain := range [][]w.Record{{r["IPParent"], r["IPCapability"]}, {r["DirectIPCapability"]}} {
		_, e = capability.Chain(s.path, chain, s.keys, client, &grant, now)
		check(t, e)
	}
	m := r["NetworkManifest"].Body.Fields.(w.NetworkManifest)
	for _, side := range []string{"", "Server"} {
		node := r[side+"IPNodeRecord"]
		check(t, s.path.Verify(node, now))
		n := node.Body.Fields.(w.IPNodeRecord)
		b := r[side+"TransportKeyBinding"].Body.Fields.(w.TransportKeyBinding)
		assert(t, n.Address == enrollment.Address(m, n.Subnet, n.Device, n.Collision) && n.Address == b.Address && n.Network == m.Network && b.Network == m.Network && n.Device == b.Device && n.Incarnation == id(side+"DeviceIncarnation"))
		grant := r[side+"RelayGrant"]
		check(t, s.path.Verify(grant, now))
		g := grant.Body.Fields.(w.RelayGrant)
		peer := server
		if side != "" {
			peer = client
		}
		assert(t, g.Network == m.Network && g.Device == n.Device && reflect.DeepEqual(g.PoP, s.keys[n.Device][0]) && slices.Equal(g.Peers, w.IDs{peer}) && slices.Contains(m.Relays, g.Server) && grant.Body.End-grant.Body.Start <= 60)
	}
	replacement := r["ReplacementBinding"]
	check(t, crypto.Verify(replacement, s.client.Keys))
	old := r["TransportKeyBinding"].Body.Fields.(w.TransportKeyBinding)
	next := replacement.Body.Fields.(w.TransportKeyBinding)
	assert(t, next.Instance != old.Instance && replacement.Body.Sequence == 2)
	old.Instance = next.Instance
	assert(t, next == old)
	check(t, crypto.Verify(r["EndpointHint"], s.server.Keys))
	hint := r["EndpointHint"].Body.Fields.(w.EndpointHint)
	assert(t, hint.Binding == id("ServerTransportKeyBinding") && hint.Port == 51820 && bytes.Equal(hint.IP, []byte{192, 0, 2, 1}))
	proof := r["RelayProof"]
	p := proof.Body.Fields.(w.RelayProof)
	check(t, crypto.Verify(proof, w.Keys{r["RelayGrant"].Body.Fields.(w.RelayGrant).PoP}))
	assert(t, p.Challenge == fixtureSeed("challenge") && p.Grant == id("RelayGrant") && p.Exporter == fixtureSeed("exporter") && proof.Body.Sequence == 1 && proof.Body.End-proof.Body.Start <= 30)
	s.directory(t, false)
	s.directory(t, true)
}

func sortIDs(ids w.IDs) w.IDs {
	slices.SortFunc(ids, func(a, b w.ID) int { return bytes.Compare(a[:], b[:]) })
	return ids
}

func (s scenario) directory(t *testing.T, static bool) {
	r, id := s.r, s.id
	manifest, snapshot, views := "NetworkManifest", "ZoneCheckpoint", []string{"PeerView", "ServerPeerView"}
	if static {
		manifest, snapshot, views = "StaticManifest", "StaticSnapshot", []string{"StaticView", "StaticServerView"}
	}
	check(t, s.root.Verify(r[manifest], now))
	m := r[manifest].Body.Fields.(w.NetworkManifest)
	assert(t, m.Zone == s.root.Pin.Zone && m.Network == fixtureSeed("net") && m.Prefix[0] == 0xfd && (m.Mode == 0) == static && m.Profile == 1 && len(m.Sites) == 1 && m.Sites[0].Cert == s.path.Lease.Cert && m.Sites[0].Subnet == s.path.Operator.Subnet)
	names := []string{manifest, "GenesisIdentityDoc", "ServerGenesis", "KeyRotation", "SiteOpKey", "SiteAuthorityCert", "AuthorityLease", "Capability", "RevocationTombstone", "AuthorityCheckpoint", "TransportKeyBinding", "DeviceIncarnation", "IPNodeRecord", "ServerTransportKeyBinding", "ServerDeviceIncarnation", "ServerIPNodeRecord", "ServiceRecord", "ServiceGrant", "IPParent", "IPCapability"}
	if !static {
		names = append(names, "EndpointHint", "RelayGrant", "ServerRelayGrant")
	}
	var live w.IDs
	for _, name := range names {
		live = append(live, id(name))
	}
	sortIDs(live)
	check(t, crypto.Verify(r[snapshot], m.Directory))
	snap := r[snapshot].Body.Fields.(w.ZoneCheckpoint)
	assert(t, snap.Network == m.Network && snap.Previous == (w.Optional{}) && snap.Checkpoint == id("AuthorityCheckpoint") && slices.Equal(snap.Live, live) && r[snapshot].Body.Sequence == 1)
	for i, name := range views {
		check(t, crypto.Verify(r[name], m.Directory))
		view := r[name].Body.Fields.(w.PeerView)
		check(t, revocation.CheckGeneration(r[name].Body, uint64(m.Minimum), now))
		peer, viewer, side, handle := w.ID(s.server.ID), w.ID(s.client.ID), "Server", "handle"
		if i == 1 {
			peer, viewer, side, handle = viewer, peer, "", "sender"
		}
		row := w.Route{Device: peer, Binding: id(side + "TransportKeyBinding"), Node: id(side + "IPNodeRecord"), Capability: id("IPCapability")}
		assert(t, view.Network == m.Network && view.Checkpoint == snap.Checkpoint && view.Viewer == viewer && uint64(view.Generation) == r[snapshot].Body.Sequence && slices.Equal(view.Objects, live) && slices.Equal(view.Routes, w.Routes{row}))
		if static {
			assert(t, len(view.Handles) == 0 && r[name].Body.End-r[name].Body.Start <= 86400)
		} else {
			h := fixtureSeed(handle)
			assert(t, slices.Equal(view.Handles, w.Handles{{Device: peer, Server: fixtureSeed("relay"), Value: w.Nonce(h[:16])}}))
		}
	}
	if static {
		check(t, s.root.Verify(r["StaticBundle"], now))
		var stream []byte
		for _, name := range append(names, "RootZoneKey", snapshot, views[0], views[1], "StaticBundle") {
			raw, err := r[name].Marshal()
			check(t, err)
			stream = binary.BigEndian.AppendUint32(stream, uint32(len(raw)))
			stream = append(stream, raw...)
		}
		pin := enrollment.Pin{Authority: s.root.Pin, Network: fixtureSeed("net"), Prefix: [6]byte{0xfd, 0x12, 0x34, 0x56, 0x78, 0x9a}, Directory: w.Digest("KEYS", m.Directory), Manifest: 1, Generation: 1}
		check(t, enrollment.Verify(&pin, stream, now))
		b := r["StaticBundle"].Body.Fields.(w.StaticBundle)
		assert(t, b.Manifest == id(manifest) && b.Snapshot == id(snapshot) && slices.Equal(b.Views, sortIDs(w.IDs{id(views[0]), id(views[1])})) && slices.Equal(b.Objects, live) && r["StaticBundle"].Body.Sequence == 1 && len(m.Relays) == 0)
	} else {
		delta := r["ZoneDelta"]
		check(t, crypto.Verify(delta, m.Directory))
		d := delta.Body.Fields.(w.ZoneDelta)
		assert(t, d.Network == m.Network && d.Previous == id(snapshot) && d.Checkpoint == snap.Checkpoint && delta.Body.Sequence == 2 && len(d.Add) == 0 && slices.Equal(d.Remove, w.IDs{id("EndpointHint")}) && slices.Contains(live, d.Remove[0]))
	}
}

func (s scenario) frames(t *testing.T, m map[string]string) {
	assert(t, len(m) == 7)
	var data w.RelayFrame
	sender, handle := fixtureSeed("sender"), fixtureSeed("handle")
	for i := 1; i <= 6; i++ {
		raw := unhex(t, m[strconv.Itoa(i)])
		f, e := w.ParseRelayFrame(raw)
		check(t, e)
		out, e := f.Marshal()
		check(t, e)
		assert(t, bytes.Equal(raw, out) && int(f.Type) == i)
		var payload any
		switch i {
		case 1:
			payload = []any{fixtureSeed("challenge"), 2048, 4096}
		case 2:
			payload = []w.Record{s.r["RelayGrant"], s.r["RelayProof"]}
		case 3:
			payload = []any{sender[:16], s.r["RelayGrant"].Body.End, 2048, 4096}
		case 4:
			assert(t, f.Handle == w.Nonce(handle[:16]))
			data = f
			continue
		case 5:
			payload = []int{7}
		case 6:
			payload = []int{1, 5}
		}
		b, e := w.Encode(payload)
		check(t, e)
		assert(t, bytes.Equal(b, f.Payload))
	}
	data.Handle = w.Nonce(sender[:16])
	b, e := data.Marshal()
	check(t, e)
	assert(t, bytes.Equal(b, unhex(t, m["forwarded"])))
}

func (s scenario) reject(t *testing.T, name string, v vector) error {
	raw := unhex(t, v.Wire)
	if name == "oversize" {
		_, e := w.ParseRelayFrame(raw)
		return e
	}
	r, e := w.Parse(raw)
	if e != nil {
		return e
	}
	if v.ID != "" {
		compare(t, v, r)
	}
	switch name {
	case "bad_pq", "downgrade", "missing", "tamper":
		return crypto.Verify(r, s.root.Keys)
	case "clone":
		d := *s.client
		e = d.Accept(r, s.r["ReplacementBinding"], now, false)
		assert(t, d.Quarantined && len(d.Evidence) == 2)
		return e
	case "expired", "expired_snapshot", "rollback":
		if e = crypto.Verify(r, s.r["NetworkManifest"].Body.Fields.(w.NetworkManifest).Directory); e != nil {
			return e
		}
		return revocation.CheckGeneration(r.Body, max(1, v.Floor), max(now, v.Now))
	case "revoked":
		if e = crypto.Verify(r, s.client.Keys); e != nil {
			return e
		}
		return s.state.CheckSession(now, revocation.Dependency{Body: r.Body, Subject: r.Body.Issuer})
	case "escalation":
		_, e = capability.Chain(s.path, []w.Record{s.r["Capability"], r}, s.keys, w.ID(s.server.ID), nil, now)
		return e
	case "IPDelegated":
		g := s.r["ServiceGrant"]
		_, e = capability.Chain(s.path, []w.Record{s.r["DirectIPCapability"], r}, s.keys, w.ID(s.server.ID), &g, now)
		return e
	}
	return nil
}
