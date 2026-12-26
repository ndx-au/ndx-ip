// SPDX-License-Identifier: Apache-2.0

package enrollment

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"math"
	"slices"

	"github.com/ndx-au/ndx-ip/core/authority"
	"github.com/ndx-au/ndx-ip/core/capability"
	"github.com/ndx-au/ndx-ip/core/crypto"
	"github.com/ndx-au/ndx-ip/core/identity"
	"github.com/ndx-au/ndx-ip/core/revocation"
	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/overlay/address"
)

// Pin is public trust state, provisioned independently of the transport.
// Preserve it across restarts, including quarantined incarnation evidence.
type Pin struct {
	Positions                  map[string]revocation.Position
	OnlineMode                 w.Mode
	Profile                    w.Profile `json:",omitempty"`
	ViewSequence               uint64
	Visible, Tombstones        w.IDs
	Quarantined                bool
	Incarnations               map[string][]byte
	Conflicts                  map[string][]byte
	ManifestID                 w.ID
	Floors                     w.Floors
	Denied                     w.IDs
	VerifiedAt                 uint64
	Authority                  authority.Pin
	Network, Directory         w.ID
	Prefix                     [6]byte
	Manifest, Generation       uint64
	Last, Snapshot, Checkpoint w.ID
}

type Site struct {
	Label                 w.Token
	Subnet                uint16
	Seed                  []byte
	Operator, Cert, Lease []byte
}

type Node struct {
	AdditionalServices                           [][]byte
	Label, Site                                  w.Token
	Seed, WG, TLS                                []byte
	Genesis, Binding, Incarnation, Node, Service []byte
}

type Grant struct{ Cert, Lease, Grant, Capability []byte }

// Network contains private provisioning material and must never be distributed.
type Network struct {
	Pin                  Pin
	Seed, Offline        []byte
	Root, Manifest       []byte
	Sites                []Site
	Nodes                []Node
	Grants               []Grant
	Sequence             uint64
	Snapshot, Checkpoint w.ID
	End                  uint64
}

var invalid = errors.New("inconsistent provisioning state")

const year = 365 * 86400

func randomID() (id w.ID) { rand.Read(id[:]); return }
func Address(m w.NetworkManifest, subnet uint16, device w.ID, counter uint16) w.Address {
	return address.Derive(m, subnet, device, counter)
}

// issuer accumulates the first construction error. Callers publish only after success.
type issuer struct {
	now, end uint64
	err      error
}

func (i *issuer) sign(seed []byte, k w.Kind, seq uint64, fields any) ([]byte, w.ID) {
	if i.err != nil {
		return nil, w.ID{}
	}
	policy := w.PolicyEd25519
	if len(seed) == 64 {
		policy = w.PolicyDual
	}
	key, e := crypto.FromSeed(policy, seed)
	if e != nil {
		i.err = e
		return nil, w.ID{}
	}
	r, e := key.Sign(w.Body{Kind: k, Suite: 1, Sequence: seq, Start: i.now, End: i.end, Fields: fields})
	if e != nil {
		i.err = e
		return nil, w.ID{}
	}
	raw, e := r.Marshal()
	i.err = e
	return raw, r.Body.ID()
}

func (i *issuer) id(raw []byte) w.ID {
	if i.err != nil {
		return w.ID{}
	}
	r, e := w.Parse(raw)
	i.err = e
	return r.Body.ID()
}

func Init(now uint64) (*Network, error) {
	return InitProfile(now, w.ProfileStandard)
}

func InitProfile(now uint64, profile w.Profile) (*Network, error) {
	if profile != w.ProfileStandard && profile != w.ProfilePQStrict {
		return nil, w.Fail(w.POLICY, "profile")
	}
	root, e := crypto.GenerateDualKeyPair()
	if e != nil {
		return nil, e
	}
	dir, e := crypto.GenerateEd25519()
	if e != nil {
		return nil, e
	}
	n := &Network{Seed: root.Seed(), Offline: dir.Seed(), End: now + year}
	zone := randomID()
	i := issuer{now, n.End, nil}
	raw, id := i.sign(n.Seed, 4, 1, w.RootZoneKey{Zone: zone, Anchors: root.Public()})
	if i.err != nil {
		return nil, i.err
	}
	n.Root = raw
	n.Pin = Pin{Authority: authority.Pin{Zone: zone, Root: id, Minimum: 1}, Profile: profile, Network: randomID(), Directory: w.Digest("KEYS", dir.Public()), Manifest: 1, Generation: 1}
	rand.Read(n.Pin.Prefix[:])
	n.Pin.Prefix[0] = 0xfd
	if e := n.CreateSite("default", 0, now); e != nil {
		return nil, e
	}
	return n, nil
}

func (n *Network) profile() w.Profile {
	if n.Pin.Profile == w.ProfilePQStrict {
		return w.ProfilePQStrict
	}
	return w.ProfileStandard
}

// SetProfile signs a higher-sequence NetworkManifest with the requested profile.
// Clients whose trust pin is already locked to ProfilePQStrict reject downgrades.
func (n *Network) SetProfile(profile w.Profile, now uint64) error {
	if profile != w.ProfileStandard && profile != w.ProfilePQStrict {
		return w.Fail(w.POLICY, "profile")
	}
	r, err := w.Parse(n.Manifest)
	if err != nil {
		return err
	}
	m, ok := r.Body.Fields.(w.NetworkManifest)
	if !ok {
		return invalid
	}
	m.Profile = profile
	seq := r.Body.Sequence + 1
	i := issuer{now, n.End, nil}
	raw, id := i.sign(n.Seed, 32, seq, m)
	if i.err != nil {
		return i.err
	}
	n.Manifest = raw
	n.Pin.Manifest = seq
	n.Pin.ManifestID = id
	n.Pin.Profile = profile
	return nil
}

// AdvanceMinimum signs a higher-sequence NetworkManifest advancing the
// root-signed compacted checkpoint floor monotonically without altering wire types.
func (n *Network) AdvanceMinimum(minimum uint64, now uint64) error {
	if minimum == 0 {
		return w.Fail(w.ROLLBACK, "minimum")
	}
	r, err := w.Parse(n.Manifest)
	if err != nil {
		return err
	}
	m, ok := r.Body.Fields.(w.NetworkManifest)
	if !ok {
		return invalid
	}
	if minimum < uint64(m.Minimum) {
		return w.Fail(w.ROLLBACK, "minimum")
	}
	m.Minimum = w.Positive(minimum)
	seq := r.Body.Sequence + 1
	start := min(r.Body.Start, now)
	if start == 0 {
		start = now
	}
	i := issuer{start, n.End, nil}
	raw, id := i.sign(n.Seed, 32, seq, m)
	if i.err != nil {
		return i.err
	}
	n.Manifest = raw
	n.Pin.Manifest = seq
	n.Pin.ManifestID = id
	return nil
}

func (n *Network) Backup() (crypto.Package, []crypto.Share, error) {
	key, e := crypto.FromSeed(4, n.Seed)
	if e != nil {
		return crypto.Package{}, nil, e
	}
	return crypto.Backup(key, n.Pin.Authority.Zone, n.Pin.Authority.Root, 1)
}

func (n *Network) Recover(p crypto.Package, s []crypto.Share) error {
	if p.Root != n.Pin.Authority.Root || p.Zone != n.Pin.Authority.Zone || p.Generation != 1 {
		return invalid
	}
	key, e := p.Recover(s)
	if e != nil {
		return e
	}
	r, e := w.Parse(n.Root)
	if e != nil {
		return e
	}
	if r.Body.ID() != p.Root {
		return invalid
	}
	if e = crypto.Verify(r, key.Public()); e != nil {
		return e
	}
	n.Seed = key.Seed()
	return nil
}

func (n *Network) CreateSite(label w.Token, subnet uint16, now uint64) error {
	for _, s := range n.Sites {
		if s.Label == label || s.Subnet == subnet {
			return w.Fail(w.COLLISION, "site")
		}
	}
	key, e := crypto.GenerateEd25519()
	if e != nil {
		return e
	}
	dir, e := crypto.FromSeed(1, n.Offline)
	if e != nil {
		return e
	}
	s := Site{Label: label, Subnet: subnet, Seed: key.Seed()}
	i := issuer{now, n.End, nil}
	zone := n.Pin.Authority.Zone
	s.Operator, _ = i.sign(s.Seed, 5, 1, w.SiteOpKey{Zone: zone, Subnet: subnet, Signing: key.Public()})
	// This initial delegation only permits node enrollment. Service rights
	// require a separate exact resource certificate at grant time.
	ceiling := w.Scope{Audience: i.id(s.Operator), Resource: n.Pin.Network, Actions: w.Verbs{"enroll"}}
	s.Cert, _ = i.sign(n.Seed, 7, 1, w.SiteAuthorityCert{Operator: i.id(s.Operator), Zone: zone, Subnet: subnet, Ceiling: ceiling})
	s.Lease, _ = i.sign(n.Seed, 6, 1, w.AuthorityLease{Cert: i.id(s.Cert), Rights: w.Rights{33}, Ceiling: ceiling})
	sites := append(slices.Clone(n.Sites), s)
	slices.SortFunc(sites, func(a, b Site) int { return int(a.Subnet) - int(b.Subnet) })
	m := w.NetworkManifest{Zone: zone, Network: n.Pin.Network, Prefix: n.Pin.Prefix, Profile: n.profile(), Minimum: 1, Directory: dir.Public()}
	for _, v := range sites {
		m.Sites = append(m.Sites, w.Site{Subnet: v.Subnet, Label: v.Label, Cert: i.id(v.Cert)})
	}
	seq := uint64(len(sites))
	if n.Manifest != nil {
		if prev, err := w.Parse(n.Manifest); err == nil && prev.Body.Sequence >= seq {
			seq = prev.Body.Sequence + 1
		}
	}
	raw, _ := i.sign(n.Seed, 32, seq, m)
	if i.err != nil {
		return i.err
	}
	n.Manifest = raw
	n.Sites = sites
	n.Pin.Manifest = seq
	n.Pin.ManifestID = i.id(raw)
	return nil
}

func (n *Network) site(label w.Token) (Site, error) {
	for _, s := range n.Sites {
		if s.Label == label {
			return s, nil
		}
	}
	return Site{}, invalid
}

func (n *Network) Enroll(site, label w.Token, now uint64) (identity.DeviceID, error) {
	var zero identity.DeviceID
	s, e := n.site(site)
	if e != nil {
		return zero, e
	}
	used := map[w.Address]bool{}
	for _, v := range n.Nodes {
		if v.Label == label {
			return zero, w.Fail(w.COLLISION, "node")
		}
		r, e := w.Parse(v.Node)
		if e != nil {
			return zero, e
		}
		x, ok := r.Body.Fields.(w.IPNodeRecord)
		if !ok {
			return zero, invalid
		}
		used[x.Address] = true
	}
	key, e := crypto.GenerateEd25519()
	if e != nil {
		return zero, e
	}
	wg, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		return zero, e
	}
	pub, tls, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return zero, e
	}
	der, e := x509.MarshalPKIXPublicKey(pub)
	if e != nil {
		return zero, e
	}
	node := Node{Label: label, Site: site, Seed: key.Seed(), WG: wg.Bytes(), TLS: tls.Seed()}
	i := issuer{now, math.MaxUint64, nil}
	var id w.ID
	node.Genesis, id = i.sign(node.Seed, 1, 1, w.GenesisIdentityDoc{Salt: randomID(), Initial: key.Public()})
	i.end = n.End
	m := w.NetworkManifest{Zone: n.Pin.Authority.Zone, Network: n.Pin.Network, Prefix: n.Pin.Prefix}
	a, c, e := address.Allocate(m, s.Subnet, id, used)
	if e != nil {
		return zero, e
	}
	var instance w.Nonce
	rand.Read(instance[:])
	node.Binding, _ = i.sign(node.Seed, 34, 1, w.TransportKeyBinding{Network: m.Network, Device: id, Instance: instance, WG: w.ID(wg.PublicKey().Bytes()), Address: a})
	node.Incarnation, _ = i.sign(node.Seed, 3, 1, w.DeviceIncarnation{Device: id, Instance: instance, Binding: i.id(node.Binding)})
	node.Node, _ = i.sign(s.Seed, 33, 1, w.IPNodeRecord{Network: m.Network, Subnet: s.Subnet, Device: id, Incarnation: i.id(node.Incarnation), Label: label, Collision: c, Address: a, TLS: sha256.Sum256(der)})
	node.Service, _ = i.sign(node.Seed, 35, 1, w.ServiceRecord{Node: i.id(node.Node), Name: "inventory", Protocol: 6, Port: 443, Actions: w.Verbs{"read"}, Class: 1})
	if i.err != nil {
		return zero, i.err
	}
	n.Nodes = append(n.Nodes, node)
	return identity.DeviceID(id), nil
}

func (n *Network) Grant(client, provider w.Token, now uint64) error {
	return n.GrantService(client, provider, "inventory", now)
}

// AddService registers another bounded read endpoint on a provider.
func (n *Network) AddService(provider, name w.Token, port w.Port, now uint64) error {
	return n.AddServiceSpec(provider, name, port, w.Verbs{"read"}, 1, now)
}

// AddServiceSpec registers a TCP endpoint with the given actions and consequence class.
func (n *Network) AddServiceSpec(provider, name w.Token, port w.Port, actions w.Verbs, class w.Class, now uint64) error {
	if port == 0 || len(actions) == 0 || (class != 1 && class != 2) {
		return invalid
	}
	for j := range n.Nodes {
		v := &n.Nodes[j]
		if v.Label != provider {
			continue
		}
		for _, raw := range append([][]byte{v.Service}, v.AdditionalServices...) {
			r, err := w.Parse(raw)
			if err != nil {
				return err
			}
			s, ok := r.Body.Fields.(w.ServiceRecord)
			if !ok {
				return invalid
			}
			if s.Name == name || s.Port == port {
				return w.Fail(w.COLLISION, "service")
			}
		}
		i := issuer{now, n.End, nil}
		raw, _ := i.sign(v.Seed, 35, 1, w.ServiceRecord{Node: i.id(v.Node), Name: name, Protocol: 6, Port: port, Actions: actions, Class: class})
		if i.err != nil {
			return i.err
		}
		v.AdditionalServices = append(v.AdditionalServices, raw)
		return nil
	}
	return invalid
}

func (n *Network) GrantService(client, provider, name w.Token, now uint64) error {
	return n.GrantServiceSpec(client, provider, name, w.Verbs{"read"}, 1, now)
}

// GrantServiceSpec grants a subset of the service actions at its declared class.
func (n *Network) GrantServiceSpec(client, provider, name w.Token, actions w.Verbs, class w.Class, now uint64) error {
	if len(actions) == 0 || (class != 1 && class != 2) {
		return invalid
	}
	var a, b Node
	for _, v := range n.Nodes {
		if v.Label == client {
			a = v
		}
		if v.Label == provider {
			b = v
		}
	}
	if a.Seed == nil || b.Seed == nil || client == provider {
		return invalid
	}
	s, e := n.site(b.Site)
	if e != nil {
		return e
	}
	i := issuer{now, n.End, nil}
	holder, target := i.id(a.Genesis), i.id(b.Genesis)
	var service w.ID
	for _, raw := range append([][]byte{b.Service}, b.AdditionalServices...) {
		r, err := w.Parse(raw)
		if err != nil {
			return err
		}
		s, ok := r.Body.Fields.(w.ServiceRecord)
		if !ok {
			return invalid
		}
		if s.Name == name {
			if s.Port == 0 || s.Class != class {
				return invalid
			}
			for _, action := range actions {
				if !slices.Contains(s.Actions, action) {
					return invalid
				}
			}
			service = r.Body.ID()
			break
		}
	}
	if service == (w.ID{}) {
		return invalid
	}
	seq := uint64(len(n.Grants) + 1)
	for _, v := range n.Grants {
		r, e := w.Parse(v.Grant)
		if e != nil {
			return e
		}
		old, ok := r.Body.Fields.(w.ServiceGrant)
		if !ok {
			return invalid
		}
		if old.Client == holder && old.Service == service {
			return w.Fail(w.COLLISION, "grant")
		}
	}
	limits := w.Scope{Audience: target, Resource: capability.Resource(n.Pin.Network, target, name), Actions: actions, Consequence: class, Locality: 1}
	if a.Site != b.Site {
		limits.Locality = 2
	}
	var g Grant
	g.Cert, _ = i.sign(n.Seed, 7, seq+1, w.SiteAuthorityCert{Operator: i.id(s.Operator), Zone: n.Pin.Authority.Zone, Subnet: s.Subnet, Ceiling: limits})
	g.Lease, _ = i.sign(n.Seed, 6, 1, w.AuthorityLease{Cert: i.id(g.Cert), Rights: w.Rights{36, 37}, Ceiling: limits})
	g.Grant, _ = i.sign(s.Seed, 36, uint64(len(n.Grants)+1), w.ServiceGrant{Lease: i.id(g.Lease), Service: service, Client: holder, Limits: limits})
	g.Capability, _ = i.sign(s.Seed, 37, uint64(len(n.Grants)+1), w.IPCapability{Base: w.Capability{Lease: i.id(g.Lease), Holder: holder, Limits: limits}, Grant: i.id(g.Grant), Service: service})
	if i.err != nil {
		return i.err
	}
	n.Grants = append(n.Grants, g)
	return nil
}

func sorted(ids w.IDs) w.IDs {
	slices.SortFunc(ids, func(a, b w.ID) int { return bytes.Compare(a[:], b[:]) })
	return ids
}

// Revoke removes a device and all dependent grants from future bundles.
// Build publishes the permanent denial in the next signed checkpoint.
func (n *Network) Revoke(device w.ID) error {
	var nodes []Node
	var grants []Grant
	for _, v := range n.Nodes {
		r, err := w.Parse(v.Genesis)
		if err != nil {
			return err
		}
		if r.Body.ID() != device {
			nodes = append(nodes, v)
		}
	}
	if len(nodes) == len(n.Nodes) {
		return invalid
	}
	for _, v := range n.Grants {
		r, err := w.Parse(v.Grant)
		if err != nil {
			return err
		}
		g, ok := r.Body.Fields.(w.ServiceGrant)
		if !ok {
			return invalid
		}
		if g.Client != device && g.Limits.Audience != device {
			grants = append(grants, v)
		}
	}
	n.Nodes, n.Grants = nodes, grants
	n.Pin.Denied = sorted(append(slices.Clone(n.Pin.Denied), device))
	return nil
}
