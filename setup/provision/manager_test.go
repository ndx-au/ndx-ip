// SPDX-License-Identifier: Apache-2.0

package provision

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ndx-au/ndx-ip/core/crypto"
	"github.com/ndx-au/ndx-ip/enrollment"
)

func openManager(t *testing.T, dir string) *Manager {
	t.Helper()
	m, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	return m
}

func fresh(t *testing.T) *Manager {
	t.Helper()
	return openManager(t, filepath.Join(t.TempDir(), "network"))
}

func do(t *testing.T, m *Manager, action string, in Input) State {
	t.Helper()
	s, err := m.Do(t.Context(), action, in)
	if err != nil {
		t.Fatalf("%s in %s: %v", action, s.Phase, err)
	}
	return s
}

func reject(t *testing.T, m *Manager, action string, in Input) {
	t.Helper()
	if _, err := m.Do(t.Context(), action, in); err == nil {
		t.Fatalf("unexpected success: %s", action)
	}
}

func read(t *testing.T, dir, name string) []byte {
	t.Helper()
	path := filepath.Join(dir, name)
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("private regular file required for %s: %v", path, err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func decode[T any](t *testing.T, dir, name string) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(read(t, dir, name), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

var create = Input{Name: "My network", Site: "alpha", Device: "provider"}
var confirmed = Input{Confirm: true}

func TestPrivateProfileAndRecovery(t *testing.T) {
	m := fresh(t)
	if second, err := New(m.dir); err == nil {
		second.Close()
		t.Fatal("two writers acquired the same profile")
	}
	reject(t, m, "create", Input{Site: "test", Device: "invalid-", Name: "Lab"})
	s := do(t, m, "create", create)
	if s.Phase != "backup" || !strings.HasPrefix(s.DeviceID, "ndi:") {
		t.Fatal("missing identity")
	}
	reject(t, m, "backup", Input{})
	reject(t, m, "invite", Input{Address: "127.0.0.1"})
	reject(t, m, "create", create)
	dir := filepath.Join(m.dir, "issuer")
	pkg := decode[crypto.Package](t, dir, "recovery.json")
	var shares []crypto.Share
	for _, name := range []string{"share-1.json", "share-3.json"} {
		sealed := decode[crypto.SealedShare](t, dir, name)
		key := read(t, dir, name+".key")
		share, err := pkg.OpenShare(sealed, key)
		if err != nil {
			t.Fatal(err)
		}
		shares = append(shares, share)
		if err = os.Remove(filepath.Join(dir, name+".key")); err != nil {
			t.Fatal(err)
		}
	}
	backup := enrollment.Network{Root: read(t, dir, "root.ndx"), Pin: decode[enrollment.Pin](t, dir, "pin.json")}
	if backup.Recover(pkg, shares[:1]) == nil {
		t.Fatal("a single custodian recovered root")
	}
	if err := backup.Recover(pkg, shares); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(backup.Seed, m.p.Issuer.Seed) {
		t.Fatal("recovered another authority")
	}
	m.Close()
	m = openManager(t, m.dir)
	if m.Status().DeviceID != s.DeviceID {
		t.Fatal("device identity changed")
	}
	if _, err := os.Stat(filepath.Join(dir, "share-1.json.key")); !os.IsNotExist(err) {
		t.Fatal("recreated a moved custodian key")
	}
	if !do(t, m, "backup", confirmed).RecoveryReady {
		t.Fatal("did not record declaration")
	}
}

func testPort(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).AddrPort().Port()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return port
}

func TestPredictablePairingListener(t *testing.T) {
	o, other, reader := fresh(t), fresh(t), fresh(t)
	for _, m := range []*Manager{o, other} {
		do(t, m, "create", create)
		s := do(t, m, "backup", confirmed)
		if s.Port != 51822 || s.ListenerReady {
			t.Fatal("incorrect default or listener started before invitation")
		}
	}
	in := Input{Address: "127.0.0.1"}
	first := do(t, o, "invite", in)
	if first.Port != 51822 || !first.ListenerReady || !strings.Contains(first.Invitation, "/127.0.0.1:51822/") || first.LastSeen != 0 {
		t.Fatal("local listener must be verified without reporting a peer")
	}
	do(t, o, "cancel", Input{})
	next := do(t, o, "invite", in)
	if next.Port != first.Port || next.Invitation == first.Invitation {
		t.Fatal("reissue changed the endpoint or reused a token")
	}

	s, err := other.Do(t.Context(), "invite", in)
	if err == nil || !strings.Contains(err.Error(), "127.0.0.1:51822") || s.ListenerReady || s.Invitation != "" || s.Phase != "ready" {
		t.Fatal("conflicting listener must fail with an actionable error and no invitation")
	}
	reject(t, other, "invite", Input{Address: in.Address, Port: 443})
	in.Port = testPort(t)
	custom := do(t, other, "invite", in)
	if custom.Port != in.Port || !custom.ListenerReady {
		t.Fatal("override ignored")
	}
	endpoint, _, err := parseInvitation(custom.Invitation)
	if err != nil || endpoint.Port() != in.Port {
		t.Fatal("incorrect custom endpoint")
	}
	do(t, other, "cancel", Input{})
	s, err = reader.Do(t.Context(), "join", Input{Device: "reader", Invitation: custom.Invitation, Confirm: true})
	if err == nil || !strings.Contains(err.Error(), endpoint.String()) || !strings.Contains(err.Error(), "firewall") || s.LastSeen != 0 || s.Phase != "empty" {
		t.Fatal("unreachable endpoint must produce scoped troubleshooting guidance")
	}
	again := do(t, other, "invite", Input{Address: in.Address})
	if again.Port != in.Port {
		t.Fatal("lost selected port on retry")
	}
}

func TestResumeExistingListener(t *testing.T) {
	owner, reader := fresh(t), fresh(t)
	in := invite(t, owner)
	addr := owner.p.Endpoint
	owner.Close()
	// Simulate an existing profile created before configurable ports.
	path := filepath.Join(owner.dir, "issuer")
	persisted := decode[map[string]json.RawMessage](t, path, "profile.json")
	delete(persisted, "port")
	delete(persisted, "listenerReady")
	if err := write(path, "profile.json", persisted); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp4", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	owner = openManager(t, owner.dir)
	manual(t, owner)
	if s := owner.Status(); s.ListenerReady || s.Invitation != "" || !strings.Contains(s.Message, addr.String()) {
		t.Fatal("advertised an unreachable invitation during conflict")
	}
	ln.Close()
	owner.poll(t.Context())
	if s := owner.Status(); !s.ListenerReady || s.Port != addr.Port() || s.Invitation != in.Invitation || s.Message != "" {
		t.Fatal("failed to resume original endpoint and pinned invitation")
	}
	if s := do(t, reader, "join", in); s.Port != addr.Port() || s.ListenerReady || s.Phase != "verifying" {
		t.Fatal("reader failed to join on original port")
	}
}

func invite(t *testing.T, owner *Manager) Input {
	t.Helper()
	do(t, owner, "create", create)
	do(t, owner, "backup", confirmed)
	s := do(t, owner, "invite", Input{Address: "127.0.0.1", Port: testPort(t)})
	return Input{Device: "reader", Invitation: s.Invitation, Confirm: true}
}

func TestPairingControls(t *testing.T) {
	o, r := fresh(t), fresh(t)
	in := invite(t, o)
	bad := in
	bad.Confirm = false
	reject(t, r, "join", bad)
	bad = in
	bad.Device = "provider"
	reject(t, r, "join", bad)
	parts := strings.Split(in.Invitation, "/")
	parts[2] = base64.RawURLEncoding.EncodeToString(key())
	bad = in
	bad.Invitation = strings.Join(parts, "/")
	reject(t, r, "join", bad)
	parts = strings.Split(in.Invitation, "/")
	parts[3] = base64.RawURLEncoding.EncodeToString(key())
	bad.Invitation = strings.Join(parts, "/")
	reject(t, r, "join", bad)
	s := do(t, r, "join", in)
	if s.Code == "" || s.Code != o.Status().Code || o.Status().Invitation != "" {
		t.Fatal("incorrect comparison or invitation retained")
	}
	reject(t, fresh(t), "join", in)
	reject(t, o, "approve", Input{Code: "incorrect", Confirm: true})
	reject(t, o, "approve", Input{Code: s.Code})
	if o.Status().Generation != 0 || r.Status().Generation != 0 {
		t.Fatal("released credentials before approval")
	}
	do(t, r, "cancel", Input{})
	if r.Status().Phase != "empty" || o.Status().Phase != "ready" {
		t.Fatal("cancel did not reset pairing")
	}
	reject(t, o, "invite", Input{Address: "0.0.0.0"})
	reject(t, o, "invite", Input{Address: "203.0.113.123"})
	next := do(t, o, "invite", Input{Address: "127.0.0.1"})
	o.mu.Lock()
	o.now = func() uint64 { return next.InviteExpires }
	o.mu.Unlock()
	reject(t, r, "join", Input{Invitation: next.Invitation, Device: "reader", Confirm: true})
}

func manual(t *testing.T, m *Manager) {
	t.Helper()
	// Keep real HTTPS and real files, but control the exact ack/restart order.
	m.cancel()
	<-m.done
}

func TestPairRenewRestartAndRevoke(t *testing.T) {
	o, r := fresh(t), fresh(t)
	manual(t, r)
	in := invite(t, o)
	pair := do(t, r, "join", in)
	o.Close()
	o = openManager(t, o.dir)
	s := do(t, o, "approve", Input{Code: pair.Code, Confirm: true})
	if !s.Pending || s.Generation != 1 || s.Phase != "active" {
		t.Fatal("invalid approved state")
	}
	reject(t, o, "renew", confirmed)
	reject(t, fresh(t), "join", in)
	impostor := r.p
	impostor.ControlKey = key()
	if _, err := exchange(t.Context(), impostor, request{Action: "sync"}); err == nil {
		t.Fatal("unapproved client key received access")
	}
	r.poll(t.Context())
	if r.Status().Generation != 1 || r.Status().DeviceID != s.PeerID || s.DeviceID != r.Status().PeerID {
		t.Fatalf("reader not activated: %s", r.Status().Message)
	}
	if !o.Status().Pending {
		t.Fatal("premature acknowledgement")
	}
	r.poll(t.Context())
	if o.Status().Pending {
		t.Fatal("missing ack")
	}
	orig := read(t, r.dir, "runtime/view.cbor")
	for _, m := range []*Manager{o, r} {
		d := decode[device](t, m.dir, "runtime/device.json")
		if d.DeviceID != m.Status().DeviceID || len(d.Endpoints) != 1 || !d.Endpoints[m.Status().PeerID].IsValid() {
			t.Fatal("wrong device state")
		}
		if err := enrollment.Verify(&d.Pin, orig, m.now()); err != nil {
			t.Fatal(err)
		}
	}
	if r.p.Issuer != nil || r.p.Local.Port != readerPort || o.p.Local.Port != ownerPort {
		t.Fatal("wrong device role")
	}
	reader := read(t, r.dir, "member/profile.json")
	ui, _ := json.Marshal([]State{o.Status(), r.Status()})
	for _, secret := range [][]byte{o.p.Issuer.Seed, o.p.Issuer.Offline, o.p.Issuer.Sites[0].Seed, o.p.Issuer.Nodes[0].Seed, o.p.Issuer.Nodes[1].Seed, o.p.Local.WG, o.p.Local.TLS, o.p.ControlKey} {
		value := []byte(base64.StdEncoding.EncodeToString(secret))
		if bytes.Contains(reader, value) || bytes.Contains(ui, value) {
			t.Fatal("issuer secrets disclosed")
		}
	}
	for _, secret := range [][]byte{r.p.Local.WG, r.p.Local.TLS, r.p.ControlKey} {
		if bytes.Contains(ui, []byte(base64.StdEncoding.EncodeToString(secret))) {
			t.Fatal("reader key in API")
		}
	}
	s = do(t, o, "renew", confirmed)
	if s.Generation != 2 || !s.Pending {
		t.Fatal("renewal did not stage successor")
	}
	pending := read(t, o.dir, "runtime/view.cbor")
	o.Close()
	r.Close()
	o = openManager(t, o.dir)
	r = openManager(t, r.dir)
	manual(t, r)
	reject(t, o, "renew", confirmed)
	r.poll(t.Context())
	if r.Status().Generation != 2 || !bytes.Equal(pending, read(t, r.dir, "runtime/view.cbor")) {
		t.Fatalf("retry changed pending bytes: %s", r.Status().Message)
	}
	if r.accept(delivery{Bundle: orig}) == nil {
		t.Fatal("replay accepted")
	}
	r.poll(t.Context())
	if o.Status().Pending {
		t.Fatal("ack lost")
	}
	reject(t, o, "revoke", Input{})
	s = do(t, o, "revoke", confirmed)
	if s.Generation != 3 || s.Phase != "revoked" {
		t.Fatal("removal incomplete")
	}
	r.poll(t.Context())
	if r.Status().Phase != "revoked" {
		t.Fatalf("revocation not applied: %s", r.Status().Message)
	}
	r.poll(t.Context())
	if o.Status().Pending {
		t.Fatal("removal not acknowledged")
	}
	reject(t, o, "renew", confirmed)
}

func TestAutomaticSync(t *testing.T) {
	o, r := fresh(t), fresh(t)
	s := do(t, r, "join", invite(t, o))
	do(t, o, "approve", Input{Code: s.Code, Confirm: true})
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	timeout := time.After(8 * time.Second)
	for {
		select {
		case <-timeout:
			t.Fatalf("sync timed out: %s", r.Status().Message)
		case <-tick.C:
			if r.Status().Phase == "active" && !o.Status().Pending {
				return
			}
		}
	}
}

func TestRemovalDuringUnacknowledgedRenewal(t *testing.T) {
	o, r := fresh(t), fresh(t)
	manual(t, r)
	s := do(t, r, "join", invite(t, o))
	do(t, o, "approve", Input{Code: s.Code, Confirm: true})
	r.poll(t.Context())
	r.poll(t.Context())
	do(t, o, "renew", confirmed)
	do(t, o, "revoke", confirmed)
	r.poll(t.Context())
	if r.Status().Generation != 3 || r.Status().Phase != "revoked" {
		t.Fatalf("failed to verify interrupted history: %s", r.Status().Message)
	}
	r.poll(t.Context())
	if o.Status().Pending {
		t.Fatal("still pending")
	}
}

func TestRenewRequiresCurrentBrokerPins(t *testing.T) {
	o, r := fresh(t), fresh(t)
	manual(t, r)
	pair := do(t, r, "join", invite(t, o))
	do(t, o, "approve", Input{Code: pair.Code, Confirm: true})
	r.poll(t.Context())
	r.poll(t.Context())

	setPin := func(m *Manager, mismatch bool) {
		t.Helper()
		dir := filepath.Join(m.dir, "runtime")
		pin := decode[enrollment.Pin](t, dir, "staged-pin.json")
		if mismatch {
			pin.Last[0] ^= 1
		}
		if err := write(dir, "pin.json", pin); err != nil {
			t.Fatal(err)
		}
	}
	setPin(o, false)
	setPin(r, false)
	do(t, o, "renew", confirmed)
	r.poll(t.Context())
	r.poll(t.Context())
	if !o.Status().Pending || r.Status().Generation != 2 {
		t.Fatal("reader acknowledged a staged update with a stale broker")
	}
	setPin(r, true)
	r.poll(t.Context())
	if !o.Status().Pending {
		t.Fatal("reader acknowledged a different bundle at the same generation")
	}
	setPin(r, false)
	r.poll(t.Context())
	if o.Status().Pending {
		t.Fatal("confirmed broker activation did not release the pending update")
	}
	reject(t, o, "renew", confirmed)
	setPin(o, true)
	reject(t, o, "renew", confirmed)
	setPin(o, false)
	do(t, o, "renew", confirmed)
	r.poll(t.Context())
	r.poll(t.Context())
	do(t, o, "revoke", confirmed)
	r.poll(t.Context())
	r.poll(t.Context())
	if r.Status().Phase != "revoked" || o.Status().Pending {
		t.Fatal("stale broker blocked removal")
	}
}

func TestOwnerCertificateTrustAndRestart(t *testing.T) {
	o, r := fresh(t), fresh(t)
	in := invite(t, o)
	addr, leaf, err := parseInvitation(in.Invitation)
	if err != nil {
		t.Fatal(err)
	}
	// A modified address must fail the IP SAN check before any connection.
	fields := strings.Split(in.Invitation, "/")
	fields[1] = "127.0.0.2:51820"
	if _, _, err := parseInvitation(strings.Join(fields, "/")); err == nil {
		t.Fatal("accepted mismatched server address")
	}
	// Verify both trust checks independently. In the first case the key
	// pin is correct but the configured root belongs to another owner.
	alt, pin, err := certificate(key(), addr.Addr())
	if err != nil {
		t.Fatal(err)
	}
	p := profile{Endpoint: addr, ControlKey: key(), OwnerCert: alt.Leaf.Raw, PeerKey: sha256.Sum256(leaf.RawSubjectPublicKeyInfo)}
	join := request{Action: "join", Device: "reader", Invitation: in.Invitation}
	if _, err := exchange(t.Context(), p, join); err != errConnect {
		t.Fatalf("wrong root with a matching key pin: %v", err)
	}
	p.PeerKey, p.OwnerCert = pin, leaf.Raw
	if _, err := exchange(t.Context(), p, join); err != errConnect {
		t.Fatalf("wrong key pin with a matching root: %v", err)
	}
	p.OwnerCert = nil
	if _, err := exchange(t.Context(), p, join); err != errInvite {
		t.Fatalf("missing certificate should require re-enrolment: %v", err)
	}
	o.Close()
	o = openManager(t, o.dir)
	pair := do(t, r, "join", in)
	r.Close()
	do(t, o, "approve", Input{Code: pair.Code, Confirm: true})
	r = openManager(t, r.dir)
	manual(t, r)
	r.poll(t.Context())
	if r.Status().Phase != "active" || !bytes.Equal(r.p.OwnerCert, leaf.Raw) {
		t.Fatal("reader failed to resume with the original invitation certificate")
	}
}

func TestLegacyPairPreservesProfile(t *testing.T) {
	o := fresh(t)
	invite(t, o)
	o.Close()
	dir := filepath.Join(o.dir, "issuer")
	legacy := o.p
	legacy.OwnerCert = nil
	if err := write(dir, "profile.json", legacy); err != nil {
		t.Fatal(err)
	}
	before := read(t, dir, "profile.json")
	m, err := New(o.dir)
	if err == nil {
		m.Close()
		t.Fatal("replaced a missing trust anchor")
	}
	if !strings.Contains(err.Error(), "-dir") || !bytes.Equal(before, read(t, dir, "profile.json")) {
		t.Fatal("missing recovery guidance or unexpected change to the old profile")
	}
}
