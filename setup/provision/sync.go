// SPDX-License-Identifier: Apache-2.0

package provision

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"errors"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/ndx-au/ndx-ip/core/identity"
	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/enrollment"
)

func (m *Manager) invite(address string, port uint16) error {
	ip, err := netip.ParseAddr(address)
	if err != nil || !lan(ip) || (!ip.IsLoopback() && !slices.Contains(Addresses(), address)) {
		return errors.New("choose a local private IPv4 LAN interface")
	}
	if port == 0 {
		port = m.status().Port
	}
	if port < 1024 {
		return errors.New("choose a TCP port between 1024 and 65535")
	}
	p := m.p
	p.Address, p.Phase, p.InviteExpires = address, "inviting", m.now()+300
	p.ControlKey, p.Endpoint = key(), netip.AddrPortFrom(ip, port)
	if err = m.startServer(&p); err != nil {
		return err
	}
	if err = m.save(p); err != nil {
		m.stopServer()
		return err
	}
	m.message = ""
	return nil
}

func (m *Manager) join(ctx context.Context, in Input) error {
	if !label.MatchString(in.Device) {
		return errName
	}
	invite := strings.TrimSpace(in.Invitation)
	addr, leaf, err := parseInvitation(invite)
	if err != nil {
		return err
	}
	p := profile{State: State{Role: "reader", Device: in.Device, Phase: "verifying", Address: addr.Addr().String()}, Endpoint: addr, PeerKey: sha256.Sum256(leaf.RawSubjectPublicKeyInfo), OwnerCert: leaf.Raw, ControlKey: key()}
	_, local, err := certificate(p.ControlKey, netip.Addr{})
	if err != nil {
		return err
	}
	out, err := exchange(ctx, p, request{Action: "join", Invitation: invite, Device: in.Device})
	if err != nil {
		return err
	}
	if !label.MatchString(out.Provider) || !label.MatchString(out.Site) || out.InviteExpires <= m.now() {
		return errInvite
	}
	if _, err = identity.ParseDeviceID(out.ProviderID); err != nil {
		return errInvite
	}
	p.Name, p.Site, p.Peer, p.PeerID = out.Name, out.Site, out.Provider, out.ProviderID
	p.Code, p.InviteExpires = fingerprint(local), out.InviteExpires
	return m.initialize(p)
}

func (m *Manager) clearInvitation() error {
	if m.p.Role == "reader" {
		dir := m.profileDir("reader")
		if err := os.Remove(filepath.Join(dir, "profile.json")); err != nil {
			return err
		}
		if err := os.Remove(dir); err != nil {
			return err
		}
		m.p = profile{State: State{Phase: "empty"}}
	} else {
		s := m.p.State
		p := profile{Issuer: m.p.Issuer, State: State{Role: "owner", Name: s.Name, Site: s.Site, Device: s.Device, DeviceID: s.DeviceID, Phase: "ready", RecoveryReady: true, Port: m.p.Endpoint.Port()}}
		if err := m.save(p); err != nil {
			return err
		}
		m.stopServer()
	}
	m.lastSeen, m.message = 0, ""
	return nil
}

func (m *Manager) expire() {
	if m.p.Role == "owner" && m.p.InviteExpires != 0 && m.now() >= m.p.InviteExpires {
		if err := m.clearInvitation(); err != nil {
			m.message = "Cannot expire invitation. Check private storage."
		} else {
			m.message = "Invitation expired. Create a new invitation."
		}
	}
}

// respond authenticates the caller before inspecting acknowledgements or
// exposing any state. An invitation never grants access to a signed bundle.
func (m *Manager) respond(srv *http.Server, pin [32]byte, ip netip.Addr, in request) (delivery, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out delivery
	p := m.p
	if srv != m.server || m.lock == nil || (p.InviteExpires != 0 && m.now() >= p.InviteExpires) {
		return out, errRejected
	}
	if p.Phase == "inviting" {
		if in.Action != "join" || subtle.ConstantTimeCompare([]byte(p.Invitation), []byte(in.Invitation)) != 1 ||
			!label.MatchString(in.Device) || in.Device == p.Device {
			return out, errRejected
		}
		p.Peer, p.ReaderIP, p.PeerKey, p.Code = in.Device, ip, pin, fingerprint(pin)
		p.Phase, p.Invitation = "verifying", ""
		if err := m.save(p); err != nil {
			return out, err
		}
		return delivery{Name: p.Name, Site: p.Site, Provider: p.Device, ProviderID: p.DeviceID, InviteExpires: p.InviteExpires}, nil
	}
	if pin != p.PeerKey {
		return out, errRejected
	}
	if in.Action == "cancel" && p.Phase == "verifying" {
		return out, m.clearInvitation()
	}
	if in.Action != "sync" {
		return out, errRejected
	}
	if p.Phase == "verifying" {
		return out, nil
	}
	if m.unstaged {
		return out, errPrivate
	}
	if in.Generation == p.Generation && in.Last == p.Trust.Last {
		if in.StagedOnly {
			// A delayed watcher must not cost the reader an intermediate
			// generation. Keep serving requests so revocations still arrive.
			m.lastSeen = 0
			return out, nil
		}
		m.lastSeen = m.now()
		if p.Pending {
			p.Pending = false
			p.Previous = nil
			return out, m.save(p)
		}
		return out, nil
	}
	if in.Generation >= p.Generation {
		return out, errRejected
	}
	if in.Generation == 0 {
		if p.Phase != "active" || p.Generation != 1 || !p.Pending {
			return out, errRejected
		}
		reader := runtimeDevice(p.Issuer.Nodes[1], p.Issuer.Pin, p.PeerID, readerPort, p.DeviceID, p.Endpoint.Addr(), ownerPort)
		out.Device = &reader
	}
	if in.Generation+2 == p.Generation {
		out.Previous = p.Previous
	}
	out.Bundle = p.Bundle
	return out, nil
}

// accept verifies the signed generation against the previously persisted
// trust state before staging it. A successful stage is acknowledged on the
// next poll, so a lost response or restart simply retries the same bytes.
func (m *Manager) accept(out delivery) error {
	p := m.p
	if out.Device != nil {
		if p.Phase != "verifying" || p.Generation != 0 || out.Device.Port != readerPort ||
			len(out.Device.WG) != 32 || len(out.Device.TLS) != 32 {
			return errRejected
		}
		p.Local, p.Trust, p.DeviceID = *out.Device, out.Device.Pin, out.Device.DeviceID
		// Never inherit endpoints or arbitrary targets from a remote JSON map.
		p.Local.Endpoints = map[string]netip.AddrPort{p.PeerID: netip.AddrPortFrom(p.Endpoint.Addr(), ownerPort)}
	} else if p.Generation == 0 {
		return errRejected
	}
	id, err := identity.ParseDeviceID(p.DeviceID)
	if err != nil {
		return err
	}
	p.Trust, err = clone(p.Trust)
	if err != nil {
		return err
	}
	if len(out.Previous) > 0 {
		if p.Phase != "active" {
			return errRejected
		}
		if err = enrollment.Verify(&p.Trust, out.Previous, m.now()); err != nil {
			return err
		}
		if p.Trust.Generation != p.Generation+1 {
			return errRejected
		}
		p.Generation++
	}
	records, err := enrollment.VerifyRecords(&p.Trust, out.Bundle, m.now())
	if err != nil {
		if p.Trust.Quarantined {
			if saveErr := m.save(p); saveErr != nil {
				return saveErr
			}
		}
		return err
	}
	if p.Trust.Generation != p.Generation+1 {
		return errRejected
	}
	p.Phase = "active"
	if slices.Contains(p.Trust.Denied, w.ID(id)) {
		p.Phase = "revoked"
		p.Pending = true
		p.Local.Endpoints = nil
	} else if !matchesGrant(p, records) {
		return errRejected
	}
	for _, rec := range records {
		if _, ok := rec.Body.Fields.(w.StaticBundle); ok {
			p.Expires = rec.Body.End
		}
	}
	p.Generation, p.Bundle, p.Code, p.InviteExpires = p.Trust.Generation, out.Bundle, "", 0
	return m.save(p)
}

// resume retries a failed staging operation without signing a replacement.
func (m *Manager) resume() {
	m.expire()
	if m.unstaged {
		if err := m.stage(); err != nil {
			m.message = "Cannot stage the signed update. Check private storage and permissions."
			return
		}
		m.message = ""
	}
	p := &m.p
	if p.Role == "owner" && p.Endpoint.IsValid() && m.server == nil && (p.Phase != "revoked" || p.Pending) {
		if err := m.startServer(p); err != nil {
			m.message = err.Error()
		} else {
			m.message = ""
		}
	}
	if p.Role == "owner" && p.Phase == "revoked" && !p.Pending {
		m.stopServer()
	}
}

func (m *Manager) loop(ctx context.Context) {
	defer close(m.done)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.poll(ctx)
		}
	}
}

func (m *Manager) poll(ctx context.Context) {
	m.mu.Lock()
	m.resume()
	p := m.p
	needed := p.Role == "reader" && !m.unstaged && (p.Phase != "revoked" || p.Pending)
	waiting := needed && p.Phase == "active" && !m.brokerCurrent()
	m.mu.Unlock()
	if !needed {
		return
	}
	out, err := exchange(ctx, p, request{Action: "sync", Generation: p.Generation, Last: p.Trust.Last, StagedOnly: waiting})
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lock == nil || p.PeerKey != m.p.PeerKey || m.p.Generation != p.Generation || ctx.Err() != nil {
		return
	}
	if err != nil {
		m.message = "Open setup on the owner and check its LAN address and TCP firewall rule for " + p.Endpoint.String() + " to receive updates."
		if errors.Is(err, errInvite) {
			m.message = "Pairing certificate missing or invalid. Restore the protected profile or re-enrol."
		}
		if p.Phase == "verifying" && m.now() >= p.InviteExpires {
			m.message = "Invitation expired or cancelled. Confirm the owner has not approved this device before cancelling and trying again."
		}
		return
	}
	m.lastSeen, m.message = m.now(), ""
	if waiting && len(out.Bundle) == 0 {
		m.message = "Restart the local broker to acknowledge the staged update."
	}
	if p.Phase == "revoked" && len(out.Bundle) == 0 {
		p.Pending = false
		if err = m.save(p); err != nil {
			m.message = "Cannot save final acknowledgement."
		}
	} else if len(out.Bundle) > 0 {
		if err = m.accept(out); err != nil {
			m.message = "Update rejected. Check both clocks and generation history with the owner. Keep the existing trust pin."
		}
	}
}

// matchesGrant checks local expectations beyond VerifyRecords' signed graph.
// In particular, an otherwise valid bundle for a different service or a
// mismatched private transport key must never activate the example.
func matchesGrant(p profile, records map[w.ID]w.Record) bool {
	local, err := identity.ParseDeviceID(p.DeviceID)
	if err != nil || len(p.Local.TLS) != ed25519.SeedSize {
		return false
	}
	peer, err := identity.ParseDeviceID(p.PeerID)
	if err != nil || local == peer {
		return false
	}
	wg, err := ecdh.X25519().NewPrivateKey(p.Local.WG)
	if err != nil {
		return false
	}
	tls, err := x509.MarshalPKIXPublicKey(ed25519.NewKeyFromSeed(p.Local.TLS).Public())
	if err != nil {
		return false
	}
	var transport, reader, provider, grant bool
	for _, r := range records {
		switch v := r.Body.Fields.(type) {
		case w.TransportKeyBinding:
			if v.Device == w.ID(local) {
				transport = v.WG == w.ID(wg.PublicKey().Bytes())
			}
		case w.IPNodeRecord:
			switch v.Device {
			case w.ID(local):
				reader = string(v.Label) == p.Device && v.TLS == sha256.Sum256(tls)
			case w.ID(peer):
				provider = string(v.Label) == p.Peer
			default:
				return false
			}
		case w.ServiceGrant:
			svc, ok := records[v.Service].Body.Fields.(w.ServiceRecord)
			if grant || !ok || svc.Name != "inventory" || svc.Port != 443 ||
				v.Client != w.ID(local) || v.Limits.Audience != w.ID(peer) ||
				!slices.Equal(v.Limits.Actions, w.Verbs{"read"}) {
				return false
			}
			grant = true
		}
	}
	return transport && reader && provider && grant
}
