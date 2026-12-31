// SPDX-License-Identifier: Apache-2.0

// Package provision owns a two-device Mode 0 wizard profile. Only State is
// suitable for the authenticated local UI. Keep the profile on private storage.
package provision

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/ndx-au/ndx-ip/core/identity"
	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/enrollment"
)

// Input describes one operator action. Confirm records explicit acknowledgement
// of custody, storage, access, or removal depending on the current step.
type Input struct {
	Name       string `json:"name"`
	Site       string `json:"site"`
	Device     string `json:"device"`
	Address    string `json:"address"`
	Port       uint16 `json:"port"`
	Invitation string `json:"invitation"`
	Code       string `json:"code"`
	Confirm    bool   `json:"confirm"`
}

// State is an allowlist. LastSeen is a wizard sync contact in Unix seconds,
// never evidence of a successful inventory read or installed service.
type State struct {
	Role          string `json:"role"`
	Name          string `json:"name"`
	Site          string `json:"site"`
	Device        string `json:"device"`
	Peer          string `json:"peer"`
	DeviceID      string `json:"deviceID"`
	PeerID        string `json:"peerID"`
	Invitation    string `json:"invitation"`
	Code          string `json:"code"`
	Phase         string `json:"phase"`
	Address       string `json:"address"`
	Port          uint16 `json:"port"`
	ListenerReady bool   `json:"listenerReady"`
	Generation    uint64 `json:"generation"`
	Expires       uint64 `json:"expires"`
	RecoveryReady bool   `json:"recoveryReady"`
	Pending       bool   `json:"pending"`
	InviteExpires uint64 `json:"inviteExpires"`
	LastSeen      uint64 `json:"lastSeen"`
	Message       string `json:"message"`
}

const (
	ownerPort   = 51820
	readerPort  = 51821
	pairingPort = 51822
)

var (
	errStep    = errors.New("this step is unavailable, refresh the wizard to see the current state")
	errPrivate = errors.New("the setup profile requires private, owner-only storage")
	errName    = errors.New("use a site and device name of up to 31 lowercase letters, digits or hyphens, starting with a letter and ending with a letter or digit")
	label      = regexp.MustCompile("^[a-z]([a-z0-9-]{0,29}[a-z0-9])?$")
)

type profile struct {
	State
	Issuer   *enrollment.Network `json:",omitempty"`
	Local    device
	Bundle   []byte
	Previous []byte `json:",omitempty"`
	// Trust advances only after verification. It never comes from a renewal.
	Trust      enrollment.Pin
	ControlKey []byte
	OwnerCert  []byte `json:",omitempty"`
	Endpoint   netip.AddrPort
	ReaderIP   netip.Addr
	PeerKey    [32]byte
}

// device is the ndx-netd file format. No node identity seed is distributed.
type device struct {
	DeviceID  string
	WG, TLS   []byte
	Pin       enrollment.Pin
	Endpoints map[string]netip.AddrPort
	Port      uint16
}

// Manager serializes wizard actions, pairing and renewal for one profile.
type Manager struct {
	mu       sync.Mutex
	dir      string
	lock     *os.File
	p        profile
	server   *http.Server
	cancel   context.CancelFunc
	done     chan struct{}
	lastSeen uint64
	message  string
	unstaged bool
	now      func() uint64
}

func New(dir string) (*Manager, error) {
	lock, err := lockProfile(dir)
	if err != nil {
		return nil, err
	}
	m := &Manager{dir: dir, lock: lock, done: make(chan struct{}), now: func() uint64 { return uint64(time.Now().Unix()) }}
	if err = m.load(); err != nil {
		lock.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.cancel = cancel
	// Resume the same sync endpoint after a restart. A temporary interface
	// outage must not lead to regenerating a network or changing its identity.
	m.resume()
	go m.loop(ctx)
	return m, nil
}

func (m *Manager) Close() {
	m.cancel()
	<-m.done
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopServer()
	if m.lock != nil {
		m.lock.Close()
		m.lock = nil
	}
}

func (m *Manager) Status() State {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.status()
}

func (m *Manager) status() State {
	s := m.p.State
	s.LastSeen, s.Message = m.lastSeen, m.message
	// The saved endpoint is authoritative even for profiles created
	// before the wizard offered a configurable port.
	if m.p.Endpoint.IsValid() {
		s.Port = m.p.Endpoint.Port()
	} else if s.Phase == "ready" && s.Port == 0 {
		s.Port = pairingPort
	}
	s.ListenerReady = m.server != nil
	if !s.ListenerReady {
		s.Invitation = ""
	}
	if s.Pending && m.now() >= s.Expires {
		s.Message = "An unacknowledged bundle has expired. Check the reader's generation before recovery. Never reset a trust pin."
	}
	return s
}

// Do never accepts a path, service command or private credential from the UI.
func (m *Manager) Do(ctx context.Context, action string, in Input) (State, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lock == nil {
		return State{}, os.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return m.status(), err
	}
	m.expire()
	p := m.p
	var err error
	switch {
	case action == "create" && p.Phase == "empty":
		err = m.create(in)
	case action == "backup" && p.Phase == "backup" && in.Confirm:
		p.RecoveryReady, p.Phase = true, "ready"
		err = m.save(p)
	case action == "invite" && p.Phase == "ready":
		err = m.invite(in.Address, in.Port)
	case action == "join" && p.Phase == "empty" && in.Confirm:
		err = m.join(ctx, in)
	case action == "cancel" && (p.Phase == "inviting" || p.Phase == "verifying"):
		if p.Role == "reader" {
			_, _ = exchange(ctx, p, request{Action: "cancel"})
		}
		err = m.clearInvitation()
	case action == "approve" && p.Role == "owner" && p.Phase == "verifying" && in.Confirm:
		if !strings.EqualFold(in.Code, p.Code) || p.Code == "" {
			err = errors.New("identity code does not match the reader, cancel if you do not recognise this device")
		} else {
			err = m.publish("approve")
			if m.p.Phase == "active" {
				// End the invitation listener. The update listener accepts
				// only the previously approved client at TLS handshake time.
				m.stopServer()
				m.resume()
			}
		}
	case action == "renew" && p.Role == "owner" && p.Phase == "active" && in.Confirm:
		switch {
		case p.Pending:
			err = errors.New("waiting for the previous signed update to be acknowledged")
		case m.unstaged || !m.brokerCurrent():
			err = errors.New("restart the local broker with the current signed update before renewing")
		case m.lastSeen == 0 || m.now() > m.lastSeen+15:
			err = errors.New("open setup on the reader and wait for a sync before renewing")
		default:
			err = m.publish("renew")
		}
	case action == "revoke" && p.Role == "owner" && p.Phase == "active" && in.Confirm:
		err = m.publish("revoke")
	default:
		err = errStep
	}
	return m.status(), err
}

func (m *Manager) create(in Input) error {
	name := strings.TrimSpace(in.Name)
	if name == "" || len([]rune(name)) > 64 || strings.IndexFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		return errors.New("enter a network name of 1 to 64 printable characters")
	}
	if !label.MatchString(in.Site) || !label.MatchString(in.Device) {
		return errName
	}
	now := m.now()
	n, err := enrollment.Init(now)
	if err != nil {
		return err
	}
	if in.Site != "default" {
		if err = n.CreateSite(w.Token(in.Site), 1, now); err != nil {
			return err
		}
	}
	id, err := n.Enroll(w.Token(in.Site), w.Token(in.Device), now)
	if err != nil {
		return err
	}
	p := profile{State: State{Role: "owner", Name: name, Site: in.Site, Device: in.Device, DeviceID: id.String(), Phase: "backup"}, Issuer: n}
	return m.initialize(p)
}

// publish commits the issuer and pending signed bytes together. Renewals
// cannot skip a missing acknowledgement. Removal must still work offline.
func (m *Manager) publish(action string) error {
	p := m.p
	n, err := clone(p.Issuer)
	if err != nil {
		return err
	}
	p.Issuer = n
	now := m.now()
	switch action {
	case "approve":
		id, err := n.Enroll(w.Token(p.Site), w.Token(p.Peer), now)
		if err != nil {
			return err
		}
		if err = n.Grant(w.Token(p.Peer), w.Token(p.Device), now); err != nil {
			return err
		}
		p.PeerID = id.String()
		p.Phase = "active"
		p.Local = runtimeDevice(n.Nodes[0], n.Pin, p.DeviceID, ownerPort, p.PeerID, p.ReaderIP, readerPort)
		p.Trust = n.Pin
		p.Code, p.InviteExpires = "", 0
	case "revoke":
		// Do not delay removal while a renewal is in flight. A reader one
		// generation behind needs the signed intermediate to check continuity.
		if p.Pending && p.Generation > 1 {
			p.Previous = p.Bundle
		}
		id, err := identity.ParseDeviceID(p.PeerID)
		if err != nil {
			return err
		}
		if err = n.Revoke(w.ID(id)); err != nil {
			return err
		}
		p.Phase = "revoked"
		p.Local.Endpoints = nil
	}
	p.Bundle, err = n.Build(now)
	if err != nil {
		return err
	}
	p.Trust, err = clone(p.Trust)
	if err != nil {
		return err
	}
	if err = enrollment.Verify(&p.Trust, p.Bundle, now); err != nil {
		return err
	}
	p.Generation, p.Expires, p.Pending = n.Sequence, min(now+86400, n.End), true
	return m.save(p)
}

func runtimeDevice(node enrollment.Node, pin enrollment.Pin, id string, port uint16, peer string, ip netip.Addr, peerPort uint16) device {
	return device{DeviceID: id, WG: node.WG, TLS: node.TLS, Pin: pin, Port: port,
		Endpoints: map[string]netip.AddrPort{peer: netip.AddrPortFrom(ip, peerPort)}}
}

// Addresses lists explicit LAN interface choices. Loopback is supported for
// isolated two-process exercises, but never advertised as a LAN address.
func Addresses() []string {
	var result []string
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() && p.Addr().IsPrivate() {
			result = append(result, p.Addr().String())
		}
	}
	return result
}
