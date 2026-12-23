// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"net"
	"net/netip"

	w "github.com/ndx-au/ndx-ip/core/wire"
)

type ServiceRef struct {
	Provider     w.ID
	Name, Action w.Token
	Port         w.Port
	Protocol     w.Protocol
	Class        w.Class
}

type PeerIdentity struct {
	Device, Incarnation, SPKI w.ID
	Address                   netip.Addr
}

type VerifiedService struct {
	Ref                        ServiceRef
	Peer                       PeerIdentity
	Network, Capability, Grant w.ID
	Generation, Expires        uint64
}

// SameAuthority compares authenticated authority independently of its lifetime.
// Callers must also check current validity and uninterrupted admission.
func (v VerifiedService) SameAuthority(other VerifiedService) bool {
	return v.Ref == other.Ref && v.Peer == other.Peer && v.Network == other.Network &&
		v.Capability == other.Capability && v.Grant == other.Grant && v.Generation == other.Generation
}

// Each instance is bound to a provisioned local principal. Decisions
// describe evidence and never substitute for a fresh check at Dial or Accept.
type IdentityProvider interface{ Identity() (PeerIdentity, error) }
type AuthorityVerifier interface {
	Verify(ServiceRef) (VerifiedService, error)
}

// Listener supports net/http and also exposes the authenticated caller
// and decision for consumers that dispatch directly.
type Listener interface {
	net.Listener
	AcceptVerified() (net.Conn, VerifiedService, error)
}

type Overlay interface {
	IdentityProvider
	AuthorityVerifier
	Dial(context.Context, ServiceRef) (net.Conn, VerifiedService, error)
	Listen(ServiceRef) (Listener, error)
	Close() error
}
