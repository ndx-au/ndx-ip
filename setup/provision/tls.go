// SPDX-License-Identifier: Apache-2.0

package provision

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	w "github.com/ndx-au/ndx-ip/core/wire"
)

// The invitation carries a direct address, an out-of-band TLS certificate
// pin and a random one-use bearer token. It is never sent as an HTTP URL.
const (
	protocol = "ndx-setup-v1"
	syncPath = "/setup/v1/sync"
)

var (
	errInvite   = errors.New("invalid or expired invitation, ask the owner for a new one")
	errConnect  = errors.New("cannot verify the owner or connect, check the invitation, LAN address and firewall")
	errRejected = errors.New("request refused, check the invitation, device name and owner approval")
)

func lan(ip netip.Addr) bool {
	return ip.Is4() && (ip.IsPrivate() || ip.IsLoopback())
}

func key() []byte {
	v := make([]byte, ed25519.SeedSize)
	rand.Read(v)
	return v
}

// The control identity is independent of both inventory transport keys and
// the customer's authority. Keep the owner's certificate across restarts.
func certificate(seed []byte, ip netip.Addr) (tls.Certificate, [32]byte, error) {
	if len(seed) != ed25519.SeedSize {
		return tls.Certificate{}, [32]byte{}, errPrivate
	}
	signer := ed25519.NewKeyFromSeed(seed)
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(now.UnixNano()), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(365 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	if ip.IsValid() {
		template.IPAddresses = []net.IP{ip.AsSlice()}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, signer.Public(), signer)
	if err != nil {
		return tls.Certificate{}, [32]byte{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, [32]byte{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: signer, Leaf: leaf}, sha256.Sum256(leaf.RawSubjectPublicKeyInfo), nil
}

func invitation(endpoint netip.AddrPort, der []byte) string {
	return protocol + "/" + endpoint.String() + "/" + base64.RawURLEncoding.EncodeToString(der) + "/" + base64.RawURLEncoding.EncodeToString(key())
}

func parseInvitation(s string) (netip.AddrPort, *x509.Certificate, error) {
	v := strings.SplitN(s, "/", 4)
	if len(v) != 4 || v[0] != protocol || len(s) > 1024 {
		return netip.AddrPort{}, nil, errInvite
	}
	addr, err := netip.ParseAddrPort(v[1])
	if err != nil || !lan(addr.Addr()) || addr.Port() == 0 {
		return netip.AddrPort{}, nil, errInvite
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(v[2])
	if err != nil {
		return netip.AddrPort{}, nil, errInvite
	}
	leaf, err := x509.ParseCertificate(b)
	if err != nil || leaf.IsCA || leaf.PublicKeyAlgorithm != x509.Ed25519 || leaf.VerifyHostname(addr.Addr().String()) != nil {
		return netip.AddrPort{}, nil, errInvite
	}
	token, err := base64.RawURLEncoding.Strict().DecodeString(v[3])
	if err != nil || len(token) != 32 {
		return netip.AddrPort{}, nil, errInvite
	}
	return addr, leaf, nil
}

// The devices compare a fingerprint of the reader's TLS key in person.
// A stolen invitation alone cannot authorise disclosure of reader keys.
func fingerprint(pin [32]byte) string {
	return hex.EncodeToString(pin[:6])
}

type request struct {
	Action, Invitation, Device string
	Generation                 uint64
	Last                       w.ID
	StagedOnly                 bool
}

// delivery is separate from the local UI state and the issuer profile.
// Only the initial, approved transfer contains the reader's own device keys.
type delivery struct {
	Previous                         []byte `json:",omitempty"`
	Name, Site, Provider, ProviderID string
	InviteExpires                    uint64
	Device                           *device
	Bundle                           []byte
}

func exchange(ctx context.Context, p profile, in request) (delivery, error) {
	var out delivery
	cert, _, err := certificate(p.ControlKey, netip.Addr{})
	if err != nil {
		return out, err
	}
	// The invitation supplies the only trusted certificate. The standard
	// verifier checks its validity and IP SAN before the exact key check.
	leaf, err := x509.ParseCertificate(p.OwnerCert)
	if err != nil {
		return out, errInvite
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	conf := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert},
		RootCAs: roots, ServerName: p.Endpoint.Addr().String(),
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) != 1 || sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo) != p.PeerKey {
				return errInvite
			}
			return nil
		}}
	data, err := json.Marshal(in)
	if err != nil {
		return out, err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", "https://"+p.Endpoint.String()+syncPath, bytes.NewReader(data))
	if err != nil {
		return out, errConnect
	}
	// No redirects or ambient HTTP proxy. An invitation can only address
	// the selected private IPv4 endpoint.
	tr := &http.Transport{TLSClientConfig: conf, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 8192}
	res, err := tr.RoundTrip(req)
	if err != nil {
		return out, errConnect
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusForbidden {
		return out, errRejected
	}
	if res.StatusCode != http.StatusOK {
		return out, errConnect
	}
	const limit = 4 << 20
	raw, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || len(raw) > limit || json.Unmarshal(raw, &out) != nil {
		return delivery{}, errConnect
	}
	return out, nil
}

func (m *Manager) startServer(p *profile) error {
	if len(p.ControlKey) != ed25519.SeedSize {
		return errPrivate
	}
	if p.Phase == "inviting" && p.Invitation == "" {
		cert, _, err := certificate(p.ControlKey, p.Endpoint.Addr())
		if err != nil {
			return err
		}
		p.OwnerCert = cert.Leaf.Raw
	}
	leaf, err := x509.ParseCertificate(p.OwnerCert)
	signer := ed25519.NewKeyFromSeed(p.ControlKey)
	if err != nil || !signer.Public().(ed25519.PublicKey).Equal(leaf.PublicKey) || leaf.VerifyHostname(p.Endpoint.Addr().String()) != nil {
		return errors.New("pairing certificate missing or invalid, restore the protected profile or re-enrol")
	}
	cert := tls.Certificate{Certificate: [][]byte{p.OwnerCert}, PrivateKey: signer, Leaf: leaf}
	ln, err := net.Listen("tcp4", p.Endpoint.String())
	if err != nil {
		return errors.New("cannot open the selected LAN address, check the interface and port")
	}
	p.Endpoint = ln.Addr().(*net.TCPAddr).AddrPort()
	if p.Phase == "inviting" && p.Invitation == "" {
		p.Invitation = invitation(p.Endpoint, p.OwnerCert)
	}
	srv := &http.Server{ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 8 * time.Second, IdleTimeout: 3 * time.Second, MaxHeaderBytes: 8192}
	// TLS verifies possession of the presented client key. Before approval
	// the only accepted operation is claiming a valid one-time invitation.
	srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAnyClientCert, SessionTicketsDisabled: true}
	if p.Phase == "active" || p.Phase == "revoked" {
		approved := p.PeerKey
		srv.TLSConfig.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) != 1 || sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo) != approved {
				return errRejected
			}
			return nil
		}
	}
	srv.Handler = http.HandlerFunc(func(wr http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != syncPath || len(r.TLS.PeerCertificates) != 1 {
			wr.WriteHeader(http.StatusForbidden)
			return
		}
		addr, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || !lan(addr.Addr()) {
			wr.WriteHeader(http.StatusForbidden)
			return
		}
		var in request
		raw, err := io.ReadAll(http.MaxBytesReader(wr, r.Body, 2048))
		if err != nil || json.Unmarshal(raw, &in) != nil {
			wr.WriteHeader(http.StatusBadRequest)
			return
		}
		pin := sha256.Sum256(r.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)
		out, err := m.respond(srv, pin, addr.Addr(), in)
		if err != nil {
			if errors.Is(err, errRejected) {
				wr.WriteHeader(http.StatusForbidden)
			} else {
				wr.WriteHeader(http.StatusServiceUnavailable)
			}
			return
		}
		wr.Header().Set("Cache-Control", "no-store")
		wr.Header().Set("Content-Type", "application/json")
		json.NewEncoder(wr).Encode(out)
	})
	m.server = srv
	go func() {
		if err := srv.ServeTLS(ln, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			m.mu.Lock()
			if m.server == srv {
				m.server = nil
			}
			m.mu.Unlock()
		}
	}()
	return nil
}

func (m *Manager) stopServer() {
	if m.server != nil {
		m.server.Close()
		m.server = nil
	}
}
