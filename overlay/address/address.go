// SPDX-License-Identifier: Apache-2.0

package address

import (
	"encoding/binary"
	"net/netip"

	w "github.com/ndx-au/ndx-ip/core/wire"
)

func Prefix(m w.NetworkManifest) netip.Prefix {
	var a [16]byte
	copy(a[:], m.Prefix[:])
	return netip.PrefixFrom(netip.AddrFrom16(a), 48)
}

func Host(a w.Address) netip.Prefix { return netip.PrefixFrom(netip.AddrFrom16(a), 128) }

func Derive(m w.NetworkManifest, subnet uint16, device w.ID, counter uint16) w.Address {
	h := w.Digest("IID", []any{m.Zone, m.Network, subnet, device, counter})
	a := Prefix(m).Addr().As16()
	binary.BigEndian.PutUint16(a[6:], subnet)
	copy(a[8:], h[:8])
	return a
}

// Allocate requires serialized access to the live and quarantined reservations.
func Allocate(m w.NetworkManifest, subnet uint16, device w.ID, used map[w.Address]bool) (w.Address, uint16, error) {
	if m.Prefix[0] != 0xfd {
		return w.Address{}, 0, w.Fail(w.POLICY, "ULA prefix")
	}
	for c := 0; c <= 65535; c++ {
		a := Derive(m, subnet, device, uint16(c))
		if binary.BigEndian.Uint64(a[8:]) != 0 && !used[a] {
			return a, uint16(c), nil
		}
	}
	return w.Address{}, 0, w.Fail(w.COLLISION, "IID exhaustion")
}
