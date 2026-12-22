// SPDX-License-Identifier: Apache-2.0

package wire

import "github.com/fxamacker/cbor/v2"

type RelayFrame struct {
	Type    byte
	Handle  Nonce
	Payload []byte
}

func ParseRelayFrame(raw []byte) (RelayFrame, error) {
	if len(raw) <= 20 || raw[0] != 1 || raw[2] != 0 || raw[3] != 0 {
		return RelayFrame{}, malformed
	}
	f := RelayFrame{raw[1], Nonce(raw[4:20]), raw[20:]}
	if len(f.Payload) > 4096 || f.Type == 4 && len(f.Payload) > 2048 {
		return RelayFrame{}, limit
	}
	if (f.Handle != (Nonce{})) != (f.Type == 4) {
		return RelayFrame{}, malformed
	}
	if f.Type == 4 {
		return f, nil
	}
	var p []cbor.RawMessage
	if e := Decode(f.Payload, &p); e != nil {
		return RelayFrame{}, e
	}
	var n uint64
	var id ID
	var h Nonce
	num := func(i int) uint64 {
		if Decode(p[i], &n) != nil {
			return 0
		}
		return n
	}
	switch f.Type {
	case 1:
		if len(p) == 3 && Decode(p[0], &id) == nil && id != (ID{}) && num(1) == 2048 && num(2) == 4096 {
			return f, nil
		}
	case 2:
		if len(p) == 2 {
			g, e := Parse(p[0])
			s, err := Parse(p[1])
			if e == nil && err == nil && g.Body.Kind == 39 && s.Body.Kind == 44 {
				return f, nil
			}
		}
	case 3:
		if len(p) == 4 && Decode(p[0], &h) == nil && h != (Nonce{}) && num(1) > 0 && num(2) == 2048 && num(3) == 4096 {
			return f, nil
		}
	case 5:
		if len(p) == 1 && num(0) == 7 {
			return f, nil
		}
	case 6:
		if len(p) == 2 && num(0) == 1 && num(1) >= 1 && n <= 60 {
			return f, nil
		}
	}
	return RelayFrame{}, malformed
}

func (f RelayFrame) Marshal() ([]byte, error) {
	if len(f.Payload) > 4096 {
		return nil, limit
	}
	raw := append(append([]byte{1, f.Type, 0, 0}, f.Handle[:]...), f.Payload...)
	_, e := ParseRelayFrame(raw)
	if e != nil {
		return nil, e
	}
	return raw, nil
}
