// SPDX-License-Identifier: Apache-2.0

package wire

import (
	"bytes"
	"errors"
	"testing"
)

func TestStrictCBOR(t *testing.T) {
	for _, raw := range [][]byte{nil, {0x18, 0}, {0x19, 0, 24}, {0x58, 1, 1}, {0x9f, 0xff}, {0xbf, 0xff}, {0xa0}, {0xc0, 0}, {0x20}, {0xf6}, {0xf9, 0, 0}, {0x61, 128}, {0, 1}, {0x81}, {0x5b, 255, 255, 255, 255, 255, 255, 255, 255}} {
		var v any
		if Decode(raw, &v) == nil {
			t.Fatalf("accepted %x", raw)
		}
	}
	for _, raw := range [][]byte{make([]byte, MaxWire+1), append(bytes.Repeat([]byte{0x81}, 17), 0), {0x99, 16, 1}, {0x78, 64}, {0x5a, 0, 1, 0, 1}, append([]byte{0x90}, bytes.Repeat(append([]byte{0x99, 16, 0}, make([]byte, 4096)...), 16)...)} {
		var v any
		var reason *Error
		if e := Decode(raw, &v); !errors.As(e, &reason) || reason.Code != LIMIT {
			t.Fatalf("missing bound: %v", e)
		}
	}
}

func TestRelayBounds(t *testing.T) {
	f := RelayFrame{4, Nonce{1}, make([]byte, 2048)}
	if _, e := f.Marshal(); e != nil {
		t.Fatal(e)
	}
	for _, bad := range []RelayFrame{{4, Nonce{}, []byte{1}}, {4, Nonce{1}, nil}, {1, Nonce{1}, []byte{1}}, {1, Nonce{}, make([]byte, 4097)}, {6, Nonce{}, []byte{0x82, 1, 0}}} {
		if _, e := bad.Marshal(); e == nil {
			t.Fatal("bad frame accepted")
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte{0x82, 0x89})
	f.Add([]byte{0xa0})
	f.Fuzz(func(t *testing.T, b []byte) {
		r, e := Parse(b)
		if e == nil {
			x, e := r.Marshal()
			if e != nil || !bytes.Equal(b, x) {
				t.Fatal("noncanonical record")
			}
		}
	})
}
