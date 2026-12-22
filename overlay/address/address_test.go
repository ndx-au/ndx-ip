// SPDX-License-Identifier: Apache-2.0

package address

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	w "github.com/ndx-au/ndx-ip/core/wire"
)

func TestPinnedAddresses(t *testing.T) {
	data, err := os.ReadFile("../../conformance/testdata/v3/ip.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors map[string]json.RawMessage
	if err = json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	fields := func(key string) any {
		var entry struct{ Wire string }
		if err := json.Unmarshal(vectors[key], &entry); err != nil {
			t.Fatal(err)
		}
		raw, err := hex.DecodeString(entry.Wire)
		if err != nil {
			t.Fatal(err)
		}
		r, err := w.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return r.Body.Fields
	}
	m := fields("NetworkManifest").(w.NetworkManifest)
	for _, key := range []string{"IPNodeRecord", "ServerIPNodeRecord"} {
		n := fields(key).(w.IPNodeRecord)
		a := Derive(m, n.Subnet, n.Device, n.Collision)
		if a != n.Address || Prefix(m).Bits() != 48 || !Prefix(m).Contains(Host(a).Addr()) || Host(a).Bits() != 128 {
			t.Fatal(key, a)
		}
		first := Derive(m, n.Subnet, n.Device, 0)
		next, c, err := Allocate(m, n.Subnet, n.Device, map[w.Address]bool{first: true})
		if err != nil || c != 1 || next == first || next != Derive(m, n.Subnet, n.Device, 1) {
			t.Fatal("collision", c, err)
		}
	}
}
