// SPDX-License-Identifier: Apache-2.0

package capability

import (
	"testing"

	w "github.com/ndx-au/ndx-ip/core/wire"
)

func TestAttenuation(t *testing.T) {
	a := Scope{Audience: w.ID{1}, Resource: w.ID{2}, Actions: w.Verbs{"read", "write"}, Consequence: 2, Locality: 1, Hops: 2}
	b := a
	b.Hops--
	b.Actions = w.Verbs{"read"}
	if e := Attenuate(a, b); e != nil {
		t.Fatal(e)
	}
	for i := range 7 {
		x := b
		switch i {
		case 0:
			x.Audience[0]++
		case 1:
			x.Resource[0]++
		case 2:
			x.Actions = w.Verbs{"delete"}
		case 3:
			x.Consequence++
		case 4:
			x.Locality++
		case 5:
			x.Hops++
		case 6:
			x.Actions = nil
		}
		if Attenuate(a, x) == nil {
			t.Fatal("escalation", i)
		}
	}
}
