// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"strings"
	"testing"
)

func TestDeviceID(t *testing.T) {
	id := DeviceID{1, 2, 3}
	s := id.String()
	if got, e := ParseDeviceID(s); e != nil || got != id {
		t.Fatal(e)
	}
	for _, bad := range []string{s[:55] + "b", s + "=", strings.ToUpper(s), s[4:], s + "\n", DeviceID{}.String()} {
		if _, e := ParseDeviceID(bad); e == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}
