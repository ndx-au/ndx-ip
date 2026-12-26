// SPDX-License-Identifier: Apache-2.0

package admission_test

import (
	"errors"
	"testing"

	"github.com/ndx-au/ndx-ip/core/crypto"
	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/enrollment"
	"github.com/ndx-au/ndx-ip/overlay/admission"
)

func requireCode(t *testing.T, err error, code w.Code) {
	t.Helper()
	var issue *w.Error
	if !errors.As(err, &issue) || issue.Code != code {
		t.Fatalf("expected wire error %v, got %v", code, err)
	}
}

func TestTableProfileAndPQStrict(t *testing.T) {
	const start = uint64(1800000000)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	t.Run("mode0-standard-upgrade-and-downgrade", func(t *testing.T) {
		n, err := enrollment.Init(start)
		check(err)
		reader, err := n.Enroll("default", "reader", start)
		check(err)
		_, err = n.Enroll("default", "provider", start)
		check(err)
		check(n.Grant("reader", "provider", start))

		pin := n.Pin
		b1, err := n.Build(start)
		check(err)
		tab, err := admission.Compile(&pin, b1, w.ID(reader), start)
		check(err)
		if tab.Profile() != w.ProfileStandard || tab.PQStrict() {
			t.Fatalf("expected ProfileStandard/!PQStrict, got profile=%d strict=%v", tab.Profile(), tab.PQStrict())
		}

		check(n.SetProfile(w.ProfilePQStrict, start+1))
		b2, err := n.Build(start + 1)
		check(err)
		tab, err = admission.Compile(&pin, b2, w.ID(reader), start+1)
		check(err)
		if tab.Profile() != w.ProfilePQStrict || !tab.PQStrict() {
			t.Fatalf("expected ProfilePQStrict/PQStrict, got profile=%d strict=%v", tab.Profile(), tab.PQStrict())
		}

		// Known-bad control: downgrade to ProfileStandard fails closed and preserves pin.Profile.
		check(n.SetProfile(w.ProfileStandard, start+2))
		bDown, err := n.Build(start + 2)
		check(err)
		_, err = admission.Compile(&pin, bDown, w.ID(reader), start+2)
		requireCode(t, err, w.POLICY)
		if pin.Profile != w.ProfilePQStrict {
			t.Fatalf("pin profile downgraded: %d", pin.Profile)
		}
	})

	t.Run("online-pqstrict-and-downgrade", func(t *testing.T) {
		n, err := enrollment.InitProfile(start, w.ProfilePQStrict)
		check(err)
		reader, err := n.Enroll("default", "reader", start)
		check(err)
		_, err = n.Enroll("default", "provider", start)
		check(err)
		check(n.Grant("reader", "provider", start))
		n.Pin.OnlineMode = 1
		dirKey, err := crypto.NewEd25519FromSeed(n.Offline)
		check(err)

		raw1, err := n.OnlineRecords(1, 1, w.ID{}, nil, start)
		check(err)
		z1, err := enrollment.VerifyZone(raw1, n.Pin, start)
		check(err)
		view1, cur1, err := z1.Publish(dirKey, w.ID(reader), start, enrollment.Cursor{})
		check(err)

		pin := n.Pin
		tab, err := admission.CompileView(&pin, view1, w.ID(reader), start)
		check(err)
		if tab.Profile() != w.ProfilePQStrict || !tab.PQStrict() {
			t.Fatalf("expected online ProfilePQStrict, got profile=%d strict=%v", tab.Profile(), tab.PQStrict())
		}

		// Known-bad control: online downgrade to ProfileStandard fails closed.
		check(n.SetProfile(w.ProfileStandard, start+1))
		raw2, err := n.OnlineRecords(1, 2, z1.Pin.Checkpoint, nil, start+1)
		check(err)
		pubPin := z1.Pin
		pubPin.Profile = w.ProfileStandard
		z2, err := enrollment.VerifyZone(raw2, pubPin, start+1)
		check(err)
		viewDown, _, err := z2.Publish(dirKey, w.ID(reader), start+1, cur1)
		check(err)

		_, err = admission.CompileView(&pin, viewDown, w.ID(reader), start+1)
		requireCode(t, err, w.POLICY)
		if pin.Profile != w.ProfilePQStrict {
			t.Fatalf("online pin profile downgraded: %d", pin.Profile)
		}
	})
}
