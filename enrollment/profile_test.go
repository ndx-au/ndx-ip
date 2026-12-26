// SPDX-License-Identifier: Apache-2.0

package enrollment

import (
	"encoding/json"
	"testing"

	"github.com/ndx-au/ndx-ip/core/crypto"
	w "github.com/ndx-au/ndx-ip/core/wire"
)

func TestProfilePQStrictAndDowngradeProtection(t *testing.T) {
	const start = uint64(1800000000)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	t.Run("invalid-profiles-rejected", func(t *testing.T) {
		for _, bad := range []w.Profile{0, 3} {
			if _, err := InitProfile(start, bad); err == nil {
				t.Fatalf("InitProfile accepted invalid profile %d", bad)
			}
			n, err := Init(start)
			check(err)
			if err := n.SetProfile(bad, start+1); err == nil {
				t.Fatalf("SetProfile accepted invalid profile %d", bad)
			}
			// Wire-level codec validation known-bad control: signing a manifest with Profile 0 or 3 must fail wire validation.
			root, err := crypto.FromSeed(4, n.Seed)
			check(err)
			r, err := w.Parse(n.Manifest)
			check(err)
			m := r.Body.Fields.(w.NetworkManifest)
			m.Profile = bad
			body := r.Body
			body.Sequence++
			body.Fields = m
			if _, err := root.Sign(body); err == nil {
				t.Fatalf("wire sign/marshal accepted invalid profile %d", bad)
			}
		}
	})

	t.Run("mode0-upgrade-and-downgrade-rejected", func(t *testing.T) {
		n, err := Init(start)
		check(err)
		_, err = n.Enroll("default", "reader", start)
		check(err)
		_, err = n.Enroll("default", "provider", start)
		check(err)
		check(n.Grant("reader", "provider", start))

		// Simulate a legacy Pin JSON with omitted Profile field (Profile == 0).
		legacyPin := n.Pin
		legacyPin.Profile = 0
		rawPin, err := json.Marshal(legacyPin)
		check(err)
		var pin Pin
		check(json.Unmarshal(rawPin, &pin))
		if pin.Profile != 0 {
			t.Fatalf("legacy pin expected zero profile before verification, got %d", pin.Profile)
		}

		b1, err := n.Build(start)
		check(err)
		recs, err := VerifyRecords(&pin, b1, start)
		check(err)
		if pin.Profile != w.ProfileStandard {
			t.Fatalf("expected ProfileStandard after b1, got %d", pin.Profile)
		}
		if recs[pin.ManifestID].Body.Fields.(w.NetworkManifest).Profile != w.ProfileStandard {
			t.Fatal("manifest profile mismatch")
		}

		// Upgrade to ProfilePQStrict on a validly signed higher-sequence manifest.
		check(n.SetProfile(w.ProfilePQStrict, start+1))
		b2, err := n.Build(start + 1)
		check(err)
		recs, err = VerifyRecords(&pin, b2, start+1)
		check(err)
		if pin.Profile != w.ProfilePQStrict {
			t.Fatalf("expected ProfilePQStrict after upgrade, got %d", pin.Profile)
		}
		if recs[pin.ManifestID].Body.Fields.(w.NetworkManifest).Profile != w.ProfilePQStrict {
			t.Fatal("upgraded manifest profile mismatch")
		}

		// Known-bad control: validly signed higher-sequence ProfileStandard manifest must fail closed.
		check(n.SetProfile(w.ProfileStandard, start+2))
		bDowngrade, err := n.Build(start + 2)
		check(err)
		beforeGen, beforeManifest := pin.Generation, pin.Manifest
		_, err = VerifyRecords(&pin, bDowngrade, start+2)
		requireWireCode(t, err, w.POLICY)
		if pin.Profile != w.ProfilePQStrict || pin.Generation != beforeGen || pin.Manifest != beforeManifest {
			t.Fatalf("downgrade attempt mutated pinned PQStrict state: %+v", pin)
		}
	})

	t.Run("online-pqstrict-and-downgrade-rejected", func(t *testing.T) {
		n, err := InitProfile(start, w.ProfilePQStrict)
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
		z1, err := VerifyZone(raw1, n.Pin, start)
		check(err)
		view1, cur1, err := z1.Publish(dirKey, w.ID(reader), start, Cursor{})
		check(err)

		pin := n.Pin
		recs, err := VerifyView(&pin, view1, w.ID(reader), start)
		check(err)
		if pin.Profile != w.ProfilePQStrict {
			t.Fatalf("expected ProfilePQStrict on online pin, got %d", pin.Profile)
		}
		if recs[pin.ManifestID].Body.Fields.(w.NetworkManifest).Profile != w.ProfilePQStrict {
			t.Fatal("online manifest profile mismatch")
		}

		// Known-bad control: validly signed higher-sequence online view attempting downgrade to ProfileStandard.
		check(n.SetProfile(w.ProfileStandard, start+1))
		raw2, err := n.OnlineRecords(1, 2, z1.Pin.Checkpoint, nil, start+1)
		check(err)
		// Construct zone from a provisioning pin with ProfileStandard so the directory publishes the downgrade view.
		pubPin := z1.Pin
		pubPin.Profile = w.ProfileStandard
		z2, err := VerifyZone(raw2, pubPin, start+1)
		check(err)
		downgradeView, _, err := z2.Publish(dirKey, w.ID(reader), start+1, cur1)
		check(err)

		beforeGen := pin.Generation
		_, err = VerifyView(&pin, downgradeView, w.ID(reader), start+1)
		requireWireCode(t, err, w.POLICY)
		if pin.Profile != w.ProfilePQStrict || pin.Generation != beforeGen {
			t.Fatalf("online downgrade attempt mutated pin: %+v", pin)
		}
	})
}
