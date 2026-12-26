// SPDX-License-Identifier: Apache-2.0

package resolver

import (
	"errors"
	"testing"
	"time"

	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/enrollment"
	"github.com/ndx-au/ndx-ip/overlay/admission"
)

func requireCode(t *testing.T, err error, code w.Code) {
	t.Helper()
	var issue *w.Error
	if !errors.As(err, &issue) || issue.Code != code {
		t.Fatalf("expected wire code %v, got %v", code, err)
	}
}

func TestStaleGraceCap(t *testing.T) {
	start := uint64(1800000000)
	n, err := enrollment.Init(start)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := n.Enroll("default", "reader", start)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := n.Enroll("default", "provider", start)
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Grant("reader", "provider", start); err != nil {
		t.Fatal(err)
	}
	bundle, err := n.Build(start)
	if err != nil {
		t.Fatal(err)
	}
	pin := n.Pin
	table, err := admission.Compile(&pin, bundle, w.ID(reader), start)
	if err != nil {
		t.Fatal(err)
	}
	end := table.Expires()
	const name = "provider.default.ndx.internal"

	// Nil snapshot fails with UNAVAILABLE.
	_, err = (Resolver{Snapshot: func() *admission.Table { return nil }}).Discover(name, start)
	requireCode(t, err, w.UNAVAILABLE)

	// Default zero-value DNSStaleGrace must cap stale discovery at 300s (never 72h).
	r := Resolver{Snapshot: func() *admission.Table { return table }}
	ans, err := r.Lookup(name, start)
	if err != nil || ans.Device != w.ID(provider) || ans.Stale {
		t.Fatalf("fresh Lookup failed: ans=%+v err=%v", ans, err)
	}

	// Lookup must fail closed at expiry regardless of DNSStaleGrace.
	_, err = r.Lookup(name, end)
	requireCode(t, err, w.STALE)

	// Default Discover allows expires + 299 with Stale: true, and rejects expires + 300 and expires + 301.
	ans, err = r.Discover(name, end+299)
	if err != nil || !ans.Stale || ans.Device != w.ID(provider) {
		t.Fatalf("expected stale answer at expires+299: ans=%+v err=%v", ans, err)
	}
	_, err = r.Discover(name, end+300)
	requireCode(t, err, w.STALE)
	// Known-bad control: expires + 301s (which previously passed under 72h default) must fail with STALE.
	_, err = r.Discover(name, end+301)
	requireCode(t, err, w.STALE)

	// Custom grace <= 300s works within bounds.
	custom := r
	custom.DNSStaleGrace = 10 * time.Second
	ans, err = custom.Discover(name, end+9)
	if err != nil || !ans.Stale {
		t.Fatalf("expected stale answer at expires+9: ans=%+v err=%v", ans, err)
	}
	_, err = custom.Discover(name, end+10)
	requireCode(t, err, w.STALE)
	_, err = custom.Lookup(name, end)
	requireCode(t, err, w.STALE)

	exactMax := r
	exactMax.DNSStaleGrace = 300 * time.Second
	ans, err = exactMax.Discover(name, end+299)
	if err != nil || !ans.Stale {
		t.Fatalf("expected stale answer with 300s grace at expires+299: ans=%+v err=%v", ans, err)
	}
	_, err = exactMax.Discover(name, end+300)
	requireCode(t, err, w.STALE)

	// Configured grace > 300s or < 0 must fail closed with POLICY on both Discover and Lookup.
	for _, invalidGrace := range []time.Duration{301 * time.Second, 72 * time.Hour, -1 * time.Second} {
		bad := r
		bad.DNSStaleGrace = invalidGrace
		_, err = bad.Discover(name, start)
		requireCode(t, err, w.POLICY)
		_, err = bad.Discover(name, end+1)
		requireCode(t, err, w.POLICY)
		_, err = bad.Lookup(name, start)
		requireCode(t, err, w.POLICY)
	}

	// Unknown owner returns DENIED.
	_, err = r.Discover("missing.default.ndx.internal", start)
	requireCode(t, err, w.DENIED)
}
