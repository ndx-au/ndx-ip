// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/enrollment"
)

// An occupied path stops startup after pin persistence even on hosts that
// allow UDP. The next invocation must reject the previous signed generation.
func TestRestartFloor(t *testing.T) {
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	check(os.Chmod(dir, 0700))
	path := filepath.Join(dir, "state")
	bundle := filepath.Join(dir, "bundle")
	socket := filepath.Join(dir, "occupied")
	check(os.WriteFile(socket, nil, 0600))
	now := uint64(time.Now().Unix()) - 5
	n, err := enrollment.Init(now)
	check(err)
	id, err := n.Enroll("default", "reader", now)
	check(err)
	_, err = n.Enroll("default", "provider", now)
	check(err)
	check(n.Grant("reader", "provider", now))
	check(save(path, state{DeviceID: id.String(), WG: n.Nodes[0].WG, TLS: n.Nodes[0].TLS, Pin: n.Pin}))
	first, err := n.Build(now)
	check(err)
	next, err := n.Build(now + 1)
	check(err)
	start := func(raw []byte) error {
		check(os.WriteFile(bundle, raw, 0600))
		return run(t.Context(), []string{"serve", "--state", path, "--bundle", bundle, "--socket", socket})
	}
	for i, raw := range [][]byte{first, next} {
		err := start(raw)
		data, e := os.ReadFile(path)
		check(e)
		var current state
		check(json.Unmarshal(data, &current))
		if err == nil || current.Pin.Generation != uint64(i+1) {
			t.Fatalf("generation %d, startup returned %v", current.Pin.Generation, err)
		}
		info, e := os.Stat(path)
		check(e)
		if info.Mode().Perm() != 0600 {
			t.Fatal(info.Mode())
		}
	}
	if x, ok := errors.AsType[*w.Error](start(first)); !ok || x.Code != w.ROLLBACK {
		t.Fatal("rollback not rejected", x)
	}
}
