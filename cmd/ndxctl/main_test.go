// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ndx-au/ndx-ip/enrollment"
)

func TestCLI(t *testing.T) {
	tmp := t.TempDir()
	exe := filepath.Join(tmp, "ndxctl")
	dir := filepath.Join(tmp, "network")
	if b, e := exec.Command("go", "build", "-o", exe, ".").CombinedOutput(); e != nil {
		t.Fatal(e, string(b))
	}
	call := func(pass bool, args ...string) string {
		t.Helper()
		out, e := exec.Command(exe, append([]string{"-dir", dir}, args...)...).CombinedOutput()
		if (e == nil) != pass {
			t.Fatalf("%v: %v %s", args, e, out)
		}
		return strings.TrimSpace(string(out))
	}
	call(true, "init", "--recovery")
	one, two := filepath.Join(dir, "share-1.json"), filepath.Join(dir, "share-2.json")
	state := filepath.Join(dir, "state.json")
	var n enrollment.Network
	if e := load(state, &n); e != nil {
		t.Fatal(e)
	}
	seed := n.Seed
	n.Seed = nil
	if e := save(state, n); e != nil {
		t.Fatal(e)
	}
	call(false, "recover", one)
	call(false, "recover", one, one)
	call(true, "recover", one, two)
	call(true, "site", "create", "lab", "12")
	for _, node := range []string{"client", "server"} {
		if !strings.HasPrefix(call(true, "enroll", "lab", node), "ndi:") {
			t.Fatal("missing identity")
		}
	}
	call(true, "grant", "client", "server")
	first := call(true, "bundle", "build")
	second := call(true, "bundle", "build")
	if e := os.Remove(state); e != nil {
		t.Fatal(e)
	}
	call(true, "recover", one, two)
	restored, err := read(filepath.Join(dir, "restored.key"))
	if err != nil || !bytes.Equal(seed, restored) {
		t.Fatal("offline recovery failed")
	}
	call(true, "bundle", "verify", first)
	b, e := os.ReadFile(second)
	if e != nil {
		t.Fatal(e)
	}
	b[len(b)-1] ^= 1
	bad := filepath.Join(tmp, "bad")
	if e = os.WriteFile(bad, b, 0600); e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(call(false, "bundle", "verify", bad), "SIGNATURE") {
		t.Fatal("wrong tamper reason")
	}
	call(true, "bundle", "verify", second)
	if !strings.Contains(call(false, "bundle", "verify", first), "ROLLBACK") {
		t.Fatal("wrong rollback reason")
	}
}
