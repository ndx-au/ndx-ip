// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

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

func fileBytes(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestGettingStartedWalkthrough(t *testing.T) {
	tmp := t.TempDir()
	exe := filepath.Join(tmp, "ndxctl")
	if out, err := exec.Command("go", "build", "-o", exe, ".").CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	t.Chdir(tmp)
	const ca = "./ndx-lab/lab-ca"
	const verifier = "./ndx-lab/verifier"
	for _, dir := range []string{"./ndx-lab", verifier} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	call := func(dir string, args ...string) {
		t.Helper()
		if out, err := exec.Command(exe, append([]string{"-dir", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %v %s", args, err, out)
		}
	}
	call(ca, "init", "--recovery")
	call(ca, "site", "create", "east", "42")
	call(ca, "enroll", "east", "reader")
	call(ca, "enroll", "east", "sensor")
	call(ca, "grant", "reader", "sensor")
	call(ca, "bundle", "build")
	state := fileBytes(t, ca+"/state.json")
	pin := fileBytes(t, ca+"/pin.json")
	if err := os.WriteFile(verifier+"/pin.json", pin, 0600); err != nil {
		t.Fatal(err)
	}
	call(verifier, "bundle", "verify", ca+"/bundle-1.ndx")
	var exit *exec.ExitError
	if err := exec.Command(exe, "-dir", ca, "init", "--recovery").Run(); !errors.As(err, &exit) || exit.ExitCode() != 1 {
		t.Fatalf("expected init refusal, got %v", err)
	}
	if !bytes.Equal(state, fileBytes(t, ca+"/state.json")) || !bytes.Equal(pin, fileBytes(t, ca+"/pin.json")) {
		t.Fatal("second init changed authority files")
	}
}

func TestBundlePublication(t *testing.T) {
	for index, name := range []string{"before-state", "before-bundle", "before-clear"} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "ca")
			now := uint64(time.Now().Unix())
			command := func(args ...string) error {
				return runAt(append([]string{"-dir", dir}, args...), now, save)
			}
			must := func(args ...string) {
				t.Helper()
				if err := command(args...); err != nil {
					t.Fatalf("%v: %v", args, err)
				}
			}
			must("init")
			must("site", "create", "east", "42")
			must("enroll", "east", "reader")
			state := filepath.Join(dir, "state.json")
			first := filepath.Join(dir, "bundle-1.ndx")
			original := fileBytes(t, state)
			writes := 0
			err := runAt([]string{"-dir", dir, "bundle", "build"}, now, func(path string, value any) error {
				if writes == index {
					return syscall.ENOSPC
				}
				writes++
				return save(path, value)
			})
			if !errors.Is(err, syscall.ENOSPC) {
				t.Fatalf("expected interrupted save, got %v", err)
			}
			if index < 2 {
				if _, err := os.Lstat(first); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("expected absent bundle, got %v", err)
				}
			}
			var pending networkState
			if err := load(state, &pending); err != nil {
				t.Fatal(err)
			}
			if index == 0 {
				if !bytes.Equal(original, fileBytes(t, state)) {
					t.Fatal("failed prepare changed state")
				}
			} else {
				if pending.Sequence != 1 || len(pending.Pending) == 0 {
					t.Fatal("missing pending generation")
				}
				before := fileBytes(t, state)
				for _, args := range [][]string{{"site", "create", "west", "43"}, {"enroll", "east", "sensor"}, {"grant", "reader", "sensor"}, {"revoke", "reader"}, {"recover", "one", "two"}} {
					if err := command(args...); err == nil || !strings.Contains(err.Error(), "bundle build") {
						t.Fatalf("%v: expected recovery guidance, got %v", args, err)
					}
				}
				if !bytes.Equal(before, fileBytes(t, state)) {
					t.Fatal("mutation changed pending state")
				}
				if index == 2 {
					if !bytes.Equal(pending.Pending, fileBytes(t, first)) {
						t.Fatal("published bytes differ from pending state")
					}
					must("bundle", "verify", first)
				}
			}
			now += 2
			must("bundle", "build")
			if index > 0 && !bytes.Equal(pending.Pending, fileBytes(t, first)) {
				t.Fatal("retry changed signed bytes")
			}
			var finished networkState
			if err := load(state, &finished); err != nil || finished.Sequence != 1 || finished.Pending != nil {
				t.Fatalf("expected finalized generation 1, got sequence %d, error %v", finished.Sequence, err)
			}
			must("bundle", "verify", first)
			must("bundle", "build")
			must("bundle", "verify", filepath.Join(dir, "bundle-2.ndx"))
			if err := command("bundle", "verify", first); err == nil || !strings.Contains(err.Error(), "ROLLBACK") {
				t.Fatalf("expected rollback, got %v", err)
			}
		})
	}
}
