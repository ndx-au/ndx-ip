// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ndx-au/ndx-ip/core/identity"
	"github.com/ndx-au/ndx-ip/enrollment"
	"github.com/ndx-au/ndx-ip/ingress"
	"github.com/ndx-au/ndx-ip/ingress/phc"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func temporary(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp(os.TempDir(), "nx")
	must(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func fixture(t *testing.T, dir string, owner bool) installation {
	t.Helper()
	profile := filepath.Join(dir, "example $HOME %n")
	must(t, os.MkdirAll(filepath.Join(profile, "runtime"), 0700))
	must(t, os.MkdirAll(filepath.Join(profile, "issuer"), 0700))
	bin, err := os.Executable()
	must(t, err)
	i := installation{dir: filepath.Join(profile, "runtime"), unitDir: filepath.Join(dir, "units"), setup: bin, netd: bin, owner: owner, name: "ndx-setup-fixture", run: func(context.Context, ...string) error { return nil }}
	return i
}

func TestUnits(t *testing.T) {
	i := fixture(t, temporary(t), true)
	if i.preview().Installed {
		t.Fatal("preview changed unit state")
	}
	if _, err := os.Stat(i.unitDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	var commands []string
	i.run = func(_ context.Context, args ...string) error {
		commands = append(commands, strings.Join(args, " "))
		return nil
	}
	must(t, i.install(t.Context()))
	if !i.installed() || !slices.Equal(commands, []string{"daemon-reload", "enable --now " + i.watcher() + " " + i.primary()}) {
		t.Fatal(commands)
	}
	units := i.units()
	if !strings.Contains(units[i.primary()], "ExecStart=:") || !strings.Contains(units[i.primary()], "example $HOME %%n") ||
		!strings.Contains(units[i.helper()], "InaccessiblePaths=") || !strings.Contains(units[i.watcher()], "PathChanged=") {
		t.Fatal(units)
	}
	raw, err := os.ReadFile(i.file("ingress.json"))
	must(t, err)
	routes, err := ingress.ParseConfig(raw)
	must(t, err)
	if len(routes) != 1 || routes[0].Service != inventoryRoute || routes[0].ExpectedTargetUID == nil || int(*routes[0].ExpectedTargetUID) != os.Geteuid() {
		t.Fatal(routes)
	}
	if os.Getenv("NDX_VERIFY_UNITS") == "1" {
		args := []string{"verify", "--man=no"}
		for name := range units {
			args = append(args, filepath.Join(i.unitDir, name))
		}
		out, err := exec.CommandContext(t.Context(), "/usr/bin/systemd-analyze", args...).CombinedOutput()
		if err != nil || len(out) > 0 {
			t.Fatalf("verify: %v\n%s", err, out)
		}
	}
	must(t, i.install(t.Context()))
	must(t, os.Remove(i.file("enabled")))
	i.run = func(context.Context, ...string) error { return os.ErrPermission }
	if !errors.Is(i.install(t.Context()), os.ErrPermission) || i.installed() {
		t.Fatal("hidden permission failure")
	}
	must(t, os.WriteFile(filepath.Join(i.unitDir, i.primary()), []byte("other"), 0600))
	if i.installed() || i.install(t.Context()) == nil {
		t.Fatal("overwrote conflicting unit")
	}
	i.owner = false
	if strings.Contains(i.units()[i.primary()], "ingress") || i.units()[i.helper()] != "" {
		t.Fatal("reader should not serve inventory")
	}
}

func TestRefuseUntrustedFiles(t *testing.T) {
	i := fixture(t, temporary(t), true)
	r := i.preview()
	if i.apply(t.Context(), "install", "", &r) == nil || r.Running || r.Installed {
		t.Fatal("missing credentials accepted")
	}
	link := i.file("device.json")
	must(t, os.Symlink(i.setup, link))
	if private(link, 0600) || publish(link, nil) == nil {
		t.Fatal("followed a symlink")
	}
}

func TestInventory(t *testing.T) {
	socket := filepath.Join(temporary(t), "inventory.sock")
	startInventory(t, socket)
	zero := strings.Repeat("0", 64)
	m := phc.RequestMeta{
		Peer:    phc.Peer{DeviceID: (identity.DeviceID{1}).String(), Network: zero, Incarnation: zero, Capability: zero, Grant: zero, Generation: "1", ExpiresAt: uint64(time.Now().Unix()) + 60},
		Service: inventoryRoute, Request: phc.Request{Method: "GET", Path: "/inventory", Headers: phc.Headers{}}, RemainingMS: 1000}
	for _, status := range []int{200, 404} {
		c, err := net.DialTimeout("unix", socket, time.Second)
		must(t, err)
		must(t, c.SetDeadline(time.Now().Add(2*time.Second)))
		if status == 404 {
			m.Request.Path = "/secret"
		}
		must(t, phc.WriteRequest(c, m, nil))
		resp, body, err := phc.ReadResponse(c)
		must(t, c.Close())
		must(t, err)
		if resp.Status != status || (status == 200 && string(body) != inventoryBody) {
			t.Fatal(resp)
		}
	}
}

func startInventory(t *testing.T, socket string) {
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- inventoryServer(ctx, socket) }()
	t.Cleanup(func() { stop(); must(t, <-done) })
	for until := time.Now().Add(2 * time.Second); time.Now().Before(until); {
		if _, err := os.Stat(socket); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("no inventory socket")
}

func freePort(t *testing.T) uint16 {
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	must(t, err)
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).AddrPort().Port()
}

type pair struct {
	owner, reader        installation
	providerID, readerID string
	n                    *enrollment.Network
}

func pairFixture(t *testing.T) pair {
	t.Helper()
	ctx := t.Context()
	at := uint64(time.Now().Unix()) - 3
	n, err := enrollment.Init(at)
	must(t, err)
	a, err := n.Enroll("default", "provider", at)
	must(t, err)
	b, err := n.Enroll("default", "reader", at)
	must(t, err)
	must(t, n.Grant("reader", "provider", at))
	bundle, err := n.Build(at)
	must(t, err)
	staged := n.Pin
	must(t, enrollment.Verify(&staged, bundle, at))
	p := pair{fixture(t, temporary(t), true), fixture(t, temporary(t), false), a.String(), b.String(), n}
	ports := []uint16{freePort(t), freePort(t)}
	for ports[0] == ports[1] {
		ports[1] = freePort(t)
	}
	ids := []string{p.providerID, p.readerID}
	for index, i := range []installation{p.owner, p.reader} {
		node := n.Nodes[index]
		d := device{DeviceID: ids[index], WG: node.WG, TLS: node.TLS, Pin: n.Pin, Port: ports[index], Endpoints: map[string]netip.AddrPort{ids[1-index]: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), ports[1-index])}}
		for filename, v := range map[string]any{"device.json": d, "staged-pin.json": staged} {
			raw, err := json.Marshal(v)
			must(t, err)
			must(t, publish(i.file(filename), raw))
		}
		must(t, publish(i.file("view.cbor"), bundle))
		_, _, err = i.credentials(ids[1-index], true)
		must(t, err)
		must(t, i.install(ctx))
	}
	return p
}

func TestGenerationAndTrust(t *testing.T) {
	p := pairFixture(t)
	i := p.reader
	pin := i.file("pin.json")
	before, err := os.ReadFile(pin)
	must(t, err)
	file := i.file("view.cbor")
	b, err := p.n.Build(uint64(time.Now().Unix()) - 1)
	must(t, err)
	must(t, os.WriteFile(file, b, 0600))
	_, g, err := i.credentials(p.providerID, false)
	must(t, err)
	if g != 2 {
		t.Fatal(g)
	}
	b, err = p.n.Build(uint64(time.Now().Unix()))
	must(t, err)
	must(t, os.WriteFile(file, b, 0600))
	if _, _, err = i.credentials(p.providerID, true); err == nil {
		t.Fatal("history gap accepted")
	}
	after, err := os.ReadFile(pin)
	must(t, err)
	if !slices.Equal(before, after) {
		t.Fatal("replaced broker pin")
	}
	must(t, os.Remove(pin))
	if _, _, err = i.credentials(p.providerID, true); err == nil {
		t.Fatal("silently reset trust")
	}
}

func startBroker(t *testing.T, i installation, bin string) context.CancelFunc {
	t.Helper()
	ctx, stop := context.WithCancel(t.Context())
	args := []string{"serve", "--socket", i.file("broker.sock"), "--state", i.file("device.json"), "--bundle", i.file("view.cbor")}
	if i.owner {
		args = append(args, "--ingress", i.file("ingress.json"))
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stderr = os.Stderr
	must(t, cmd.Start())
	wait := sync.OnceFunc(func() { stop(); _ = cmd.Wait() })
	t.Cleanup(wait)
	return wait
}

// TestBrokerHandoff uses actual unprivileged broker processes under temporary
// profiles, with no unit installation, system manager calls or persistent state.
func TestBrokerHandoff(t *testing.T) {
	bin := os.Getenv("NDX_SETUP_TEST_NETD")
	if bin == "" || runtime.GOOS != "linux" {
		t.Skip("set NDX_SETUP_TEST_NETD to a local ndx-netd build on Linux")
	}
	p := pairFixture(t)
	startInventory(t, p.owner.file("inventory.sock"))
	stopOwner := startBroker(t, p.owner, bin)
	stop := startBroker(t, p.reader, bin)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	for _, i := range []installation{p.owner, p.reader} {
		peer := p.providerID
		if i.owner {
			peer = p.readerID
		}
		r := i.preview()
		must(t, i.apply(ctx, "test", peer, &r))
		if !r.Running || r.Reachable == i.owner {
			t.Fatal(r)
		}
		t.Log(r.Message)
	}
	// A new signed generation cannot be reported active until both
	// brokers have reloaded it. Simulate the user manager's restart.
	bundle, err := p.n.Build(uint64(time.Now().Unix()))
	must(t, err)
	for _, i := range []installation{p.owner, p.reader} {
		must(t, publish(i.file("next"), bundle))
		must(t, os.Rename(i.file("next"), i.file("view.cbor")))
	}
	stale, end := context.WithTimeout(ctx, 300*time.Millisecond)
	r := p.reader.preview()
	if p.reader.apply(stale, "check", p.providerID, &r) == nil || r.Running {
		t.Fatal("reported stale generation as current")
	}
	end()
	stop()
	stopOwner()
	startBroker(t, p.owner, bin)
	stop = startBroker(t, p.reader, bin)
	r = p.owner.preview()
	must(t, p.owner.apply(ctx, "check", p.readerID, &r))
	r = p.reader.preview()
	must(t, p.reader.apply(ctx, "test", p.providerID, &r))
	if !r.Reachable {
		t.Fatal(r)
	}
	t.Log("inventory read succeeded after signed renewal and both restarts")
	stop()
	r = p.reader.preview()
	down, done := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer done()
	if p.reader.apply(down, "check", p.providerID, &r) == nil || r.Running {
		t.Fatal("stopped broker reported as running")
	}
}

func TestStopRevoked(t *testing.T) {
	for _, owner := range []bool{true, false} {
		i := fixture(t, temporary(t), owner)
		var log []string
		i.run = func(_ context.Context, args ...string) error {
			log = append(log, strings.Join(args, " "))
			return nil
		}
		r := i.preview()
		must(t, i.apply(t.Context(), "stop", "", &r))
		if len(log) != 0 {
			t.Fatal("uninstalled profile touched systemd")
		}
		must(t, i.install(t.Context()))
		r = i.preview()
		log = nil
		for range 2 {
			must(t, i.apply(t.Context(), "stop", "", &r))
		}
		if r.Running || r.Reachable || !slices.Contains(log, "disable --now "+i.watcher()+" "+i.primary()) {
			t.Fatal("stop failed to disable units", r, log)
		}
		for name := range i.units() {
			if !slices.Contains(log, "show --property=ActiveState --value "+name) {
				t.Fatal("unchecked unit", name, log)
			}
		}
		i.run = func(_ context.Context, args ...string) error {
			if args[0] == "show" {
				return errors.New("still active")
			}
			return nil
		}
		if err := i.apply(t.Context(), "stop", "", &r); err == nil || !strings.Contains(err.Error(), "systemctl --user") {
			t.Fatal("unverified stop did not warn", err)
		}
	}
}
