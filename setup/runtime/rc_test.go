// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Model rc.d staging in a temporary profile. Never install into /etc,
// execute the staged script or contact the host's service manager.
func rcFixture(t *testing.T, i installation, peer string) installation {
	t.Helper()
	must(t, os.Remove(i.file("enabled")))
	if i.owner {
		must(t, os.Remove(i.file("ingress.json")))
	}
	i.rcUser = "sampleuser"
	i.name = "ndx_setup_fixture"
	i.run = func(context.Context, ...string) error { t.Fatal("unexpected systemd call"); return nil }
	r := i.preview()
	if r.Staged || r.Installed || r.Manager != "rc.d" {
		t.Fatal(r)
	}
	must(t, i.apply(t.Context(), "install", peer, &r))
	if r.Installed || r.Running || !r.Staged || !private(i.file(i.name), 0600) {
		t.Fatal(r)
	}
	return i
}

func TestOpenBSDStage(t *testing.T) {
	p := pairFixture(t)
	for _, i := range []installation{p.owner, p.reader} {
		peer := p.providerID
		if i.owner {
			peer = p.readerID
		}
		if _, err := i.forOpenBSD(); err == nil {
			t.Fatal("accepted shell expansion in executable arguments")
		}
		i = rcFixture(t, i, peer)
		script := i.script()
		if !strings.Contains(script, `daemon_user="sampleuser"`) || !strings.Contains(script, "-role "+i.role()) || strings.Contains(script, "issuer") || strings.Contains(script, "doas") {
			t.Fatal(script)
		}
		must(t, exec.CommandContext(t.Context(), "/bin/sh", "-n", i.file(i.name)).Run())
		r := i.preview()
		if err := i.apply(t.Context(), "check", peer, &r); err == nil || r.Running {
			t.Fatal("service reported installed solely from staging")
		}
		must(t, i.apply(t.Context(), "install", peer, &r))
		must(t, os.WriteFile(filepath.Join(i.unitDir, i.name), []byte(script), 0600))
		if i.rcInstalled() {
			t.Fatal("accepted writable or unprivileged rc script")
		}
		r.Installed = true
		if err := i.apply(t.Context(), "check", peer, &r); err == nil || r.Running {
			t.Fatal("service reported running with no supervisor")
		}
		must(t, os.WriteFile(i.file(i.name), []byte("unrelated"), 0600))
		if i.rcStage() == nil {
			t.Fatal("replaced a conflicting script")
		}
		must(t, publish(i.file("broker.sock"), []byte("leftover")))
		short, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
		err := i.apply(short, "stop", peer, &r)
		cancel()
		if err == nil || !strings.Contains(err.Error(), "doas rcctl stop") {
			t.Fatal("unchecked shutdown", err)
		}
		must(t, os.Remove(i.file("broker.sock")))
		must(t, i.apply(t.Context(), "stop", peer, &r))
		if i.supervise(t.Context()) == nil {
			t.Fatal("revoked profile enabled")
		}
	}
}

func TestOpenBSDSupervisor(t *testing.T) {
	netd, setup := os.Getenv("NDX_SETUP_TEST_NETD"), os.Getenv("NDX_SETUP_TEST_BINARY")
	if netd == "" || setup == "" {
		t.Skip("provide NDX_SETUP_TEST_NETD and NDX_SETUP_TEST_BINARY to launch both temporary brokers")
	}
	p := pairFixture(t)
	p.owner = rcFixture(t, p.owner, p.readerID)
	p.reader = rcFixture(t, p.reader, p.providerID)
	ctx, cancel := context.WithTimeout(t.Context(), 24*time.Second)
	defer cancel()
	for _, i := range []*installation{&p.owner, &p.reader} {
		i.netd, i.setup = netd, setup
		done := make(chan error, 1)
		go func() { done <- i.supervise(ctx) }()
		t.Cleanup(func() {
			select {
			case err := <-done:
				must(t, err)
			case <-time.After(4 * time.Second):
				t.Error("supervisor did not exit")
			}
		})
		if !pollService(ctx, func() bool { return socketAlive(ctx, i.file("broker.sock")) }) {
			t.Fatal("broker failed to start")
		}
	}
	verify := func() {
		for _, i := range []installation{p.owner, p.reader} {
			peer := p.providerID
			if i.owner {
				peer = p.readerID
			}
			// The fixture exercises the running processes without root installation.
			r := Report{Installed: true}
			must(t, i.apply(ctx, "test", peer, &r))
			if !r.Running || r.Reachable == i.owner {
				t.Fatal(r)
			}
		}
	}
	verify()
	r := Report{Installed: true}
	must(t, p.owner.apply(ctx, "restart", p.readerID, &r))
	must(t, p.reader.apply(ctx, "restart", p.providerID, &r))
	verify()
	bundle, err := p.n.Build(uint64(time.Now().Unix()))
	must(t, err)
	for _, i := range []installation{p.owner, p.reader} {
		must(t, publish(i.file("new"), bundle))
		must(t, os.Rename(i.file("new"), i.file("view.cbor")))
	}
	verify()
	for _, i := range []installation{p.owner, p.reader} {
		must(t, i.apply(ctx, "stop", "", &r))
		if r.Running || r.Reachable || i.supervise(ctx) == nil {
			t.Fatal("subsequent startup not blocked")
		}
	}
}
