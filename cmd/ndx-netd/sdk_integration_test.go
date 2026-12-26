// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ndx-au/ndx-ip/broker"
	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/enrollment"
	"github.com/ndx-au/ndx-ip/overlay/service"
	"github.com/ndx-au/ndx-ip/overlay/transport"
)

func reserveLoopbackUDPPort(t *testing.T) uint16 {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	check(t, err)
	port := uint16(pc.LocalAddr().(*net.UDPAddr).Port)
	check(t, pc.Close())
	return port
}

func TestBrokerSDKIntegration(t *testing.T) {
	pythonPath, pyErr := exec.LookPath("python3")
	nodePath, nodeErr := exec.LookPath("node")
	if pyErr != nil || nodeErr != nil {
		t.Fatalf("python3 and node 22+ are required for TestBrokerSDKIntegration (python3=%v, node=%v)", pyErr, nodeErr)
	}

	now := uint64(time.Now().Unix()) - 10
	n, err := enrollment.Init(now)
	check(t, err)
	readerID, err := n.Enroll("default", "reader", now)
	check(t, err)
	providerID, err := n.Enroll("default", "provider", now)
	check(t, err)
	check(t, n.AddServiceSpec("provider", "jobs", 8443, w.Verbs{"invoke"}, 2, now))
	check(t, n.Grant("reader", "provider", now))
	check(t, n.GrantServiceSpec("reader", "provider", "jobs", w.Verbs{"invoke"}, 2, now))

	bundle, err := n.Build(now)
	check(t, err)

	readerPort := reserveLoopbackUDPPort(t)
	providerPort := reserveLoopbackUDPPort(t)
	readerEP := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), readerPort)
	providerEP := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), providerPort)

	// Start real provider overlay engine serving C1 inventory:read (443) and C2 jobs:invoke (8443).
	provEng, err := transport.Open(transport.Config{
		Device:    w.ID(providerID),
		WG:        n.Nodes[1].WG,
		TLS:       n.Nodes[1].TLS,
		Pin:       n.Pin,
		Port:      providerPort,
		Endpoints: map[w.ID]netip.AddrPort{w.ID(readerID): readerEP},
	}, bundle)
	check(t, err)
	t.Cleanup(func() { _ = provEng.Close() })

	invRef := service.ServiceRef{Provider: w.ID(providerID), Name: "inventory", Action: "read", Protocol: 6, Port: 443, Class: 1}
	invListener, err := provEng.Listen(invRef)
	check(t, err)
	invSrv := &http.Server{Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		_, _ = rw.Write([]byte(`{"ok":"c1"}`))
	})}
	go invSrv.Serve(invListener)
	t.Cleanup(func() { _ = invSrv.Close(); _ = invListener.Close() })

	jobsRef := service.ServiceRef{Provider: w.ID(providerID), Name: "jobs", Action: "invoke", Protocol: 6, Port: 8443, Class: 2}
	jobsListener, err := provEng.Listen(jobsRef)
	check(t, err)
	jobsSrv := &http.Server{Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(body, &req)
		rw.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(rw).Encode(map[string]any{
			"op":   r.Header.Get("X-Ndx-Operation-Id"),
			"item": req["item"],
		})
	})}
	go jobsSrv.Serve(jobsListener)
	t.Cleanup(func() { _ = jobsSrv.Close(); _ = jobsListener.Close() })

	// Start real reader ndx-netd broker on a Unix domain socket via broker.ListenUnix.
	// Use a short socket parent directory so broker.ListenUnix's staging path stays well
	// under macOS's 103-byte and Linux's 107-byte sockaddr_un.sun_path limits.
	dir := t.TempDir()
	check(t, os.Chmod(dir, 0700))
	sockDir, err := os.MkdirTemp("", "n")
	check(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	check(t, os.Chmod(sockDir, 0700))
	statePath := filepath.Join(dir, "state.json")
	bundlePath := filepath.Join(dir, "bundle.ndx")
	sockPath := filepath.Join(sockDir, "s.sock")
	check(t, save(statePath, state{
		DeviceID: readerID.String(),
		WG:       n.Nodes[0].WG,
		TLS:      n.Nodes[0].TLS,
		Pin:      n.Pin,
		Port:     readerPort,
		Endpoints: map[string]netip.AddrPort{
			providerID.String(): providerEP,
		},
	}))
	check(t, os.WriteFile(bundlePath, bundle, 0600))

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, []string{
			"serve",
			"--state", statePath,
			"--bundle", bundlePath,
			"--socket", sockPath,
		})
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	// Wait until the live Unix broker socket accepts identity requests.
	client := broker.NewClient(sockPath)
	t.Cleanup(func() { _ = client.Close() })
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := client.Summary(t.Context()); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for live ndx-netd broker socket")
		}
		time.Sleep(25 * time.Millisecond)
	}

	repoRoot, err := filepath.Abs("../..")
	check(t, err)
	probeEnv := append(os.Environ(),
		"PYTHONDONTWRITEBYTECODE=1",
		"NDX_BROKER_SOCKET="+sockPath,
		"NDX_PROVIDER_NAME=provider.default.ndx.internal",
		"NDX_PROVIDER_DEVICE_ID="+providerID.String(),
		"NDX_JOBS_DEVICE_ID="+providerID.String(),
	)

	t.Run("python-sdk-live", func(t *testing.T) {
		cmd := exec.CommandContext(t.Context(), pythonPath, "-B", filepath.Join(repoRoot, "sdk", "python", "tests", "live_probe.py"))
		cmd.Env = probeEnv
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "PYTHON_LIVE_BROKER_OK") {
			t.Fatalf("python live probe failed: err=%v\noutput:\n%s", err, string(out))
		}
	})

	t.Run("typescript-sdk-live", func(t *testing.T) {
		cmd := exec.CommandContext(t.Context(), nodePath, filepath.Join(repoRoot, "sdk", "typescript", "test", "live_probe.ts"))
		cmd.Env = probeEnv
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "TYPESCRIPT_LIVE_BROKER_OK") {
			t.Fatalf("typescript live probe failed: err=%v\noutput:\n%s", err, string(out))
		}
	})
}
