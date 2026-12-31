// SPDX-License-Identifier: Apache-2.0

// Package runtime prepares and checks the ndx-setup local background services.
// OpenBSD hands privileged service registration to a local administrator.
package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/ndx-au/ndx-ip/broker"
	"github.com/ndx-au/ndx-ip/core/identity"
	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/enrollment"
)

// Report is safe to show in the browser. Reachable means an inventory
// request just succeeded, never merely that an enrolment or service exists.
type Report struct {
	Manager   string   `json:"manager"`
	Staged    bool     `json:"staged"`
	Supported bool     `json:"supported"`
	Installed bool     `json:"installed"`
	Running   bool     `json:"running"`
	Reachable bool     `json:"reachable"`
	Steps     []string `json:"steps"`
	Message   string   `json:"message"`
}

// Preview describes changes without contacting systemd or altering the profile.
func Preview(dir, role string) Report {
	i, err := newInstallation(dir, role)
	if err != nil {
		return Report{Message: err.Error(), Steps: []string{}}
	}
	return i.preview()
}

func (i installation) preview() Report {
	if i.rcUser != "" {
		return i.rcPreview()
	}
	r := Report{Manager: "systemd", Supported: true, Installed: i.installed(), Steps: []string{
		"Keep trusted copies of ndx-netd and ndx-setup together in " + filepath.Dir(i.setup) + ".",
		"Enable " + i.primary() + " and " + i.watcher() + " in your systemd user session. Renewal restarts the broker and interrupts active connections.",
	}}
	if i.owner {
		r.Steps = append(r.Steps, "Start the read-only inventory example on a private socket. It returns an empty example list.")
	}
	r.Steps = append(r.Steps,
		"Services use your Linux account. Other processes under this account can access private files.",
		"To start before login and remain active after logout, ask your administrator to enable lingering for this account.",
		"Renew with both wizards before expiry. Test the connection from the reader.")
	if !executable(i.netd) {
		r.Message = "Place the ndx-netd executable next to ndx-setup before installation."
	}
	return r
}

// Do performs the requested local operation. The caller must require explicit
// consent before install or restart. Role and peerID come from the profile.
func Do(ctx context.Context, action, dir, role, peerID string) (Report, error) {
	if action == "stop" && neverInstalled(filepath.Join(dir, "runtime")) {
		return Report{Message: noServices, Steps: []string{}}, nil
	}
	i, err := newInstallation(dir, role)
	if err != nil {
		return Report{Message: err.Error(), Steps: []string{}}, err
	}
	r := i.preview()
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err = i.apply(ctx, action, peerID, &r); err != nil {
		r.Message = err.Error()
		return r, err
	}
	return r, nil
}

func (i installation) apply(ctx context.Context, action, peerID string, r *Report) error {
	if i.rcUser != "" {
		return i.rcApply(ctx, action, peerID, r)
	}
	// A revoked device no longer has a usable endpoint or credentials.
	// Shutdown must still work when checking or restarting would fail.
	if action == "stop" {
		return i.stop(ctx, r)
	}
	if action != "install" && !r.Installed {
		return errors.New("install the user services first")
	}
	if action == "install" && (!executable(i.netd) || !executable(i.setup)) {
		return errors.New("place trusted executable copies of ndx-setup and ndx-netd side by side, with no group or public write access")
	}
	dev, generation, err := i.credentials(peerID, action == "install" && !r.Installed)
	if err != nil {
		return err
	}
	switch action {
	case "install":
		if err = i.install(ctx); err != nil {
			return err
		}
		r.Installed = true
	case "restart":
		if err = i.run(ctx, "restart", i.primary()); err != nil {
			return err
		}
	case "test", "check":
	default:
		return errors.New("unknown service action")
	}
	for _, unit := range []string{i.primary(), i.watcher()} {
		if i.run(ctx, "is-active", "--quiet", unit) != nil {
			return fmt.Errorf("%s is not active, check the user service logs", unit)
		}
	}
	if i.owner && i.run(ctx, "is-active", "--quiet", i.helper()) != nil {
		return errors.New("inventory service is not active, check support for systemd user namespaces")
	}
	return i.checkBroker(ctx, action, peerID, dev, generation, r)
}

func (i installation) checkBroker(ctx context.Context, action, peerID, dev string, generation uint64, r *Report) error {
	client := broker.NewClient(i.file("broker.sock"))
	defer client.Close()
	if err := health(ctx, client, dev, generation); err != nil {
		return err
	}
	r.Running = true
	r.Message = "Local broker is running with the current signed configuration. Test from the reader to check connectivity."
	if action == "test" {
		return i.probe(ctx, client, peerID, r)
	}
	return nil
}

func health(ctx context.Context, client *broker.Client, device string, generation uint64) error {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()
	for {
		info, err := client.Summary(ctx)
		if err == nil && info.DeviceID == device && info.Generation == generation {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.New("broker did not confirm this device and generation. Check the clock, update history and service logs before retrying")
		case <-ticker.C:
		}
	}
}

func (i installation) probe(ctx context.Context, client *broker.Client, peerID string, r *Report) error {
	resp, err := client.Call(ctx, broker.Call{TargetDeviceID: peerID, ServiceName: "inventory", Action: "read", Consequence: 1})
	if i.owner {
		if code, ok := errors.AsType[*w.Error](err); ok && code.Code == w.DENIED {
			r.Message = "Reverse access was denied by local policy as expected. Test from the reader to verify the allowed direction."
			return nil
		}
		return errors.New("expected a policy denial in the reverse direction. Check the grant and broker status")
	}
	if err != nil || resp.Status != 200 || string(resp.Body) != inventoryBody {
		return errors.New("could not verify inventory. Check the provider services, LAN connectivity, UDP ports 51820 and 51821, and both bundle generations. If one broker restarted, restart its peer before testing again")
	}
	r.Reachable = true
	r.Message = "The provider returned the example inventory through the encrypted network."
	return nil
}

func private(path string, mode os.FileMode) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode() == mode && int(fi.Sys().(*syscall.Stat_t).Uid) == os.Geteuid()
}

func readPrivateJSON(path string, dst any) bool {
	if !private(path, 0600) {
		return false
	}
	raw, err := os.ReadFile(path)
	return err == nil && json.Unmarshal(raw, dst) == nil
}

type device struct {
	DeviceID  string
	WG, TLS   []byte
	Endpoints map[string]netip.AddrPort
	Port      uint16
	Pin       enrollment.Pin
}

// Validate an in-memory copy, never overwrite the broker's trust floor.
// Before first installation the wizard may already have processed multiple
// generations. Its staged pin records this independently verified history.
func (i installation) credentials(peer string, bootstrap bool) (string, uint64, error) {
	var dev device
	if !private(i.dir, os.ModeDir|0700) || !readPrivateJSON(i.file("device.json"), &dev) || !private(i.file("view.cbor"), 0600) {
		return "", 0, errors.New("pair both devices first. The runtime directory must be private (0700) and its files owner-only (0600)")
	}
	_, e1 := identity.ParseDeviceID(peer)
	_, e2 := identity.ParseDeviceID(dev.DeviceID)
	if e1 != nil || e2 != nil || peer == dev.DeviceID || len(dev.WG) != 32 || len(dev.TLS) != 32 || !dev.Endpoints[peer].IsValid() {
		return "", 0, errors.New("device credentials are incomplete. Resume pairing before installing services")
	}
	pinPath := i.file("pin.json")
	var pin enrollment.Pin
	_, err := os.Lstat(pinPath)
	_, markerErr := os.Lstat(i.file("enabled"))
	first := os.IsNotExist(err) && bootstrap && os.IsNotExist(markerErr)
	if first {
		if !readPrivateJSON(i.file("staged-pin.json"), &pin) {
			return "", 0, errors.New("verified setup history is missing. Reopen this network to stage the signed bundle")
		}
	} else if !readPrivateJSON(pinPath, &pin) {
		return "", 0, errors.New("broker pin is missing or unreadable. Restore the trusted history without resetting it")
	}
	bundle, err := os.ReadFile(i.file("view.cbor"))
	if err != nil || pin.Network != dev.Pin.Network || pin.Authority != dev.Pin.Authority ||
		pin.Directory != dev.Pin.Directory || pin.Prefix != dev.Pin.Prefix || pin.OnlineMode != 0 ||
		pin.Generation < dev.Pin.Generation || enrollment.Verify(&pin, bundle, uint64(time.Now().Unix())) != nil {
		return "", 0, errors.New("signed bundle verification failed. Check the clock and renew in order with both wizards open")
	}
	if first {
		raw, err := json.Marshal(pin)
		if err != nil {
			return "", 0, err
		}
		if err = publish(pinPath, raw); err != nil {
			return "", 0, err
		}
	}
	return dev.DeviceID, pin.Generation, nil
}
