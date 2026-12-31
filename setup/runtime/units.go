// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unicode"

	"github.com/ndx-au/ndx-ip/ingress"
)

const systemctl = "/usr/bin/systemctl"

type installation struct {
	dir, unitDir, setup, netd, name, rcUser string
	owner                                   bool
	run                                     func(context.Context, ...string) error
}

func newInstallation(profile, role string) (installation, error) {
	var i installation
	if (runtime.GOOS != "linux" && runtime.GOOS != "openbsd") || os.Geteuid() == 0 {
		return i, errors.New("use a non-root OpenBSD account or a Linux account with a systemd user session for background services")
	}
	if role != "owner" && role != "reader" {
		return i, errors.New("pair a device before installing services")
	}
	cfg, err := os.UserConfigDir()
	if err != nil || !filepath.IsAbs(cfg) {
		return i, errors.New("could not find the user configuration directory")
	}
	dir, err := filepath.Abs(profile)
	if err != nil || profile == "" || dir == "/" {
		return i, errors.New("select a private profile directory")
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil || resolved != dir {
		return i, errors.New("use a real profile directory without symbolic links")
	}
	bin, err := os.Executable()
	if err != nil {
		return i, errors.New("cannot locate ndx-setup")
	}
	for _, p := range []string{dir, bin} {
		if strings.ContainsAny(p, "\\\"'") || strings.IndexFunc(p, unicode.IsControl) >= 0 {
			return i, errors.New("remove quotes, backslashes and control characters from installation paths")
		}
	}
	i = installation{dir: filepath.Join(dir, "runtime"), unitDir: filepath.Join(cfg, "systemd", "user"),
		setup: bin, netd: filepath.Join(filepath.Dir(bin), "ndx-netd"), owner: role == "owner",
		name: fmt.Sprintf("ndx-setup-%.8x", sha256.Sum256([]byte(dir))), run: control}
	// ListenUnix also creates a temporary socket in the same directory.
	if len(i.dir) > 80 {
		return i, errors.New("use a shorter profile path for Unix sockets (72 bytes maximum)")
	}
	if runtime.GOOS == "openbsd" {
		return i.forOpenBSD()
	}
	if !executable(systemctl) {
		return i, errors.New("systemctl is unavailable on this host")
	}
	return i, nil
}

func control(ctx context.Context, args ...string) error {
	cmd := exec.CommandContext(ctx, systemctl, append([]string{"--user", "--no-ask-password", "--no-pager"}, args...)...)
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("systemctl --user %s failed, check the user session and unit logs", args[0])
	}
	if args[0] == "show" && strings.TrimSpace(string(out)) != "inactive" {
		return errors.New("unit is not inactive")
	}
	return nil
}

const noServices = "No wizard services were installed on this device."

func neverInstalled(dir string) bool {
	for _, file := range []string{"enabled", "pin.json"} {
		if _, err := os.Lstat(filepath.Join(dir, file)); !os.IsNotExist(err) {
			return false
		}
	}
	return true
}

func (i installation) stop(ctx context.Context, r *Report) error {
	if neverInstalled(i.dir) {
		r.Message = noServices
		return nil
	}
	// Stop the activation job too. A previously queued restart could
	// otherwise bring the broker back after the path unit was disabled.
	units := []string{i.watcher(), i.name + "-renew.service", i.primary()}
	if i.owner {
		units = append(units, i.helper())
	}
	disable := []string{"disable", "--now", i.watcher(), i.primary()}
	stop := append([]string{"stop"}, units...)
	failed := i.run(ctx, disable...) != nil
	if i.run(ctx, stop...) != nil {
		failed = true
	}
	for _, name := range units {
		if i.run(ctx, "show", "--property=ActiveState", "--value", name) != nil {
			failed = true
		}
	}
	if failed {
		return fmt.Errorf("could not verify shutdown. Access may still work. Run systemctl --user %s and systemctl --user %s, then retry", strings.Join(disable, " "), strings.Join(stop, " "))
	}
	r.Running, r.Reachable = false, false
	r.Message = "Local wizard services are inactive and automatic startup is disabled."
	return nil
}

func executable(path string) bool {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0022 != 0 || fi.Mode().Perm()&0111 == 0 {
		return false
	}
	uid := int(fi.Sys().(*syscall.Stat_t).Uid)
	return uid == 0 || uid == os.Geteuid()
}

func (i installation) file(s string) string { return filepath.Join(i.dir, s) }
func (i installation) primary() string      { return i.name + ".service" }
func (i installation) watcher() string      { return i.name + "-renew.path" }
func (i installation) helper() string       { return i.name + "-inventory.service" }

// Quoted arguments are parsed by systemd, never by a shell. ExecStart's
// colon prefix disables dollar substitution. Escape systemd specifiers.
func spec(s string) string { return strings.ReplaceAll(s, "%", "%%") }
func arg(s string) string  { return strconv.Quote(spec(s)) }

func (i installation) units() map[string]string {
	units := map[string]string{}
	service := "[Service]\nType=exec\nUMask=0077\nNoNewPrivileges=yes\nRestart=on-failure\nRestartSec=5\n"
	header := "[Unit]\nDescription=NDX-IP device broker\n"
	command := "ExecStart=:" + arg(i.netd) + " serve --socket " + arg(i.file("broker.sock")) + " --state " + arg(i.file("device.json")) + " --bundle " + arg(i.file("view.cbor"))
	if i.owner {
		header += "Wants=" + i.helper() + "\nAfter=" + i.helper() + "\n"
		command += " --ingress " + arg(i.file("ingress.json"))
		// Hide the issuer and device credentials from the example service.
		service += "InaccessiblePaths=" + arg(filepath.Join(filepath.Dir(i.dir), "issuer")) + "\n"
		units[i.helper()] = "[Unit]\nDescription=NDX-IP example inventory\nPartOf=" + i.primary() + "\n" + service +
			"InaccessiblePaths=" + arg(i.file("device.json")) + "\nRestrictAddressFamilies=AF_UNIX\n" +
			"ExecStart=:" + arg(i.setup) + " inventory -socket " + arg(i.file("inventory.sock")) + "\n"
	}
	install := "\n[Install]\nWantedBy=default.target\n"
	units[i.primary()] = header + service + command + "\n" + install
	units[i.watcher()] = "[Unit]\nDescription=Watch signed NDX-IP updates\n[Path]\nPathChanged=" + spec(i.file("view.cbor")) + "\n" + install
	units[i.name+"-renew.service"] = "[Unit]\nDescription=Activate signed NDX-IP update\n[Service]\nType=oneshot\nExecStart=" + systemctl + " --user --no-ask-password restart " + i.primary() + "\n"
	return units
}

func (i installation) installed() bool {
	// Unit creation may have succeeded while systemd denied activation.
	if !private(i.file("enabled"), 0600) {
		return false
	}
	for name, s := range i.units() {
		path := filepath.Join(i.unitDir, name)
		if !private(path, 0600) {
			return false
		}
		b, err := os.ReadFile(path)
		if err != nil || string(b) != s {
			return false
		}
	}
	return true
}

// Write only new files, accepting identical files when retrying a partial install.
func publish(path string, data []byte) error {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode().IsRegular() && fi.Mode().Perm() == 0600 {
			if existing, e := os.ReadFile(path); e == nil && string(existing) == string(data) {
				return nil
			}
		}
		return fmt.Errorf("existing %s conflicts with the proposed installation", filepath.Base(path))
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".setup-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Link(f.Name(), path)
}

func (i installation) prepareIngress(socket string) error {
	if i.owner {
		uid := uint32(os.Geteuid())
		data, err := json.Marshal(map[string]any{"services": []ingress.Route{{Service: inventoryRoute, Target: socket, ExpectedTargetUID: &uid}}})
		if err != nil {
			return err
		}
		if err = publish(i.file("ingress.json"), data); err != nil {
			return err
		}
	}
	return nil
}

func (i installation) install(ctx context.Context) error {
	if err := i.prepareIngress(i.file("inventory.sock")); err != nil {
		return err
	}
	if err := os.MkdirAll(i.unitDir, 0700); err != nil {
		return err
	}
	for name, s := range i.units() {
		if err := publish(filepath.Join(i.unitDir, name), []byte(s)); err != nil {
			return err
		}
	}
	if err := i.run(ctx, "daemon-reload"); err != nil {
		return err
	}
	if err := i.run(ctx, "enable", "--now", i.watcher(), i.primary()); err != nil {
		return err
	}
	return publish(i.file("enabled"), []byte(i.name))
}
