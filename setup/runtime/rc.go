// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

var (
	rcPath    = regexp.MustCompile(`^/[a-zA-Z0-9_./-]+$`)
	rcAccount = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_.-]*$`)
)

func (i installation) forOpenBSD() (installation, error) {
	// rc.subr executes a command with the configured account. Reject paths
	// requiring shell quoting, even if the current executable is trusted.
	u, err := user.Current()
	if err != nil || !rcAccount.MatchString(u.Username) || u.Username == "root" {
		return installation{}, errors.New("could not resolve a regular OpenBSD account for the background service")
	}
	i.rcUser = u.Username
	i.setup = filepath.Clean(i.setup)
	if !rcPath.MatchString(i.setup) || !rcPath.MatchString(i.dir) {
		return installation{}, errors.New("use only letters, digits, underscores, dots, hyphens and slashes in OpenBSD installation paths")
	}
	i.unitDir = "/etc/rc.d"
	i.name = strings.ReplaceAll(i.name, "-", "_")
	return i, nil
}

func (i installation) role() string {
	if i.owner {
		return "owner"
	}
	return "reader"
}

func (i installation) script() string {
	return fmt.Sprintf(`#!/bin/ksh
# NDX-IP Setup. Run only the local service supervisor, never a web server.
daemon="%s supervise -runtime %s -role %s"
daemon_user="%s"

. /etc/rc.d/rc.subr

rc_bg=YES
rc_reload=NO

rc_cmd "$1"
`, i.setup, i.dir, i.role(), i.rcUser)
}

func (i installation) rcInstalled() bool {
	path := filepath.Join(i.unitDir, i.name)
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode() != 0555 || fi.Sys().(*syscall.Stat_t).Uid != 0 {
		return false
	}
	b, err := os.ReadFile(path)
	return err == nil && string(b) == i.script()
}

func (i installation) rcPreview() Report {
	path := filepath.Join(i.unitDir, i.name)
	stage := i.file(i.name)
	r := Report{Manager: "rc.d", Supported: true, Steps: []string{
		"Keep trusted copies of ndx-netd and ndx-setup in " + filepath.Dir(i.setup) + ". Run setup as " + i.rcUser + ".",
		"Prepare a private service script on this OpenBSD computer. An administrator must review and install it locally. No privileged command runs from the browser.",
		"The service runs as " + i.rcUser + " at boot and restarts the broker on signed updates. Active connections will be interrupted. Renew before expiry with both wizards open.",
	}}
	if i.owner {
		r.Steps = append(r.Steps, "The inventory example runs separately with access to its socket directory only.")
	}
	if private(i.file("enabled"), 0600) {
		data, err := os.ReadFile(i.file("enabled"))
		r.Staged = err == nil && string(data) == i.name
	}
	r.Installed = r.Staged && i.rcInstalled()
	if r.Staged {
		r.Steps = append(r.Steps,
			"Review "+stage+" and its daemon_user. Never replace an unrelated rc.d script.",
			"If the destination is absent, run locally: doas install -o root -g wheel -m 0555 "+stage+" "+path,
			fmt.Sprintf("Before enabling, verify sha256 -q %s equals %x. Stop if it differs.", path, sha256.Sum256([]byte(i.script()))),
			"Enable at boot: doas rcctl enable "+i.name,
			"Start: doas rcctl start "+i.name,
			"Check services here, then test the inventory read from the reader. If only one broker was restarted, restart its peer and test again. For removal use doas rcctl stop "+i.name+" and doas rcctl disable "+i.name+".")
		if !r.Installed {
			r.Message = "Service prepared only. Complete the local OpenBSD administrator steps and check services."
		}
	}
	if !executable(i.netd) {
		r.Message = "Place the ndx-netd executable next to ndx-setup before installation."
	}
	return r
}

func (i installation) rcStage() error {
	if i.owner {
		d := i.file("inv")
		if err := os.Mkdir(d, 0700); err != nil && !os.IsExist(err) {
			return err
		}
		if !private(d, os.ModeDir|0700) {
			return errors.New("the inventory socket directory must be private")
		}
		if err := i.prepareIngress(filepath.Join(d, "example.sock")); err != nil {
			return err
		}
	}
	if err := publish(i.file(i.name), []byte(i.script())); err != nil {
		return err
	}
	return publish(i.file("enabled"), []byte(i.name))
}

// Inspect the supervisor's exclusive lock. A script on disk alone is never
// proof that a broker is running or that the signed generation was loaded.
func (i installation) supervisorActive() (bool, error) {
	if !private(i.file("enabled"), 0600) {
		return false, errors.New("service marker unavailable")
	}
	f, err := os.Open(i.file("enabled"))
	if err != nil {
		return false, err
	}
	defer f.Close()
	err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return true, nil
	}
	return false, err
}

func (i installation) rcApply(ctx context.Context, action, peer string, r *Report) error {
	if action == "stop" {
		return i.rcStop(ctx, r)
	}
	if action == "install" {
		if !executable(i.setup) || !executable(i.netd) {
			return errors.New("keep trusted executable copies of ndx-setup and ndx-netd together without group or public write access")
		}
		if _, _, err := i.credentials(peer, !r.Staged); err != nil {
			return err
		}
		if err := i.rcStage(); err != nil {
			return err
		}
		*r = i.rcPreview()
		return nil
	}
	if !r.Installed {
		return errors.New("complete the administrator steps and verify the installed rc.d script matches this profile")
	}
	if action != "test" && action != "check" && action != "restart" {
		return errors.New("unknown service action")
	}
	active, err := i.supervisorActive()
	if err != nil || !active {
		return fmt.Errorf("no running supervisor detected. Check doas rcctl check %s and use doas rcctl start %s", i.name, i.name)
	}
	device, generation, err := i.credentials(peer, false)
	if err != nil {
		return err
	}
	if action == "restart" {
		request := i.file("restart")
		if err := publish(request, []byte(i.name)); err != nil {
			return err
		}
		if !pollService(ctx, func() bool { _, err := os.Lstat(request); return os.IsNotExist(err) }) {
			return fmt.Errorf("restart was not acknowledged. Check doas rcctl check %s", i.name)
		}
	}
	if i.owner && !pollService(ctx, func() bool { return socketAlive(ctx, i.file("inv/example.sock")) }) {
		return errors.New("the inventory example is unavailable. Restart the service and check its socket directory")
	}
	return i.checkBroker(ctx, action, peer, device, generation, r)
}

func pollService(ctx context.Context, ready func() bool) bool {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()
	for {
		if ready() {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-ticker.C:
		}
	}
}

func socketAlive(ctx context.Context, path string) bool {
	d := net.Dialer{Timeout: 500 * time.Millisecond}
	conn, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func (i installation) rcStop(ctx context.Context, r *Report) error {
	manual := fmt.Sprintf("Run doas rcctl stop %s and doas rcctl disable %s to remove automatic startup.", i.name, i.name)
	if err := publish(i.file("revoked"), []byte(i.name)); err != nil {
		return fmt.Errorf("could not persist the stop request. %s", manual)
	}
	if !pollService(ctx, func() bool {
		active, err := i.supervisorActive()
		if err != nil || active {
			return false
		}
		for _, socket := range []string{"broker.sock", "inv/example.sock"} {
			if _, e := os.Lstat(i.file(socket)); !os.IsNotExist(e) {
				return false
			}
		}
		return true
	}) {
		return fmt.Errorf("could not verify shutdown. Access may still work. %s", manual)
	}
	r.Running, r.Reachable = false, false
	r.Message = "The supervisor stopped and this profile now refuses service startup. " + manual
	return nil
}
