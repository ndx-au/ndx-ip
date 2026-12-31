// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
)

// Supervise runs under rc.d's unprivileged daemon_user. It has no web
// listener, never loads the issuer profile and never invokes rcctl or doas.
func Supervise(ctx context.Context, dir, role string) error {
	if runtime.GOOS != "openbsd" || !filepath.IsAbs(dir) || filepath.Base(dir) != "runtime" {
		return errors.New("supervise requires an absolute OpenBSD runtime directory")
	}
	i, err := newInstallation(filepath.Dir(dir), role)
	if err != nil {
		return err
	}
	if !i.rcPreview().Installed {
		return errors.New("the installed rc.d script and staged service must match this profile")
	}
	return i.supervise(ctx)
}

func (i installation) supervise(ctx context.Context) error {
	if !private(i.dir, os.ModeDir|0700) || !private(i.file("enabled"), 0600) || !executable(i.netd) || !executable(i.setup) {
		return errors.New("check the private runtime directory, service marker and trusted executables")
	}
	marker, err := os.Open(i.file("enabled"))
	if err != nil {
		return err
	}
	defer marker.Close()
	if err = syscall.Flock(int(marker.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("could not lock the service marker. Check for a running supervisor")
	}
	for ctx.Err() == nil {
		if _, err := os.Lstat(i.file("revoked")); !os.IsNotExist(err) {
			return errors.New("service disabled by a withdrawal")
		}
		// The wizard atomically replaces view.cbor last. Capture the inode
		// before launching to detect even an update concurrent with startup.
		view, err := os.Lstat(i.file("view.cbor"))
		if err != nil {
			return err
		}
		var dev device
		if !readPrivateJSON(i.file("device.json"), &dev) || len(dev.Endpoints) != 1 || !private(i.file("pin.json"), 0600) {
			return errors.New("device removed or runtime state incomplete")
		}
		restart, err := i.serveGeneration(ctx, view)
		if !restart {
			return err
		}
	}
	return nil
}

func (i installation) serveGeneration(ctx context.Context, view os.FileInfo) (bool, error) {
	ctx, stop := context.WithCancel(ctx)
	exited := make(chan error, 2)
	children := 0
	defer func() {
		stop()
		for ; children > 0; children-- {
			<-exited
		}
	}()
	start := func(bin string, args ...string) error {
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
		cmd.WaitDelay = 2 * time.Second
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			return err
		}
		children++
		go func() { exited <- cmd.Wait() }()
		return nil
	}
	args := []string{"serve", "--socket", i.file("broker.sock"), "--state", i.file("device.json"), "--bundle", i.file("view.cbor")}
	if i.owner {
		if err := start(i.setup, "inventory", "-socket", i.file("inv/example.sock")); err != nil {
			return false, err
		}
		args = append(args, "--ingress", i.file("ingress.json"))
	}
	if err := start(i.netd, args...); err != nil {
		return false, err
	}
	if err := os.Remove(i.file("restart")); err != nil && !os.IsNotExist(err) {
		return false, err
	}
	ticker := time.NewTicker(350 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return false, nil
		case err := <-exited:
			children--
			if ctx.Err() != nil {
				return false, nil
			}
			return false, fmt.Errorf("a service process exited unexpectedly (%v). Check the broker and inventory logs", err)
		case <-ticker.C:
			if _, err := os.Lstat(i.file("revoked")); !os.IsNotExist(err) {
				return false, nil
			}
			current, err := os.Lstat(i.file("view.cbor"))
			if err != nil {
				return false, err
			}
			if !os.SameFile(view, current) || private(i.file("restart"), 0600) {
				return true, nil
			}
		}
	}
}
