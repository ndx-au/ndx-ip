// SPDX-License-Identifier: Apache-2.0

package broker

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

type socket struct {
	*net.UnixListener
	uid  int
	path string
	info os.FileInfo
	once sync.Once
}

func (l *socket) Accept() (net.Conn, error) {
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			return nil, err
		}
		if allowed(c, l.uid) {
			return c, nil
		}
		c.Close()
	}
}
func (l *socket) Close() error {
	err := l.UnixListener.Close()
	l.once.Do(func() {
		if cur, e := os.Lstat(l.path); e == nil && os.SameFile(l.info, cur) {
			os.Remove(l.path)
		}
	})
	return err
}

// ListenUnix publishes a locked socket in a trusted daemon-owned directory.
// The client UID may have search permission but must not control the directory.
func ListenUnix(path string, uid int) (net.Listener, error) {
	if uid < 0 || !filepath.IsAbs(path) {
		return nil, denied
	}
	dir := filepath.Dir(path)
	d, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	info, err := d.Stat()
	if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return nil, denied
	}
	if err = syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, err
	}
	if old, err := os.Lstat(path); err == nil {
		if old.Mode()&os.ModeSocket == 0 || int(old.Sys().(*syscall.Stat_t).Uid) != uid {
			return nil, denied
		}
		c, err := net.DialTimeout("unix", path, time.Second)
		if err == nil {
			c.Close()
			return nil, syscall.EADDRINUSE
		}
		if !errors.Is(err, syscall.ECONNREFUSED) {
			return nil, err
		}
		cur, err := os.Lstat(path)
		if err != nil || !os.SameFile(old, cur) {
			return nil, denied
		}
		if err = os.Remove(path); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	// Bind in a private directory so no client can connect before chmod.
	stage, err := os.MkdirTemp(dir, ".s")
	if err != nil {
		return nil, err
	}
	defer os.Remove(stage)
	tmp := filepath.Join(stage, "s")
	u, err := net.ListenUnix("unix", &net.UnixAddr{Name: tmp, Net: "unix"})
	if err != nil {
		return nil, err
	}
	u.SetUnlinkOnClose(false)
	defer os.Remove(tmp)
	if err = os.Chmod(tmp, 0600); err == nil && uid != os.Geteuid() {
		err = os.Chown(tmp, uid, -1)
	}
	if err == nil {
		info, err = os.Lstat(tmp)
	}
	if err == nil {
		err = os.Link(tmp, path)
	}
	if err != nil {
		u.Close()
		return nil, err
	}
	return &socket{UnixListener: u, uid: uid, path: path, info: info}, nil
}
