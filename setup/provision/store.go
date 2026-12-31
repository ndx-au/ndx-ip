// SPDX-License-Identifier: Apache-2.0

package provision

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/ndx-au/ndx-ip/enrollment"
)

func private(path string, dir bool) (*os.File, error) {
	flags := os.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	if dir {
		flags |= syscall.O_DIRECTORY
	}
	f, err := os.OpenFile(path, flags, 0)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || st.IsDir() != dir || (!dir && !st.Mode().IsRegular()) ||
		st.Mode().Perm()&0077 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		f.Close()
		return nil, errPrivate
	}
	return f, nil
}

func lockProfile(dir string) (*os.File, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	f, err := private(dir, true)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("another wizard is using this profile or it cannot be locked")
	}
	return f, nil
}

func clone[T any](v T) (T, error) {
	var out T
	b, err := json.Marshal(v)
	if err == nil {
		err = json.Unmarshal(b, &out)
	}
	return out, err
}

// write replaces a single private file. On platforms without directory fsync
// the file itself is still flushed before the rename.
func write(dir, name string, value any) error {
	data, ok := value.([]byte)
	if !ok {
		var err error
		data, err = json.Marshal(value)
		if err != nil {
			return err
		}
	}
	f, err := os.CreateTemp(dir, ".stage-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(f.Name(), filepath.Join(dir, name)); err != nil {
		return err
	}
	return flush(dir)
}

func flush(dir string) error {
	f, err := private(dir, true)
	if err != nil {
		return err
	}
	defer f.Close()
	err = f.Sync()
	if errors.Is(err, syscall.EINVAL) {
		return nil
	}
	return err
}

func backup(dir string, n *enrollment.Network) error {
	p, shares, err := n.Backup()
	if err != nil {
		return err
	}
	for name, data := range map[string]any{"root.ndx": n.Root, "pin.json": n.Pin, "recovery.json": p} {
		if err = write(dir, name, data); err != nil {
			return err
		}
	}
	for i, s := range shares {
		sealed, key, err := p.SealShare(s)
		clear(s.Data)
		if err != nil {
			return err
		}
		name := fmt.Sprintf("share-%d.json", i+1)
		err = write(dir, name+".key", key)
		clear(key)
		if err != nil {
			return err
		}
		if err = write(dir, name, sealed); err != nil {
			return err
		}
	}
	return nil
}

func (m *Manager) profileDir(role string) string {
	if role == "owner" {
		return filepath.Join(m.dir, "issuer")
	}
	return filepath.Join(m.dir, "member")
}

// Install a complete directory in one rename. Recovery parts are written once,
// so resuming never silently replaces the custodians' copies.
func (m *Manager) initialize(p profile) error {
	tmp, err := os.MkdirTemp(m.dir, ".initialize-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if p.Issuer != nil {
		if err = backup(tmp, p.Issuer); err != nil {
			return err
		}
	}
	if err = write(tmp, "profile.json", p); err != nil {
		return err
	}
	if err = os.Rename(tmp, m.profileDir(p.Role)); err != nil {
		return err
	}
	m.p = p
	m.message = ""
	return flush(m.dir)
}

func (m *Manager) load() error {
	m.p = profile{State: State{Phase: "empty"}}
	for _, role := range []string{"owner", "reader"} {
		dir := m.profileDir(role)
		d, err := private(dir, true)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		d.Close()
		if m.p.Role != "" {
			return errors.New("conflicting setup profiles")
		}
		f, err := private(filepath.Join(dir, "profile.json"), false)
		if err != nil {
			return err
		}
		data, err := io.ReadAll(io.LimitReader(f, 16<<20))
		f.Close()
		if err != nil {
			return err
		}
		var p profile
		if json.Unmarshal(data, &p) != nil || p.Role != role || (p.Issuer != nil) != (role == "owner") ||
			(p.Generation > 0 && (p.Trust.Generation != p.Generation || len(p.Bundle) == 0 || p.Local.DeviceID != p.DeviceID)) {
			return errors.New("invalid setup profile, recover from a trusted operational backup")
		}
		// Earlier preview profiles carried only a key hash. Do not guess
		// a new trust anchor or rewrite their runtime during migration.
		if p.Endpoint.IsValid() && len(p.OwnerCert) == 0 {
			return errors.New("this preview profile lacks the owner certificate. Preserve its files and start both devices with new -dir paths to pair again")
		}
		m.p = p
	}
	if m.p.Generation == 0 {
		if _, err := os.Lstat(filepath.Join(m.dir, "runtime")); !errors.Is(err, os.ErrNotExist) {
			return errors.New("refusing to overwrite an existing runtime without a matching profile")
		}
		return nil
	}
	return m.stage()
}

// profile.json is the commit point. A crash between the commit and runtime
// staging replays the identical signed generation on the next New.
func (m *Manager) save(p profile) error {
	if err := write(m.profileDir(p.Role), "profile.json", p); err != nil {
		return err
	}
	changed := p.Generation != m.p.Generation
	m.p = p
	m.message = ""
	if changed {
		m.unstaged = true
		return m.stage()
	}
	return nil
}

// An uninstalled profile advances on its own verified history. Once the
// broker has a trust floor it must consume each update before the wizard
// replaces it, even after an interrupted install or a wizard restart.
func (m *Manager) brokerCurrent() bool {
	dir := filepath.Join(m.dir, "runtime")
	path := filepath.Join(dir, "pin.json")
	f, err := private(path, false)
	if errors.Is(err, os.ErrNotExist) {
		if _, err = os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return false
		}
		_, err = os.Lstat(filepath.Join(dir, "enabled"))
		return errors.Is(err, os.ErrNotExist)
	}
	if err != nil {
		return false
	}
	defer f.Close()
	var pin enrollment.Pin
	data, err := io.ReadAll(io.LimitReader(f, 16<<20))
	return err == nil && json.Unmarshal(data, &pin) == nil && !pin.Quarantined &&
		pin.Network == m.p.Trust.Network && pin.Generation == m.p.Generation && pin.Last == m.p.Trust.Last
}

// pin.json belongs to ndx-netd. Never overwrite its independent trust floor.
func (m *Manager) stage() error {
	dir := filepath.Join(m.dir, "runtime")
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	f, err := private(dir, true)
	if err != nil {
		return err
	}
	f.Close()
	if err = write(dir, "device.json", m.p.Local); err != nil {
		return err
	}
	if err = write(dir, "staged-pin.json", m.p.Trust); err != nil {
		return err
	}
	// The service watches this commit marker. An unchanged resume should
	// never cause a restart.
	current, err := private(filepath.Join(dir, "view.cbor"), false)
	if err == nil {
		prior, readErr := io.ReadAll(io.LimitReader(current, int64(len(m.p.Bundle))+1))
		current.Close()
		if readErr != nil {
			return readErr
		}
		if bytes.Equal(prior, m.p.Bundle) {
			m.unstaged = false
			return nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err = write(dir, "view.cbor", m.p.Bundle); err != nil {
		return err
	}
	m.unstaged = false
	return nil
}
