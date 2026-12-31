// SPDX-License-Identifier: Apache-2.0
// Command ndxctl provisions offline Mode 0 networks.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/ndx-au/ndx-ip/core/crypto"
	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/enrollment"
	"github.com/ndx-au/ndx-ip/internal/demo"
	"github.com/ndx-au/ndx-ip/internal/version"
)

const usage = `ndxctl [-dir PRIVATE_DIRECTORY] COMMAND
  init [--recovery]
  recover SHARE1 SHARE2
  site create LABEL SUBNET
  enroll SITE NODE
  grant CLIENT PROVIDER
  bundle build
  bundle verify FILE
  demo [--pipes]`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func read(path string) ([]byte, error) {
	return readLimited(path, enrollment.MaxBundle)
}

func readLimited(path string, limit int) ([]byte, error) {
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil {
		return nil, e
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("expected regular file")
	}
	b, e := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if len(b) > limit {
		return nil, w.Fail(w.LIMIT, "file size")
	}
	return b, e
}

func load(path string, v any) error {
	limit := enrollment.MaxBundle
	if _, ok := v.(*networkState); ok {
		limit = maxState
	}
	b, e := readLimited(path, limit)
	if e != nil {
		return e
	}
	return json.Unmarshal(b, v)
}

func save(path string, v any) error {
	b, ok := v.([]byte)
	if !ok {
		var e error
		b, e = json.Marshal(v)
		if e != nil {
			return e
		}
	}
	if _, ok := v.(*networkState); ok && len(b) > maxState {
		return w.Fail(w.LIMIT, "state size")
	}
	dir := filepath.Dir(path)
	f, e := os.CreateTemp(dir, ".pending-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e != nil {
		return e
	}
	if closeErr != nil {
		return closeErr
	}
	if e = os.Rename(f.Name(), path); e != nil {
		return e
	}
	d, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}

// Allow room for the original state plus a base64-encoded maximum bundle.
const maxState = 3 * enrollment.MaxBundle

type networkState struct {
	enrollment.Network
	// Sequence identifies the pending generation. Omit the bytes once published.
	Pending []byte `json:"pending,omitempty"`
}

func run(args []string) error {
	return runAt(args, uint64(time.Now().Unix()), save)
}

func runAt(args []string, now uint64, persist func(string, any) error) error {
	flags := flag.NewFlagSet("ndxctl", flag.ContinueOnError)
	dir := flags.String("dir", ".ndx", "private state directory")
	show := flags.Bool("version", false, "print version")
	flags.Usage = func() { fmt.Fprintln(os.Stderr, usage) }
	if e := flags.Parse(args); e != nil {
		if errors.Is(e, flag.ErrHelp) {
			return nil
		}
		return e
	}
	if *show {
		fmt.Println("ndxctl", version.Version)
		return nil
	}
	a := flags.Args()
	if len(a) > 0 && a[0] == "demo" {
		return demo.Run(a[1:])
	}
	if len(a) == 0 {
		return errors.New(usage)
	}
	absolute, err := filepath.Abs(*dir)
	if err != nil {
		return err
	}
	path := func(name string) string { return filepath.Join(absolute, name) }
	if a[0] == "init" {
		if len(a) > 2 || len(a) == 2 && a[1] != "--recovery" {
			return errors.New(usage)
		}
		if e := os.Mkdir(absolute, 0700); e != nil {
			return e
		}
	}
	lock, e := os.OpenFile(absolute, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if e != nil {
		return e
	}
	defer lock.Close()
	info, e := lock.Stat()
	if e != nil {
		return e
	}
	if !info.IsDir() || info.Mode().Perm() != 0700 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return errors.New("state directory requires private permissions")
	}
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return e
	}
	state, pinFile := path("state.json"), path("pin.json")
	if a[0] == "init" {
		n, e := enrollment.Init(now)
		if e != nil {
			return e
		}
		if len(a) == 2 {
			p, s, e := n.Backup()
			if e != nil {
				return e
			}
			if e = save(path("root.ndx"), n.Root); e != nil {
				return e
			}
			if e = save(path("recovery.json"), p); e != nil {
				return e
			}
			for i, v := range s {
				file := path(fmt.Sprintf("share-%d.json", i+1))
				sealed, key, err := p.SealShare(v)
				clear(v.Data)
				if err != nil {
					return err
				}
				err = save(file+".key", key)
				clear(key)
				if err != nil {
					return err
				}
				if e = save(file, sealed); e != nil {
					return e
				}
			}
			fmt.Fprintln(os.Stderr, "Separate the three custodians. Store each .key apart from its encrypted share. Back up recovery.json, pin.json and root.ndx independently.")
		}
		if e = save(pinFile, n.Pin); e != nil {
			return e
		}
		return save(state, n)
	}
	if len(a) == 3 && a[0] == "bundle" && a[1] == "verify" {
		var pin enrollment.Pin
		if e = load(pinFile, &pin); e != nil {
			return e
		}
		b, e := read(a[2])
		if e != nil {
			return e
		}
		prior := len(pin.Conflicts)
		if e = enrollment.Verify(&pin, b, now); e != nil {
			if len(pin.Conflicts) > prior {
				return errors.Join(e, save(pinFile, pin))
			}
			return e
		}
		if e = save(pinFile, pin); e != nil {
			return e
		}
		fmt.Println("verified generation", pin.Generation)
		return nil
	}
	var n networkState
	standalone := false
	if e = load(state, &n); e != nil {
		if !errors.Is(e, os.ErrNotExist) || a[0] != "recover" {
			return e
		}
		standalone = true
		if e = load(pinFile, &n.Pin); e != nil {
			return e
		}
		if n.Root, e = read(path("root.ndx")); e != nil {
			return e
		}
	}
	build := len(a) == 2 && a[0] == "bundle" && a[1] == "build"
	if n.Pending != nil && !build {
		return fmt.Errorf("generation %d pending: rerun bundle build before changing state", n.Sequence)
	}
	var result string
	switch {
	case a[0] == "recover" && len(a) == 3:
		var p crypto.Package
		if e = load(path("recovery.json"), &p); e != nil {
			return e
		}
		s := make([]crypto.Share, 2)
		for i, name := range a[1:] {
			var sealed crypto.SealedShare
			if e = load(name, &sealed); e != nil {
				return e
			}
			key, err := read(name + ".key")
			if err != nil {
				return err
			}
			s[i], err = p.OpenShare(sealed, key)
			clear(key)
			if err != nil {
				return err
			}
			defer clear(s[i].Data)
		}
		if e = n.Recover(p, s); e != nil {
			return e
		}
		if standalone {
			defer clear(n.Seed)
			return save(path("restored.key"), n.Seed)
		}
	case len(a) == 4 && a[0] == "site" && a[1] == "create":
		subnet, e := strconv.ParseUint(a[3], 10, 16)
		if e != nil {
			return e
		}
		if e = n.CreateSite(w.Token(a[2]), uint16(subnet), now); e != nil {
			return e
		}
	case len(a) == 3 && a[0] == "enroll":
		id, e := n.Enroll(w.Token(a[1]), w.Token(a[2]), now)
		if e != nil {
			return e
		}
		result = id.String()
	case len(a) == 3 && a[0] == "grant":
		if e = n.Grant(w.Token(a[1]), w.Token(a[2]), now); e != nil {
			return e
		}
	case build:
		if n.Pending == nil {
			n.Pending, e = n.Build(now)
			if e != nil {
				return e
			}
			if e = persist(state, &n); e != nil {
				return e
			}
		} else {
			// A previous attempt may have renamed state but failed its directory sync.
			if e = lock.Sync(); e != nil {
				return e
			}
		}
		name := fmt.Sprintf("bundle-%d.ndx", n.Sequence)
		result = filepath.Join(*dir, name)
		if e = persist(path(name), n.Pending); e != nil {
			return e
		}
		n.Pending = nil
	default:
		return errors.New(usage)
	}
	if e = persist(state, &n); e != nil {
		return e
	}
	if result != "" {
		fmt.Println(result)
	}
	return nil
}
