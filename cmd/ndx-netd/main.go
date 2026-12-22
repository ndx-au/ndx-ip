// SPDX-License-Identifier: Apache-2.0

// Command ndx-netd serves one enrolled principal over local IPC.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/ndx-au/ndx-ip/broker"
	"github.com/ndx-au/ndx-ip/core/identity"
	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/directory/consensus"
	"github.com/ndx-au/ndx-ip/directory/snapshot"
	"github.com/ndx-au/ndx-ip/enrollment"
	"github.com/ndx-au/ndx-ip/internal/version"
	"github.com/ndx-au/ndx-ip/overlay/transport"
)

type state struct {
	DeviceID              string
	WG, TLS               []byte
	Pin                   enrollment.Pin
	Endpoints             map[string]netip.AddrPort
	Port                  uint16
	Stream, CA, Cert, Key string
}

func save(path string, s state) error {
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	f, err := os.CreateTemp(dir.Name(), ".state-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = json.NewEncoder(f).Encode(s); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	return dir.Sync()
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "ndx-netd:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 1 && args[0] == "--version" {
		fmt.Println("ndx-netd", version.Version)
		return nil
	}
	usage := errors.New("use serve --socket PATH --state FILE [--bundle FILE] [--uid UID]")
	if len(args) == 0 || args[0] != "serve" {
		return usage
	}
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	socket := flags.String("socket", "", "absolute socket path")
	path := flags.String("state", "", "private device state")
	bundle := flags.String("bundle", "", "signed Mode 0 bundle")
	uid := flags.Int("uid", os.Geteuid(), "authorized client UID")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if *path == "" || *socket == "" || flags.NArg() != 0 {
		return usage
	}
	for _, name := range []string{filepath.Dir(*path), *path} {
		info, err := os.Lstat(name)
		if err != nil {
			return err
		}
		if info.Mode().Perm()&0077 != 0 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() || (name == *path && !info.Mode().IsRegular()) {
			return errors.New("private state file and directory required")
		}
	}
	lock, err := os.OpenFile(*path+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err
	}
	raw, err := os.ReadFile(*path)
	if err != nil {
		return err
	}
	var s state
	if json.Unmarshal(raw, &s) != nil {
		return errors.New("invalid state")
	}
	id, err := identity.ParseDeviceID(s.DeviceID)
	if err != nil {
		return err
	}
	cfg := transport.Config{
		Device: w.ID(id), WG: s.WG, TLS: s.TLS, Pin: s.Pin, Port: s.Port,
		Endpoints: map[w.ID]netip.AddrPort{},
		Persist: func(p enrollment.Pin) error {
			s.Pin = p
			return save(*path, s)
		},
	}
	for peer, ep := range s.Endpoints {
		dev, err := identity.ParseDeviceID(peer)
		if err != nil {
			return err
		}
		cfg.Endpoints[w.ID(dev)] = ep
	}
	serve := func(ctx context.Context, e *transport.Engine) error {
		l, err := broker.ListenUnix(*socket, *uid)
		if err != nil {
			return err
		}
		return broker.New(e).Serve(ctx, l)
	}
	if s.Pin.OnlineMode == 0 {
		if *bundle == "" || s.Stream != "" {
			return usage
		}
		data, err := os.ReadFile(*bundle)
		if err != nil {
			return err
		}
		e, err := transport.Open(cfg, data)
		if err != nil {
			return err
		}
		defer e.Close()
		return serve(ctx, e)
	}
	if *bundle != "" {
		return usage
	}
	return follow(ctx, s, cfg, serve)
}

func follow(ctx context.Context, s state, cfg transport.Config, serve func(context.Context, *transport.Engine) error) error {
	u, err := url.Parse(s.Stream)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return errors.New("invalid directory stream")
	}
	cert, err := tls.LoadX509KeyPair(s.Cert, s.Key)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	pem, err := os.ReadFile(s.CA)
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		return errors.New("invalid CA")
	}
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: consensus.TLS(cert, roots), ForceAttemptHTTP2: true,
			ResponseHeaderTimeout: 15 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()
	stream, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	var engine *transport.Engine
	err = snapshot.Follow(stream, client, s.Stream, func(view [][]byte) error {
		if engine != nil {
			return engine.ApplyView(view)
		}
		e, err := transport.OpenView(cfg, view)
		if err != nil {
			return err
		}
		engine = e
		go func() { done <- serve(stream, e); cancel() }()
		return nil
	})
	if engine != nil {
		cancel()
		engine.Close()
		if e := <-done; e != nil {
			return e
		}
	}
	if ctx.Err() != nil {
		return nil
	}
	return err
}
