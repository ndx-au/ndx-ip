// SPDX-License-Identifier: Apache-2.0

// Command ndx-ipd serves one network and one local DNS viewer.
package main

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	d "github.com/miekg/dns"
	"github.com/ndx-au/ndx-ip/core/crypto"
	"github.com/ndx-au/ndx-ip/core/identity"
	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/directory/consensus"
	"github.com/ndx-au/ndx-ip/directory/dns"
	"github.com/ndx-au/ndx-ip/directory/snapshot"
	"github.com/ndx-au/ndx-ip/directory/state"
	"github.com/ndx-au/ndx-ip/enrollment"
	"github.com/ndx-au/ndx-ip/internal/telemetry"
	"github.com/ndx-au/ndx-ip/internal/version"
)

type bootstrap struct {
	Mappings          []enrollment.Mapping
	Pin               enrollment.Pin
	DirectorySeed     []byte
	CA                string
	Admins            []string
	Viewers           map[string]string
	Voters            map[uint64]string
	DNSViewer, Suffix string
	DNSStaleGrace     uint32
	Records           [][]byte
}

var (
	invalid          = errors.New("invalid directory configuration")
	privateBootstrap = errors.New("private owner-only 0600 regular bootstrap file required")
)

func loadBootstrap(path string, expectedUID int) (bootstrap, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return bootstrap{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return bootstrap{}, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || !ok || int(stat.Uid) != expectedUID {
		return bootstrap{}, privateBootstrap
	}
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	var b bootstrap
	if err := dec.Decode(&b); err != nil {
		return bootstrap{}, invalid
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return bootstrap{}, invalid
	}
	return b, nil
}

func digest(s string) ([32]byte, error) {
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != 32 || [32]byte(raw) == ([32]byte{}) {
		return [32]byte{}, invalid
	}
	return [32]byte(raw), nil
}

func run(ctx context.Context, args []string) error {
	return runWith(ctx, args, os.Stderr)
}

func runWith(ctx context.Context, args []string, logOut io.Writer) error {
	if len(args) == 1 && args[0] == "--version" {
		fmt.Println("ndx-ipd", version.Version)
		return nil
	}
	if len(args) == 0 || args[0] != "serve" {
		return errors.New("usage: ndx-ipd serve --help | --version")
	}
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	mode := fs.Int("mode", 1, "1 for single writer, 2 for Raft")
	dir := fs.String("data-dir", "", "durable directory")
	listen := fs.String("listen", "[::1]:9443", "HTTPS address")
	local := fs.String("dns-listen", "", "IPv6 loopback DNS address (empty disables)")
	crt := fs.String("tls-cert", "", "certificate chain PEM")
	key := fs.String("tls-key", "", "private key PEM")
	var config string
	fs.StringVar(&config, "bootstrap", "", "private bootstrap JSON")
	fs.StringVar(&config, "bundle", "", "alias for --bootstrap")
	id := fs.Uint64("raft-id", 0, "local voter ID")
	peers := fs.String("raft-peers", "", "comma-separated id=host:port entries")
	join := fs.Bool("raft-join", false, "join an existing Mode 2 cluster as a replacement voter")
	logFormat, logLevel := telemetry.AddLogFlags(fs)
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	logger, err := telemetry.NewLogger(telemetry.LogConfig{
		Format: *logFormat,
		Level:  *logLevel,
		Daemon: "ndx-ipd",
		Output: logOut,
	})
	if err != nil {
		return err
	}
	if fs.NArg() != 0 || *dir == "" || config == "" || (*mode != 1 && *mode != 2) || *mode == 1 && (*id != 0 || *peers != "" || *join) {
		return invalid
	}
	b, err := loadBootstrap(config, os.Geteuid())
	if err != nil {
		return err
	}
	if b.Pin.OnlineMode != w.Mode(*mode) {
		return invalid
	}
	ca := x509.NewCertPool()
	if !ca.AppendCertsFromPEM([]byte(b.CA)) {
		return invalid
	}
	api, signer, err := b.authorize()
	if err != nil {
		return err
	}
	cfg, certs, err := consensus.ReloadingTLS(*crt, *key, ca)
	if err != nil {
		return err
	}
	api.CertExpiry = certs.NotAfterUnix
	api.RaftID = *id
	api.Logger = logger
	var link *consensus.HTTPS
	var ids []uint64
	if *mode == 2 {
		cert, err := cfg.GetCertificate(nil)
		if err != nil {
			return err
		}
		link = &consensus.HTTPS{ID: *id, Config: cfg, Hosts: map[uint64]string{}, Pins: map[uint64][32]byte{}}

		used := map[[32]byte]bool{}
		for _, part := range strings.Split(*peers, ",") {
			num, host, _ := strings.Cut(part, "=")
			n, err := strconv.ParseUint(num, 10, 64)
			if err != nil {
				return invalid
			}
			name, port, splitErr := net.SplitHostPort(host)
			numPort, portErr := strconv.ParseUint(port, 10, 16)
			if splitErr != nil || name == "" || portErr != nil || numPort == 0 || strings.ContainsAny(host, "/@?#") {
				return invalid
			}
			h, err := digest(b.Voters[n])
			if err != nil || used[h] {
				return invalid
			}
			used[h] = true
			link.Hosts[n] = host
			link.Pins[n] = h
			ids = append(ids, n)
		}
		if len(ids) != len(b.Voters) || cert.Leaf == nil || sha256.Sum256(cert.Leaf.RawSubjectPublicKeyInfo) != link.Pins[*id] {
			return invalid
		}
	}
	if err = os.MkdirAll(*dir, 0700); err != nil {
		return err
	}
	store, err := state.Open(filepath.Join(*dir, "directory.db"), b.Pin, signer, b.Mappings...)
	if err != nil {
		return err
	}
	defer store.Close()
	api.Store = store
	api.Writer = consensus.Single{Store: store}
	mux := http.NewServeMux()
	mux.Handle("/v3/", api)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var voter *consensus.Node
	if *mode == 2 {
		raftPath := filepath.Join(*dir, "raft.db")
		if *join {
			existing := make([]uint64, 0, len(ids))
			for _, v := range ids {
				if v != *id {
					existing = append(existing, v)
				}
			}
			voter, err = consensus.StartJoin(raftPath, *id, existing, store, link)
		} else {
			voter, err = consensus.Start(raftPath, *id, ids, store, link)
		}
		if err != nil {
			return err
		}
		defer voter.Close()
		voter.SetAdminHandler(func(admins [][32]byte) {
			_ = api.SetAdmins(admins)
		})
		link.Node = voter
		api.Writer = voter
		api.Leader = voter.Leader
		api.AppliedIndex = voter.AppliedIndex
		mux.Handle("/raft", link)
		logger.Info("raft voter initialized", slog.Uint64("raft_id", *id), slog.Bool("join", *join), slog.Int("peers", len(ids)))
	}
	failures := make(chan error, 4)
	if len(b.Records) > 0 && store.Generation() == 0 {
		initialize := func() error {
			return api.Writer.Submit(ctx, state.Mutation{At: uint64(time.Now().Unix()), Records: b.Records})
		}
		if voter == nil {
			if err = initialize(); err != nil {
				logger.Error("initial bootstrap submission failed", slog.String("error", err.Error()))
				return err
			}
			logger.Info("initial bootstrap records committed", slog.Uint64("generation", store.Generation()))
		} else {
			go func() {
				for store.Generation() == 0 {
					select {
					case <-ctx.Done():
						return
					case <-time.After(100 * time.Millisecond):
					}
					if voter.Leader() == *id {
						logger.Info("raft leader initializing bootstrap records", slog.Uint64("raft_id", *id))
						if err := initialize(); err != nil && store.Generation() == 0 {
							logger.Error("raft bootstrap submission failed", slog.String("error", err.Error()))
							failures <- err
						}
						return
					}
				}
			}()
		}
	}
	if *local != "" {
		host, _, err := net.SplitHostPort(*local)
		if err != nil || !net.ParseIP(host).IsLoopback() {
			return invalid
		}
		viewer, err := identity.ParseDeviceID(b.DNSViewer)
		if err != nil {
			return err
		}
		resolver, err := dns.New(b.Pin, w.ID(viewer), b.Suffix, net.ParseIP(host), time.Duration(b.DNSStaleGrace)*time.Second)
		if err != nil {
			return err
		}
		go func() {
			for ctx.Err() == nil {
				err := api.Subscribe(ctx, w.ID(viewer), b.Pin.Generation, func(raw [][]byte) error { return resolver.Install(raw, uint64(time.Now().Unix())) })
				var cause *w.Error
				if errors.As(err, &cause) && (cause.Code == w.REVOKED || cause.Code == w.DENIED || cause.Code == w.EQUIVOCATION) {
					resolver.Invalidate()
				}
				if err != nil && ctx.Err() == nil {
					logger.Warn("local dns view subscription interrupted", slog.String("error", err.Error()))
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Second):
				}
			}
		}()
		for _, network := range []string{"tcp6", "udp6"} {
			server := &d.Server{Addr: *local, Net: network, Handler: resolver}
			defer server.Shutdown()
			go func() { failures <- server.ListenAndServe() }()
		}
		logger.Info("local dns listener started", slog.String("dns_listen", *local))
	}
	logger.Info("directory server starting", slog.Int("mode", *mode), slog.String("listen", *listen), slog.Uint64("raft_id", *id), slog.Uint64("generation", store.Generation()))
	srv := &http.Server{Addr: *listen, Handler: mux, TLSConfig: cfg, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: time.Minute}
	defer srv.Close()
	go func() { failures <- srv.ListenAndServeTLS("", "") }()
	select {
	case <-ctx.Done():
		logger.Info("directory server shutting down", slog.Int("mode", *mode))
		return nil
	case err := <-failures:
		logger.Error("directory server failed", slog.String("error", err.Error()))
		return err
	}
}
func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func (b bootstrap) authorize() (*snapshot.API, crypto.KeyPair, error) {
	signer, err := crypto.NewEd25519FromSeed(b.DirectorySeed)
	if err != nil || w.Digest("KEYS", signer.Public()) != b.Pin.Directory || len(b.Admins) == 0 {
		return nil, crypto.KeyPair{}, invalid
	}
	api := &snapshot.API{Mode: b.Pin.OnlineMode, Admins: map[[32]byte]bool{}, Viewers: map[[32]byte]w.ID{}}
	for _, s := range b.Admins {
		h, err := digest(s)
		if err != nil || api.Admins[h] {
			return nil, crypto.KeyPair{}, invalid
		}
		api.Admins[h] = true
	}
	for s, dev := range b.Viewers {
		h, err := digest(s)
		v, e := identity.ParseDeviceID(dev)
		if _, exists := api.Viewers[h]; err != nil || e != nil || exists || v == (identity.DeviceID{}) {
			return nil, crypto.KeyPair{}, invalid
		}
		api.Viewers[h] = w.ID(v)
	}
	if api.Mode == 1 && len(b.Voters) != 0 || api.Mode == 2 && (len(b.Voters) < 3 || len(b.Voters) > 6) {
		return nil, crypto.KeyPair{}, invalid
	}
	used := map[[32]byte]bool{}
	for id, s := range b.Voters {
		h, err := digest(s)
		if id == 0 || err != nil || used[h] {
			return nil, crypto.KeyPair{}, invalid
		}
		used[h] = true
	}
	return api, signer, nil
}
