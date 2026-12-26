// SPDX-License-Identifier: Apache-2.0

// Command ndx-relay serves opaque encrypted WireGuard datagrams over WSS.
package main

import (
	"context"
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
	"strings"
	"syscall"
	"time"

	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/internal/telemetry"
	"github.com/ndx-au/ndx-ip/internal/tlsreload"
	"github.com/ndx-au/ndx-ip/internal/version"
	"github.com/ndx-au/ndx-ip/relay"
)

func id(s string) (w.ID, error) {
	b, e := hex.DecodeString(strings.TrimSpace(s))
	if e != nil || len(b) != 32 {
		return w.ID{}, errors.New("expected 32-byte hexadecimal ID")
	}
	return w.ID(b), nil
}

type spkiListFlag []w.ID

func (f *spkiListFlag) String() string {
	parts := make([]string, len(*f))
	for i, v := range *f {
		parts[i] = hex.EncodeToString(v[:])
	}
	return strings.Join(parts, ",")
}

func (f *spkiListFlag) Set(val string) error {
	for _, raw := range strings.Split(val, ",") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return errors.New("empty diagnostics SPKI entry")
		}
		parsed, err := id(raw)
		if err != nil {
			return fmt.Errorf("invalid diagnostics SPKI: %w", err)
		}
		*f = append(*f, parsed)
	}
	return nil
}

type runOptions struct {
	out          io.Writer
	errOut       io.Writer
	onListen     func(net.Addr)
	reloadCh     <-chan struct{}
	onReload     func(error)
	drainTimeout time.Duration
}

func loadTrustFile(path string) (relay.Trust, error) {
	file, err := os.Open(path)
	if err != nil {
		return relay.Trust{}, err
	}
	defer file.Close()
	var trust relay.Trust
	dec := json.NewDecoder(file)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&trust); err != nil {
		return relay.Trust{}, err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return relay.Trust{}, errors.New("trailing data in trust file")
	}
	return trust, nil
}

func loadCertPool(path string) (*x509.CertPool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		return nil, errors.New("invalid diagnostics CA PEM")
	}
	return pool, nil
}

func run(ctx context.Context, args []string) error {
	return runWithOptions(ctx, args, runOptions{out: os.Stdout})
}

func runWith(ctx context.Context, args []string, out io.Writer, onListen func(net.Addr)) error {
	return runWithOptions(ctx, args, runOptions{out: out, onListen: onListen})
}

func runWithOptions(ctx context.Context, args []string, opts runOptions) error {
	if opts.out == nil {
		opts.out = os.Stdout
	}
	if opts.errOut == nil {
		opts.errOut = os.Stderr
	}
	if opts.drainTimeout <= 0 {
		opts.drainTimeout = 3 * time.Second
	}
	if len(args) == 1 && args[0] == "--version" {
		fmt.Fprintln(opts.out, "ndx-relay", version.Version)
		return nil
	}
	if len(args) == 0 || args[0] != "serve" {
		return errors.New("usage: ndx-relay --version | serve --listen :8443 --tls-cert FILE --tls-key FILE --pin HEX --network HEX --trust FILE [--diagnostics-spki HEX[,HEX...]] [--diagnostics-ca FILE] [--log-format text|json] [--log-level debug|info|warn|error]")
	}
	f := flag.NewFlagSet("serve", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	listen := f.String("listen", ":8443", "TCP listen address")
	certPath := f.String("tls-cert", "", "PEM server certificate")
	keyPath := f.String("tls-key", "", "PEM server key")
	pinText := f.String("pin", "", "server SPKI SHA-256 in hex")
	networkText := f.String("network", "", "network ID in hex")
	trustPath := f.String("trust", "", "public relay.Trust JSON snapshot")
	limit := f.Int("max-connections", 1024, "maximum simultaneous connections")
	var diagSPKIs spkiListFlag
	f.Var(&diagSPKIs, "diagnostics-spki", "allowlisted client SPKI SHA-256 hex for /diagnostics and /metrics (comma-separated or repeatable)")
	diagCAPath := f.String("diagnostics-ca", "", "optional PEM CA bundle for /diagnostics and /metrics client certificates")
	logFormat, logLevel := telemetry.AddLogFlags(f)
	if e := f.Parse(args[1:]); e != nil {
		return e
	}
	logger, e := telemetry.NewLogger(telemetry.LogConfig{
		Format: *logFormat,
		Level:  *logLevel,
		Daemon: "ndx-relay",
		Output: opts.errOut,
	})
	if e != nil {
		return e
	}
	if f.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	pin, e := id(*pinText)
	if e != nil {
		return e
	}
	network, e := id(*networkText)
	if e != nil {
		return e
	}
	certs, e := tlsreload.NewPinned(*certPath, *keyPath, [32]byte(pin))
	if e != nil {
		return e
	}
	var diagCAs *x509.CertPool
	if *diagCAPath != "" {
		diagCAs, e = loadCertPool(*diagCAPath)
		if e != nil {
			return e
		}
	}
	trust, e := loadTrustFile(*trustPath)
	if e != nil {
		return e
	}
	if e := trust.Validate(network, pin, uint64(time.Now().Unix())); e != nil {
		return e
	}
	server, e := relay.NewServer(relay.ServerConfig{
		Network:          network,
		Pin:              pin,
		Trust:            trust,
		MaxConnections:   *limit,
		DiagnosticsSPKIs: []w.ID(diagSPKIs),
		DiagnosticsCAs:   diagCAs,
		CertNotAfter:     certs.NotAfterUnix,
	})
	if e != nil {
		return e
	}
	defer server.Close()
	l, e := net.Listen("tcp", *listen)
	if e != nil {
		return e
	}
	defer l.Close()

	// Wire SIGHUP and optional testable reload hook for atomic --trust reload.
	reloadDone := make(chan struct{})
	sighup := make(chan os.Signal, 1)
	signal.Notify(sighup, syscall.SIGHUP)
	defer func() {
		signal.Stop(sighup)
		close(reloadDone)
	}()
	reloadTrust := func() {
		next, err := loadTrustFile(*trustPath)
		if err != nil {
			server.RecordReloadError(err)
			logger.Warn("trust reload failed", slog.String("error", err.Error()))
			if opts.onReload != nil {
				opts.onReload(err)
			}
			return
		}
		err = server.ReloadTrust(next)
		if err != nil {
			logger.Warn("trust reload rejected", slog.String("error", err.Error()))
		} else {
			diag := server.Diagnostics()
			logger.Info("trust reloaded", slog.Uint64("trust_revision", diag.TrustRevision), slog.Int("active_sessions", diag.ActiveSessions))
		}
		if opts.onReload != nil {
			opts.onReload(err)
		}
	}
	go func() {
		for {
			select {
			case <-reloadDone:
				return
			case <-ctx.Done():
				return
			case <-sighup:
				reloadTrust()
			case _, ok := <-opts.reloadCh:
				if !ok {
					opts.reloadCh = nil
					continue
				}
				reloadTrust()
			}
		}
	}()

	logger.Info("relay starting", slog.String("listen", l.Addr().String()), slog.Int("max_connections", *limit), slog.Int("diagnostics_spkis", len(diagSPKIs)))
	if opts.onListen != nil {
		opts.onListen(l.Addr())
	}
	stop := context.AfterFunc(ctx, func() {
		logger.Info("relay draining", slog.Duration("drain_timeout", opts.drainTimeout))
		drainCtx, drainCancel := context.WithTimeout(context.Background(), opts.drainTimeout)
		server.DrainAndWait(drainCtx, 1)
		drainCancel()
		logger.Info("relay shutting down")
		server.Close()
		l.Close()
	})
	defer stop()
	err := server.ServeTLS(l, certs.GetCertificate)
	if ctx.Err() != nil && (err == nil || errors.Is(err, net.ErrClosed) || errors.Is(err, http.ErrServerClosed)) {
		return nil
	}
	if err != nil {
		logger.Error("relay stopped with error", slog.String("error", err.Error()))
	}
	return err
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if e := run(ctx, os.Args[1:]); e != nil && !errors.Is(e, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
