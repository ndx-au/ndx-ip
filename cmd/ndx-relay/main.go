// SPDX-License-Identifier: Apache-2.0

// Command ndx-relay serves opaque encrypted WireGuard datagrams over WSS.
package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/internal/version"
	"github.com/ndx-au/ndx-ip/relay"
)

func id(s string) (w.ID, error) {
	b, e := hex.DecodeString(s)
	if e != nil || len(b) != 32 {
		return w.ID{}, errors.New("expected 32-byte hexadecimal ID")
	}
	return w.ID(b), nil
}

func run(ctx context.Context, args []string) error {
	return runWith(ctx, args, os.Stdout, nil)
}

func runWith(ctx context.Context, args []string, out io.Writer, onListen func(net.Addr)) error {
	if len(args) == 1 && args[0] == "--version" {
		fmt.Fprintln(out, "ndx-relay", version.Version)
		return nil
	}
	if len(args) == 0 || args[0] != "serve" {
		return errors.New("usage: ndx-relay --version | serve --listen :8443 --tls-cert FILE --tls-key FILE --pin HEX --network HEX --trust FILE")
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
	if e := f.Parse(args[1:]); e != nil {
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
	cert, e := tls.LoadX509KeyPair(*certPath, *keyPath)
	if e != nil {
		return e
	}
	leaf, e := x509.ParseCertificate(cert.Certificate[0])
	if e != nil {
		return e
	}
	if sha256.Sum256(leaf.RawSubjectPublicKeyInfo) != pin {
		return errors.New("certificate pin mismatch")
	}
	file, e := os.Open(*trustPath)
	if e != nil {
		return e
	}
	defer file.Close()
	var trust relay.Trust
	dec := json.NewDecoder(file)
	dec.DisallowUnknownFields()
	if e = dec.Decode(&trust); e != nil {
		return e
	}
	var extra any
	if e = dec.Decode(&extra); !errors.Is(e, io.EOF) {
		return errors.New("trailing data in trust file")
	}
	server, e := relay.NewServer(relay.ServerConfig{Network: network, Pin: pin, Trust: trust, MaxConnections: *limit})
	if e != nil {
		return e
	}
	defer server.Close()
	l, e := net.Listen("tcp", *listen)
	if e != nil {
		return e
	}
	defer l.Close()
	if onListen != nil {
		onListen(l.Addr())
	}
	stop := context.AfterFunc(ctx, func() {
		server.Drain(1)
		server.Close()
		l.Close()
	})
	defer stop()
	err := server.Serve(l, cert)
	if ctx.Err() != nil && (err == nil || errors.Is(err, net.ErrClosed) || errors.Is(err, http.ErrServerClosed)) {
		return nil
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
