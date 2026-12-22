// SPDX-License-Identifier: Apache-2.0

// Command ndx-relay serves opaque encrypted WireGuard datagrams over WSS.
package main

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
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
func run(args []string) error {
	if len(args) == 1 && args[0] == "--version" {
		fmt.Println("ndx-relay", version.Version)
		return nil
	}
	if len(args) == 0 || args[0] != "serve" {
		return errors.New("usage: ndx-relay --version | serve --listen :8443 --tls-cert FILE --tls-key FILE --pin HEX --network HEX --trust FILE")
	}
	f := flag.NewFlagSet("serve", flag.ContinueOnError)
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
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(stop)
	go func() { <-stop; server.Drain(1); server.Close(); l.Close() }()
	return server.Serve(l, cert)
}
func main() {
	if e := run(os.Args[1:]); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
