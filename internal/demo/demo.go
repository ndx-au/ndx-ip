// SPDX-License-Identifier: Apache-2.0

// Package demo runs the two-process, ephemeral NDX-IP practice network.
package demo

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"syscall"
	"time"

	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/enrollment"
	"github.com/ndx-au/ndx-ip/overlay/service"
	"github.com/ndx-au/ndx-ip/overlay/transport"
)

type bootstrap struct {
	Pin             enrollment.Pin
	Bundle, WG, TLS []byte
	Client, Server  w.ID
	Endpoint        netip.AddrPort
	Pipes           bool
}

func inventory(provider w.ID) service.ServiceRef {
	return service.ServiceRef{Provider: provider, Name: "inventory", Action: "read", Protocol: 6, Port: 443, Class: 1}
}

func hasCode(err error, code w.Code) bool {
	var e *w.Error
	return errors.As(err, &e) && e.Code == code
}

// Run dispatches the CLI command, including its private child process.
func Run(args []string) error {
	if len(args) == 1 && args[0] == "--client" {
		return demoClient()
	}
	pipes := len(args) == 1 && args[0] == "--pipes"
	if len(args) > 0 && !pipes {
		return errors.New("usage: demo [--pipes]")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return Practice(ctx, pipes, func(string) error { return nil })
}

// Practice stops at each verified checkpoint until advance returns. All secret
// material is confined to memory and the inherited child process pipes.
func Practice(parent context.Context, pipes bool, advance func(stage string) error) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	now := uint64(time.Now().Unix())
	n, err := enrollment.Init(now)
	if err != nil {
		return err
	}
	var ids []w.ID
	for _, name := range []w.Token{"reader", "provider", "other"} {
		id, err := n.Enroll("default", name, now)
		if err != nil {
			return err
		}
		ids = append(ids, w.ID(id))
	}
	client, server := ids[0], ids[1]
	if err = advance("enrolled"); err != nil {
		return err
	}
	if err = n.Grant("reader", "provider", now); err != nil {
		return err
	}
	bundle, err := n.Build(now)
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, exe, "demo", "--client")
	cmd.Stderr = os.Stderr
	bind := new(transport.LocalBind)
	if pipes {
		r1, w1, err := os.Pipe()
		if err != nil {
			return err
		}
		defer r1.Close()
		defer w1.Close()
		r2, w2, err := os.Pipe()
		if err != nil {
			return err
		}
		defer r2.Close()
		defer w2.Close()
		cmd.ExtraFiles = []*os.File{r2, w1}
		bind = transport.PipeBind(r1, w2)
	}
	node := n.Nodes[1]
	engine, err := transport.Open(transport.Config{Device: server, Pin: n.Pin, WG: node.WG, TLS: node.TLS, Bind: bind}, bundle)
	if err != nil {
		return err
	}
	defer engine.Close()
	peers := engine.Snapshot().Peers()
	if len(peers) != 1 || peers[0].Device != client {
		return errors.New("unexpected peer set")
	}
	if err = advance("granted"); err != nil {
		return err
	}
	if _, _, err = engine.Dial(ctx, inventory(client)); !hasCode(err, w.DENIED) {
		return errors.New("reverse direction accepted")
	}
	if err = advance("denied"); err != nil {
		return err
	}
	l, err := engine.Listen(inventory(server))
	if err != nil {
		return err
	}
	dropped := make(chan struct{}, 1)
	srv := &http.Server{Handler: http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 || r.TLS == nil || r.TLS.CurveID != tls.X25519MLKEM768 || r.Method != "GET" || r.URL.Path != "/inventory" {
			http.Error(out, "policy", 403)
			return
		}
		fmt.Fprintln(out, "inventory")
		out.(http.Flusher).Flush()
		<-r.Context().Done()
		select {
		case dropped <- struct{}{}:
		default:
		}
	})}
	defer srv.Close()
	go srv.Serve(l)
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err = cmd.Start(); err != nil {
		return err
	}
	defer func() {
		if cmd.ProcessState == nil {
			cancel()
			cmd.Wait()
		}
	}()
	enc := json.NewEncoder(in)
	reader := n.Nodes[0]
	if err = enc.Encode(bootstrap{n.Pin, bundle, reader.WG, reader.TLS, client, server, bind.Endpoint(), pipes}); err != nil {
		return err
	}
	if line, err := bufio.NewReader(out).ReadString('\n'); err != nil || line != "ready\n" {
		return fmt.Errorf("client RPC failed: %v", err)
	}
	if err = advance("connected"); err != nil {
		return err
	}
	if err = n.Revoke(client); err != nil {
		return err
	}
	next, err := n.Build(now)
	if err != nil {
		return err
	}
	select {
	case <-dropped:
		return errors.New("session ended before withdrawal")
	default:
	}
	if err = engine.ApplyRevocation(next); err != nil {
		return err
	}
	select {
	case <-dropped:
	case <-time.After(3 * time.Second):
		return errors.New("live session survived withdrawal")
	}
	if len(engine.Snapshot().Peers()) != 0 {
		return errors.New("revoked route retained")
	}
	if err = engine.ApplyBundle(bundle); !hasCode(err, w.ROLLBACK) {
		return fmt.Errorf("rollback check: %v", err)
	}
	if err = enc.Encode(next); err != nil {
		return err
	}
	if err = cmd.Wait(); err != nil {
		return err
	}
	mode := "loopback UDP"
	if pipes {
		mode = "pipes"
	}
	fmt.Printf("server=%d client=%d WireGuard (%s) HTTP/2 X25519MLKEM768 inventory OK, reverse denied, revocation closed stream, reconnect and rollback rejected\n", os.Getpid(), cmd.Process.Pid, mode)
	return nil
}

func demoClient() error {
	var b bootstrap
	dec := json.NewDecoder(os.Stdin)
	if err := dec.Decode(&b); err != nil {
		return err
	}
	bind := new(transport.LocalBind)
	if b.Pipes {
		for _, fd := range []int{3, 4} {
			if err := syscall.SetNonblock(fd, true); err != nil {
				return err
			}
		}
		bind = transport.PipeBind(os.NewFile(3, "receive"), os.NewFile(4, "send"))
	}
	e, err := transport.Open(transport.Config{Device: b.Client, WG: b.WG, TLS: b.TLS, Pin: b.Pin, Bind: bind, Endpoints: map[w.ID]netip.AddrPort{b.Server: b.Endpoint}}, b.Bundle)
	if err != nil {
		return err
	}
	defer e.Close()
	ref := inventory(b.Server)
	tr := &http.Transport{ForceAttemptHTTP2: true, DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		stream, _, err := e.Dial(ctx, ref)
		return stream, err
	}}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequest("GET", "https://provider.default.ndx.internal/inventory", nil)
	if err != nil {
		return err
	}
	res, err := tr.RoundTrip(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	line, err := bufio.NewReader(res.Body).ReadString('\n')
	if err != nil || res.ProtoMajor != 2 || res.TLS == nil || res.TLS.CurveID != tls.X25519MLKEM768 || line != "inventory\n" {
		return errors.New("invalid response")
	}
	fmt.Println("ready")
	var next []byte
	if err = dec.Decode(&next); err != nil {
		return err
	}
	if err = e.ApplyBundle(next); !hasCode(err, w.REVOKED) {
		return fmt.Errorf("expected local revocation: %v", err)
	}
	if _, _, err = e.Dial(context.Background(), ref); err == nil {
		return errors.New("reconnected")
	}
	return nil
}
