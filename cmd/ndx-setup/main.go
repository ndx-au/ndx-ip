// SPDX-License-Identifier: Apache-2.0

// Command ndx-setup serves a single authenticated, local setup session.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"time"

	"github.com/ndx-au/ndx-ip/internal/demo"
	"github.com/ndx-au/ndx-ip/internal/version"
	"github.com/ndx-au/ndx-ip/setup/provision"
	services "github.com/ndx-au/ndx-ip/setup/runtime"
	"github.com/ndx-au/ndx-ip/setup/web"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "ndx-setup:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout io.Writer) error {
	// Keep service processes and the demo child separate from the
	// authority profile and the browser interface.
	if len(args) > 0 {
		switch args[0] {
		case "demo":
			return demo.Run(args[1:])
		case "supervise":
			fs := flag.NewFlagSet("supervise", flag.ContinueOnError)
			dir := fs.String("runtime", "", "private runtime directory")
			role := fs.String("role", "", "owner or reader")
			if err := fs.Parse(args[1:]); err != nil {
				return err
			}
			if !filepath.IsAbs(*dir) || (*role != "owner" && *role != "reader") || fs.NArg() != 0 {
				return errors.New("usage: ndx-setup supervise -runtime /absolute/path/runtime -role owner|reader")
			}
			return services.Supervise(ctx, *dir, *role)
		case "inventory":
			fs := flag.NewFlagSet("inventory", flag.ContinueOnError)
			socket := fs.String("socket", "", "private inventory socket path")
			if err := fs.Parse(args[1:]); err != nil {
				return err
			}
			if !filepath.IsAbs(*socket) || fs.NArg() != 0 {
				return errors.New("usage: ndx-setup inventory -socket /absolute/path")
			}
			return services.Inventory(ctx, *socket)
		}
	}

	fs := flag.NewFlagSet("ndx-setup", flag.ContinueOnError)
	dir := fs.String("dir", "", "private profile directory (default: ndx-setup under the user config directory)")
	port := fs.Int("port", 0, "loopback port, 0 selects a free port")
	noBrowser := fs.Bool("no-browser", false, "print the one-time URL without opening a browser")
	showVersion := fs.Bool("version", false, "print the version and exit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *port < 0 || *port > 65535 {
		return errors.New("expected flags only and a port from 0 to 65535, see ndx-setup -help")
	}
	if *showVersion {
		fmt.Fprintln(stdout, "ndx-setup", version.Version)
		return nil
	}
	if *dir == "" {
		base, err := os.UserConfigDir()
		if err != nil {
			return fmt.Errorf("supply -dir to select a private directory: %w", err)
		}
		*dir = filepath.Join(base, "ndx-setup")
	}
	path, err := filepath.Abs(*dir)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(*port)))
	if err != nil {
		return err
	}
	defer ln.Close()
	manager, err := provision.New(path)
	if err != nil {
		return fmt.Errorf("open private profile: %w", err)
	}
	defer manager.Close()
	b := &backend{dir: path, manager: manager}
	// Drain in-flight wizard actions before the final removal check.
	watchCtx, cancelWatch := context.WithCancel(context.WithoutCancel(ctx))
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		b.watchRemoval(watchCtx)
	}()
	defer func() {
		cancelWatch()
		<-stopped
	}()
	ui, launch := web.New(ln.Addr().String(), b)
	server := &http.Server{
		Handler: ui, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
		IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10,
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(ln) }()
	fmt.Fprintln(os.Stderr, "Private one-time setup link (valid for 10 minutes). Press Ctrl+C to stop.")
	if *noBrowser {
		p := ln.Addr().(*net.TCPAddr).Port
		fmt.Fprintf(os.Stderr, "For remote access, replace HOST with this machine and run ssh -N -L 127.0.0.1:%d:127.0.0.1:%d HOST on your workstation. Open the full link including # in one tab.\n", p, p)
	}
	fmt.Fprintln(stdout, launch)
	if !*noBrowser {
		openBrowser(launch)
	}
	select {
	case err := <-done:
		ui.Close()
		return err
	case <-ctx.Done():
		ui.Close()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			server.Close()
			return err
		}
		return nil
	}
}

func openBrowser(url string) {
	opener := "xdg-open"
	if runtime.GOOS == "darwin" {
		opener = "open"
	} else if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		return
	}
	go func() {
		if err := exec.Command(opener, url).Run(); err != nil {
			fmt.Fprintln(os.Stderr, "Open the printed link in a browser on this machine.")
		}
	}()
}
