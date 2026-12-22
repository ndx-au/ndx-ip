// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"debug/elf"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestStaticDemo(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "ndxctl")
	build := exec.Command("go", "build", "-o", exe, ".")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	if runtime.GOOS == "linux" {
		f, err := elf.Open(exe)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		for _, p := range f.Progs {
			if p.Type == elf.PT_INTERP || p.Type == elf.PT_DYNAMIC {
				t.Fatal("dynamic ELF")
			}
		}
	}
	for _, mode := range []string{"pipes", "udp"} {
		t.Run(mode, func(t *testing.T) {
			args := []string{"demo"}
			if mode == "pipes" {
				args = append(args, "--pipes")
			} else {
				probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
					t.Skip(err)
				}
				if err != nil {
					t.Fatal(err)
				}
				probe.Close()
			}
			ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
			defer cancel()
			out, err := exec.CommandContext(ctx, exe, args...).CombinedOutput()
			if err != nil || !strings.Contains(string(out), "HTTP/2 X25519MLKEM768 inventory OK") {
				t.Fatal(err, string(out))
			}
			t.Log(string(out))
		})
	}
}
