// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ndx-au/ndx-ip/core/identity"
	"github.com/ndx-au/ndx-ip/enrollment"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func makeTestCertFiles(t *testing.T, dir string) (certPath, keyPath, caPEM, spkiHex string) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	check(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.IPv6loopback, net.IPv4(127, 0, 0, 1)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(nil, tmpl, tmpl, pub, key)
	check(t, err)
	leaf, err := x509.ParseCertificate(der)
	check(t, err)
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	check(t, err)
	certBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	certPath = filepath.Join(dir, "server.pem")
	keyPath = filepath.Join(dir, "server.key")
	check(t, os.WriteFile(certPath, certBytes, 0600))
	check(t, os.WriteFile(keyPath, keyBytes, 0600))
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return certPath, keyPath, string(certBytes), hex.EncodeToString(sum[:])
}

func TestBootstrap(t *testing.T) {
	n, err := enrollment.Init(uint64(time.Now().Unix()))
	check(t, err)
	a, v := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	b := bootstrap{Pin: n.Pin, Admins: []string{a}, Viewers: map[string]string{v: identity.DeviceID{1}.String()}, DirectorySeed: n.Offline}
	b.Pin.OnlineMode = 1
	if _, _, err := b.authorize(); err != nil {
		t.Fatal(err)
	}
	// Empty bootstrap.Viewers is permitted because active viewers are derived dynamically from IPNodeRecords.
	noStaticViewers := b
	noStaticViewers.Viewers = nil
	if _, _, err := noStaticViewers.authorize(); err != nil {
		t.Fatalf("empty bootstrap.Viewers rejected: %v", err)
	}
	for name, change := range map[string]func(*bootstrap){
		"missing seed":     func(x *bootstrap) { x.DirectorySeed = nil },
		"wrong signer":     func(x *bootstrap) { x.DirectorySeed = make([]byte, 32) },
		"missing admins":   func(x *bootstrap) { x.Admins = nil },
		"duplicate admins": func(x *bootstrap) { x.Admins = []string{a, strings.ToUpper(a)} },
		"zero admin":       func(x *bootstrap) { x.Admins = []string{strings.Repeat("0", 64)} },
		"invalid viewer":   func(x *bootstrap) { x.Viewers = map[string]string{v: "invalid"} },
		"zero viewer spki": func(x *bootstrap) {
			x.Viewers = map[string]string{strings.Repeat("0", 64): identity.DeviceID{1}.String()}
		},
		"missing voters":   func(x *bootstrap) { x.Pin.OnlineMode = 2 },
		"duplicate voters": func(x *bootstrap) { x.Pin.OnlineMode = 2; x.Voters = map[uint64]string{1: a, 2: v, 3: a} },
	} {
		t.Run(name, func(t *testing.T) {
			x := b
			change(&x)
			if _, _, err := x.authorize(); err == nil {
				t.Fatal("accepted invalid bootstrap")
			}
		})
	}
}

func TestLoadBootstrapSecurityAndStrictJSON(t *testing.T) {
	now := uint64(time.Now().Unix()) - 5
	n, err := enrollment.Init(now)
	check(t, err)
	dir := t.TempDir()
	certPath, keyPath, caPEM, spkiHex := makeTestCertFiles(t, dir)
	valid := bootstrap{
		Pin:           n.Pin,
		DirectorySeed: n.Offline,
		CA:            caPEM,
		Admins:        []string{spkiHex},
		Viewers:       map[string]string{strings.Repeat("cd", 32): identity.DeviceID{1}.String()},
	}
	valid.Pin.OnlineMode = 1
	rawValid, err := json.Marshal(valid)
	check(t, err)

	goodPath := filepath.Join(dir, "good.json")
	check(t, os.WriteFile(goodPath, rawValid, 0600))

	t.Run("valid-0600-loads-and-serves-mode1", func(t *testing.T) {
		got, err := loadBootstrap(goodPath, os.Geteuid())
		check(t, err)
		if got.Pin.OnlineMode != 1 || len(got.Admins) != 1 {
			t.Fatalf("unexpected loaded bootstrap: %+v", got)
		}
		dataDir := filepath.Join(dir, "mode1-data")
		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer cancel()
		err = run(ctx, []string{
			"serve",
			"--mode", "1",
			"--data-dir", dataDir,
			"--listen", "127.0.0.1:0",
			"--tls-cert", certPath,
			"--tls-key", keyPath,
			"--bootstrap", goodPath,
		})
		check(t, err)
		if _, err := os.Stat(filepath.Join(dataDir, "directory.db")); err != nil {
			t.Fatalf("expected directory.db after valid Mode 1 startup: %v", err)
		}
	})

	t.Run("valid-0600-mode2-loads", func(t *testing.T) {
		m2 := valid
		m2.Pin.OnlineMode = 2
		m2.Voters = map[uint64]string{
			1: spkiHex,
			2: strings.Repeat("11", 32),
			3: strings.Repeat("22", 32),
		}
		rawM2, err := json.Marshal(m2)
		check(t, err)
		m2Path := filepath.Join(dir, "mode2.json")
		check(t, os.WriteFile(m2Path, rawM2, 0600))
		got, err := loadBootstrap(m2Path, os.Geteuid())
		check(t, err)
		if got.Pin.OnlineMode != 2 || len(got.Voters) != 3 {
			t.Fatalf("unexpected mode 2 bootstrap: %+v", got)
		}
		if _, _, err := got.authorize(); err != nil {
			t.Fatalf("mode 2 bootstrap failed authorize: %v", err)
		}
	})

	t.Run("uid-mismatch-rejected", func(t *testing.T) {
		_, err := loadBootstrap(goodPath, os.Geteuid()+1)
		if !errors.Is(err, privateBootstrap) {
			t.Fatalf("expected privateBootstrap error on UID mismatch, got %v", err)
		}
	})

	t.Run("non-regular-directory-rejected", func(t *testing.T) {
		subDir := filepath.Join(dir, "asdir")
		check(t, os.Mkdir(subDir, 0700))
		_, err := loadBootstrap(subDir, os.Geteuid())
		if !errors.Is(err, privateBootstrap) {
			t.Fatalf("expected privateBootstrap error on directory, got %v", err)
		}
	})

	// Known-bad controls through real run() entry point: every invalid bootstrap
	// must fail closed BEFORE creating --data-dir, directory.db, or raft.db.
	assertFailBeforeDB := func(t *testing.T, flagName, cfgPath string) {
		t.Helper()
		dataDir := filepath.Join(t.TempDir(), "empty-data")
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		err := run(ctx, []string{
			"serve",
			"--mode", "1",
			"--data-dir", dataDir,
			"--listen", "127.0.0.1:0",
			"--tls-cert", certPath,
			"--tls-key", keyPath,
			flagName, cfgPath,
		})
		if err == nil {
			t.Fatalf("expected run() to reject %s", cfgPath)
		}
		for _, p := range []string{
			dataDir,
			filepath.Join(dataDir, "directory.db"),
			filepath.Join(dataDir, "raft.db"),
		} {
			if _, statErr := os.Stat(p); !os.IsNotExist(statErr) {
				t.Fatalf("path %s must not exist after rejected bootstrap (statErr=%v)", p, statErr)
			}
		}
	}

	for _, perm := range []os.FileMode{0644, 0640, 0604} {
		t.Run("bad-perm-"+perm.String(), func(t *testing.T) {
			p := filepath.Join(dir, "bad-"+perm.String()+".json")
			check(t, os.WriteFile(p, rawValid, 0600))
			check(t, os.Chmod(p, perm))
			assertFailBeforeDB(t, "--bootstrap", p)
			assertFailBeforeDB(t, "--bundle", p)
		})
	}

	t.Run("symlink-rejected-before-db", func(t *testing.T) {
		link := filepath.Join(dir, "bootstrap-link.json")
		check(t, os.Symlink(goodPath, link))
		assertFailBeforeDB(t, "--bootstrap", link)
	})

	t.Run("unknown-json-field-rejected-before-db", func(t *testing.T) {
		var m map[string]any
		check(t, json.Unmarshal(rawValid, &m))
		m["extra"] = true
		rawExtra, err := json.Marshal(m)
		check(t, err)
		p := filepath.Join(dir, "unknown-field.json")
		check(t, os.WriteFile(p, rawExtra, 0600))
		assertFailBeforeDB(t, "--bootstrap", p)
	})

	t.Run("trailing-json-token-rejected-before-db", func(t *testing.T) {
		p := filepath.Join(dir, "trailing-token.json")
		trailing := append(append([]byte(nil), rawValid...), []byte(" {}")...)
		check(t, os.WriteFile(p, trailing, 0600))
		assertFailBeforeDB(t, "--bootstrap", p)
	})

	t.Run("mode1-rejects-raft-join", func(t *testing.T) {
		dataDir := filepath.Join(t.TempDir(), "mode1-join")
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		err := run(ctx, []string{
			"serve",
			"--mode", "1",
			"--raft-join",
			"--data-dir", dataDir,
			"--listen", "127.0.0.1:0",
			"--tls-cert", certPath,
			"--tls-key", keyPath,
			"--bootstrap", goodPath,
		})
		if err == nil {
			t.Fatal("mode 1 accepted --raft-join")
		}
	})
}
