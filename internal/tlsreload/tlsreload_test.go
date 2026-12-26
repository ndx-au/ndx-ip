// SPDX-License-Identifier: Apache-2.0

package tlsreload

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func writePEM(t *testing.T, path, blockType string, der []byte) {
	t.Helper()
	tmp := path + ".next"
	if err := os.WriteFile(tmp, pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

func signSelf(t *testing.T, pub ed25519.PublicKey, priv ed25519.PrivateKey, notBefore, notAfter time.Time) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(notAfter.UnixNano()),
		DNSNames:     []string{"relay.example"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(nil, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestPinnedReloadAndKnownBadControls(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pkDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	now := time.Now().Truncate(time.Second)
	exp1 := now.Add(time.Hour)
	cert1DER := signSelf(t, pub, priv, now.Add(-time.Minute), exp1)
	writePEM(t, keyPath, "PRIVATE KEY", pkDER)
	writePEM(t, certPath, "CERTIFICATE", cert1DER)

	leaf1, err := x509.ParseCertificate(cert1DER)
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(leaf1.RawSubjectPublicKeyInfo)

	// Known-bad initial pin mismatch must fail closed.
	wrongPin := pin
	wrongPin[0] ^= 0xff
	if _, err := NewPinned(certPath, keyPath, wrongPin); err == nil || !strings.Contains(err.Error(), "pin mismatch") {
		t.Fatalf("expected certificate pin mismatch error, got %v", err)
	}

	c, err := NewPinned(certPath, keyPath, pin)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.NotAfterUnix(); got != exp1.Unix() {
		t.Fatalf("initial NotAfterUnix=%d want %d", got, exp1.Unix())
	}

	// Same-SPKI rotation updates active cert and NotAfterUnix.
	exp2 := now.Add(3 * time.Hour)
	cert2DER := signSelf(t, pub, priv, now.Add(-time.Minute), exp2)
	writePEM(t, certPath, "CERTIFICATE", cert2DER)
	gotPair, err := c.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	if gotPair.Leaf.NotAfter.Unix() != exp2.Unix() {
		t.Fatalf("rotated cert NotAfter=%d want %d", gotPair.Leaf.NotAfter.Unix(), exp2.Unix())
	}
	if got := c.NotAfterUnix(); got != exp2.Unix() {
		t.Fatalf("NotAfterUnix=%d want %d", got, exp2.Unix())
	}

	// Mismatched-SPKI pair on disk must be rejected without displacing exp2.
	otherPub, otherPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	otherPKDER, err := x509.MarshalPKCS8PrivateKey(otherPriv)
	if err != nil {
		t.Fatal(err)
	}
	otherDER := signSelf(t, otherPub, otherPriv, now.Add(-time.Minute), now.Add(6*time.Hour))
	writePEM(t, keyPath, "PRIVATE KEY", otherPKDER)
	writePEM(t, certPath, "CERTIFICATE", otherDER)
	gotPair, err = c.GetClientCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	if gotPair.Leaf.NotAfter.Unix() != exp2.Unix() {
		t.Fatalf("mismatched SPKI displaced active cert: got %d want %d", gotPair.Leaf.NotAfter.Unix(), exp2.Unix())
	}

	// Corrupt PEM and expired cert must also preserve exp2.
	writePEM(t, keyPath, "PRIVATE KEY", pkDER)
	writePEM(t, certPath, "CERTIFICATE", []byte("not-a-valid-der"))
	if got := c.NotAfterUnix(); got != exp2.Unix() {
		t.Fatalf("corrupt cert displaced active cert: got %d want %d", got, exp2.Unix())
	}
	expiredDER := signSelf(t, pub, priv, now.Add(-2*time.Hour), now.Add(-time.Minute))
	writePEM(t, certPath, "CERTIFICATE", expiredDER)
	if got := c.NotAfterUnix(); got != exp2.Unix() {
		t.Fatalf("expired cert displaced active cert: got %d want %d", got, exp2.Unix())
	}

	// Concurrent reads + rotation under -race.
	exp3 := now.Add(5 * time.Hour)
	cert3DER := signSelf(t, pub, priv, now.Add(-time.Minute), exp3)
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 25 {
				p, err := c.Get()
				if err != nil || p == nil || p.Leaf == nil {
					t.Errorf("concurrent Get failed: %v", err)
					return
				}
			}
		}()
	}
	writePEM(t, certPath, "CERTIFICATE", cert3DER)
	wg.Wait()
	if got := c.NotAfterUnix(); got != exp3.Unix() {
		t.Fatalf("post-recovery NotAfterUnix=%d want %d", got, exp3.Unix())
	}
}
