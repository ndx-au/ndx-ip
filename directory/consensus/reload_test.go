// SPDX-License-Identifier: Apache-2.0

package consensus

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCertificatesNotAfterUnixRefreshesWithoutHandshake(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")

	writePEM := func(path, blockType string, der []byte) {
		t.Helper()
		tmp := path + ".next"
		if err := os.WriteFile(tmp, pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, path); err != nil {
			t.Fatal(err)
		}
	}
	signSelf := func(pubKey ed25519.PublicKey, privKey ed25519.PrivateKey, notBefore, notAfter time.Time) []byte {
		t.Helper()
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(notAfter.Unix()),
			DNSNames:     []string{"directory.example"},
			NotBefore:    notBefore,
			NotAfter:     notAfter,
			KeyUsage:     x509.KeyUsageDigitalSignature,
		}
		der, err := x509.CreateCertificate(nil, tmpl, tmpl, pubKey, privKey)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}

	pkDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	exp1 := now.Add(time.Hour)
	cert1DER := signSelf(pub, priv, now.Add(-time.Minute), exp1)
	writePEM(keyPath, "PRIVATE KEY", pkDER)
	writePEM(certPath, "CERTIFICATE", cert1DER)

	leaf1, err := x509.ParseCertificate(cert1DER)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf1)

	_, provider, err := ReloadingTLS(certPath, keyPath, roots)
	if err != nil {
		t.Fatal(err)
	}
	if got := provider.NotAfterUnix(); got != exp1.Unix() {
		t.Fatalf("initial NotAfterUnix=%d want %d", got, exp1.Unix())
	}

	// Rotate cert on disk with the same SPKI and a later NotAfter, WITHOUT performing any TLS handshake.
	exp2 := now.Add(3 * time.Hour)
	cert2DER := signSelf(pub, priv, now.Add(-time.Minute), exp2)
	writePEM(certPath, "CERTIFICATE", cert2DER)
	if got := provider.NotAfterUnix(); got != exp2.Unix() {
		t.Fatalf("NotAfterUnix did not refresh without handshake: got %d want %d", got, exp2.Unix())
	}

	// Partial/corrupt cert file on disk must preserve the last valid certificate expiry.
	writePEM(certPath, "CERTIFICATE", []byte("corrupt-partial"))
	if got := provider.NotAfterUnix(); got != exp2.Unix() {
		t.Fatalf("corrupt cert displaced active expiry: got %d want %d", got, exp2.Unix())
	}

	// Missing cert file on disk must preserve the last valid certificate expiry.
	if err := os.Remove(certPath); err != nil {
		t.Fatal(err)
	}
	if got := provider.NotAfterUnix(); got != exp2.Unix() {
		t.Fatalf("missing cert displaced active expiry: got %d want %d", got, exp2.Unix())
	}

	// Expired same-SPKI cert on disk must preserve the last valid certificate expiry.
	expiredDER := signSelf(pub, priv, now.Add(-2*time.Hour), now.Add(-time.Minute))
	writePEM(certPath, "CERTIFICATE", expiredDER)
	if got := provider.NotAfterUnix(); got != exp2.Unix() {
		t.Fatalf("expired cert displaced active expiry: got %d want %d", got, exp2.Unix())
	}

	// Different-SPKI cert/key pair on disk must be rejected and preserve the last valid expiry.
	otherPub, otherPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	otherPKDER, err := x509.MarshalPKCS8PrivateKey(otherPriv)
	if err != nil {
		t.Fatal(err)
	}
	otherDER := signSelf(otherPub, otherPriv, now.Add(-time.Minute), now.Add(6*time.Hour))
	writePEM(keyPath, "PRIVATE KEY", otherPKDER)
	writePEM(certPath, "CERTIFICATE", otherDER)
	if got := provider.NotAfterUnix(); got != exp2.Unix() {
		t.Fatalf("mismatched SPKI cert displaced active expiry: got %d want %d", got, exp2.Unix())
	}

	// Restoring the original key + a newer same-SPKI cert must refresh immediately on NotAfterUnix().
	exp3 := now.Add(5 * time.Hour)
	cert3DER := signSelf(pub, priv, now.Add(-time.Minute), exp3)
	writePEM(keyPath, "PRIVATE KEY", pkDER)
	writePEM(certPath, "CERTIFICATE", cert3DER)
	if got := provider.NotAfterUnix(); got != exp3.Unix() {
		t.Fatalf("NotAfterUnix did not recover after valid rotation: got %d want %d", got, exp3.Unix())
	}
}
