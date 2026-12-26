// SPDX-License-Identifier: Apache-2.0

// Package tlsreload atomically reloads TLS certificate/key pairs from disk
// while preserving SPKI identity pinning. It uses Go standard-library packages
// only so both directory/consensus and relay/cmd/ndx-relay can share it without
// crossing package boundaries.
package tlsreload

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"sync"
	"time"
)

// Certificates reloads a certificate and key pair together on demand. The SPKI
// remains the provisioned identity, and a partial, corrupt, expired, or
// mismatched rotation cannot displace a valid active pair.
type Certificates struct {
	mu          sync.Mutex
	paths       [2]string
	info        [2]os.FileInfo
	current     *tls.Certificate
	hasPin      bool
	expectedPin [32]byte
}

// New loads an initial valid certificate/key pair and latches its SPKI for all
// subsequent reloads.
func New(cert, key string) (*Certificates, error) {
	c := &Certificates{paths: [2]string{cert, key}}
	if _, err := c.Get(); err != nil {
		return nil, err
	}
	return c, nil
}

// NewPinned loads an initial valid certificate/key pair whose leaf SPKI
// SHA-256 digest matches expectedPin and enforces that pin on every reload.
func NewPinned(cert, key string, expectedPin [32]byte) (*Certificates, error) {
	c := &Certificates{
		paths:       [2]string{cert, key},
		hasPin:      true,
		expectedPin: expectedPin,
	}
	if _, err := c.Get(); err != nil {
		return nil, err
	}
	return c, nil
}

// GetCertificate satisfies tls.Config.GetCertificate.
func (c *Certificates) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return c.Get()
}

// GetClientCertificate satisfies tls.Config.GetClientCertificate.
func (c *Certificates) GetClientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	return c.Get()
}

// NotAfterUnix refreshes from disk if changed and returns the active leaf
// certificate's NotAfter Unix timestamp.
func (c *Certificates) NotAfterUnix() int64 {
	if pair, err := c.Get(); err == nil && pair != nil && pair.Leaf != nil {
		return pair.Leaf.NotAfter.Unix()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.current == nil || c.current.Leaf == nil {
		return 0
	}
	return c.current.Leaf.NotAfter.Unix()
}

func validPair(p *tls.Certificate) bool {
	now := time.Now()
	return p != nil && p.Leaf != nil && !now.Before(p.Leaf.NotBefore) && now.Before(p.Leaf.NotAfter)
}

func ensureLeaf(p *tls.Certificate) error {
	if p.Leaf != nil {
		return nil
	}
	if len(p.Certificate) == 0 {
		return errors.New("empty certificate chain")
	}
	leaf, err := x509.ParseCertificate(p.Certificate[0])
	if err != nil {
		return err
	}
	p.Leaf = leaf
	return nil
}

// Get returns the active valid certificate pair, reloading atomically from
// disk when either file's metadata changes.
func (c *Certificates) Get() (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var info [2]os.FileInfo
	changed := false
	for i, path := range c.paths {
		f, err := os.Stat(path)
		if err != nil {
			c.info = [2]os.FileInfo{}
			if validPair(c.current) {
				return c.current, nil
			}
			return nil, err
		}
		info[i] = f
		old := c.info[i]
		if old == nil || !os.SameFile(old, f) || old.ModTime() != f.ModTime() || old.Size() != f.Size() {
			changed = true
		}
	}
	var loadErr error
	if changed {
		c.info = [2]os.FileInfo{}
		pair, err := tls.LoadX509KeyPair(c.paths[0], c.paths[1])
		if err != nil {
			loadErr = err
		} else if err := ensureLeaf(&pair); err != nil {
			loadErr = err
		} else if c.hasPin && sha256.Sum256(pair.Leaf.RawSubjectPublicKeyInfo) != c.expectedPin {
			loadErr = errors.New("certificate pin mismatch")
		} else if c.current != nil && !bytes.Equal(c.current.Leaf.RawSubjectPublicKeyInfo, pair.Leaf.RawSubjectPublicKeyInfo) {
			loadErr = errors.New("certificate SPKI changed")
		} else if !validPair(&pair) {
			loadErr = errors.New("no valid certificate")
		} else {
			c.current = &pair
			c.info = info
		}
	}
	if !validPair(c.current) {
		if loadErr != nil {
			return nil, loadErr
		}
		return nil, errors.New("no valid certificate")
	}
	return c.current, nil
}
