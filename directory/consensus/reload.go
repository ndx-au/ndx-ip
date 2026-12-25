// SPDX-License-Identifier: Apache-2.0

package consensus

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"sync"
	"time"
)

// Certificates reloads a pair together on handshake. The SPKI remains the
// provisioned identity. A partial rotation cannot displace a valid pair.
type Certificates struct {
	mu      sync.Mutex
	paths   [2]string
	info    [2]os.FileInfo
	current *tls.Certificate
}

func ReloadingTLS(cert, key string, roots *x509.CertPool) (*tls.Config, *Certificates, error) {
	c := &Certificates{paths: [2]string{cert, key}}
	pair, err := c.get()
	if err != nil {
		return nil, nil, err
	}
	cfg := TLS(*pair, roots)
	cfg.Certificates = nil
	cfg.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return c.get() }
	cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return c.get() }
	return cfg, c, nil
}

func (c *Certificates) NotAfterUnix() int64 {
	if pair, err := c.get(); err == nil && pair != nil && pair.Leaf != nil {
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

func (c *Certificates) get() (*tls.Certificate, error) {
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
	if changed {
		c.info = [2]os.FileInfo{}
		pair, err := tls.LoadX509KeyPair(c.paths[0], c.paths[1])
		if err == nil && validPair(&pair) && (c.current == nil || bytes.Equal(c.current.Leaf.RawSubjectPublicKeyInfo, pair.Leaf.RawSubjectPublicKeyInfo)) {
			c.current = &pair
			c.info = info
		}
	}
	if !validPair(c.current) {
		return nil, errors.New("no valid directory certificate")
	}
	return c.current, nil
}
