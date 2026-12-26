// SPDX-License-Identifier: Apache-2.0

package consensus

import (
	"crypto/tls"
	"crypto/x509"

	"github.com/ndx-au/ndx-ip/internal/tlsreload"
)

// Certificates reloads a pair together on handshake. The SPKI remains the
// provisioned identity. A partial rotation cannot displace a valid pair.
type Certificates = tlsreload.Certificates

func ReloadingTLS(cert, key string, roots *x509.CertPool) (*tls.Config, *Certificates, error) {
	c, err := tlsreload.New(cert, key)
	if err != nil {
		return nil, nil, err
	}
	pair, err := c.Get()
	if err != nil {
		return nil, nil, err
	}
	cfg := TLS(*pair, roots)
	cfg.Certificates = nil
	cfg.GetCertificate = c.GetCertificate
	cfg.GetClientCertificate = c.GetClientCertificate
	return cfg, c, nil
}
