// SPDX-License-Identifier: Apache-2.0

package relay

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"time"

	"github.com/coder/websocket"
	w "github.com/ndx-au/ndx-ip/core/wire"
)

const Subprotocol = "ndx-relay.v1"
const ExporterLabel = "EXPORTER-NDX-v3-RelayProof"

var denied = errors.New("relay: denied")

func unix() uint64 { return uint64(time.Now().Unix()) }
func hybrid(cs tls.ConnectionState) error {
	if cs.Version != tls.VersionTLS13 || cs.DidResume || (cs.CurveID != tls.X25519MLKEM768 && cs.CurveID != tls.SecP384r1MLKEM1024) {
		return denied
	}
	return nil
}

// TLSConfig restricts both client and server to fresh hybrid TLS 1.3 sessions.
func TLSConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024}, SessionTicketsDisabled: true, NextProtos: []string{"http/1.1"}, VerifyConnection: hybrid}
}
func control(typ byte, fields ...any) w.RelayFrame {
	p, _ := w.Encode(fields)
	return w.RelayFrame{Type: typ, Payload: p}
}
func write(ctx context.Context, c *websocket.Conn, f w.RelayFrame) error {
	raw, e := f.Marshal()
	if e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return c.Write(ctx, websocket.MessageBinary, raw)
}
func read(ctx context.Context, c *websocket.Conn) (w.RelayFrame, error) {
	typ, raw, e := c.Read(ctx)
	if e != nil {
		return w.RelayFrame{}, e
	}
	if typ != websocket.MessageBinary {
		return w.RelayFrame{}, denied
	}
	return w.ParseRelayFrame(raw)
}
func exporter(cs *tls.ConnectionState) (w.ID, error) {
	b, e := cs.ExportKeyingMaterial(ExporterLabel, nil, 32)
	if e != nil {
		return w.ID{}, e
	}
	return w.ID(b), nil
}
func SPKI(cs tls.ConnectionState) w.ID {
	if len(cs.PeerCertificates) == 0 {
		return w.ID{}
	}
	return sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
}

// wRaw retains a canonical embedded envelope for the core parser.
type wRaw []byte

func (r *wRaw) UnmarshalCBOR(b []byte) error { *r = append((*r)[:0], b...); return nil }
func (r wRaw) MarshalCBOR() ([]byte, error)  { return r, nil }
