// SPDX-License-Identifier: Apache-2.0

package relay

import (
	"context"
	"crypto/tls"
	"errors"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/coder/websocket"
	crypto "github.com/ndx-au/ndx-ip/core/crypto"
	w "github.com/ndx-au/ndx-ip/core/wire"
)

type ClientConfig struct {
	URL string
	Pin w.ID
	Key crypto.KeyPair
	// Grant is called on reconnect and in the background before expiry.
	// Return a fresh operator-signed grant with a later expiry for renewal.
	Grant func(context.Context) (w.Record, error)
	// DialContext supports socket-free listeners without weakening TLS.
	DialContext func(context.Context, string, string) (net.Conn, error)
}
type Client struct {
	mu              sync.Mutex
	cfg             ClientConfig
	ws              *websocket.Conn
	handle          w.Nonce
	expires         uint64
	state           tls.ConnectionState
	retry           time.Time
	stop            context.CancelFunc
	renewals        uint64
	renewalFailures uint64
	lastError       string
	device, network w.ID
}

func NewClient(c ClientConfig) (*Client, error) {
	u, e := url.Parse(c.URL)
	if e != nil || u.Scheme != "wss" || u.Path != "/v1/relay" || u.User != nil || c.Pin == (w.ID{}) || c.Grant == nil || len(c.Key.Public()) != 1 || c.Key.Public()[0].Algorithm != 1 {
		return nil, denied
	}
	return &Client{cfg: c}, nil
}

// Connect completes a fresh exporter-bound authentication exchange.
func (c *Client) Connect(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ws != nil && unix() < c.expires {
		return nil
	}
	if c.ws != nil {
		c.stop()
		go c.ws.CloseNow()
		c.ws = nil
		c.handle = w.Nonce{}
	}
	if time.Now().Before(c.retry) {
		return denied
	}
	if err := c.exchange(ctx, 0); err != nil {
		c.lastError = "relay authentication failed"
		return err
	}
	c.lastError = ""
	life, cancel := context.WithCancel(context.Background())
	c.stop = cancel
	go c.renew(life, c.ws, c.expires)
	return nil
}

func (c *Client) exchange(ctx context.Context, previous uint64) error {
	cfg := TLSConfig()
	cfg.InsecureSkipVerify = true // The provisioned SPKI is the trust anchor.
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if e := hybrid(cs); e != nil {
			return e
		}
		if SPKI(cs) != c.cfg.Pin || len(cs.PeerCertificates) == 0 {
			return denied
		}
		cert := cs.PeerCertificates[0]
		if time.Now().Before(cert.NotBefore) || !time.Now().Before(cert.NotAfter) {
			return denied
		}
		return nil
	}
	tr := &http.Transport{TLSClientConfig: cfg, DialContext: c.cfg.DialContext, ForceAttemptHTTP2: false, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	hc := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return denied }}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	grant, e := c.cfg.Grant(ctx)
	if e != nil {
		return e
	}
	g, valid := grant.Body.Fields.(w.RelayGrant)
	if !valid || grant.Body.End <= previous || (c.device != (w.ID{}) && (g.Device != c.device || g.Network != c.network)) || g.Server != c.cfg.Pin || grant.Body.ValidAt(unix()) != nil || grant.Body.End-grant.Body.Start > 60 {
		return denied
	}
	ws, resp, e := websocket.Dial(ctx, c.cfg.URL, &websocket.DialOptions{HTTPClient: hc, Subprotocols: []string{Subprotocol}, CompressionMode: websocket.CompressionDisabled})
	if e != nil {
		return e
	}
	ok := false
	defer func() {
		if !ok {
			ws.CloseNow()
		}
	}()
	ws.SetReadLimit(4116)
	if ws.Subprotocol() != Subprotocol || resp.TLS == nil {
		return denied
	}
	hello, e := read(ctx, ws)
	if e != nil {
		return e
	}
	if hello.Type != 1 {
		return denied
	}
	challenge, e := parseHello(hello.Payload)
	if e != nil {
		return denied
	}
	exp, e := exporter(resp.TLS)
	if e != nil {
		return e
	}
	now := unix()
	proof, e := c.cfg.Key.Sign(w.Body{Kind: 44, Suite: 1, Sequence: 1, Start: now, End: now + 30, Fields: w.RelayProof{Challenge: challenge, Grant: grant.Body.ID(), Exporter: exp}})
	if e != nil {
		return e
	}
	if e = write(ctx, ws, control(2, grant, proof)); e != nil {
		return e
	}
	ready, e := read(ctx, ws)
	if e != nil {
		return e
	}
	if ready.Type != 3 {
		return denied
	}
	handle, expires, e := parseReady(ready.Payload)
	if e != nil || expires <= previous || expires > grant.Body.End || expires <= unix() {
		return denied
	}
	c.handle, c.expires = handle, expires
	c.device, c.network = g.Device, g.Network
	c.ws = ws
	c.state = *resp.TLS
	ok = true
	return nil
}
func (c *Client) Handle() w.Nonce               { c.mu.Lock(); defer c.mu.Unlock(); return c.handle }
func (c *Client) TLSState() tls.ConnectionState { c.mu.Lock(); defer c.mu.Unlock(); return c.state }
func (c *Client) Close() error {
	c.mu.Lock()
	ws := c.ws
	if ws != nil {
		c.stop()
	}
	c.ws = nil
	c.handle = w.Nonce{}
	c.expires = 0
	c.mu.Unlock()
	if ws != nil {
		ws.CloseNow()
	}
	return nil
}
func (c *Client) drop(ws *websocket.Conn) {
	if ws == nil {
		return
	}
	c.mu.Lock()
	if c.ws == ws {
		if c.stop != nil {
			c.stop()
		}
		c.lastError = "relay disconnected"
		c.ws = nil
		c.handle = w.Nonce{}
	}
	c.mu.Unlock()
	ws.CloseNow()
}
func (c *Client) Send(ctx context.Context, h w.Nonce, p []byte) error {
	c.mu.Lock()
	ws := c.ws
	end := c.expires
	c.mu.Unlock()
	if ws == nil || unix() >= end {
		return net.ErrClosed
	}
	e := write(ctx, ws, w.RelayFrame{Type: 4, Handle: h, Payload: p})
	if e != nil {
		c.drop(ws)
		c.mu.Lock()
		replaced := c.ws != nil && c.ws != ws
		c.mu.Unlock()
		if replaced {
			return c.Send(ctx, h, p)
		}
	}
	return e
}

// Receive has one owner. After a disconnect it reconnects with fresh challenge,
// exporter, grant and handle. Scoped control-plane mappings must be refreshed.
func (c *Client) Receive(ctx context.Context) (w.Nonce, []byte, error) {
	for {
		c.mu.Lock()
		ws := c.ws
		retry := c.retry
		c.mu.Unlock()
		if ws == nil {
			delay := time.Until(retry)
			if delay < 100*time.Millisecond {
				delay = 100 * time.Millisecond
			}
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return w.Nonce{}, nil, ctx.Err()
			case <-timer.C:
			}
			if e := c.Connect(ctx); e != nil {
				if ctx.Err() != nil {
					return w.Nonce{}, nil, ctx.Err()
				}
				continue
			}
			continue
		}
		f, e := read(ctx, ws)
		if e != nil {
			c.drop(ws)
			if ctx.Err() != nil {
				return w.Nonce{}, nil, ctx.Err()
			}
			var wireErr *w.Error
			if errors.As(e, &wireErr) {
				return w.Nonce{}, nil, denied
			}
			continue
		}
		c.mu.Lock()
		current := ws == c.ws && unix() < c.expires
		c.mu.Unlock()
		if !current {
			continue
		}
		if h, payload, done, err := c.handleFrame(ws, f); done {
			return h, payload, err
		}
	}
}

func parseHello(payload []byte) (w.ID, error) {
	var h []wRaw
	var challenge w.ID
	var maxDatagram, maxControl uint64
	if w.Decode(payload, &h) != nil || len(h) != 3 ||
		w.Decode(h[0], &challenge) != nil || challenge == (w.ID{}) ||
		w.Decode(h[1], &maxDatagram) != nil || w.Decode(h[2], &maxControl) != nil ||
		maxDatagram != 2048 || maxControl != 4096 {
		return w.ID{}, denied
	}
	return challenge, nil
}

func parseReady(payload []byte) (w.Nonce, uint64, error) {
	var r []wRaw
	var handle w.Nonce
	var expires, maxDatagram, maxControl uint64
	if w.Decode(payload, &r) != nil || len(r) != 4 ||
		w.Decode(r[0], &handle) != nil || handle == (w.Nonce{}) ||
		w.Decode(r[1], &expires) != nil || expires == 0 ||
		w.Decode(r[2], &maxDatagram) != nil || w.Decode(r[3], &maxControl) != nil ||
		maxDatagram != 2048 || maxControl != 4096 {
		return w.Nonce{}, 0, denied
	}
	return handle, expires, nil
}

func parseDrain(payload []byte) (uint64, error) {
	var parts []wRaw
	var reason, delay uint64
	if w.Decode(payload, &parts) != nil || len(parts) != 2 ||
		w.Decode(parts[0], &reason) != nil || w.Decode(parts[1], &delay) != nil ||
		reason != 1 || delay < 1 || delay > 60 {
		return 0, denied
	}
	return delay, nil
}

func (c *Client) handleFrame(ws *websocket.Conn, f w.RelayFrame) (w.Nonce, []byte, bool, error) {
	switch f.Type {
	case 4:
		if f.Handle == (w.Nonce{}) || len(f.Payload) == 0 || len(f.Payload) > 2048 {
			c.drop(ws)
			return w.Nonce{}, nil, true, denied
		}
		return f.Handle, f.Payload, true, nil
	case 6:
		delay, err := parseDrain(f.Payload)
		if err != nil {
			c.drop(ws)
			return w.Nonce{}, nil, true, denied
		}
		c.mu.Lock()
		c.retry = time.Now().Add(time.Duration(delay) * time.Second)
		c.mu.Unlock()
		c.drop(ws)
		return w.Nonce{}, nil, false, nil
	case 5:
		c.drop(ws)
		return w.Nonce{}, nil, true, denied
	default:
		c.drop(ws)
		return w.Nonce{}, nil, true, denied
	}
}

type Diagnostics struct {
	Connected                                   bool
	GrantExpiresUnix, Renewals, RenewalFailures uint64
	LastError                                   string
}

func (c *Client) Diagnostics() Diagnostics {
	c.mu.Lock()
	defer c.mu.Unlock()
	return Diagnostics{Connected: c.ws != nil && unix() < c.expires, GrantExpiresUnix: c.expires, Renewals: c.renewals, RenewalFailures: c.renewalFailures, LastError: c.lastError}
}

// Authenticate a replacement without blocking reads or writes on the live
// socket. A failed refresh never extends the existing authorization.
func (c *Client) renew(ctx context.Context, ws *websocket.Conn, end uint64) {
	c.mu.Lock()
	next := &Client{cfg: c.cfg, device: c.device, network: c.network}
	c.mu.Unlock()
	for {
		expiry := time.Unix(int64(end), 0)
		ttl := time.Until(expiry)
		if ttl <= 0 {
			c.drop(ws)
			return
		}
		delay := ttl*2/3 - rand.N(1+ttl/20)
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		for {
			attempt, cancel := context.WithDeadline(ctx, expiry)
			err := next.exchange(attempt, end)
			cancel()
			c.mu.Lock()
			if c.ws != ws || ctx.Err() != nil {
				c.mu.Unlock()
				if err == nil {
					next.ws.CloseNow()
				}
				return
			}
			if err == nil {
				c.ws, c.handle, c.expires, c.state = next.ws, next.handle, next.expires, next.state
				c.renewals++
				c.lastError = ""
				c.mu.Unlock()
				go ws.CloseNow()
				ws, end = next.ws, next.expires
				break
			}
			c.renewalFailures++
			c.lastError = "relay renewal failed"
			c.mu.Unlock()
			remaining := time.Until(expiry)
			if remaining <= 0 {
				c.drop(ws)
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(min(remaining, max(100*time.Millisecond, remaining/4))):
			}
		}
	}
}
