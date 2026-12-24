// SPDX-License-Identifier: Apache-2.0

package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ndx-au/ndx-ip/core/identity"
	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/overlay/service"
)

// Client holds IPC state only. Call is the sole transport operation.
type Client struct {
	restrictedStreams
	tr    *http.Transport
	ctx   context.Context
	close context.CancelFunc
}

var _ service.Overlay = (*Client)(nil)

func NewClient(path string) *Client {
	return NewClientDialer(func(ctx context.Context) (net.Conn, error) { return (&net.Dialer{}).DialContext(ctx, "unix", path) })
}
func NewClientDialer(dial func(context.Context) (net.Conn, error)) *Client {
	ctx, cancel := context.WithCancel(context.Background())
	tr := &http.Transport{
		DialContext:        func(ctx context.Context, _, _ string) (net.Conn, error) { return dial(ctx) },
		DisableCompression: true, MaxResponseHeaderBytes: 16384,
	}
	return &Client{tr: tr, ctx: ctx, close: cancel}
}
func (c *Client) Close() error { c.close(); c.tr.CloseIdleConnections(); return nil }
func (c *Client) request(ctx context.Context, path string, input, output any) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	stop := context.AfterFunc(c.ctx, cancel)
	defer stop()
	if c.ctx.Err() != nil {
		return "", net.ErrClosed
	}
	method, id := "GET", ""
	var body bytes.Buffer
	if input != nil {
		var err error
		id, err = c.request(ctx, "identity", nil, new(Summary))
		if err != nil {
			return "", err
		}
		method = "POST"
		if err = json.NewEncoder(&body).Encode(input); err != nil {
			return "", err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://broker"+prefix+path, &body)
	if err != nil {
		return "", err
	}
	if input != nil {
		req.Header.Set(nonceHeader, id)
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.tr.RoundTrip(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
		for code := w.LIMIT; code <= w.UNAVAILABLE; code++ {
			if code.String() == strings.TrimSpace(string(b)) {
				return "", w.Fail(code, "broker")
			}
		}
		return "", denied
	}
	return resp.Header.Get(nonceHeader), json.NewDecoder(io.LimitReader(resp.Body, 2*maxBody)).Decode(output)
}
func (c *Client) Summary(ctx context.Context) (v Summary, err error) {
	_, err = c.request(ctx, "identity", nil, &v)
	return
}
func (c *Client) Identity() (service.PeerIdentity, error) {
	v, err := c.Summary(c.ctx)
	if err != nil {
		return service.PeerIdentity{}, err
	}
	id, err := identity.ParseDeviceID(v.DeviceID)
	if err != nil {
		return service.PeerIdentity{}, err
	}
	return service.PeerIdentity{Device: w.ID(id), Incarnation: v.Incarnation, SPKI: v.SPKI, Address: v.Address}, nil
}
func (c *Client) Resolve(ctx context.Context, name string) (v Discovery, err error) {
	_, err = c.request(ctx, "resolve?name="+url.QueryEscape(name), nil, &v)
	return
}
func (c *Client) Verify(ref service.ServiceRef) (v service.VerifiedService, err error) {
	_, err = c.request(c.ctx, "verify", ref, &v)
	return
}

// Call obtains a fresh IPC nonce for every attempt. Callers retrying a C2
// operation should keep the same OperationID for upstream deduplication.
func (c *Client) Call(ctx context.Context, op Call) (v Response, err error) {
	_, err = c.request(ctx, "call", op, &v)
	return
}

// VerifyEvidence checks one signed service grant or IP capability against the live view.
func (c *Client) VerifyEvidence(ctx context.Context, ref service.ServiceRef, raw []byte) (v service.VerifiedService, err error) {
	if len(raw) == 0 || len(raw) > w.MaxWire {
		return v, denied
	}
	_, err = c.request(ctx, "verify", verification{ref, raw}, &v)
	return
}

func (c *Client) Diagnostics(ctx context.Context) (v Status, err error) {
	_, err = c.request(ctx, "diagnostics", nil, &v)
	return
}
