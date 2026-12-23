// SPDX-License-Identifier: Apache-2.0

// Package ingress forwards authorized overlay HTTP/2 requests to local services.
package ingress

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ndx-au/ndx-ip/core/identity"
	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/ingress/phc"
	"github.com/ndx-au/ndx-ip/internal/peercred"
	"github.com/ndx-au/ndx-ip/overlay/service"
	"github.com/ndx-au/ndx-ip/overlay/transport"
)

type Route struct {
	phc.Service
	Target            string  `json:"target"`
	ExpectedTargetUID *uint32 `json:"expected_target_uid,omitzero"`
}

func ParseConfig(data []byte) ([]Route, error) {
	var cfg struct {
		Services []Route `json:"services"`
	}
	if err := json.Unmarshal(data, &cfg, json.RejectUnknownMembers(true)); err != nil {
		return nil, err
	}
	// Explicit null must not silently disable a configured UID check.
	d := jsontext.NewDecoder(bytes.NewReader(data))
	for {
		tok, err := d.ReadToken()
		if err == io.EOF {
			break
		}
		if err != nil || tok.Kind() == 'n' {
			return nil, errors.New("invalid null in ingress config")
		}
	}
	if len(cfg.Services) == 0 {
		return nil, errors.New("ingress requires at least one service")
	}
	used := map[w.Port]bool{}
	for _, r := range cfg.Services {
		if !r.Valid() || used[r.Port] || !filepath.IsAbs(r.Target) || filepath.Clean(r.Target) != r.Target || strings.ContainsRune(r.Target, 0) {
			return nil, errors.New("invalid ingress route or duplicate port")
		}
		used[r.Port] = true
	}
	return cfg.Services, nil
}

type callerKey struct{}

// net/http calls ConnContext synchronously between Accept and the next
// Accept. Pass the original *tls.Conn through so Serve recognizes ALPN h2.
type verifiedListener struct {
	service.Listener
	caller service.VerifiedService
}

func (l *verifiedListener) Accept() (net.Conn, error) {
	c, v, err := l.AcceptVerified()
	l.caller = v
	return c, err
}

func (r Route) Serve(ctx context.Context, e *transport.Engine) error {
	local, err := e.Identity()
	if err != nil {
		return err
	}
	ref := service.ServiceRef{Provider: local.Device, Name: r.Name, Action: r.Action, Class: r.Consequence, Port: r.Port, Protocol: r.Protocol}
	var listener service.Listener
	for {
		listener, err = e.Listen(ref)
		if err == nil {
			break
		}
		// A scoped view may have no authorized caller yet. Keep this route
		// pending without blocking other services or the outbound broker.
		if x, ok := errors.AsType[*w.Error](err); !ok || x.Code != w.DENIED {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(250 * time.Millisecond):
		}
	}
	l := &verifiedListener{Listener: listener}
	var protocols http.Protocols
	protocols.SetHTTP2(true)
	slots := make(chan struct{}, 32)
	h := &http.Server{
		Protocols:      &protocols,
		MaxHeaderBytes: phc.MaxMetadata,
		ReadTimeout:    30 * time.Second,
		WriteTimeout:   35 * time.Second,
		IdleTimeout:    time.Minute,
		BaseContext:    func(net.Listener) context.Context { return ctx },
		ConnContext: func(ctx context.Context, _ net.Conn) context.Context {
			return context.WithValue(ctx, callerKey{}, l.caller)
		},
		Handler: http.HandlerFunc(func(out http.ResponseWriter, req *http.Request) {
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			default:
				http.Error(out, "busy", 503)
				return
			}
			r.forward(e, out, req)
		}),
	}
	stop := context.AfterFunc(ctx, func() { h.Close() })
	defer stop()
	defer h.Close()
	err = h.Serve(l)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func current(e *transport.Engine, v service.VerifiedService) (service.VerifiedService, context.Context, error) {
	t, life := e.SnapshotWithLifetime()
	if t != nil {
		// Engine.Verify is outbound. Inbound grants are keyed by caller address.
		live, err := t.Incoming(v.Peer.Address, v.Ref, uint64(time.Now().Unix()))
		if err == nil && live.SameAuthority(v) && life.Err() == nil {
			return live, life, nil
		}
	}
	return service.VerifiedService{}, nil, w.Fail(w.DENIED, "inactive caller")
}

func (r Route) forward(e *transport.Engine, out http.ResponseWriter, req *http.Request) {
	v, ok := req.Context().Value(callerKey{}).(service.VerifiedService)
	if !ok || req.ProtoMajor != 2 || req.TLS == nil || req.TLS.NegotiatedProtocol != "h2" {
		http.Error(out, "denied", 403)
		return
	}
	_, life, err := current(e, v)
	if err != nil {
		http.Error(out, "denied", 403)
		return
	}
	ctx, cancel := context.WithTimeout(req.Context(), 30*time.Second)
	defer cancel()
	stop := context.AfterFunc(life, cancel)
	defer stop()
	op := req.Header.Values("X-Ndx-Operation-Id")
	if req.URL.RawQuery != "" || req.URL.ForceQuery || req.RequestURI != req.URL.Path || req.URL.IsAbs() ||
		(r.Consequence == 1 && len(op) != 0) || (r.Consequence == 2 && len(op) != 1) || len(req.Header.Values("Content-Encoding")) != 0 {
		http.Error(out, "invalid request", 400)
		return
	}
	headers := phc.Headers{}
	for k, values := range req.Header {
		key := strings.ToLower(k)
		if phc.RequestHeader(key) {
			for _, value := range values {
				headers[key] = append(headers[key], strings.TrimSpace(value))
			}
		}
	}
	request := phc.Request{Method: req.Method, Path: req.URL.Path, Headers: headers, OperationID: req.Header.Get("X-Ndx-Operation-Id")}
	limit := request.BodyLimit(r.Service)
	if limit < 0 || req.ContentLength > int64(limit) {
		http.Error(out, "invalid request", 400)
		return
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, int64(limit)+1))
	if err != nil || len(body) > limit || len(req.Trailer) != 0 {
		http.Error(out, "invalid body", 400)
		return
	}
	response, data, err := r.exchange(ctx, life, e, v, request, body)
	if err != nil {
		http.Error(out, "upstream failure", 502)
		return
	}
	if _, _, err := current(e, v); err != nil || life.Err() != nil || ctx.Err() != nil {
		http.Error(out, "denied", 403)
		return
	}
	for k, values := range response.Headers {
		for _, value := range values {
			out.Header().Add(k, value)
		}
	}
	out.WriteHeader(response.Status)
	out.Write(data)
}

func (r Route) exchange(ctx, life context.Context, e *transport.Engine, v service.VerifiedService, request phc.Request, body []byte) (phc.ResponseMeta, []byte, error) {
	var zero phc.ResponseMeta
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", r.Target)
	if err != nil {
		return zero, nil, err
	}
	defer conn.Close()
	// Never CloseWrite after the request. EOF is the target's cancellation signal.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if uid := r.ExpectedTargetUID; uid != nil && !peercred.Matches(conn.(*net.UnixConn), int(*uid)) {
		return zero, nil, errors.New("wrong target uid")
	}
	live, _, err := current(e, v)
	if err != nil {
		return zero, nil, err
	}
	deadline, _ := ctx.Deadline()
	remaining := time.Until(deadline).Milliseconds()
	if remaining <= 0 || life.Err() != nil || ctx.Err() != nil {
		return zero, nil, context.Canceled
	}
	if err = conn.SetDeadline(deadline); err != nil {
		return zero, nil, err
	}
	meta := phc.RequestMeta{
		Service: r.Service, Request: request, RemainingMS: uint64(remaining),
		Peer: phc.Peer{
			DeviceID:    identity.DeviceID(live.Peer.Device).String(),
			Incarnation: hex.EncodeToString(live.Peer.Incarnation[:]),
			Network:     hex.EncodeToString(live.Network[:]),
			Capability:  hex.EncodeToString(live.Capability[:]),
			Grant:       hex.EncodeToString(live.Grant[:]),
			Generation:  strconv.FormatUint(live.Generation, 10), ExpiresAt: live.Expires,
		},
	}
	if err = phc.WriteRequest(conn, meta, body); err != nil {
		return zero, nil, err
	}
	return phc.ReadResponse(conn)
}
