// SPDX-License-Identifier: Apache-2.0

package relay

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"math"
	"net/http"
	"testing"
	"time"

	"github.com/coder/websocket"
	w "github.com/ndx-au/ndx-ip/core/wire"
)

func requireRelayDenied(t *testing.T, err error) {
	t.Helper()
	var issue *w.Error
	if !errors.As(err, &issue) || issue.Code != w.DENIED {
		t.Fatalf("expected wire.DENIED error, got %v", err)
	}
}

func cborBytes(t *testing.T, v any) []byte {
	t.Helper()
	b, err := w.Encode(v)
	must(t, err)
	return b
}

func rawFrame(typ byte, handle w.Nonce, payload []byte) []byte {
	out := make([]byte, 0, 20+len(payload))
	out = append(out, 1, typ, 0, 0)
	out = append(out, handle[:]...)
	return append(out, payload...)
}

func TestControlFrameMalformed(t *testing.T) {
	// Direct decoder checks covering malformed payloads across control types 1..6.
	t.Run("direct-decoders", func(t *testing.T) {
		var zeroID w.ID
		validID := w.ID{1}
		var zeroHandle w.Nonce
		validHandle := w.Nonce{1}

		for _, payload := range [][]byte{
			nil,
			{0xff},
			cborBytes(t, []any{}),
			cborBytes(t, []any{validID}),
			cborBytes(t, []any{validID, uint64(2048)}),
			cborBytes(t, []any{validID, uint64(2048), uint64(4096), uint64(0)}),
			cborBytes(t, []any{zeroID, uint64(2048), uint64(4096)}),
			cborBytes(t, []any{validID, uint64(1024), uint64(4096)}),
			cborBytes(t, []any{validID, uint64(2048), uint64(1024)}),
			cborBytes(t, uint64(42)),
		} {
			if _, err := parseHello(payload); err == nil {
				t.Fatalf("parseHello accepted malformed payload %x", payload)
			}
		}

		for _, payload := range [][]byte{
			nil,
			{0xff},
			cborBytes(t, []any{}),
			cborBytes(t, []any{validHandle}),
			cborBytes(t, []any{validHandle, uint64(100)}),
			cborBytes(t, []any{validHandle, uint64(100), uint64(2048), uint64(4096), uint64(0)}),
			cborBytes(t, []any{zeroHandle, uint64(100), uint64(2048), uint64(4096)}),
			cborBytes(t, []any{validHandle, uint64(0), uint64(2048), uint64(4096)}),
			cborBytes(t, []any{validHandle, uint64(100), uint64(1024), uint64(4096)}),
			cborBytes(t, "not-an-array"),
		} {
			if _, _, err := parseReady(payload); err == nil {
				t.Fatalf("parseReady accepted malformed payload %x", payload)
			}
		}

		// DRAIN (type 6): explicitly covers 0-element, 1-element, >=3-element, non-array,
		// wrong element types, invalid reason codes, and out-of-range/overflowing delays.
		malformedDrains := [][]byte{
			nil,
			{0xff},
			cborBytes(t, []any{}),
			cborBytes(t, []any{uint64(1)}),
			cborBytes(t, []any{uint64(1), uint64(5), uint64(9)}),
			cborBytes(t, uint64(1)),
			cborBytes(t, "drain"),
			[]byte{0xa1, 0x61, 'a', 0x01}, // CBOR map {"a": 1}
			cborBytes(t, []any{"bad", uint64(5)}),
			cborBytes(t, []any{uint64(1), "bad"}),
			cborBytes(t, []any{uint64(0), uint64(5)}),
			cborBytes(t, []any{uint64(2), uint64(5)}),
			cborBytes(t, []any{uint64(1), uint64(0)}),
			cborBytes(t, []any{uint64(1), uint64(61)}),
			cborBytes(t, []any{uint64(1), uint64(math.MaxUint64)}),
		}
		for _, payload := range malformedDrains {
			if _, err := parseDrain(payload); err == nil {
				t.Fatalf("parseDrain accepted malformed payload %x", payload)
			}
			// Direct handleFrame check proves case 6 never panics even if called
			// bypassing ParseRelayFrame (known-bad control for unpatched parts[1] panic).
			c := &Client{}
			_, _, done, err := c.handleFrame(nil, w.RelayFrame{Type: 6, Payload: payload})
			if !done {
				t.Fatalf("handleFrame did not terminate on malformed drain %x", payload)
			}
			requireRelayDenied(t, err)
		}

		delay, err := parseDrain(cborBytes(t, []any{uint64(1), uint64(15)}))
		if err != nil || delay != 15 {
			t.Fatalf("parseDrain rejected valid payload: delay=%d err=%v", delay, err)
		}
	})

	// End-to-end WebSocket Client.Receive tests against a mock server injecting raw
	// malformed frames for all control frame types 1..6 and unknown types.
	t.Run("client-receive-malformed-wire-frames", func(t *testing.T) {
		f := setup(t, false)

		cases := []struct {
			name string
			raw  []byte
		}{
			{"drain-empty-array", rawFrame(6, w.Nonce{}, cborBytes(t, []any{}))},
			{"drain-one-element", rawFrame(6, w.Nonce{}, cborBytes(t, []any{uint64(1)}))},
			{"drain-three-elements", rawFrame(6, w.Nonce{}, cborBytes(t, []any{uint64(1), uint64(5), uint64(9)}))},
			{"drain-non-array", rawFrame(6, w.Nonce{}, cborBytes(t, "not-an-array"))},
			{"drain-invalid-reason", rawFrame(6, w.Nonce{}, cborBytes(t, []any{uint64(2), uint64(5)}))},
			{"drain-zero-delay", rawFrame(6, w.Nonce{}, cborBytes(t, []any{uint64(1), uint64(0)}))},
			{"drain-overlong-delay", rawFrame(6, w.Nonce{}, cborBytes(t, []any{uint64(1), uint64(61)}))},
			{"drain-max-uint64-delay", rawFrame(6, w.Nonce{}, cborBytes(t, []any{uint64(1), uint64(math.MaxUint64)}))},
			{"hello-unexpected-post-auth", rawFrame(1, w.Nonce{}, cborBytes(t, []any{w.ID{1}, uint64(2048), uint64(4096)}))},
			{"hello-truncated", rawFrame(1, w.Nonce{}, cborBytes(t, []any{w.ID{1}}))},
			{"auth-malformed", rawFrame(2, w.Nonce{}, cborBytes(t, []any{}))},
			{"ready-malformed", rawFrame(3, w.Nonce{}, cborBytes(t, []any{w.Nonce{1}}))},
			{"data-zero-handle", rawFrame(4, w.Nonce{}, []byte("payload"))},
			{"error-frame", rawFrame(5, w.Nonce{}, cborBytes(t, []any{uint64(7)}))},
			{"error-malformed", rawFrame(5, w.Nonce{}, cborBytes(t, []any{}))},
			{"unknown-type-7", rawFrame(7, w.Nonce{}, cborBytes(t, []any{uint64(1)}))},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				pl := newPipeListener()
				cfg := TLSConfig()
				cfg.Certificates = []tls.Certificate{f.cert}
				srv := &http.Server{
					TLSConfig: cfg,
					Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
						ws, err := websocket.Accept(rw, r, &websocket.AcceptOptions{
							Subprotocols:    []string{Subprotocol},
							CompressionMode: websocket.CompressionDisabled,
						})
						if err != nil {
							return
						}
						defer ws.CloseNow()
						var challenge w.ID
						rand.Read(challenge[:])
						if write(r.Context(), ws, control(1, challenge, uint64(2048), uint64(4096))) != nil {
							return
						}
						if _, err := read(r.Context(), ws); err != nil {
							return
						}
						if write(r.Context(), ws, control(3, w.Nonce{7}, f.grants[0].Body.End, uint64(2048), uint64(4096))) != nil {
							return
						}
						_ = ws.Write(r.Context(), websocket.MessageBinary, tc.raw)
						// Wait briefly so client reads the injected frame before close.
						_, _, _ = ws.Read(r.Context())
					}),
				}
				done := make(chan struct{})
				go func() { defer close(done); _ = srv.ServeTLS(pl, "", "") }()
				defer func() { srv.Close(); pl.Close(); <-done }()

				client, err := NewClient(ClientConfig{
					URL:         "wss://relay.example/v1/relay",
					Pin:         f.pin,
					Key:         f.keys[0],
					Grant:       func(context.Context) (w.Record, error) { return f.grants[0], nil },
					DialContext: pl.dial,
				})
				must(t, err)
				defer client.Close()

				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				must(t, client.Connect(ctx))

				_, _, err = client.Receive(ctx)
				requireRelayDenied(t, err)
				if client.Diagnostics().Connected {
					t.Fatal("client remained connected after malformed frame")
				}
			})
		}
	})

	// Server AUTH (type 2) malformed payloads must be rejected cleanly with zero panics.
	t.Run("server-auth-malformed", func(t *testing.T) {
		f := setup(t, false)
		payloads := [][]byte{
			cborBytes(t, []any{}),
			cborBytes(t, []any{uint64(1)}),
			cborBytes(t, []any{uint64(1), uint64(2), uint64(3)}),
			cborBytes(t, "not-an-array"),
			{0xff},
		}
		for _, payload := range payloads {
			ws, _, _ := rawConnect(t, f, nil)
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			_ = ws.Write(ctx, websocket.MessageBinary, rawFrame(2, w.Nonce{}, payload))
			frame, err := read(ctx, ws)
			if err == nil && frame.Type != 5 {
				cancel()
				t.Fatalf("server accepted malformed AUTH payload %x", payload)
			}
			if err == nil {
				_, _ = read(ctx, ws)
			}
			cancel()
			ws.CloseNow()
		}
	})
}

func FuzzControlFrames(f *testing.F) {
	mustEncode := func(v any) []byte {
		b, err := w.Encode(v)
		if err != nil {
			panic(err)
		}
		return b
	}
	f.Add(byte(1), mustEncode([]any{w.ID{1}, uint64(2048), uint64(4096)}))
	f.Add(byte(1), mustEncode([]any{}))
	f.Add(byte(2), mustEncode([]any{}))
	f.Add(byte(2), mustEncode([]any{uint64(1)}))
	f.Add(byte(3), mustEncode([]any{w.Nonce{1}, uint64(100), uint64(2048), uint64(4096)}))
	f.Add(byte(3), mustEncode([]any{w.Nonce{1}}))
	f.Add(byte(4), []byte("opaque"))
	f.Add(byte(5), mustEncode([]any{uint64(7)}))
	f.Add(byte(5), mustEncode([]any{}))
	f.Add(byte(6), mustEncode([]any{}))
	f.Add(byte(6), mustEncode([]any{uint64(1)}))
	f.Add(byte(6), mustEncode([]any{uint64(1), uint64(5)}))
	f.Add(byte(6), mustEncode([]any{uint64(1), uint64(math.MaxUint64)}))
	f.Add(byte(6), mustEncode([]any{uint64(1), uint64(5), uint64(9)}))
	f.Add(byte(6), []byte{0xff, 0x00})

	f.Fuzz(func(t *testing.T, typ byte, payload []byte) {
		if len(payload) > 4096 {
			return
		}
		raw := rawFrame(typ, w.Nonce{}, payload)
		_, _ = w.ParseRelayFrame(raw)
		_, _ = parseHello(payload)
		_, _, _ = parseReady(payload)
		_, _ = parseDrain(payload)
		c := &Client{}
		_, _, _, _ = c.handleFrame(nil, w.RelayFrame{Type: typ, Payload: payload})
	})
}
