// SPDX-License-Identifier: Apache-2.0

package broker

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"reflect"
	"testing"

	w "github.com/ndx-au/ndx-ip/core/wire"
	"github.com/ndx-au/ndx-ip/overlay/service"
)

func TestProtocolFixtures(t *testing.T) {
	data, err := os.ReadFile("testdata/protocol.json")
	check(t, err)
	var cases []struct {
		Kind    string
		Valid   bool
		Payload json.RawMessage
	}
	check(t, json.Unmarshal(data, &cases))
	types := map[string]any{"identity": new(Summary), "resolve": new(Discovery), "verify": new(verification), "verified": new(service.VerifiedService), "call_c1": new(Call), "call_c2": new(Call), "response": new(Response), "error": new(errorResponse)}
	seen := map[string][2]bool{}
	for _, tc := range cases {
		t.Run(tc.Kind, func(t *testing.T) {
			typ := types[tc.Kind]
			if typ == nil {
				t.Fatal("unknown fixture")
			}
			v := reflect.New(reflect.TypeOf(typ).Elem()).Interface()
			d := json.NewDecoder(bytes.NewReader(tc.Payload))
			d.DisallowUnknownFields()
			valid := d.Decode(v) == nil
			switch x := v.(type) {
			case *Call:
				valid = valid && x.valid() && (x.Name == "") != (x.TargetDeviceID == "") && (tc.Kind == "call_c1") == (x.Consequence == 1)
			case *errorResponse:
				valid = valid && validErrorResponse(x.Status, x.Body)
			}
			if valid != tc.Valid {
				t.Fatalf("valid=%v, want %v", valid, tc.Valid)
			}
			flags := seen[tc.Kind]
			if valid {
				// Round-trip field spelling, defaults, ID arrays and byte encoding.
				b, err := json.Marshal(v)
				check(t, err)
				var want, got any
				check(t, json.Unmarshal(tc.Payload, &want))
				check(t, json.Unmarshal(b, &got))
				if !reflect.DeepEqual(want, got) {
					t.Fatalf("wire shape changed: %s", b)
				}
				flags[0] = true
			} else {
				flags[1] = true
			}
			seen[tc.Kind] = flags
		})
	}
	for k := range types {
		if seen[k] != [2]bool{true, true} {
			t.Errorf("incomplete fixtures for %s", k)
		}
	}
}

type errorResponse struct {
	Status int    `json:"status"`
	Body   string `json:"body"`
}

func validErrorResponse(status int, body string) bool {
	for code := w.LIMIT; code <= w.UNAVAILABLE; code++ {
		if body != code.String()+"\n" {
			continue
		}
		switch code {
		case w.STALE:
			return status == http.StatusServiceUnavailable
		case w.UNAVAILABLE:
			return status == http.StatusServiceUnavailable || status == http.StatusBadGateway
		case w.LIMIT:
			return status == http.StatusRequestEntityTooLarge || status == http.StatusTooManyRequests
		default:
			return status == http.StatusForbidden
		}
	}
	return false
}
