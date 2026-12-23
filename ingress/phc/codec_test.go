// SPDX-License-Identifier: Apache-2.0

package phc

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestFrames(t *testing.T) {
	raw, err := os.ReadFile("testdata/frames.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name, Direction string
		Valid           bool
		Frame           []byte `json:"frame_base64"`
	}
	if err = json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	var valid, invalid int
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			var out bytes.Buffer
			var err error
			switch tc.Direction {
			case "request":
				m, body, e := DecodeRequest(tc.Frame)
				err = e
				if err == nil {
					if m.Peer.Generation != "18446744073709551615" {
						t.Fatal("lost generation")
					}
					if e = WriteRequest(&out, m, body); e != nil {
						t.Fatal(e)
					}
					if m.Service.Consequence == 2 {
						roundTripLimit(t, m, MaxRequest)
						m.Request.Headers["x-request-id"] = []string{strings.Repeat("x", MaxMetadata)}
						if WriteRequest(&bytes.Buffer{}, m, nil) == nil {
							t.Fatal("oversized metadata")
						}
					}
				}
			case "response":
				m, body, e := ReadResponse(bytes.NewReader(tc.Frame))
				err = e
				if err == nil {
					if e = WriteResponse(&out, m, body); e != nil {
						t.Fatal(e)
					}
					roundTripLimit(t, m, MaxResponse)
				}
			default:
				t.Fatal(tc.Direction)
			}
			if (err == nil) != tc.Valid {
				t.Fatalf("expected valid=%t, got %v", tc.Valid, err)
			}
			if tc.Valid {
				valid++
				if !bytes.Equal(tc.Frame, out.Bytes()) {
					t.Fatal("frame changed")
				}
			} else {
				invalid++
			}
		})
	}
	if valid != 3 || invalid < 30 {
		t.Fatal("incomplete corpus")
	}
}

func roundTripLimit(t *testing.T, m metadata, n int) {
	t.Helper()
	var buf bytes.Buffer
	if err := writeFrame(&buf, m, make([]byte, n)); err != nil {
		t.Fatal(err)
	}
	if err := writeFrame(&buf, m, make([]byte, n+1)); err == nil {
		t.Fatal("accepted oversized body")
	}
	var body []byte
	var err error
	switch m.(type) {
	case RequestMeta:
		_, body, err = DecodeRequest(buf.Bytes())
	case ResponseMeta:
		_, body, err = ReadResponse(&buf)
	}
	if err != nil || len(body) != n {
		t.Fatal(err, len(body))
	}
}
