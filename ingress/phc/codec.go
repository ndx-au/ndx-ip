// SPDX-License-Identifier: Apache-2.0

// Package phc implements the single-exchange PNX1 Unix protocol.
package phc

import (
	"bytes"
	"encoding/binary"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"

	"github.com/ndx-au/ndx-ip/core/identity"
	w "github.com/ndx-au/ndx-ip/core/wire"
)

const (
	MaxMetadata = 16 << 10
	MaxRequest  = 256 << 10
	MaxResponse = 1 << 20
)

var ErrFrame = errors.New("invalid PNX1 frame")

type Peer struct {
	DeviceID    string `json:"device_id"`
	Incarnation string `json:"incarnation_hex"`
	Network     string `json:"network_hex"`
	Capability  string `json:"capability_hex"`
	Grant       string `json:"grant_hex"`
	Generation  string `json:"generation"`
	ExpiresAt   uint64 `json:"expires_at"`
}
type Service struct {
	Name        w.Token    `json:"name"`
	Action      w.Token    `json:"action"`
	Consequence w.Class    `json:"consequence"`
	Port        w.Port     `json:"port"`
	Protocol    w.Protocol `json:"protocol"`
}

type Headers map[string][]string

type Request struct {
	Method      string  `json:"method"`
	Path        string  `json:"path"`
	Query       string  `json:"query"`
	OperationID string  `json:"operation_id,omitzero"`
	Headers     Headers `json:"headers"`
}

type RequestMeta struct {
	Peer        Peer    `json:"peer"`
	Service     Service `json:"service"`
	Request     Request `json:"request"`
	RemainingMS uint64  `json:"remaining_ms"`
}
type ResponseMeta struct {
	Status  int     `json:"status"`
	Headers Headers `json:"headers"`
}

var (
	hexID     = regexp.MustCompile("^[0-9a-f]{64}$")
	token     = regexp.MustCompile("^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$")
	operation = regexp.MustCompile("^[A-Za-z0-9._:-]{1,128}$")
	path      = regexp.MustCompile(`^(/[A-Za-z0-9_-][A-Za-z0-9_.-]*){1,8}$`)
)

func (s Service) Valid() bool {
	return s.Port != 0 && s.Protocol == 6 && token.MatchString(string(s.Name)) && token.MatchString(string(s.Action)) &&
		(s.Consequence == 1 && s.Action == "read" || s.Consequence == 2 && s.Action != "read")
}

func RequestHeader(name string) bool {
	switch name {
	case "accept", "content-type", "if-none-match", "if-match", "x-request-id":
		return true
	}
	return false
}
func responseHeader(name string) bool {
	switch name {
	case "content-type", "etag", "cache-control", "retry-after", "x-request-id", "x-ndx-operation-id":
		return true
	}
	return false
}
func (h Headers) valid(allowed func(string) bool) bool {
	for k, values := range h {
		if !allowed(k) || len(values) == 0 {
			return false
		}
		for _, v := range values {
			if strings.TrimSpace(v) != v || strings.IndexFunc(v, func(r rune) bool { return r < 32 || r == 127 }) >= 0 {
				return false
			}
		}
	}
	return h != nil
}
func (m RequestMeta) limit() int {
	p := m.Peer
	_, err := identity.ParseDeviceID(p.DeviceID)
	g, e := strconv.ParseUint(p.Generation, 10, 64)
	if err != nil || e != nil || strconv.FormatUint(g, 10) != p.Generation ||
		!hexID.MatchString(p.Incarnation) || !hexID.MatchString(p.Network) || !hexID.MatchString(p.Capability) || !hexID.MatchString(p.Grant) ||
		p.ExpiresAt == 0 || m.RemainingMS == 0 {
		return -1
	}
	return m.Request.BodyLimit(m.Service)
}

// BodyLimit returns -1 if this request is invalid for the selected service.
func (r Request) BodyLimit(s Service) int {
	if !s.Valid() || r.Query != "" || len(r.Path) > 256 || !path.MatchString(r.Path) || !r.Headers.valid(RequestHeader) {
		return -1
	}
	if s.Consequence == 1 && r.Method == "GET" && r.OperationID == "" {
		return 0
	}
	if s.Consequence == 2 && r.Method == "POST" && operation.MatchString(r.OperationID) {
		return MaxRequest
	}
	return -1
}
func (m ResponseMeta) limit() int {
	if m.Status < 200 || m.Status > 599 || m.Status/100 == 3 || !m.Headers.valid(responseHeader) {
		return -1
	}
	if m.Status == 204 || m.Status == 205 {
		return 0
	}
	return MaxResponse
}

type metadata interface{ limit() int }

func writeFrame(dst io.Writer, m metadata, body []byte) error {
	if len(body) > m.limit() {
		return ErrFrame
	}
	raw, err := json.Marshal(m, json.Deterministic(true))
	if err != nil || len(raw) > MaxMetadata {
		return ErrFrame
	}
	frame := binary.BigEndian.AppendUint32([]byte("PNX1"), uint32(len(raw)))
	frame = append(frame, raw...)
	frame = binary.BigEndian.AppendUint64(frame, uint64(len(body)))
	for _, part := range [][]byte{frame, body} {
		if len(part) == 0 {
			continue
		}
		n, err := dst.Write(part)
		if err != nil {
			return err
		}
		if n != len(part) {
			return io.ErrShortWrite
		}
	}
	return nil
}

func readFrame(src io.Reader, m metadata) ([]byte, error) {
	var buf [8]byte
	if _, err := io.ReadFull(src, buf[:]); err != nil || string(buf[:4]) != "PNX1" {
		return nil, ErrFrame
	}
	size := binary.BigEndian.Uint32(buf[4:])
	if size == 0 || size > MaxMetadata {
		return nil, ErrFrame
	}
	raw := make(jsontext.Value, size)
	if _, err := io.ReadFull(src, raw); err != nil || json.Unmarshal(raw, m, json.RejectUnknownMembers(true)) != nil {
		return nil, ErrFrame
	}
	// v2 rejects duplicate names, wrong case and invalid UTF-8. Compare the
	// normalized shape too, since missing and null fields can decode as zeroes.
	encoded, err := json.Marshal(m, json.Deterministic(true))
	canonical := jsontext.Value(encoded)
	if err != nil || raw.Format(jsontext.ReorderRawObjects(true)) != nil || canonical.Format(jsontext.ReorderRawObjects(true)) != nil || !bytes.Equal(raw, canonical) {
		return nil, ErrFrame
	}
	limit := m.limit()
	if _, err := io.ReadFull(src, buf[:]); err != nil || limit < 0 {
		return nil, ErrFrame
	}
	length := binary.BigEndian.Uint64(buf[:])
	if length > uint64(limit) {
		return nil, ErrFrame
	}
	body := make([]byte, int(length))
	if _, err := io.ReadFull(src, body); err != nil {
		return nil, ErrFrame
	}
	return body, nil
}

func WriteRequest(dst io.Writer, m RequestMeta, body []byte) error   { return writeFrame(dst, m, body) }
func WriteResponse(dst io.Writer, m ResponseMeta, body []byte) error { return writeFrame(dst, m, body) }

// ReadRequest leaves the stream open. The receiver must watch it for
// cancellation (EOF/reset) or trailing data until dispatch completes.
func ReadRequest(src io.Reader) (RequestMeta, []byte, error) {
	var m RequestMeta
	b, err := readFrame(src, &m)
	return m, b, err
}

// ReadResponse requires the target to close its write half after one response.
func ReadResponse(src io.Reader) (ResponseMeta, []byte, error) {
	var m ResponseMeta
	b, err := readFrame(src, &m)
	if err == nil {
		var extra [1]byte
		if n, e := src.Read(extra[:]); n != 0 || e != io.EOF {
			return ResponseMeta{}, nil, ErrFrame
		}
	}
	return m, b, err
}

// DecodeRequest validates a complete captured frame, including its exact end.
func DecodeRequest(frame []byte) (RequestMeta, []byte, error) {
	src := bytes.NewReader(frame)
	m, b, err := ReadRequest(src)
	if err != nil || src.Len() != 0 {
		return RequestMeta{}, nil, ErrFrame
	}
	return m, b, nil
}
