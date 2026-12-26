// SPDX-License-Identifier: Apache-2.0

package wire

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"reflect"
	"regexp"

	"github.com/fxamacker/cbor/v2"
)

const MaxWire = 1 << 20

var enc = func() cbor.EncMode {
	o := cbor.CoreDetEncOptions()
	o.NilContainers = cbor.NilContainerAsEmpty
	m, e := o.EncMode()
	if e != nil {
		panic(e)
	}
	return m
}()
var dec = func() cbor.DecMode {
	m, e := (cbor.DecOptions{MaxNestedLevels: 16, MaxArrayElements: 4096, IndefLength: cbor.IndefLengthForbidden, TagsMd: cbor.TagsForbidden, DupMapKey: cbor.DupMapKeyEnforcedAPF}).DecMode()
	if e != nil {
		panic(e)
	}
	return m
}()
var malformed = Fail(ENCODING, "invalid canonical record")
var limit = Fail(LIMIT, "CBOR bound")

// scan bounds the entire item tree without allocating from wire lengths.
func scan(raw []byte) error {
	if len(raw) > MaxWire {
		return limit
	}
	pending := [17]int{1}
	depth := 0
	for count := 0; ; count++ {
		for pending[depth] == 0 {
			if depth == 0 {
				if len(raw) != 0 {
					return malformed
				}
				return nil
			}
			depth--
		}
		if count >= 65536 {
			return limit
		}
		if len(raw) == 0 {
			return malformed
		}
		pending[depth]--
		major, ai := raw[0]>>5, raw[0]&31
		raw = raw[1:]
		n := uint64(ai)
		if ai >= 24 {
			if ai > 27 {
				return malformed
			}
			size := 1 << (ai - 24)
			if len(raw) < size {
				return malformed
			}
			n = 0
			for _, x := range raw[:size] {
				n = n<<8 | uint64(x)
			}
			raw = raw[size:]
			if n < 24 || size > 1 && n < 1<<(size*4) {
				return malformed
			}
		}
		switch major {
		case 0:
		case 2, 3:
			if n > 65536 || major == 3 && n > 63 {
				return limit
			}
			if n > uint64(len(raw)) {
				return malformed
			}
			if major == 3 {
				for _, x := range raw[:n] {
					if x > 127 {
						return malformed
					}
				}
			}
			raw = raw[n:]
		case 4:
			if depth == 16 || n > 4096 {
				return limit
			}
			if n > uint64(len(raw)) {
				return malformed
			}
			depth++
			pending[depth] = int(n)
		default:
			return malformed
		}
	}
}

func Encode(v any) ([]byte, error) {
	b, e := enc.Marshal(v)
	if e != nil {
		return nil, e
	}
	if e = scan(b); e != nil {
		return nil, e
	}
	return b, nil
}

func Decode(b []byte, v any) error {
	if out, ok := v.(*Record); ok {
		if out == nil {
			return malformed
		}
		r, e := Parse(b)
		if e == nil {
			*out = r
		}
		return e
	}
	if e := scan(b); e != nil {
		return e
	}
	if dec.Unmarshal(b, v) != nil {
		return malformed
	}
	x, e := enc.Marshal(v)
	if e != nil || !bytes.Equal(b, x) {
		return malformed
	}
	return nil
}

func (k Kind) String() string {
	if p := prototypes[k]; p != nil {
		return reflect.TypeOf(p).Name()
	}
	return ""
}

func SigningInput(k Kind, body []byte) []byte {
	return append([]byte("NDX-v3:"+k.String()+":"), body...)
}

func Hash(s uint64, label string, data []byte) ID {
	msg := append([]byte("NDX-v3:"+label+":"), data...)
	switch s {
	case 1:
		return sha256.Sum256(msg)
	case 2:
		h := sha512.Sum384(msg)
		return ID(h[:32])
	}
	return ID{}
}

func Digest(label string, v any) ID {
	b, e := Encode(v)
	if e != nil {
		return ID{}
	}
	return Hash(1, label, b)
}

// ID is a hash of the canonical body, independent of signature randomness.
func (b Body) ID() ID {
	x, e := Encode(b)
	if e != nil {
		return ID{}
	}
	label := "OBJECT"
	switch b.Kind {
	case KindGenesisIdentityDoc:
		label = "DEVICE"
	case KindCapability, KindIPCapability:
		label = "CAP"
	}
	return Hash(b.Suite, label, x)
}

func RecordID(s uint64, envelope []byte) (ID, error) {
	r, e := Parse(envelope)
	if e != nil {
		return ID{}, e
	}
	if r.Body.Suite != s {
		return ID{}, Fail(POLICY, "suite")
	}
	return r.Body.ID(), nil
}

func Parse(raw []byte) (Record, error) {
	var r Record
	if e := scan(raw); e != nil {
		return r, e
	}
	var pair [2]cbor.RawMessage
	var header [9]cbor.RawMessage
	var kind Kind
	if dec.Unmarshal(raw, &pair) != nil || dec.Unmarshal(pair[0], &header) != nil || dec.Unmarshal(header[1], &kind) != nil {
		return r, malformed
	}
	p := prototypes[kind]
	if p == nil {
		return r, Fail(UNSUPPORTED, "kind")
	}
	v := reflect.New(reflect.TypeOf(p))
	if dec.Unmarshal(raw, &r) != nil {
		return Record{}, malformed
	}
	if err := dec.Unmarshal(header[8], v.Interface()); err != nil {
		return Record{}, Fail(ENCODING, err.Error())
	}
	r.Body.Fields = v.Elem().Interface()
	if x, err := enc.Marshal(r); err != nil || !bytes.Equal(x, raw) {
		return Record{}, malformed
	}
	if e := r.Validate(); e != nil {
		return Record{}, e
	}
	return r, nil
}

func (r Record) Marshal() ([]byte, error) {
	if e := r.Validate(); e != nil {
		return nil, e
	}
	return Encode(r)
}

func (r Record) Validate() error {
	if e := r.Body.Validate(); e != nil {
		return e
	}
	if len(r.Signatures) < 1 || len(r.Signatures) > 2 {
		return malformed
	}
	for i, s := range r.Signatures {
		if s.Algorithm < 1 || s.Algorithm > 3 {
			return Fail(UNSUPPORTED, "algorithm")
		}
		if len(s.Data) != [...]int{0, 64, 3309, 4627}[s.Algorithm] {
			return malformed
		}
		if i > 0 && r.Signatures[i-1].Algorithm >= s.Algorithm {
			return Fail(POLICY, "signature order")
		}
	}
	return nil
}

func (b Body) Validate() error {
	if b.Version != 3 || b.Suite < 1 || b.Suite > 2 || prototypes[b.Kind] == nil {
		return Fail(UNSUPPORTED, "header")
	}
	if b.Policy < 1 || b.Policy > 4 {
		return Fail(POLICY, "policy")
	}
	if b.Sequence == 0 || b.Start >= b.End || b.Issuer == (ID{}) || reflect.TypeOf(prototypes[b.Kind]) != reflect.TypeOf(b.Fields) || !valid(reflect.ValueOf(b.Fields)) {
		return malformed
	}
	return nil
}

var token = regexp.MustCompile("^[a-z][a-z0-9-]{0,62}$")

func ordered[T any](s []T, min, max int, key func(T) []byte) bool {
	if len(s) < min || len(s) > max {
		return false
	}
	for i := 1; i < len(s); i++ {
		if bytes.Compare(key(s[i-1]), key(s[i])) >= 0 {
			return false
		}
	}
	return true
}

func valid(v reflect.Value) bool {
	switch x := v.Interface().(type) {
	case ID:
		return x != (ID{})
	case Token:
		return token.MatchString(string(x)) && x[len(x)-1] != '-'
	case Positive:
		return x > 0
	case Kind:
		return prototypes[x] != nil
	case Port:
		return x > 0
	case Class:
		return x <= 3
	case Method:
		return x >= 1 && x <= 3
	case Withdrawal:
		return x >= 1 && x <= 4
	case Mode:
		return x <= 2
	case Profile:
		return x == ProfileStandard || x == ProfilePQStrict
	case Protocol:
		return x == 6 || x == 17
	case Locality:
		return x <= 2
	case Hops:
		return x <= 8
	case IP:
		return len(x) == 4 || len(x) == 16
	case PublicKey:
		return x.Algorithm >= 1 && x.Algorithm <= 3 && len(x.Data) == [...]int{0, 32, 1952, 2592}[x.Algorithm]
	case RelayGrant:
		if x.PoP.Algorithm != Ed25519 {
			return false
		}
	case Keys:
		if !ordered(x, 1, 2, func(k PublicKey) []byte { return []byte{byte(k.Algorithm)} }) {
			return false
		}
	case IDs:
		if !ordered(x, 0, 4096, func(i ID) []byte { return i[:] }) {
			return false
		}
	case Verbs:
		if !ordered(x, 1, 32, func(t Token) []byte { return []byte(t) }) {
			return false
		}
	case Rights:
		if !ordered(x, 1, 16, func(k Kind) []byte { return []byte{byte(k)} }) {
			return false
		}
	case Floors:
		if !ordered(x, 0, 4096, func(f Floor) []byte { return append([]byte{byte(f.Kind)}, f.Subject[:]...) }) {
			return false
		}
	case Sites:
		if !ordered(x, 1, 256, func(s Site) []byte { return []byte{byte(s.Subnet >> 8), byte(s.Subnet)} }) {
			return false
		}
	case Routes:
		if !ordered(x, 0, 256, func(r Route) []byte { return append(r.Device[:], r.Capability[:]...) }) {
			return false
		}
	case Handles:
		if !ordered(x, 0, 256, func(h Handle) []byte { return append(h.Device[:], h.Server[:]...) }) {
			return false
		}
	}
	switch v.Kind() {
	case reflect.Struct:
		for i := 1; i < v.NumField(); i++ {
			if !valid(v.Field(i)) {
				return false
			}
		}
	case reflect.Slice:
		for i := 0; i < v.Len(); i++ {
			if !valid(v.Index(i)) {
				return false
			}
		}
	}
	return true
}
