// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"

	"github.com/ndx-au/ndx-ip/core/wire"
)

type PublicKey = wire.PublicKey
type Signature = wire.Signature
type SignaturePolicy = wire.Policy

// KeyPair holds one or both signing components. Seed exports private material.
type KeyPair struct {
	policy wire.Policy
	ed     ed25519.PrivateKey
	pq     *mldsa.PrivateKey
}

var policyError = wire.Fail(wire.POLICY, "signature policy")

func FromSeed(p wire.Policy, seed []byte) (KeyPair, error) {
	k := KeyPair{policy: p}
	if p < 1 || p > 4 || len(seed) != 32 && p != 4 || p == 4 && len(seed) != 64 {
		return KeyPair{}, policyError
	}
	if p == 1 || p == 4 {
		k.ed = ed25519.NewKeyFromSeed(seed[:32])
		seed = seed[32:]
	}
	if p != 1 {
		params := mldsa.MLDSA87()
		if p == 2 {
			params = mldsa.MLDSA65()
		}
		var err error
		k.pq, err = mldsa.NewPrivateKey(params, seed)
		if err != nil {
			return KeyPair{}, err
		}
	}
	return k, nil
}

func NewEd25519FromSeed(s []byte) (KeyPair, error) { return FromSeed(1, s) }
func NewMLDSA65FromSeed(s []byte) (KeyPair, error) { return FromSeed(2, s) }
func NewMLDSA87FromSeed(s []byte) (KeyPair, error) { return FromSeed(3, s) }
func generate(p wire.Policy, n int) (KeyPair, error) {
	s := make([]byte, n)
	defer clear(s)
	rand.Read(s)
	return FromSeed(p, s)
}

func GenerateEd25519() (KeyPair, error)     { return generate(1, 32) }
func GenerateMLDSA65() (KeyPair, error)     { return generate(2, 32) }
func GenerateMLDSA87() (KeyPair, error)     { return generate(3, 32) }
func GenerateDualKeyPair() (KeyPair, error) { return generate(4, 64) }
func (k KeyPair) Seed() []byte {
	var s []byte
	if k.ed != nil {
		s = k.ed.Seed()
	}
	if k.pq != nil {
		s = append(s, k.pq.Bytes()...)
	}
	return s
}

func (k KeyPair) Public() wire.Keys {
	var keys wire.Keys
	if k.ed != nil {
		keys = append(keys, PublicKey{Algorithm: 1, Data: k.ed.Public().(ed25519.PublicKey)})
	}
	if k.pq != nil {
		keys = append(keys, PublicKey{Algorithm: wire.Algorithm(min(k.policy, 3)), Data: k.pq.PublicKey().Bytes()})
	}
	return keys
}

func CheckPolicy(b wire.Body, keys wire.Keys) error {
	switch b.Kind {
	case 4, 6, 7, 8, 10, 11, 32, 43:
		if b.Policy != 4 {
			return policyError
		}
	}
	if b.Policy == 4 {
		if len(keys) != 2 || keys[0].Algorithm != 1 || keys[1].Algorithm != 3 {
			return policyError
		}
	} else if b.Policy < 1 || b.Policy > 3 || len(keys) != 1 || keys[0].Algorithm != wire.Algorithm(b.Policy) {
		return policyError
	}
	if wire.Digest("KEYS", keys) != b.Issuer {
		return wire.Fail(wire.TRUST, "issuer mismatch")
	}
	return nil
}

func (k KeyPair) Sign(b wire.Body) (wire.Record, error) {
	keys := k.Public()
	b.Version = 3
	b.Policy = k.policy
	b.Issuer = wire.Digest("KEYS", keys)
	if err := b.Validate(); err != nil {
		return wire.Record{}, err
	}
	if err := CheckPolicy(b, keys); err != nil {
		return wire.Record{}, err
	}
	raw, e := wire.Encode(b)
	if e != nil {
		return wire.Record{}, e
	}
	msg := wire.SigningInput(b.Kind, raw)
	r := wire.Record{Body: b}
	for _, key := range keys {
		var sig []byte
		if key.Algorithm == 1 {
			sig = ed25519.Sign(k.ed, msg)
		} else {
			sig, e = k.pq.Sign(rand.Reader, msg, nil)
			if e != nil {
				return wire.Record{}, e
			}
		}
		r.Signatures = append(r.Signatures, Signature{Algorithm: key.Algorithm, Data: sig})
	}
	return r, nil
}

func Verify(r wire.Record, keys wire.Keys) error {
	if err := r.Validate(); err != nil {
		return err
	}
	if err := CheckPolicy(r.Body, keys); err != nil {
		return err
	}
	if len(r.Signatures) != len(keys) {
		return policyError
	}
	raw, e := wire.Encode(r.Body)
	if e != nil {
		return e
	}
	msg := wire.SigningInput(r.Body.Kind, raw)
	for i, k := range keys {
		sig := r.Signatures[i]
		if sig.Algorithm != k.Algorithm {
			return policyError
		}
		ok := false
		if k.Algorithm == 1 {
			ok = len(k.Data) == 32 && ed25519.Verify(k.Data, msg, sig.Data)
		} else {
			params := mldsa.MLDSA87()
			if k.Algorithm == 2 {
				params = mldsa.MLDSA65()
			}
			pk, err := mldsa.NewPublicKey(params, k.Data)
			ok = err == nil && mldsa.Verify(pk, msg, sig.Data, nil) == nil
		}
		if !ok {
			return wire.Fail(wire.SIGNATURE, "invalid signature")
		}
	}
	return nil
}
