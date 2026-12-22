// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"

	"github.com/ndx-au/ndx-ip/core/wire"
)

var invalid = errors.New("invalid recovery material")

// Multiply modulo x^8+x^4+x^3+x+1 with a fixed iteration count.
func mul(a, b byte) byte {
	var r byte
	for range 8 {
		r ^= a & -(b & 1)
		a = a<<1 ^ 0x1b&-(a>>7)
		b >>= 1
	}
	return r
}

func inverse(x byte) byte {
	r := byte(1)
	for range 7 {
		x = mul(x, x)
		r = mul(r, x)
	}
	return r
}

type Share struct {
	Set              wire.Nonce
	Threshold, Index byte
	Data             []byte
}

func Split(secret []byte, threshold, shares int) ([]Share, error) {
	if threshold < 2 || shares < threshold || shares > 255 || len(secret) == 0 {
		return nil, invalid
	}
	var set wire.Nonce
	rand.Read(set[:])
	out := make([]Share, shares)
	for i := range out {
		out[i] = Share{set, byte(threshold), byte(i + 1), make([]byte, len(secret))}
	}
	coeff := make([]byte, threshold-1)
	defer clear(coeff)
	for i, b := range secret {
		rand.Read(coeff)
		for _, s := range out {
			var v byte
			for _, a := range coeff {
				v = mul(v, s.Index) ^ a
			}
			s.Data[i] = mul(v, s.Index) ^ b
		}
	}
	return out, nil
}

func Combine(shares []Share) ([]byte, error) {
	if len(shares) < 2 || len(shares) > 255 {
		return nil, invalid
	}
	first := shares[0]
	if first.Threshold < 2 || len(shares) < int(first.Threshold) || len(first.Data) == 0 {
		return nil, invalid
	}
	var seen [256]bool
	for _, s := range shares {
		if seen[s.Index] || s.Index == 0 || s.Set != first.Set || s.Threshold != first.Threshold || len(s.Data) != len(first.Data) {
			return nil, invalid
		}
		seen[s.Index] = true
	}
	out := make([]byte, len(first.Data))
	for i, s := range shares {
		weight := byte(1)
		for j, t := range shares {
			if i != j {
				weight = mul(weight, mul(t.Index, inverse(t.Index^s.Index)))
			}
		}
		for j, b := range s.Data {
			out[j] ^= mul(weight, b)
		}
	}
	return out, nil
}

type Package struct {
	Version, Generation uint64
	Zone, Root          wire.ID
	Set                 wire.Nonce
	Ciphertext          []byte
}

func (p Package) aad() ([]byte, error) {
	return wire.Encode([]any{"ndx-recovery", p.Version, p.Generation, p.Zone, p.Root, p.Set})
}

func gcm(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, invalid
	}
	b, e := aes.NewCipher(key)
	if e != nil {
		return nil, e
	}
	return cipher.NewGCMWithRandomNonce(b)
}

func Backup(root KeyPair, zone, id wire.ID, generation uint64) (Package, []Share, error) {
	if root.policy != 4 || generation == 0 || zone == (wire.ID{}) || id == (wire.ID{}) {
		return Package{}, nil, invalid
	}
	key := make([]byte, 32)
	defer clear(key)
	rand.Read(key)
	a, e := gcm(key)
	if e != nil {
		return Package{}, nil, e
	}
	s, e := Split(key, 2, 3)
	if e != nil {
		return Package{}, nil, e
	}
	p := Package{1, generation, zone, id, s[0].Set, nil}
	aad, e := p.aad()
	if e != nil {
		return Package{}, nil, e
	}
	seed := root.Seed()
	defer clear(seed)
	p.Ciphertext = a.Seal(nil, nil, seed, aad)
	return p, s, nil
}

func (p Package) Recover(s []Share) (KeyPair, error) {
	if p.Version != 1 || p.Generation == 0 || len(s) < 2 || len(s) > 3 || len(p.Ciphertext) != 92 {
		return KeyPair{}, invalid
	}
	for _, x := range s {
		if x.Set != p.Set || x.Threshold != 2 || x.Index > 3 || len(x.Data) != 32 {
			return KeyPair{}, invalid
		}
	}
	key, e := Combine(s)
	if e != nil {
		return KeyPair{}, e
	}
	defer clear(key)
	a, e := gcm(key)
	if e != nil {
		return KeyPair{}, e
	}
	aad, e := p.aad()
	if e != nil {
		return KeyPair{}, e
	}
	seed, e := a.Open(nil, nil, p.Ciphertext, aad)
	if e != nil {
		return KeyPair{}, e
	}
	defer clear(seed)
	return FromSeed(4, seed)
}

// SealedShare is stored separately from its custodian's random wrapping key.
type SealedShare struct {
	Index      byte
	Ciphertext []byte
}

func (p Package) shareCipher(index byte, key []byte) (cipher.AEAD, []byte, error) {
	if index == 0 || index > 3 || len(key) != 32 {
		return nil, nil, invalid
	}
	derived, e := hkdf.Key(sha256.New, key, p.Set[:], "ndx-recovery-share-v1", 32)
	if e != nil {
		return nil, nil, e
	}
	defer clear(derived)
	a, e := gcm(derived)
	if e != nil {
		return nil, nil, e
	}
	aad, e := p.aad()
	if e != nil {
		return nil, nil, e
	}
	return a, append(aad, index), nil
}

func (p Package) SealShare(s Share) (SealedShare, []byte, error) {
	if s.Set != p.Set || s.Threshold != 2 || len(s.Data) != 32 {
		return SealedShare{}, nil, invalid
	}
	key := make([]byte, 32)
	rand.Read(key)
	a, aad, e := p.shareCipher(s.Index, key)
	if e != nil {
		return SealedShare{}, nil, e
	}
	return SealedShare{s.Index, a.Seal(nil, nil, s.Data, aad)}, key, nil
}

func (p Package) OpenShare(s SealedShare, key []byte) (Share, error) {
	a, aad, e := p.shareCipher(s.Index, key)
	if e != nil {
		return Share{}, e
	}
	if len(s.Ciphertext) != 32+a.Overhead() {
		return Share{}, invalid
	}
	data, e := a.Open(nil, nil, s.Ciphertext, aad)
	if e != nil {
		return Share{}, e
	}
	return Share{p.Set, 2, s.Index, data}, nil
}
