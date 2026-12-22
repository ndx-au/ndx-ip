// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"bytes"
	"testing"

	w "github.com/ndx-au/ndx-ip/core/wire"
)

func TestSignaturePolicies(t *testing.T) {
	for _, generate := range []func() (KeyPair, error){GenerateEd25519, GenerateMLDSA65, GenerateMLDSA87, GenerateDualKeyPair} {
		k, e := generate()
		if e != nil {
			t.Fatal(e)
		}
		copy, e := FromSeed(k.policy, k.Seed())
		if e != nil {
			t.Fatal(e)
		}
		b := w.Body{Kind: 1, Suite: 2, Sequence: 1, End: 100, Fields: w.GenesisIdentityDoc{Salt: w.ID{1}, Initial: k.Public()}}
		r, e := k.Sign(b)
		if e != nil {
			t.Fatal(e)
		}
		if e = Verify(r, copy.Public()); e != nil {
			t.Fatal(e)
		}
		for _, sig := range r.Signatures {
			sig.Data[0] ^= 1
			if Verify(r, k.Public()) == nil {
				t.Fatal("signature corruption accepted")
			}
			sig.Data[0] ^= 1
		}
		r.Body.End++
		if Verify(r, k.Public()) == nil {
			t.Fatal("mutation accepted")
		}
	}
	k, e := GenerateEd25519()
	if e != nil {
		t.Fatal(e)
	}
	for _, kind := range []w.Kind{4, 6, 7, 8, 10, 11, 32, 43} {
		if CheckPolicy(w.Body{Kind: kind, Policy: 1, Issuer: w.Digest("KEYS", k.Public())}, k.Public()) == nil {
			t.Fatal("single signature allowed", kind)
		}
	}
}

func TestThreshold(t *testing.T) {
	secret := []byte{0, 1, 2, 3, 255}
	s, e := Split(secret, 3, 5)
	if e != nil {
		t.Fatal(e)
	}
	for _, pair := range [][]Share{s[:2], {s[0], s[0], s[2]}} {
		if _, e = Combine(pair); e == nil {
			t.Fatal("invalid quorum")
		}
	}
	for _, group := range [][]Share{s, {s[0], s[2], s[4]}} {
		x, e := Combine(group)
		if e != nil || !bytes.Equal(x, secret) {
			t.Fatal("incorrect secret")
		}
	}
}

func TestRecoveryIntegrity(t *testing.T) {
	k, e := GenerateDualKeyPair()
	if e != nil {
		t.Fatal(e)
	}
	p, s, e := Backup(k, w.ID{1}, w.ID{2}, 7)
	if e != nil {
		t.Fatal(e)
	}
	_, other, e := Backup(k, w.ID{1}, w.ID{2}, 7)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = p.Recover([]Share{s[0], other[1]}); e == nil {
		t.Fatal("mixed sets")
	}
	sealed, key, e := p.SealShare(s[1])
	if e != nil {
		t.Fatal(e)
	}
	key[0] ^= 1
	if _, e = p.OpenShare(sealed, key); e == nil {
		t.Fatal("wrong custodian key")
	}
	for i := range 6 {
		x := p
		switch i {
		case 0:
			x.Zone[0]++
		case 1:
			x.Root[0]++
		case 2:
			x.Generation++
		case 3:
			x.Version++
		case 4:
			x.Set[0]++
		case 5:
			x.Ciphertext[0] ^= 1
		}
		if _, e = x.Recover(s); e == nil {
			t.Fatal("package alteration", i)
		}
	}
}
