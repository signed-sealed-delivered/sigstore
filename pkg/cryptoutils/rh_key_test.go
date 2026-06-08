// Copyright 2026 The Sigstore Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cryptoutils

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"testing"
)

func testRHPublicKeys(t *testing.T) []struct {
	name string
	pub  crypto.PublicKey
} {
	t.Helper()
	ecP256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecP384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return []struct {
		name string
		pub  crypto.PublicKey
	}{
		{"ECDSA P-256", ecP256.Public()},
		{"ECDSA P-384", ecP384.Public()},
		{"RSA 2048", rsaKey.Public()},
		{"Ed25519", ed.Public()},
	}
}

func TestNewRHKeyIdentity_Nil(t *testing.T) {
	_, err := NewRHKeyIdentity(nil)
	if err == nil {
		t.Error("NewRHKeyIdentity(nil) should return an error")
	}
}

func TestRHKeyIdentity_IDAndHint(t *testing.T) {
	t.Parallel()
	for _, tt := range testRHPublicKeys(t) {
		t.Run(tt.name, func(t *testing.T) {
			ki, err := NewRHKeyIdentity(tt.pub)
			if err != nil {
				t.Fatalf("NewRHKeyIdentity() error = %v", err)
			}
			if len(ki.ID()) != 32 {
				t.Errorf("ID() returned %d bytes, want 32", len(ki.ID()))
			}
			if len(ki.Hint()) != 4 {
				t.Errorf("Hint() returned %d bytes, want 4", len(ki.Hint()))
			}
			if len(ki.HintString()) != 8 {
				t.Errorf("HintString() returned %d chars, want 8", len(ki.HintString()))
			}
			for _, c := range ki.HintString() {
				if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
					t.Errorf("HintString() returned non-hex character: %c", c)
				}
			}
		})
	}
}

func TestRHKeyIdentity_HintIsPrefixOfID(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ki, err := NewRHKeyIdentity(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	for i, b := range ki.Hint() {
		if b != ki.ID()[i] {
			t.Errorf("HintBytes()[%d] = %x, want %x", i, b, ki.ID()[i])
		}
	}
}

func TestRHKeyIdentity_Uniqueness(t *testing.T) {
	k1, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ki1, _ := NewRHKeyIdentity(k1.Public())
	ki2, _ := NewRHKeyIdentity(k2.Public())
	if ki1.HintString() == ki2.HintString() {
		t.Error("different keys should produce different hints")
	}
}
