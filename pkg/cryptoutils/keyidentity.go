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
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
)

// KeyIdentity wraps the SHA-256 of a DER-encoded public key, providing the
// full 32-byte identifier and the 4-byte hex hint used in RH wire formats.
type KeyIdentity struct {
	hash [32]byte
}

// NewKeyIdentity computes SHA-256(DER-encoded public key).
func NewKeyIdentity(pub crypto.PublicKey) (*KeyIdentity, error) {
	if pub == nil {
		return nil, fmt.Errorf("public key cannot be nil")
	}
	der, err := MarshalPublicKeyToDER(pub)
	if err != nil {
		return nil, fmt.Errorf("marshalling public key to DER: %w", err)
	}
	return &KeyIdentity{hash: sha256.Sum256(der)}, nil
}

// ID returns the full 32-byte SHA-256 hash.
func (k *KeyIdentity) ID() []byte {
	return k.hash[:]
}

// Hint returns the first 4 bytes of the hash.
func (k *KeyIdentity) Hint() []byte {
	return k.hash[:4]
}

// HintString returns the hex-encoded first 4 bytes of the hash.
// Suitable for internal key-ring lookups where a short discriminator suffices.
func (k *KeyIdentity) HintString() string {
	return hex.EncodeToString(k.hash[:4])
}

// IDString returns the full SHA-256 hash as a hex string.
func (k *KeyIdentity) IDString() string {
	return hex.EncodeToString(k.hash[:])
}

// RFC6962KeyID returns the base64-encoded full SHA-256 hash, following the
// key identifier derivation recommended in RFC 6962 §3.2 and used by the
// Sigstore bundle spec for PublicKeyIdentifier.Hint.
func (k *KeyIdentity) RFC6962KeyID() string {
	return base64.StdEncoding.EncodeToString(k.hash[:])
}
