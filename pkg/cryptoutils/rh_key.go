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
	"encoding/hex"
	"fmt"
)

// LogIdentity is an opaque transparency log identifier carrying a 32-byte ID
// and the log's origin string.
type LogIdentity struct {
	id     [32]byte
	origin string
}

// NewLogIdentityFromID constructs a LogIdentity from a pre-computed 32-byte
// identifier and the log's origin string.
func NewLogIdentityFromID(id []byte, origin string) (*LogIdentity, error) {
	if len(id) != 32 {
		return nil, fmt.Errorf("log identity ID must be 32 bytes, got %d", len(id))
	}
	li := &LogIdentity{origin: origin}
	copy(li.id[:], id)
	return li, nil
}

// NewLogIdentityFromOrigin constructs a LogIdentity whose ID is SHA-256(origin).
// This is the derivation used by tlog-tiles compatible logs.
func NewLogIdentityFromOrigin(origin string) *LogIdentity {
	return &LogIdentity{
		id:     sha256.Sum256([]byte(origin)),
		origin: origin,
	}
}

// ID returns the opaque 32-byte log identifier.
func (l *LogIdentity) ID() []byte {
	return l.id[:]
}

// Origin returns the log's origin string.
func (l *LogIdentity) Origin() string {
	return l.origin
}

// RHKeyIdentity wraps the SHA-256 of a DER-encoded public key, providing the
// full 32-byte identifier and the 4-byte hex hint used in RH wire formats.
type RHKeyIdentity struct {
	hash [32]byte
}

// NewRHKeyIdentity computes SHA-256(DER-encoded public key).
func NewRHKeyIdentity(pub crypto.PublicKey) (*RHKeyIdentity, error) {
	if pub == nil {
		return nil, fmt.Errorf("public key cannot be nil")
	}
	der, err := MarshalPublicKeyToDER(pub)
	if err != nil {
		return nil, fmt.Errorf("marshalling public key to DER: %w", err)
	}
	return &RHKeyIdentity{hash: sha256.Sum256(der)}, nil
}

// ID returns the full 32-byte SHA-256 hash.
func (k *RHKeyIdentity) ID() []byte {
	return k.hash[:]
}

// Hint returns the first 4 bytes of the hash.
func (k *RHKeyIdentity) Hint() []byte {
	return k.hash[:4]
}

// HintString returns the hex-encoded first 4 bytes of the hash.
func (k *RHKeyIdentity) HintString() string {
	return hex.EncodeToString(k.hash[:4])
}
