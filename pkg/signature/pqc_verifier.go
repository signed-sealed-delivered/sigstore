//go:build pq_circl || pq_openssl

//
// Copyright 2025 The Sigstore Authors.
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

package signature

import (
	"crypto"
	"errors"
	"io"

	"github.com/sigstore/sigstore/pkg/pqcrypto"
)

// MLDSAVerifier is a signature verifier for ML-DSA algorithms
type MLDSAVerifier struct {
	publicKey *pqcrypto.PQPublicKey
}

// PublicKey returns the public key for this verifier
func (v *MLDSAVerifier) PublicKey(opts ...PublicKeyOption) (crypto.PublicKey, error) {
	return v.publicKey, nil
}

// VerifySignature verifies the signature for the given message
func (v *MLDSAVerifier) VerifySignature(signature, message io.Reader, opts ...VerifyOption) error {
	sigBytes, err := io.ReadAll(signature)
	if err != nil {
		return err
	}

	msgBytes, err := io.ReadAll(message)
	if err != nil {
		return err
	}

	if !v.publicKey.Verify(msgBytes, sigBytes) {
		return errors.New("failed to verify ML-DSA signature")
	}

	return nil
}

// LoadMLDSAVerifier creates a verifier for ML-DSA public keys
func LoadMLDSAVerifier(publicKey *pqcrypto.PQPublicKey) (Verifier, error) {
	if publicKey == nil {
		return nil, errors.New("invalid ML-DSA public key specified")
	}
	return &MLDSAVerifier{
		publicKey: publicKey,
	}, nil
}

// loadVerifierWithOptsPQ is the PQ-aware version of LoadVerifierWithOpts
// that handles both post-quantum keys and classical keys.
func loadVerifierWithOptsPQ(publicKey crypto.PublicKey, opts ...LoadOption) (Verifier, error) {
	if pk, ok := publicKey.(*pqcrypto.PQPublicKey); ok {
		return LoadMLDSAVerifier(pk)
	}

	return loadVerifierWithOpts(publicKey, opts...)
}

func init() {
	loadVerifierWithOptsImpl = loadVerifierWithOptsPQ
}
