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

	v1 "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
)

// SignatureLoader provides operations for loading signers, verifiers, and algorithm details.
type SignatureLoader interface {
	// LoadSignerWithOpts creates a Signer from a private key
	LoadSignerWithOpts(privateKey crypto.PrivateKey, opts ...LoadOption) (Signer, error)

	// LoadVerifierWithOpts creates a Verifier from a public key
	LoadVerifierWithOpts(publicKey crypto.PublicKey, opts ...LoadOption) (Verifier, error)

	// LoadSignerVerifierWithOpts creates a SignerVerifier from a private key
	LoadSignerVerifierWithOpts(privateKey crypto.PrivateKey, opts ...LoadOption) (SignerVerifier, error)

	// LoadDefaultSignerVerifier creates a SignerVerifier using default algorithm details
	LoadDefaultSignerVerifier(privateKey crypto.PrivateKey, opts ...LoadOption) (SignerVerifier, error)

	// GetDefaultPublicKeyDetails returns the default public key details for a given key
	GetDefaultPublicKeyDetails(publicKey crypto.PublicKey, opts ...LoadOption) (v1.PublicKeyDetails, error)
}

// Global signature loader instance
var signatureLoader SignatureLoader = &defaultSignatureLoader{}

// SetSignatureLoader sets the global signature loader implementation
func SetSignatureLoader(loader SignatureLoader) {
	signatureLoader = loader
}

// GetSignatureLoader returns the global signature loader implementation
func GetSignatureLoader() SignatureLoader {
	return signatureLoader
}
