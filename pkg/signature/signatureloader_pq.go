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

	v1 "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	"github.com/sigstore/sigstore/pkg/pqcrypto"
)

// pqSignatureLoader implements SignatureLoader with support for both classical and PQ algorithms
type pqSignatureLoader struct {
	classical SignatureLoader
}

func init() {
	// Replace the global instance with PQ-aware implementation
	signatureLoader = &pqSignatureLoader{
		classical: &defaultSignatureLoader{},
	}
}

// LoadSignerWithOpts handles both PQ and classical keys
func (p *pqSignatureLoader) LoadSignerWithOpts(privateKey crypto.PrivateKey, opts ...LoadOption) (Signer, error) {
	if pk, ok := privateKey.(*pqcrypto.PQPrivateKey); ok {
		return LoadMLDSASigner(pk)
	}
	return p.classical.LoadSignerWithOpts(privateKey, opts...)
}

// LoadVerifierWithOpts handles both PQ and classical keys
func (p *pqSignatureLoader) LoadVerifierWithOpts(publicKey crypto.PublicKey, opts ...LoadOption) (Verifier, error) {
	if pk, ok := publicKey.(*pqcrypto.PQPublicKey); ok {
		return LoadMLDSAVerifier(pk)
	}
	return p.classical.LoadVerifierWithOpts(publicKey, opts...)
}

// LoadSignerVerifierWithOpts handles both PQ and classical keys
func (p *pqSignatureLoader) LoadSignerVerifierWithOpts(privateKey crypto.PrivateKey, opts ...LoadOption) (SignerVerifier, error) {
	if pk, ok := privateKey.(*pqcrypto.PQPrivateKey); ok {
		return LoadMLDSASignerVerifier(pk)
	}
	return p.classical.LoadSignerVerifierWithOpts(privateKey, opts...)
}

// LoadDefaultSignerVerifier handles both PQ and classical keys
func (p *pqSignatureLoader) LoadDefaultSignerVerifier(privateKey crypto.PrivateKey, opts ...LoadOption) (SignerVerifier, error) {
	if pk, ok := privateKey.(*pqcrypto.PQPrivateKey); ok {
		return LoadMLDSASignerVerifier(pk)
	}
	return p.classical.LoadDefaultSignerVerifier(privateKey, opts...)
}

// GetDefaultPublicKeyDetails handles both PQ and classical keys
func (p *pqSignatureLoader) GetDefaultPublicKeyDetails(publicKey crypto.PublicKey, opts ...LoadOption) (v1.PublicKeyDetails, error) {
	if pk, ok := publicKey.(*pqcrypto.PQPublicKey); ok {
		switch pk.Algorithm {
		case pqcrypto.MLDSA65Algorithm:
			return v1.PublicKeyDetails_ML_DSA_65, nil
		case pqcrypto.MLDSA87Algorithm:
			return v1.PublicKeyDetails_ML_DSA_87, nil
		default:
			return v1.PublicKeyDetails_PUBLIC_KEY_DETAILS_UNSPECIFIED, errors.New("unsupported PQ algorithm")
		}
	}
	return p.classical.GetDefaultPublicKeyDetails(publicKey, opts...)
}

// MLDSASigner is a signature.Signer implementation for ML-DSA algorithms
type MLDSASigner struct {
	privateKey *pqcrypto.PQPrivateKey
	publicKey  *pqcrypto.PQPublicKey
}

// PublicKey returns the public key associated with this signer
func (s *MLDSASigner) PublicKey(opts ...PublicKeyOption) (crypto.PublicKey, error) {
	return s.publicKey, nil
}

// SignMessage signs the provided message using ML-DSA
func (s *MLDSASigner) SignMessage(message io.Reader, opts ...SignOption) ([]byte, error) {
	messageBytes, err := io.ReadAll(message)
	if err != nil {
		return nil, err
	}
	return s.privateKey.SignMessage(messageBytes)
}

// LoadMLDSASigner creates a signer for ML-DSA private keys
func LoadMLDSASigner(privateKey *pqcrypto.PQPrivateKey) (Signer, error) {
	if privateKey == nil {
		return nil, errors.New("invalid ML-DSA private key specified")
	}

	pubKey, ok := privateKey.Public().(*pqcrypto.PQPublicKey)
	if !ok {
		return nil, errors.New("failed to derive public key from ML-DSA private key")
	}

	return &MLDSASigner{
		privateKey: privateKey,
		publicKey:  pubKey,
	}, nil
}

// MLDSAVerifier is a signature.Verifier implementation for ML-DSA algorithms
type MLDSAVerifier struct {
	publicKey *pqcrypto.PQPublicKey
}

// PublicKey returns the public key associated with this verifier
func (v *MLDSAVerifier) PublicKey(opts ...PublicKeyOption) (crypto.PublicKey, error) {
	return v.publicKey, nil
}

// VerifySignature verifies the signature for the given message.
// ML-DSA is a pure signature scheme that signs the full message bytes.
// When opts include WithDigest, the digest bytes are used as the message
// (supporting Rekor's hashedrekord validation path which passes a nil message
// reader with a pre-computed digest via options.WithDigest).
func (v *MLDSAVerifier) VerifySignature(signature, message io.Reader, opts ...VerifyOption) error {
	sigBytes, err := io.ReadAll(signature)
	if err != nil {
		return err
	}

	// Check if a digest was provided via options (Rekor's hashedrekord validation path).
	var digest []byte
	for _, opt := range opts {
		opt.ApplyDigest(&digest)
	}

	var msgBytes []byte
	if len(digest) > 0 {
		msgBytes = digest
	} else if message != nil {
		msgBytes, err = io.ReadAll(message)
		if err != nil {
			return err
		}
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

// MLDSASignerVerifier is a signature.SignerVerifier implementation for ML-DSA algorithms
type MLDSASignerVerifier struct {
	privateKey *pqcrypto.PQPrivateKey
	publicKey  *pqcrypto.PQPublicKey
}

// PublicKey returns the public key associated with this signer/verifier
func (sv *MLDSASignerVerifier) PublicKey(opts ...PublicKeyOption) (crypto.PublicKey, error) {
	return sv.publicKey, nil
}

// SignMessage signs the provided message using ML-DSA
func (sv *MLDSASignerVerifier) SignMessage(message io.Reader, opts ...SignOption) ([]byte, error) {
	messageBytes, err := io.ReadAll(message)
	if err != nil {
		return nil, err
	}
	return sv.privateKey.SignMessage(messageBytes)
}

// VerifySignature verifies the signature for the given message
func (sv *MLDSASignerVerifier) VerifySignature(signature, message io.Reader, opts ...VerifyOption) error {
	sigBytes, err := io.ReadAll(signature)
	if err != nil {
		return err
	}

	msgBytes, err := io.ReadAll(message)
	if err != nil {
		return err
	}

	if !sv.publicKey.Verify(msgBytes, sigBytes) {
		return errors.New("failed to verify ML-DSA signature")
	}

	return nil
}

// LoadMLDSASignerVerifier creates a signer/verifier for ML-DSA private keys
func LoadMLDSASignerVerifier(privateKey *pqcrypto.PQPrivateKey) (SignerVerifier, error) {
	if privateKey == nil {
		return nil, errors.New("invalid ML-DSA private key specified")
	}

	pubKey, ok := privateKey.Public().(*pqcrypto.PQPublicKey)
	if !ok {
		return nil, errors.New("failed to derive public key from ML-DSA private key")
	}

	return &MLDSASignerVerifier{
		privateKey: privateKey,
		publicKey:  pubKey,
	}, nil
}
