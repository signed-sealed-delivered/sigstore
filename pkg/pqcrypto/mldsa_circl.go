//go:build pq_circl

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

package pqcrypto

import (
	"crypto"
	"fmt"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

type privateKeyIntf interface {
	MarshalBinary() ([]byte, error)
	UnmarshalBinary([]byte) error
	Public() crypto.PublicKey
}
type publicKeyIntf interface {
	MarshalBinary() ([]byte, error)
	UnmarshalBinary([]byte) error
}

// getPublicKeySize65 returns the public key size for ML-DSA-65
func getPublicKeySize65() int {
	return mldsa65.PublicKeySize
}

// getPublicKeySize87 returns the public key size for ML-DSA-87
func getPublicKeySize87() int {
	return mldsa87.PublicKeySize
}

// getPrivateKeySize65 returns the private key size for ML-DSA-65
func getPrivateKeySize65() int {
	return mldsa65.PrivateKeySize
}

// getPrivateKeySize87 returns the private key size for ML-DSA-87
func getPrivateKeySize87() int {
	return mldsa87.PrivateKeySize
}

func getPrivateKeyAndSizes(algorithm string) (privateKeyIntf, int, int) {
	switch algorithm {
	case AlgorithmMLDSA65:
		return new(mldsa65.PrivateKey), getPrivateKeySize65(), mldsa65.SignatureSize
	case AlgorithmMLDSA87:
		return new(mldsa87.PrivateKey), getPrivateKeySize87(), mldsa87.SignatureSize
	default:
		return nil, -1, -1
	}
}

func getPublicKeyAndSize(algorithm string) (publicKeyIntf, int) {
	switch algorithm {
	case AlgorithmMLDSA65:
		return new(mldsa65.PublicKey), mldsa65.PublicKeySize
	case AlgorithmMLDSA87:
		return new(mldsa87.PublicKey), mldsa87.PublicKeySize
	default:
		return nil, -1
	}

}

// Public returns the public key corresponding to this private key
func (priv *PQPrivateKey) Public() crypto.PublicKey {
	privKey, expectedSize, _ := getPrivateKeyAndSizes(priv.Algorithm)
	if privKey == nil || len(priv.KeyData) != expectedSize {
		return nil
	}
	if err := privKey.UnmarshalBinary(priv.KeyData); err != nil {
		return nil
	}
	pub := privKey.Public().(publicKeyIntf)
	pubKeyData, err := pub.MarshalBinary()
	if err != nil {
		return nil
	}

	return &PQPublicKey{
		Algorithm: priv.Algorithm,
		KeyData:   pubKeyData,
	}
}

// Sign signs a message with the private key
func (priv *PQPrivateKey) Sign(message []byte) ([]byte, error) {
	privKey, expectedSize, sigSize := getPrivateKeyAndSizes(priv.Algorithm)
	var signFunc func(privateKeyIntf, []byte, []byte)

	switch priv.Algorithm {
	case AlgorithmMLDSA65:
		signFunc = func(pk privateKeyIntf, msg, sig []byte) {
			mldsa65.SignTo(pk.(*mldsa65.PrivateKey), msg, nil, false, sig)
		}
	case AlgorithmMLDSA87:
		signFunc = func(pk privateKeyIntf, msg, sig []byte) {
			mldsa87.SignTo(pk.(*mldsa87.PrivateKey), msg, nil, false, sig)
		}
	default:
		return nil, fmt.Errorf("unsupported ML-DSA algorithm: %s", priv.Algorithm)
	}

	if len(priv.KeyData) != expectedSize {
		return nil, fmt.Errorf("invalid %s private key size", priv.Algorithm)
	}
	if err := privKey.UnmarshalBinary(priv.KeyData); err != nil {
		return nil, fmt.Errorf("failed to unmarshal private key: %w", err)
	}
	sig := make([]byte, sigSize)
	signFunc(privKey, message, sig)
	return sig, nil
}

// Verify verifies a signature against a message with the public key
func (pub *PQPublicKey) Verify(message []byte, signature []byte) bool {
	pubKey, expectedSize := getPublicKeyAndSize(pub.Algorithm)

	var verifyFunc func(publicKeyIntf, []byte, []byte) bool

	switch pub.Algorithm {
	case AlgorithmMLDSA65:
		verifyFunc = func(pk publicKeyIntf, msg, sig []byte) bool {
			return mldsa65.Verify(pk.(*mldsa65.PublicKey), msg, nil, sig)
		}
	case AlgorithmMLDSA87:
		verifyFunc = func(pk publicKeyIntf, msg, sig []byte) bool {
			return mldsa87.Verify(pk.(*mldsa87.PublicKey), msg, nil, sig)
		}
	default:
		return false
	}

	if len(pub.KeyData) != expectedSize {
		return false
	}
	if err := pubKey.UnmarshalBinary(pub.KeyData); err != nil {
		return false
	}
	return verifyFunc(pubKey, message, signature)
}

// GenerateMLDSAKeyPair generates a new ML-DSA key pair
func GenerateMLDSAKeyPair(algorithm string) (*PQPrivateKey, *PQPublicKey, error) {
	type generateFunc func() (publicKeyIntf, privateKeyIntf, error)

	var genFunc generateFunc

	switch algorithm {
	case AlgorithmMLDSA65:
		genFunc = func() (publicKeyIntf, privateKeyIntf, error) {
			return mldsa65.GenerateKey(nil)
		}
	case AlgorithmMLDSA87:
		genFunc = func() (publicKeyIntf, privateKeyIntf, error) {
			return mldsa87.GenerateKey(nil)
		}
	default:
		return nil, nil, fmt.Errorf("unsupported ML-DSA algorithm: %s", algorithm)
	}

	pubKey, privKey, err := genFunc()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate %s key pair: %w", algorithm, err)
	}

	privKeyData, err := privKey.MarshalBinary()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to marshal private key: %w", err)
	}
	pubKeyData, err := pubKey.MarshalBinary()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to marshal public key: %w", err)
	}

	return &PQPrivateKey{
			Algorithm: algorithm,
			KeyData:   privKeyData,
		}, &PQPublicKey{
			Algorithm: algorithm,
			KeyData:   pubKeyData,
		}, nil
}
