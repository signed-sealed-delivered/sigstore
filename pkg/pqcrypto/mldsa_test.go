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

package pqcrypto

import (
	"crypto"
	"testing"
)

func TestMLDSAKeyGeneration(t *testing.T) {
	algorithms := []string{AlgorithmMLDSA65, AlgorithmMLDSA87}

	for _, alg := range algorithms {
		t.Run(alg, func(t *testing.T) {
			privKey, pubKey, err := GenerateMLDSAKeyPair(alg)
			if err != nil {
				t.Fatalf("Failed to generate %s key pair: %v", alg, err)
			}

			if privKey == nil {
				t.Fatal("Private key is nil")
			}
			if pubKey == nil {
				t.Fatal("Public key is nil")
			}

			if privKey.Algorithm != alg {
				t.Errorf("Expected private key algorithm %s, got %s", alg, privKey.Algorithm)
			}
			if pubKey.Algorithm != alg {
				t.Errorf("Expected public key algorithm %s, got %s", alg, pubKey.Algorithm)
			}

			// Test that private key can derive public key
			derivedPub := privKey.Public()
			if derivedPub == nil {
				t.Fatal("Failed to derive public key from private key")
			}

			derivedMLDSAPub, ok := derivedPub.(*PQPublicKey)
			if !ok {
				t.Fatal("Derived public key is not MLDSAPublicKey")
			}

			if derivedMLDSAPub.Algorithm != alg {
				t.Errorf("Expected derived public key algorithm %s, got %s", alg, derivedMLDSAPub.Algorithm)
			}
		})
	}
}

func TestMLDSASignAndVerify(t *testing.T) {
	algorithms := []string{AlgorithmMLDSA65, AlgorithmMLDSA87}
	message := []byte("Hello, ML-DSA!")

	for _, alg := range algorithms {
		t.Run(alg, func(t *testing.T) {
			privKey, pubKey, err := GenerateMLDSAKeyPair(alg)
			if err != nil {
				t.Fatalf("Failed to generate %s key pair: %v", alg, err)
			}

			signature, err := privKey.Sign(message)
			if err != nil {
				t.Fatalf("Failed to sign message: %v", err)
			}

			if len(signature) == 0 {
				t.Fatal("Signature is empty")
			}

			if !pubKey.Verify(message, signature) {
				t.Error("Signature verification failed")
			}

			wrongMessage := []byte("Wrong message")
			if pubKey.Verify(wrongMessage, signature) {
				t.Error("Signature verification should have failed with wrong message")
			}

			corruptedSignature := make([]byte, len(signature))
			copy(corruptedSignature, signature)
			corruptedSignature[0] ^= 1
			if pubKey.Verify(message, corruptedSignature) {
				t.Error("Signature verification should have failed with corrupted signature")
			}
		})
	}
}

func TestMLDSAMarshalUnmarshalPEM(t *testing.T) {
	algorithms := []string{AlgorithmMLDSA65, AlgorithmMLDSA87}

	for _, alg := range algorithms {
		t.Run(alg, func(t *testing.T) {
			privKey, pubKey, err := GenerateMLDSAKeyPair(alg)
			if err != nil {
				t.Fatalf("Failed to generate %s key pair: %v", alg, err)
			}

			pubPEM, err := MarshalMLDSAPublicKeyToPEM(pubKey)
			if err != nil {
				t.Fatalf("Failed to marshal public key to PEM: %v", err)
			}

			unmarshaledPub, err := UnmarshalMLDSAPublicKeyFromPEM(pubPEM)
			if err != nil {
				t.Fatalf("Failed to unmarshal public key from PEM: %v", err)
			}

			if unmarshaledPub.Algorithm != alg {
				t.Errorf("Expected algorithm %s, got %s", alg, unmarshaledPub.Algorithm)
			}

			privPEM, err := MarshalMLDSAPrivateKeyToPEM(privKey)
			if err != nil {
				t.Fatalf("Failed to marshal private key to PEM: %v", err)
			}

			unmarshaledPriv, err := UnmarshalMLDSAPrivateKeyFromPEM(privPEM)
			if err != nil {
				t.Fatalf("Failed to unmarshal private key from PEM: %v", err)
			}

			if unmarshaledPriv.Algorithm != alg {
				t.Errorf("Expected algorithm %s, got %s", alg, unmarshaledPriv.Algorithm)
			}

			message := []byte("Test message")
			signature, err := unmarshaledPriv.Sign(message)
			if err != nil {
				t.Fatalf("Failed to sign with unmarshaled private key: %v", err)
			}

			if !unmarshaledPub.Verify(message, signature) {
				t.Error("Signature verification failed with unmarshaled keys")
			}
		})
	}
}

func TestMLDSAMarshalUnmarshalDER(t *testing.T) {
	algorithms := []string{AlgorithmMLDSA65, AlgorithmMLDSA87}

	for _, alg := range algorithms {
		t.Run(alg, func(t *testing.T) {
			privKey, pubKey, err := GenerateMLDSAKeyPair(alg)
			if err != nil {
				t.Fatalf("Failed to generate %s key pair: %v", alg, err)
			}

			pubDER, err := MarshalMLDSAPublicKeyToDER(pubKey)
			if err != nil {
				t.Fatalf("Failed to marshal public key to DER: %v", err)
			}

			unmarshaledPub, err := UnmarshalMLDSAPublicKeyFromDER(pubDER)
			if err != nil {
				t.Fatalf("Failed to unmarshal public key from DER: %v", err)
			}

			if unmarshaledPub.Algorithm != alg {
				t.Errorf("Expected algorithm %s, got %s", alg, unmarshaledPub.Algorithm)
			}

			privDER, err := MarshalMLDSAPrivateKeyToDER(privKey)
			if err != nil {
				t.Fatalf("Failed to marshal private key to DER: %v", err)
			}

			unmarshaledPriv, err := UnmarshalMLDSAPrivateKeyFromDER(privDER)
			if err != nil {
				t.Fatalf("Failed to unmarshal private key from DER: %v", err)
			}

			if unmarshaledPriv.Algorithm != alg {
				t.Errorf("Expected algorithm %s, got %s", alg, unmarshaledPriv.Algorithm)
			}

			message := []byte("Test message")
			signature, err := unmarshaledPriv.Sign(message)
			if err != nil {
				t.Fatalf("Failed to sign with unmarshaled private key: %v", err)
			}

			if !unmarshaledPub.Verify(message, signature) {
				t.Error("Signature verification failed with unmarshaled keys")
			}
		})
	}
}

func TestIsMLDSAKey(t *testing.T) {
	privKey, pubKey, err := GenerateMLDSAKeyPair(AlgorithmMLDSA65)
	if err != nil {
		t.Fatalf("Failed to generate ML-DSA-65 key pair: %v", err)
	}

	if !IsMLDSAPrivateKey(privKey) {
		t.Error("IsMLDSAPrivateKey should return true for ML-DSA private key")
	}

	if !IsMLDSAPublicKey(pubKey) {
		t.Error("IsMLDSAPublicKey should return true for ML-DSA public key")
	}

	var nonMLDSAPriv crypto.PrivateKey
	var nonMLDSAPub crypto.PublicKey

	if IsMLDSAPrivateKey(nonMLDSAPriv) {
		t.Error("IsMLDSAPrivateKey should return false for nil key")
	}

	if IsMLDSAPublicKey(nonMLDSAPub) {
		t.Error("IsMLDSAPublicKey should return false for nil key")
	}
}
