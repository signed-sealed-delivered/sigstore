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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
)

func TestPQCKeyMarshallerWithMLDSAKeys(t *testing.T) {
	pqcProvider := NewPQCKeyMarshaller(nil)

	algorithms := []string{AlgorithmMLDSA65, AlgorithmMLDSA87}

	for _, alg := range algorithms {
		t.Run(alg, func(t *testing.T) {
			privKey, pubKey, err := GenerateMLDSAKeyPair(alg)
			if err != nil {
				t.Fatalf("Failed to generate %s key pair: %v", alg, err)
			}

			// Test public key marshaling/unmarshaling
			pubPEM, err := pqcProvider.MarshalPublicKeyToPEM(pubKey)
			if err != nil {
				t.Fatalf("Failed to marshal ML-DSA public key to PEM: %v", err)
			}

			unmarshaledPub, err := pqcProvider.UnmarshalPEMToPublicKey(pubPEM)
			if err != nil {
				t.Fatalf("Failed to unmarshal ML-DSA public key from PEM: %v", err)
			}

			mldsaPub, ok := unmarshaledPub.(*PQPublicKey)
			if !ok {
				t.Fatal("Unmarshaled public key is not an MLDSAPublicKey")
			}

			if mldsaPub.Algorithm != alg {
				t.Errorf("Expected algorithm %s, got %s", alg, mldsaPub.Algorithm)
			}

			// Test private key marshaling/unmarshaling
			privPEM, err := pqcProvider.MarshalPrivateKeyToPEM(privKey)
			if err != nil {
				t.Fatalf("Failed to marshal ML-DSA private key to PEM: %v", err)
			}

			unmarshaledPriv, err := pqcProvider.UnmarshalPEMToPrivateKey(privPEM, nil)
			if err != nil {
				t.Fatalf("Failed to unmarshal ML-DSA private key from PEM: %v", err)
			}

			mldsaPriv, ok := unmarshaledPriv.(*PQPrivateKey)
			if !ok {
				t.Fatal("Unmarshaled private key is not an MLDSAPrivateKey")
			}

			if mldsaPriv.Algorithm != alg {
				t.Errorf("Expected algorithm %s, got %s", alg, mldsaPriv.Algorithm)
			}

			// Test DER marshaling/unmarshaling
			pubDER, err := pqcProvider.MarshalPublicKeyToDER(pubKey)
			if err != nil {
				t.Fatalf("Failed to marshal ML-DSA public key to DER: %v", err)
			}

			unmarshaledPubDER, err := pqcProvider.UnmarshalDERToPublicKey(pubDER)
			if err != nil {
				t.Fatalf("Failed to unmarshal ML-DSA public key from DER: %v", err)
			}

			mldsaPubDER, ok := unmarshaledPubDER.(*PQPublicKey)
			if !ok {
				t.Fatal("Unmarshaled DER public key is not an MLDSAPublicKey")
			}

			if mldsaPubDER.Algorithm != alg {
				t.Errorf("Expected algorithm %s, got %s", alg, mldsaPubDER.Algorithm)
			}
		})
	}
}

func TestPQCKeyMarshallerWithClassicalKeys(t *testing.T) {
	pqcProvider := NewPQCKeyMarshaller(nil)

	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate ECDSA key pair: %v", err)
	}

	pubKey := &privKey.PublicKey

	pubPEM, err := pqcProvider.MarshalPublicKeyToPEM(pubKey)
	if err != nil {
		t.Fatalf("Failed to marshal ECDSA public key to PEM: %v", err)
	}

	unmarshaledPub, err := pqcProvider.UnmarshalPEMToPublicKey(pubPEM)
	if err != nil {
		t.Fatalf("Failed to unmarshal ECDSA public key from PEM: %v", err)
	}

	ecdsaPub, ok := unmarshaledPub.(*ecdsa.PublicKey)
	if !ok {
		t.Fatal("Unmarshaled public key is not an ECDSA public key")
	}

	if ecdsaPub.Curve != pubKey.Curve {
		t.Error("Unmarshaled ECDSA public key has wrong curve")
	}

	privPEM, err := pqcProvider.MarshalPrivateKeyToPEM(privKey)
	if err != nil {
		t.Fatalf("Failed to marshal ECDSA private key to PEM: %v", err)
	}

	unmarshaledPriv, err := pqcProvider.UnmarshalPEMToPrivateKey(privPEM, nil)
	if err != nil {
		t.Fatalf("Failed to unmarshal ECDSA private key from PEM: %v", err)
	}

	ecdsaPriv, ok := unmarshaledPriv.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatal("Unmarshaled private key is not an ECDSA private key")
	}

	if ecdsaPriv.Curve != privKey.Curve {
		t.Error("Unmarshaled ECDSA private key has wrong curve")
	}
}

func TestPQCKeyMarshallerFallback(t *testing.T) {
	pqcProvider := NewPQCKeyMarshaller(nil)

	invalidPEM := []byte(`-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA1234567890
-----END PUBLIC KEY-----`)

	_, err := pqcProvider.UnmarshalPEMToPublicKey(invalidPEM)
	if err == nil {
		t.Error("Expected error when parsing invalid PEM, but got none")
	}

	if err.Error() == "ML-DSA not supported: build with -tags pq_circl" {
		t.Error("Should not get ML-DSA specific error for invalid classical PEM")
	}
}

func TestNewPQCKeyMarshallerWithNilProvider(t *testing.T) {
	pqcProvider := NewPQCKeyMarshaller(nil)
	if pqcProvider == nil {
		t.Fatal("NewPQCKeyMarshaller returned nil")
	}

	if pqcProvider.marshaller == nil {
		t.Fatal("PQC provider should have a classical marshaler even when nil is passed")
	}
}

