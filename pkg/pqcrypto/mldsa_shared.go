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
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
)

// Algorithm name constants
const (
	AlgorithmMLDSA65 = "ML-DSA-65"
	AlgorithmMLDSA87 = "ML-DSA-87"
)

// Default algorithm
const DefaultAlgorithm = AlgorithmMLDSA65

// subjectPublicKeyInfo represents the ASN.1 structure for public keys
// https://tools.ietf.org/html/rfc5280#section-4.1.2.7
type subjectPublicKeyInfo struct {
	Algorithm        pkix.AlgorithmIdentifier
	SubjectPublicKey asn1.BitString
}

// pkcs8PrivateKeyInfo represents the PKCS#8 PrivateKeyInfo structure
// https://tools.ietf.org/html/rfc5208#section-5
type pkcs8PrivateKeyInfo struct {
	Version             int
	PrivateKeyAlgorithm pkix.AlgorithmIdentifier
	PrivateKey          []byte
}

// SupportedAlgorithms lists all supported ML-DSA algorithms
var SupportedAlgorithms = []string{
	AlgorithmMLDSA65,
	AlgorithmMLDSA87,
}

// ML-DSA algorithm OIDs
var (
	// OID for ML-DSA-65 (2.16.840.1.101.3.4.3.18)
	MLDsaOID65 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	// OID for ML-DSA-87 (2.16.840.1.101.3.4.3.19)
	MLDsaOID87 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}
)

// IsAlgorithmSupported checks if an algorithm is supported
func IsAlgorithmSupported(algorithm string) bool {
	return slices.Contains(SupportedAlgorithms, algorithm)
}

// PQPublicKey represents a generic ML-DSA public key
type PQPublicKey struct {
	Algorithm string
	KeyData   []byte
}

// PQPrivateKey represents a generic ML-DSA private key
type PQPrivateKey struct {
	Algorithm string
	KeyData   []byte
}

// MarshalMLDSAPublicKeyToPEM converts an ML-DSA public key to PEM format
func MarshalMLDSAPublicKeyToPEM(pub crypto.PublicKey) ([]byte, error) {
	mldsaPub, ok := pub.(*PQPublicKey)
	if !ok {
		return nil, errors.New("key is not an ML-DSA public key")
	}

	der, err := MarshalMLDSAPublicKeyToDER(mldsaPub)
	if err != nil {
		return nil, err
	}

	return pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: der,
	}), nil
}

// MarshalMLDSAPublicKeyToDER converts an ML-DSA public key to DER format
func MarshalMLDSAPublicKeyToDER(pub *PQPublicKey) ([]byte, error) {
	var oid asn1.ObjectIdentifier
	switch pub.Algorithm {
	case AlgorithmMLDSA65:
		oid = MLDsaOID65
	case AlgorithmMLDSA87:
		oid = MLDsaOID87
	default:
		return nil, fmt.Errorf("unsupported ML-DSA algorithm: %s", pub.Algorithm)
	}

	return asn1.Marshal(subjectPublicKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{
			Algorithm: oid,
		},
		SubjectPublicKey: asn1.BitString{
			Bytes:     pub.KeyData,
			BitLength: len(pub.KeyData) * 8,
		},
	})
}

// UnmarshalMLDSAPublicKeyFromDER converts DER bytes to an ML-DSA public key
func UnmarshalMLDSAPublicKeyFromDER(derBytes []byte) (*PQPublicKey, error) {
	var publicKeyInfo subjectPublicKeyInfo

	if _, err := asn1.Unmarshal(derBytes, &publicKeyInfo); err != nil {
		return nil, err
	}

	var algorithm string
	var expectedSize int
	if publicKeyInfo.Algorithm.Algorithm.Equal(MLDsaOID65) {
		algorithm = AlgorithmMLDSA65
		expectedSize = getPublicKeySize65()
	} else if publicKeyInfo.Algorithm.Algorithm.Equal(MLDsaOID87) {
		algorithm = AlgorithmMLDSA87
		expectedSize = getPublicKeySize87()
	} else {
		return nil, errors.New("unsupported ML-DSA algorithm OID")
	}
	if len(publicKeyInfo.SubjectPublicKey.Bytes) != expectedSize {
		return nil, errors.New("invalid public key size")
	}

	return &PQPublicKey{
		Algorithm: algorithm,
		KeyData:   publicKeyInfo.SubjectPublicKey.Bytes,
	}, nil
}

// UnmarshalMLDSAPublicKeyFromPEM converts PEM bytes to an ML-DSA public key
func UnmarshalMLDSAPublicKeyFromPEM(pemBytes []byte) (*PQPublicKey, error) {
	derBlock, _ := pem.Decode(pemBytes)
	if derBlock == nil {
		return nil, errors.New("PEM decoding failed")
	}

	if derBlock.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("unexpected PEM block type: %s", derBlock.Type)
	}

	return UnmarshalMLDSAPublicKeyFromDER(derBlock.Bytes)
}

// MarshalMLDSAPrivateKeyToPEM converts an ML-DSA private key to PEM format
func MarshalMLDSAPrivateKeyToPEM(priv crypto.PrivateKey) ([]byte, error) {
	mldsaPriv, ok := priv.(*PQPrivateKey)
	if !ok {
		return nil, errors.New("key is not an ML-DSA private key")
	}

	der, err := MarshalMLDSAPrivateKeyToDER(mldsaPriv)
	if err != nil {
		return nil, err
	}

	return pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: der,
	}), nil
}

// MarshalMLDSAPrivateKeyToDER converts an ML-DSA private key to DER format (PKCS#8)
func MarshalMLDSAPrivateKeyToDER(priv *PQPrivateKey) ([]byte, error) {
	var oid asn1.ObjectIdentifier
	switch priv.Algorithm {
	case AlgorithmMLDSA65:
		oid = MLDsaOID65
	case AlgorithmMLDSA87:
		oid = MLDsaOID87
	default:
		return nil, fmt.Errorf("unsupported ML-DSA algorithm: %s", priv.Algorithm)
	}

	return asn1.Marshal(pkcs8PrivateKeyInfo{
		Version: 0,
		PrivateKeyAlgorithm: pkix.AlgorithmIdentifier{
			Algorithm: oid,
		},
		PrivateKey: priv.KeyData,
	})
}

// UnmarshalMLDSAPrivateKeyFromDER converts DER bytes to an ML-DSA private key
func UnmarshalMLDSAPrivateKeyFromDER(derBytes []byte) (*PQPrivateKey, error) {
	var privateKeyInfo pkcs8PrivateKeyInfo

	if _, err := asn1.Unmarshal(derBytes, &privateKeyInfo); err != nil {
		return nil, err
	}

	var algorithm string
	var expectedSize int
	if privateKeyInfo.PrivateKeyAlgorithm.Algorithm.Equal(MLDsaOID65) {
		algorithm = AlgorithmMLDSA65
		expectedSize = getPrivateKeySize65()
	} else if privateKeyInfo.PrivateKeyAlgorithm.Algorithm.Equal(MLDsaOID87) {
		algorithm = AlgorithmMLDSA87
		expectedSize = getPrivateKeySize87()
	} else {
		return nil, errors.New("unsupported ML-DSA algorithm OID")
	}
	if len(privateKeyInfo.PrivateKey) != expectedSize {
		return nil, errors.New("invalid private key size")
	}

	return &PQPrivateKey{
		Algorithm: algorithm,
		KeyData:   privateKeyInfo.PrivateKey,
	}, nil
}

// UnmarshalMLDSAPrivateKeyFromPEM converts PEM bytes to an ML-DSA private key
func UnmarshalMLDSAPrivateKeyFromPEM(pemBytes []byte) (*PQPrivateKey, error) {
	derBlock, _ := pem.Decode(pemBytes)
	if derBlock == nil {
		return nil, errors.New("PEM decoding failed")
	}

	if derBlock.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("unexpected PEM block type: %s", derBlock.Type)
	}

	return UnmarshalMLDSAPrivateKeyFromDER(derBlock.Bytes)
}

// IsMLDSAPublicKey checks if a public key is an ML-DSA public key
func IsMLDSAPublicKey(pub crypto.PublicKey) bool {
	_, ok := pub.(*PQPublicKey)
	return ok
}

// IsMLDSAPrivateKey checks if a private key is an ML-DSA private key
func IsMLDSAPrivateKey(priv crypto.PrivateKey) bool {
	_, ok := priv.(*PQPrivateKey)
	return ok
}
