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
	"io"
	"slices"
)

const (
	// Algorithm name constants
	MLDSA65Algorithm = "ML-DSA-65"
	MLDSA87Algorithm = "ML-DSA-87"
	// ML-DSA-65 sizes
	MLDSA65PrivateKeySize = 4032
	MLDSA65PublicKeySize  = 1952
	MLDSA65SignatureSize  = 3309
	// ML-DSA-87 sizes
	MLDSA87PrivateKeySize = 4896
	MLDSA87PublicKeySize  = 2592
	MLDSA87SignatureSize  = 4627
)

// Default algorithm
const DefaultAlgorithm = MLDSA65Algorithm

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
	MLDSA65Algorithm,
	MLDSA87Algorithm,
}

// ML-DSA algorithm OIDs
var (
	// OID for ML-DSA-65 (2.16.840.1.101.3.4.3.18)
	MLDSA65OID = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	// OID for ML-DSA-87 (2.16.840.1.101.3.4.3.19)
	MLDSA87OID = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}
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

func (pub *PQPublicKey) Equal(second crypto.PublicKey) bool {
	other, ok := second.(*PQPublicKey)
	if !ok {
		return false
	}
	return pub.Algorithm == other.Algorithm && slices.Equal(pub.KeyData, other.KeyData)
}

// PQPrivateKey represents a generic ML-DSA private key
type PQPrivateKey struct {
	Algorithm string
	KeyData   []byte
}

// Sign implements the crypto.Signer interface for ML-DSA keys.
// For ML-DSA (a pure signature scheme), the rand parameter is ignored,
// and the digest parameter contains the full message to be signed (not a hash).
// This is similar to Ed25519, which also signs full messages.
func (priv *PQPrivateKey) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return priv.SignMessage(digest)
}

// MarshalMLDSAPublicKeyToPEM converts an ML-DSA public key to PEM format
func MarshalMLDSAPublicKeyToPEM(pub *PQPublicKey) ([]byte, error) {
	der, err := MarshalMLDSAPublicKeyToDER(pub)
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
	case MLDSA65Algorithm:
		oid = MLDSA65OID
	case MLDSA87Algorithm:
		oid = MLDSA87OID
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
	if publicKeyInfo.Algorithm.Algorithm.Equal(MLDSA65OID) {
		algorithm = MLDSA65Algorithm
		expectedSize = MLDSA65PublicKeySize
	} else if publicKeyInfo.Algorithm.Algorithm.Equal(MLDSA87OID) {
		algorithm = MLDSA87Algorithm
		expectedSize = MLDSA87PublicKeySize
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
func MarshalMLDSAPrivateKeyToPEM(priv *PQPrivateKey) ([]byte, error) {
	der, err := MarshalMLDSAPrivateKeyToDER(priv)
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
	case MLDSA65Algorithm:
		oid = MLDSA65OID
	case MLDSA87Algorithm:
		oid = MLDSA87OID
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

// UnmarshalMLDSAPrivateKeyFromDER converts DER bytes to an ML-DSA private key.
// This function accepts two encodings of the PKCS#8 privateKey field:
//   - Raw expanded key bytes directly (the format this library produces).
//   - OpenSSL 3.5+ format: a SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING },
//     as produced by `openssl genpkey -algorithm ML-DSA-65`.
func UnmarshalMLDSAPrivateKeyFromDER(derBytes []byte) (*PQPrivateKey, error) {
	var privateKeyInfo pkcs8PrivateKeyInfo

	if _, err := asn1.Unmarshal(derBytes, &privateKeyInfo); err != nil {
		return nil, err
	}

	var algorithm string
	var expectedSize int
	if privateKeyInfo.PrivateKeyAlgorithm.Algorithm.Equal(MLDSA65OID) {
		algorithm = MLDSA65Algorithm
		expectedSize = MLDSA65PrivateKeySize
	} else if privateKeyInfo.PrivateKeyAlgorithm.Algorithm.Equal(MLDSA87OID) {
		algorithm = MLDSA87Algorithm
		expectedSize = MLDSA87PrivateKeySize
	} else {
		return nil, errors.New("unsupported ML-DSA algorithm OID")
	}

	keyData := privateKeyInfo.PrivateKey
	if len(keyData) != expectedSize {
		var opensslKey struct {
			Seed        []byte
			ExpandedKey []byte
		}
		if _, err := asn1.Unmarshal(keyData, &opensslKey); err != nil || len(opensslKey.ExpandedKey) != expectedSize {
			return nil, errors.New("invalid private key size")
		}
		keyData = opensslKey.ExpandedKey
	}

	return &PQPrivateKey{
		Algorithm: algorithm,
		KeyData:   keyData,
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
