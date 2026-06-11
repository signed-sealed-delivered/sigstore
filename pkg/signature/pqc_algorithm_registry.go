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
	"encoding/asn1"
	"fmt"

	v1 "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	"github.com/sigstore/sigstore/pkg/pqcrypto"
)

// ML-DSA algorithm type constant
const (
	MLDSA PublicKeyType = ED25519 + 1
)

// Post-quantum signature algorithm OIDs from NIST FIPS 204 (ML-DSA)
var (
	// OIDMLDSA65 is the OID for ML-DSA-65 (2.16.840.1.101.3.4.3.18)
	OIDMLDSA65 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	// OIDMLDSA87 is the OID for ML-DSA-87 (2.16.840.1.101.3.4.3.19)
	OIDMLDSA87 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}
)

// pqSupportedAlgorithms contains algorithm details for post-quantum algorithms.
var pqSupportedAlgorithms = []AlgorithmDetails{
	{v1.PublicKeyDetails_ML_DSA_65, MLDSA, crypto.Hash(0), v1.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED, nil, "ml-dsa-65", OIDMLDSA65},
	{v1.PublicKeyDetails_ML_DSA_87, MLDSA, crypto.Hash(0), v1.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED, nil, "ml-dsa-87", OIDMLDSA87},
}

func init() {
	supportedAlgorithms = append(supportedAlgorithms, pqSupportedAlgorithms...)
	keyFamilyNames[MLDSA] = "ML-DSA"
	keyGenerators[MLDSA] = func(a AlgorithmDetails) (crypto.PrivateKey, error) {
		var algorithmName string
		switch a.GetSignatureAlgorithm() {
		case v1.PublicKeyDetails_ML_DSA_65:
			algorithmName = pqcrypto.MLDSA65Algorithm
		case v1.PublicKeyDetails_ML_DSA_87:
			algorithmName = pqcrypto.MLDSA87Algorithm
		default:
			return nil, fmt.Errorf("unsupported ML-DSA variant: %v", a.GetSignatureAlgorithm())
		}
		privKey, _, err := pqcrypto.GenerateMLDSAKeyPair(algorithmName)
		return privKey, err
	}
	checkKeyExtensions[MLDSA] = func(a AlgorithmDetails, pubKey crypto.PublicKey) bool {
		pqPub, ok := pubKey.(*pqcrypto.PQPublicKey)
		if !ok {
			return false
		}
		switch a.GetSignatureAlgorithm() {
		case v1.PublicKeyDetails_ML_DSA_65:
			return pqPub.Algorithm == pqcrypto.MLDSA65Algorithm
		case v1.PublicKeyDetails_ML_DSA_87:
			return pqPub.Algorithm == pqcrypto.MLDSA87Algorithm
		default:
			return false
		}
	}
}
