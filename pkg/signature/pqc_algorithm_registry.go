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

	v1 "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	"github.com/sigstore/sigstore/pkg/pqcrypto"
)

// ML-DSA algorithm type constant
const (
	MLDSA PublicKeyType = ED25519 + 1
)

// pqSupportedAlgorithms contains algorithm details for post-quantum algorithms.
var pqSupportedAlgorithms = []AlgorithmDetails{
	{v1.PublicKeyDetails_ML_DSA_65, MLDSA, crypto.Hash(0), v1.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED, nil, "ml-dsa-65"},
	{v1.PublicKeyDetails_ML_DSA_87, MLDSA, crypto.Hash(0), v1.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED, nil, "ml-dsa-87"},
}

// getDefaultPublicKeyDetailsPQ is the PQ-aware version of GetDefaultPublicKeyDetails
// that handles both post-quantum keys and the standard algorithm set.
func getDefaultPublicKeyDetailsPQ(publicKey crypto.PublicKey, opts ...LoadOption) (v1.PublicKeyDetails, error) {
	if pk, ok := publicKey.(*pqcrypto.PQPublicKey); ok {
		switch pk.Algorithm {
		case pqcrypto.AlgorithmMLDSA65:
			return v1.PublicKeyDetails_ML_DSA_65, nil
		case pqcrypto.AlgorithmMLDSA87:
			return v1.PublicKeyDetails_ML_DSA_87, nil
		}
	}

	return getDefaultPublicKeyDetails(publicKey, opts...)
}

func init() {
	supportedAlgorithms = append(supportedAlgorithms, pqSupportedAlgorithms...)
	getDefaultPublicKeyDetailsImpl = getDefaultPublicKeyDetailsPQ
}
