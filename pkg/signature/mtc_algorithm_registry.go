// Copyright 2026 The Sigstore Authors.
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
	"github.com/sigstore/sigstore/pkg/mtccrypto"
)

const (
	// MTC is the PublicKeyType for MTC trust anchors.
	MTC PublicKeyType = ED25519 + 2

	// publicKeyDetailsMTCProof is a local sentinel value for the MTC batch proof
	// algorithm. It is not in the upstream v1.PublicKeyDetails proto enum; it is
	// used only within this process for algorithm-registry lookups.
	publicKeyDetailsMTCProof v1.PublicKeyDetails = 1000
)

func init() {
	supportedAlgorithms = append(supportedAlgorithms, AlgorithmDetails{
		knownAlgorithm: publicKeyDetailsMTCProof,
		keyType:        MTC,
		hashType:       crypto.Hash(0),
		protoHashType:  v1.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED,
		extraKeyParams: nil,
		flagValue:      "mtc-proof",
		oid:            mtccrypto.OIDAlgMTCProof,
	})
	keyFamilyNames[MTC] = "MTC"
	checkKeyExtensions[MTC] = func(_ AlgorithmDetails, pub crypto.PublicKey) bool {
		_, ok := pub.(*mtccrypto.MTCTrustAnchor)
		return ok
	}
}
