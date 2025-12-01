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
	"testing"

	v1 "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	"github.com/sigstore/sigstore/pkg/pqcrypto"
)

// TestAlgorithmRegistryMLDSASupport tests that the signature package's algorithm registry
// correctly handles ML-DSA keys and maps them to the appropriate protobuf PublicKeyDetails.
func TestAlgorithmRegistryMLDSASupport(t *testing.T) {
	algorithms := []struct {
		name     string
		alg      string
		expected v1.PublicKeyDetails
	}{
		{"ML-DSA-65", pqcrypto.MLDSA65Algorithm, v1.PublicKeyDetails_ML_DSA_65},
		{"ML-DSA-87", pqcrypto.MLDSA87Algorithm, v1.PublicKeyDetails_ML_DSA_87},
	}

	for _, tc := range algorithms {
		t.Run(tc.name, func(t *testing.T) {
			_, pubKey, err := pqcrypto.GenerateMLDSAKeyPair(tc.alg)
			if err != nil {
				t.Fatalf("Failed to generate %s key pair: %v", tc.name, err)
			}

			details, err := GetDefaultPublicKeyDetails(pubKey)
			if err != nil {
				t.Fatalf("getDefaultPublicKeyDetailsPQ failed for %s: %v", tc.name, err)
			}

			if details != tc.expected {
				t.Errorf("Expected PublicKeyDetails %v for %s, got %v", tc.expected, tc.name, details)
			}
		})
	}
}
