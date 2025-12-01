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
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/pqcrypto"
)

// init initializes the PQC-aware key marshaler and key comparer when the pq_circl or pq_openssl build tag is enabled.
// This automatically replaces the default key marshaler and comparer with ones that support both
// classical algorithms and ML-DSA post-quantum algorithms.
func init() {
	currentMarshaler := cryptoutils.GetKeyMarshaller()
	pqcMarshaler := pqcrypto.NewPQCKeyMarshaller(currentMarshaler)
	cryptoutils.SetKeyMarshaller(pqcMarshaler)

	currentEqualKeys := cryptoutils.GetEqualKeys()
	pqcEqualKeys := pqcrypto.NewPQCEqualKeys(currentEqualKeys)
	cryptoutils.SetEqualKeys(pqcEqualKeys)
}
