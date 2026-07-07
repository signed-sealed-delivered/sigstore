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

package mtccrypto

import (
	"fmt"

	tdproof "github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
)

// HashLeaf computes the leaf hash per RFC 9162: SHA256(0x00 || data).
func HashLeaf(data []byte) []byte {
	return rfc6962.DefaultHasher.HashLeaf(data)
}

// HashNode computes an interior node hash per RFC 9162: SHA256(0x01 || left || right).
func HashNode(left, right []byte) []byte {
	return rfc6962.DefaultHasher.HashChildren(left, right)
}

// BuildInclusionProofs builds the RFC 6962 Merkle tree over leafHashes
// and returns the root hash and the inclusion proof path for every leaf.
func BuildInclusionProofs(leafHashes [][]byte) (root []byte, proofs [][][]byte, err error) {
	n := len(leafHashes)
	if n == 0 {
		return nil, nil, fmt.Errorf("at least one leaf is required")
	}

	// Build all levels of the tree. At each level, pair consecutive nodes;
	// if the count is odd, the last node is promoted to the next level unchanged.
	levels := [][][]byte{leafHashes}
	for {
		prev := levels[len(levels)-1]
		if len(prev) == 1 {
			break
		}
		next := make([][]byte, (len(prev)+1)/2)
		for i := 0; i+1 < len(prev); i += 2 {
			next[i/2] = rfc6962.DefaultHasher.HashChildren(prev[i], prev[i+1])
		}
		if len(prev)%2 == 1 {
			next[len(next)-1] = prev[len(prev)-1]
		}
		levels = append(levels, next)
	}
	root = levels[len(levels)-1][0]

	// Extract the inclusion proof for each leaf. A promoted node has no sibling
	// at its level and contributes nothing to the proof path.
	proofs = make([][][]byte, n)
	for leafIdx := 0; leafIdx < n; leafIdx++ {
		var path [][]byte
		idx := leafIdx
		for lvl := 0; lvl < len(levels)-1; lvl++ {
			levelNodes := levels[lvl]
			if idx%2 == 1 {
				path = append(path, levelNodes[idx-1])
			} else if idx+1 < len(levelNodes) {
				path = append(path, levelNodes[idx+1])
			}
			// else: promoted node — no sibling at this level
			idx /= 2
		}
		proofs[leafIdx] = path
	}
	return root, proofs, nil
}

// VerifyInclusionProof verifies that leafHash is the leaf at position index in
// a batch of size leaves whose Merkle root is root.
func VerifyInclusionProof(leafHash []byte, index, size uint64, path [][]byte, root []byte) error {
	return tdproof.VerifyInclusion(rfc6962.DefaultHasher, index, size, leafHash, path, root)
}

// RootFromInclusionProof recomputes the Merkle root from an inclusion proof.
// Callers use the returned root to verify cosignatures independently of inclusion.
func RootFromInclusionProof(leafHash []byte, index, size uint64, path [][]byte) ([]byte, error) {
	root, err := tdproof.RootFromInclusionProof(rfc6962.DefaultHasher, index, size, leafHash, path)
	if err != nil {
		return nil, fmt.Errorf("computing root from inclusion proof: %w", err)
	}
	return root, nil
}
