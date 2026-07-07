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
	"bytes"
	"testing"
)

// ── Merkle primitives ────────────────────────────────────────────────────────

func TestHashLeafAndNode(t *testing.T) {
	l0 := HashLeaf([]byte("leaf0"))
	l1 := HashLeaf([]byte("leaf1"))
	if bytes.Equal(l0, l1) {
		t.Fatal("distinct leaves must hash to distinct values")
	}
	if bytes.Equal(HashNode(l0, l1), HashNode(l1, l0)) {
		t.Fatal("HashNode must not be commutative")
	}
}

// ── BuildInclusionProofs + VerifyInclusionProof ───────────────────────────────

func makeLeaves(n int) [][]byte {
	leaves := make([][]byte, n)
	for i := range leaves {
		leaf := make([]byte, 1)
		leaf[0] = byte(i)
		leaves[i] = HashLeaf(leaf)
	}
	return leaves
}

func TestFourLeafTree(t *testing.T) {
	leaves := makeLeaves(4)
	root, proofs, err := BuildInclusionProofs(leaves)
	if err != nil {
		t.Fatal(err)
	}
	for i, proof := range proofs {
		if err := VerifyInclusionProof(leaves[i], uint64(i), uint64(len(leaves)), proof, root); err != nil {
			t.Errorf("leaf %d: %v", i, err)
		}
	}
}

func TestOddTreeFiveLeaves(t *testing.T) {
	leaves := makeLeaves(5)
	root, proofs, err := BuildInclusionProofs(leaves)
	if err != nil {
		t.Fatal(err)
	}
	for i, proof := range proofs {
		if err := VerifyInclusionProof(leaves[i], uint64(i), uint64(len(leaves)), proof, root); err != nil {
			t.Errorf("leaf %d: %v", i, err)
		}
	}
}

func TestSingleLeafTree(t *testing.T) {
	leaves := makeLeaves(1)
	root, proofs, err := BuildInclusionProofs(leaves)
	if err != nil {
		t.Fatal(err)
	}
	if len(proofs[0]) != 0 {
		t.Fatal("single-leaf tree must have empty proof path")
	}
	if !bytes.Equal(root, leaves[0]) {
		t.Fatal("single-leaf root must equal the leaf hash")
	}
}

func TestWrongLeafFails(t *testing.T) {
	leaves := makeLeaves(4)
	root, proofs, _ := BuildInclusionProofs(leaves)
	bogus := HashLeaf([]byte("nope"))
	if err := VerifyInclusionProof(bogus, 0, uint64(len(leaves)), proofs[0], root); err == nil {
		t.Fatal("verification of wrong leaf should fail")
	}
}

// ── MTCProof wire round-trip ─────────────────────────────────────────────────

func TestMTCProofRoundTrip(t *testing.T) {
	// Path elements must be exactly hashSize bytes (SHA-256 output).
	h1 := HashLeaf([]byte("a"))
	h2 := HashLeaf([]byte("b"))
	orig := MTCProof{
		Start: 100,
		End:   107,
		Path:  [][]byte{h1, h2},
		Cosignatures: []MTCSignature{
			{CosignerID: "cosigner-1", Signature: []byte("sig1sig1")},
			{CosignerID: "cosigner-2", Signature: []byte("sig2sig2sig2")},
		},
	}

	encoded := orig.Encode()
	decoded, err := DecodeMTCProof(encoded)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}

	if decoded.Start != orig.Start || decoded.End != orig.End {
		t.Fatalf("header mismatch: %+v", decoded)
	}
	if len(decoded.Path) != len(orig.Path) {
		t.Fatalf("path length mismatch: got %d, want %d", len(decoded.Path), len(orig.Path))
	}
	for i := range orig.Path {
		if !bytes.Equal(decoded.Path[i], orig.Path[i]) {
			t.Errorf("path[%d] mismatch", i)
		}
	}
	if len(decoded.Cosignatures) != len(orig.Cosignatures) {
		t.Fatalf("cosignature count mismatch")
	}
	for i, cs := range orig.Cosignatures {
		if decoded.Cosignatures[i].CosignerID != cs.CosignerID {
			t.Errorf("cosig[%d] ID mismatch", i)
		}
		if !bytes.Equal(decoded.Cosignatures[i].Signature, cs.Signature) {
			t.Errorf("cosig[%d] sig mismatch", i)
		}
	}
}

// ── BuildCosignatureMessage determinism ───────────────────────────────────────

func TestCosignatureMessageDeterministic(t *testing.T) {
	subtreeHash := make([]byte, 32)
	m1 := BuildCosignatureMessage("cosigner-A", "log.example.com", 0, 63, subtreeHash)
	m2 := BuildCosignatureMessage("cosigner-A", "log.example.com", 0, 63, subtreeHash)
	if !bytes.Equal(m1, m2) {
		t.Fatal("cosignature message not deterministic")
	}
}

func TestCosignatureMessageDiffers(t *testing.T) {
	subtreeHash := make([]byte, 32)
	mA := BuildCosignatureMessage("cosigner-A", "log.example.com", 0, 63, subtreeHash)
	mB := BuildCosignatureMessage("cosigner-B", "log.example.com", 0, 63, subtreeHash)
	if bytes.Equal(mA, mB) {
		t.Fatal("messages for different cosigners must differ")
	}
}
