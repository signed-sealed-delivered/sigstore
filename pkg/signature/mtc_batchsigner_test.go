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
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/mtccrypto"
)

func newTestCosigner(t *testing.T) (Signer, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := LoadSigner(key, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return signer, key
}

func TestMTCSignerSingleSubmission(t *testing.T) {
	cosigner, key := newTestCosigner(t)
	s, err := NewMTCSigner(MTCSignerConfig{
		LogID:         "test-log",
		LogOrigin:     "test-log.example.com",
		LogNumber:     1,
		Cosigners:     []CosignerConfig{{Key: cosigner}},
		BatchSize:     1,
		FlushInterval: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	s.Start(context.Background())
	defer s.Stop()

	preTBS := []byte("fake-tbs-cert-bytes")
	proofBytes, err := s.SignMessage(bytes.NewReader(preTBS))
	if err != nil {
		t.Fatalf("SignMessage: %v", err)
	}

	proof, err := mtccrypto.DecodeMTCProof(proofBytes)
	if err != nil {
		t.Fatalf("DecodeMTCProof: %v", err)
	}
	if proof.Start != 0 || proof.End != 0 {
		t.Errorf("unexpected range: [%d, %d]", proof.Start, proof.End)
	}
	if len(proof.Cosignatures) != 1 {
		t.Fatalf("expected 1 cosignature, got %d", len(proof.Cosignatures))
	}
	expectedID, err := cryptoutils.NewKeyIdentity(&key.PublicKey)
	if err != nil {
		t.Fatalf("computing expected cosigner ID: %v", err)
	}
	if proof.Cosignatures[0].CosignerID != expectedID.IDString() {
		t.Errorf("wrong cosigner ID: %q", proof.Cosignatures[0].CosignerID)
	}

	// Verify inclusion proof.
	leafHash := mtccrypto.HashLeaf(preTBS)
	batchSize := proof.End - proof.Start + 1
	root, err := mtccrypto.RootFromInclusionProof(leafHash, 0, batchSize, proof.Path)
	if err != nil {
		t.Fatalf("computing root: %v", err)
	}
	if err := mtccrypto.VerifyInclusionProof(leafHash, 0, batchSize, proof.Path, root); err != nil {
		t.Errorf("inclusion proof: %v", err)
	}
}

// TestMTCSignerBatchSign exercises the certificate path: BatchSign invokes the
// BuildLeaf callback with the assigned index, returns the built leaf, and the
// resulting proof omits LeafIndex (the index lives in the leaf) yet verifies
// against that exact leaf.
func TestMTCSignerBatchSign(t *testing.T) {
	cosigner, _ := newTestCosigner(t)
	s, err := NewMTCSigner(MTCSignerConfig{
		LogID:         "test-log",
		LogOrigin:     "test-log.example.com",
		LogNumber:     7,
		Cosigners:     []CosignerConfig{{Key: cosigner}},
		BatchSize:     1,
		FlushInterval: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	s.Start(context.Background())
	defer s.Stop()

	var gotLogNumber uint16
	var gotLeafIndex uint64
	buildLeaf := func(logNumber uint16, leafIndex uint64) ([]byte, error) {
		gotLogNumber = logNumber
		gotLeafIndex = leafIndex
		return fmt.Appendf(nil, "tbs-leaf-%d", leafIndex), nil
	}

	leaf, proofBytes, err := s.BatchSign(buildLeaf)
	if err != nil {
		t.Fatalf("BatchSign: %v", err)
	}
	if gotLogNumber != 7 {
		t.Errorf("buildLeaf logNumber = %d, want 7", gotLogNumber)
	}
	if gotLeafIndex != 0 {
		t.Errorf("buildLeaf leafIndex = %d, want 0", gotLeafIndex)
	}
	if want := []byte("tbs-leaf-0"); !bytes.Equal(leaf, want) {
		t.Errorf("returned leaf = %q, want %q", leaf, want)
	}

	proof, err := mtccrypto.DecodeMTCProof(proofBytes)
	if err != nil {
		t.Fatalf("DecodeMTCProof: %v", err)
	}
	if proof.LeafIndex != nil {
		t.Errorf("BatchSign proof must not carry LeafIndex, got %d", *proof.LeafIndex)
	}

	v := &MTCVerifier{anchor: s.Anchor()}
	if err := v.BatchVerify(proofBytes, leaf, gotLeafIndex); err != nil {
		t.Errorf("BatchVerify of built leaf: %v", err)
	}
	if err := v.BatchVerify(proofBytes, []byte("tampered-leaf"), gotLeafIndex); err == nil {
		t.Error("BatchVerify accepted a tampered leaf")
	}
}

// TestMTCSignerSignMessageVerifies exercises the non-certificate path
// (Rekor SETs): SignMessage stores the index in the proof and the proof verifies
// via the Verifier interface without an externally supplied index.
func TestMTCSignerSignMessageVerifies(t *testing.T) {
	cosigner, _ := newTestCosigner(t)
	s, err := NewMTCSigner(MTCSignerConfig{
		LogID:         "test-log",
		LogOrigin:     "test-log.example.com",
		LogNumber:     1,
		Cosigners:     []CosignerConfig{{Key: cosigner}},
		BatchSize:     1,
		FlushInterval: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	s.Start(context.Background())
	defer s.Stop()

	msg := []byte("rekor-set-note-bytes")
	proofBytes, err := s.SignMessage(bytes.NewReader(msg))
	if err != nil {
		t.Fatalf("SignMessage: %v", err)
	}

	proof, err := mtccrypto.DecodeMTCProof(proofBytes)
	if err != nil {
		t.Fatalf("DecodeMTCProof: %v", err)
	}
	if proof.LeafIndex == nil {
		t.Fatal("SignMessage proof must carry LeafIndex")
	}

	v := &MTCVerifier{anchor: s.Anchor()}
	if err := v.VerifySignature(bytes.NewReader(proofBytes), bytes.NewReader(msg)); err != nil {
		t.Errorf("VerifySignature: %v", err)
	}
	if err := v.VerifySignature(bytes.NewReader(proofBytes), bytes.NewReader([]byte("different"))); err == nil {
		t.Error("VerifySignature accepted a mismatched message")
	}
}

func TestMTCSignerConcurrent(t *testing.T) {
	cosigner, _ := newTestCosigner(t)
	const n = 8
	s, err := NewMTCSigner(MTCSignerConfig{
		LogID:         "test-log",
		LogOrigin:     "test-log.example.com",
		LogNumber:     1,
		Cosigners:     []CosignerConfig{{Key: cosigner}},
		BatchSize:     n,
		FlushInterval: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	s.Start(context.Background())
	defer s.Stop()

	var wg sync.WaitGroup
	proofs := make([][]byte, n)
	errs := make([]error, n)
	for i := range n {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			msg := []byte{byte(idx)}
			proofs[idx], errs[idx] = s.SignMessage(bytes.NewReader(msg))
		}(i)
	}
	wg.Wait()

	for i := range n {
		if errs[i] != nil {
			t.Errorf("submission %d: %v", i, errs[i])
			continue
		}
		proof, err := mtccrypto.DecodeMTCProof(proofs[i])
		if err != nil {
			t.Errorf("decode[%d]: %v", i, err)
			continue
		}
		if proof.End-proof.Start+1 != n {
			t.Errorf("submission %d: expected batch size %d, got %d", i, n, proof.End-proof.Start+1)
		}
	}
}
