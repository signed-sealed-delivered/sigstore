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
	"crypto"
	"errors"
	"fmt"
	"io"

	v1 "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/mtccrypto"
)

// BatchSigner extends Signer with a batch-signing method. At seal time the
// supplied BuildLeaf callback is invoked with the assigned Merkle leaf index and
// returns the leaf bytes; the same bytes are returned to the caller alongside
// the encoded MTCProof.
type BatchSigner interface {
	Signer
	BatchSign(buildLeaf BuildLeaf) (leaf []byte, proof []byte, err error)
	UsesPrecert() bool
}

// BatchVerifier extends Verifier with a method for MTC certificate verification.
// The caller must supply the leaf index; the proof does not carry it.
type BatchVerifier interface {
	Verifier
	BatchVerify(proof []byte, msg []byte, leafIndex uint64) error
}

// mtcSignatureLoader implements SignatureLoader to add support for MTC algorithms.
type mtcSignatureLoader struct {
	wrapped SignatureLoader
}

func init() {
	// Wrap whatever loader is already installed.
	signatureLoader = &mtcSignatureLoader{
		wrapped: signatureLoader,
	}
	// Wrap the key marshaller so MTCTrustAnchor round-trips through SPKI DER.
	cryptoutils.SetKeyMarshaller(mtccrypto.NewMTCKeyMarshaller(nil))
}

func (l *mtcSignatureLoader) LoadSignerWithOpts(privateKey crypto.PrivateKey, opts ...LoadOption) (Signer, error) {
	if s, ok := privateKey.(*MTCSigner); ok {
		return s, nil
	}
	return l.wrapped.LoadSignerWithOpts(privateKey, opts...)
}

func (l *mtcSignatureLoader) LoadVerifierWithOpts(publicKey crypto.PublicKey, opts ...LoadOption) (Verifier, error) {
	if anchor, ok := publicKey.(*mtccrypto.MTCTrustAnchor); ok {
		return &MTCVerifier{anchor: anchor}, nil
	}
	return l.wrapped.LoadVerifierWithOpts(publicKey, opts...)
}

func (l *mtcSignatureLoader) LoadSignerVerifierWithOpts(privateKey crypto.PrivateKey, opts ...LoadOption) (SignerVerifier, error) {
	return l.wrapped.LoadSignerVerifierWithOpts(privateKey, opts...)
}

func (l *mtcSignatureLoader) LoadDefaultSignerVerifier(privateKey crypto.PrivateKey, opts ...LoadOption) (SignerVerifier, error) {
	return l.wrapped.LoadDefaultSignerVerifier(privateKey, opts...)
}

func (l *mtcSignatureLoader) GetDefaultPublicKeyDetails(publicKey crypto.PublicKey, opts ...LoadOption) (v1.PublicKeyDetails, error) {
	if _, ok := publicKey.(*mtccrypto.MTCTrustAnchor); ok {
		return publicKeyDetailsMTCProof, nil
	}
	return l.wrapped.GetDefaultPublicKeyDetails(publicKey, opts...)
}

// MTCVerifier implements signature.Verifier for MTC batch proofs.
type MTCVerifier struct {
	anchor *mtccrypto.MTCTrustAnchor
}

// PublicKey returns the trust anchor.
func (v *MTCVerifier) PublicKey(opts ...PublicKeyOption) (crypto.PublicKey, error) {
	return v.anchor, nil
}

// VerifySignature verifies an MTCProof (sig) against msg.
// The leaf index is read from the proof's LeafIndex field.
func (v *MTCVerifier) VerifySignature(sig, msg io.Reader, opts ...VerifyOption) error {
	sigBytes, err := io.ReadAll(sig)
	if err != nil {
		return fmt.Errorf("reading signature: %w", err)
	}
	msgBytes, err := io.ReadAll(msg)
	if err != nil {
		return fmt.Errorf("reading message: %w", err)
	}
	proof, err := mtccrypto.DecodeMTCProof(sigBytes)
	if err != nil {
		return fmt.Errorf("decoding MTCProof: %w", err)
	}
	if proof.LeafIndex == nil {
		return fmt.Errorf("MTCProof has no LeafIndex")
	}
	return v.verifyWithIndex(proof, msgBytes, *proof.LeafIndex)
}

// BatchVerify verifies an MTCProof against msg using the supplied leaf index.
func (v *MTCVerifier) BatchVerify(proofBytes []byte, msg []byte, leafIndex uint64) error {
	proof, err := mtccrypto.DecodeMTCProof(proofBytes)
	if err != nil {
		return fmt.Errorf("decoding MTCProof: %w", err)
	}
	return v.verifyWithIndex(proof, msg, leafIndex)
}

func (v *MTCVerifier) verifyWithIndex(proof mtccrypto.MTCProof, msg []byte, absIndex uint64) error {
	leafHash := mtccrypto.HashLeaf(msg)

	if absIndex < proof.Start || absIndex > proof.End {
		return fmt.Errorf("leaf index %d outside batch [%d, %d]", absIndex, proof.Start, proof.End)
	}
	posInBatch := absIndex - proof.Start
	batchSize := proof.End - proof.Start + 1

	subtreeRoot, err := mtccrypto.RootFromInclusionProof(leafHash, posInBatch, batchSize, proof.Path)
	if err != nil {
		return fmt.Errorf("computing subtree root: %w", err)
	}

	var verified int
	for _, cs := range proof.Cosignatures {
		key, ok := v.anchor.CosignerKeys[cs.CosignerID]
		if !ok {
			return fmt.Errorf("proof contains cosignature from unknown cosigner %q", cs.CosignerID)
		}
		cosigMsg := mtccrypto.BuildCosignatureMessage(
			cs.CosignerID, v.anchor.LogOrigin,
			proof.Start, proof.End,
			subtreeRoot,
		)
		verifier, err := LoadDefaultVerifier(key)
		if err != nil {
			// algorithm not supported by this client — skip gracefully
			continue
		}
		if err := verifier.VerifySignature(
			bytes.NewReader(cs.Signature),
			bytes.NewReader(cosigMsg),
		); err != nil {
			return fmt.Errorf("cosignature from %q: %w", cs.CosignerID, err)
		}
		verified++
	}
	if verified == 0 {
		return errors.New("no supported cosigner algorithm found in trust anchor")
	}
	return nil
}
