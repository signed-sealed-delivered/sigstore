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
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"

	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/mtccrypto"
)

// VerifyMTCCertProof verifies an MTCProof stored as the signatureValue of an
// X.509 certificate where signatureAlgorithm is OIDAlgMTCProof. It is used
// when the issuer certificate is available in the submission chain, making a
// pre-configured MTCTrustAnchor unnecessary.
//
// Cosigner keys are taken directly from issuerCert:
//   - Primary SubjectPublicKeyInfo (always present)
//   - SubjectAltPublicKeyInfo extension (when present, e.g. ML-DSA)
//
// The log origin is derived from SHA-256(issuer primary SPKI) and the log
// number encoded in the high 16 bits of the precert serial number per the
// MTC spec: serial = (log_number << 48) | leaf_index.
//
// All cosignatures in the proof, with recognisable algorithms, must verify successfully.
func VerifyMTCCertProof(tbsDER, proofBytes []byte, issuerCert *x509.Certificate) error {
	// Collect verifiers for each cosigner key in the issuer cert.
	type cosignerEntry struct {
		id string
		v  Verifier
	}
	var cosigners []cosignerEntry
	for _, pub := range mtcIssuerPublicKeys(issuerCert) {
		keyID, err := cryptoutils.NewKeyIdentity(pub)
		if err != nil {
			continue
		}
		v, err := LoadDefaultVerifier(pub)
		if err != nil {
			// Algorithm not supported by this client — skip.
			continue
		}
		cosigners = append(cosigners, cosignerEntry{id: keyID.IDString(), v: v})
	}
	if len(cosigners) == 0 {
		return errors.New("no supported cosigner key found in issuer certificate")
	}

	proof, err := mtccrypto.DecodeMTCProof(proofBytes)
	if err != nil {
		return fmt.Errorf("decoding MTCProof: %w", err)
	}

	var logNumber uint16
	var leafIndex uint64
	if proof.LeafIndex != nil {
		// Alt/detached slot: leaf index is stored explicitly in the proof.
		// logNumber is encoded in the first two bytes of Extensions.
		leafIndex = *proof.LeafIndex
		if len(proof.Extensions) >= 2 {
			logNumber = uint16(proof.Extensions[0])<<8 | uint16(proof.Extensions[1])
		}
	} else {
		// Primary-cert slot: serial = (log_number << 48) | leaf_index.
		serial, err := extractMTCSerial(tbsDER)
		if err != nil {
			return fmt.Errorf("extracting serial from TBS: %w", err)
		}
		logNumber = uint16(serial >> 48)
		leafIndex = serial & ((1 << 48) - 1)
	}

	logOrigin := mtccrypto.ComputeLogOrigin(issuerCert.RawSubjectPublicKeyInfo, logNumber)

	leafHash := mtccrypto.HashLeaf(tbsDER)
	if leafIndex < proof.Start || leafIndex > proof.End {
		return fmt.Errorf("leaf index %d outside batch range [%d, %d]", leafIndex, proof.Start, proof.End)
	}
	posInBatch := leafIndex - proof.Start
	batchSize := proof.End - proof.Start + 1
	subtreeRoot, err := mtccrypto.RootFromInclusionProof(leafHash, posInBatch, batchSize, proof.Path)
	if err != nil {
		return fmt.Errorf("computing subtree root: %w", err)
	}

	verifierMap := make(map[string]Verifier, len(cosigners))
	for _, c := range cosigners {
		verifierMap[c.id] = c.v
	}

	var verified int
	for _, cs := range proof.Cosignatures {
		v, ok := verifierMap[cs.CosignerID]
		if !ok {
			continue
		}
		cosigMsg := mtccrypto.BuildCosignatureMessage(cs.CosignerID, logOrigin, proof.Start, proof.End, subtreeRoot)
		if err := v.VerifySignature(
			bytes.NewReader(cs.Signature),
			bytes.NewReader(cosigMsg),
		); err != nil {
			return fmt.Errorf("cosignature from %q failed: %w", cs.CosignerID, err)
		}
		verified++
	}
	if verified == 0 {
		return errors.New("no cosignature in MTCProof matched a known issuer key")
	}
	return nil
}

// mtcIssuerPublicKeys returns the public keys to try as MTC cosigners from
// an issuer certificate: the primary key first, then the alt key if present.
func mtcIssuerPublicKeys(cert *x509.Certificate) []crypto.PublicKey {
	primary, err := cryptoutils.UnmarshalDERToPublicKey(cert.RawSubjectPublicKeyInfo)
	if err != nil {
		return nil
	}
	keys := []crypto.PublicKey{primary}
	if cryptoutils.HasSubjectAltPublicKey(cert) {
		if alt, err := cryptoutils.GetEmbeddedAltPublicKey(cert); err == nil {
			keys = append(keys, alt)
		}
	}
	return keys
}

// extractMTCSerial parses the serialNumber INTEGER from a DER-encoded
// TBSCertificate and returns it as a uint64. Returns an error if the value
// exceeds 64 bits.
func extractMTCSerial(tbsDER []byte) (uint64, error) {
	var tbs struct {
		Version      asn1.RawValue `asn1:"optional,explicit,tag:0"`
		SerialNumber *big.Int
	}
	if _, err := asn1.Unmarshal(tbsDER, &tbs); err != nil {
		return 0, fmt.Errorf("parsing TBS: %w", err)
	}
	if tbs.SerialNumber == nil {
		return 0, errors.New("missing serial number in TBS")
	}
	if tbs.SerialNumber.BitLen() > 64 {
		return 0, errors.New("serial number exceeds 64 bits")
	}
	return tbs.SerialNumber.Uint64(), nil
}
