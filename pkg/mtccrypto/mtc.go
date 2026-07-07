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
	"crypto"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"

	"github.com/sigstore/sigstore/pkg/cryptoutils"
)

// OIDAlgMTCProof (1.3.6.1.4.1.44363.47.0) is the algorithm OID for an MTC
// batch proof. It appears as the primary signatureAlgorithm or in the
// ITU-T X.509 (2019) AltSignatureAlgorithm extension.
var OIDAlgMTCProof = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 44363, 47, 0}

// OIDMTCCertificationAuthority (1.3.6.1.4.1.57264.3.1) is the SubjectPublicKeyInfo
// algorithm OID used when encoding an MTCTrustAnchor as a public key (e.g. in a
// Rekor TransparencyLogInstance).
//
// TODO: register 1.3.6.1.4.1.57264.3 as a MTC sub-arc through the Sigstore community.
var OIDMTCCertificationAuthority = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 3, 1}

// MTCTrustAnchor is the "public key" for an MTC log. It carries the log
// identity and the set of cosigner keys that are trusted to attest batch
// roots. It implements crypto.PublicKey so it can be stored in
// SubjectAltPublicKeyInfo and dispatched through signature.LoadDefaultVerifier.
type MTCTrustAnchor struct {
	// LogID identifies the log (e.g. a URL or OID string).
	LogID string
	// LogOrigin is the origin string included in cosignature messages.
	// This is the value passed to BuildCosignatureMessage at signing time.
	LogOrigin string
	// LogNumber is the issuance log number within the CA (1..65535 per the MTC
	// spec). Used to validate the log_number portion of TBS serial numbers.
	LogNumber uint16
	// CosignerKeys maps cosigner identity strings to their public keys.
	CosignerKeys map[string]crypto.PublicKey
	// HashAlgorithm is the hash used for the Merkle tree (defaults to SHA-256).
	HashAlgorithm crypto.Hash
}

// Equal reports whether other is an MTCTrustAnchor with the same LogID.
func (a *MTCTrustAnchor) Equal(other crypto.PublicKey) bool {
	b, ok := other.(*MTCTrustAnchor)
	if !ok {
		return false
	}
	return a.LogID == b.LogID
}

// ComputeLogOrigin derives the log origin string for an MTC issuance log from
// the SHA-256 of the CA certificate's SubjectPublicKeyInfo DER and the log
// number. The format is "sha256:<hex>:<logNumber>".
//
// Both the MTC batch signer (Fulcio) and the MTC proof verifier (CT log) must
// call this function with the same inputs to agree on the log origin used in
// cosignature messages.
func ComputeLogOrigin(spkiDER []byte, logNumber uint16) string {
	h := sha256.Sum256(spkiDER)
	return "sha256:" + hex.EncodeToString(h[:]) + ":" + strconv.FormatUint(uint64(logNumber), 10)
}

// EncodeAnchor serialises the anchor to the binary format stored in the
// SubjectPublicKeyInfo BIT STRING for a TransparencyLogInstance public key.
//
//	uint16(len(LogID)) + LogID
//	uint16(LogNumber)
//	uint8(HashAlgorithm)
//	uint32(len(CosignerKeys))
//	for each cosigner:
//	    uint16(len(id)) + id
//	    uint32(len(keyDER)) + PKIX DER of public key
//	uint16(len(LogOrigin)) + LogOrigin
func EncodeAnchor(a *MTCTrustAnchor) ([]byte, error) {
	b := appendString16(nil, a.LogID)
	b = appendUint16(b, a.LogNumber)
	b = append(b, byte(a.HashAlgorithm))
	b = appendUint32(b, uint32(len(a.CosignerKeys)))
	for id, key := range a.CosignerKeys {
		keyDER, err := cryptoutils.MarshalPublicKeyToDER(key)
		if err != nil {
			return nil, fmt.Errorf("marshalling cosigner %q key: %w", id, err)
		}
		b = appendString16(b, id)
		b = appendBytes32(b, keyDER)
	}
	b = appendString16(b, a.LogOrigin)
	return b, nil
}

// DecodeAnchor deserialises an anchor from the binary format produced by EncodeAnchor.
func DecodeAnchor(data []byte) (*MTCTrustAnchor, error) {
	var (
		a   MTCTrustAnchor
		err error
	)
	a.LogID, data, err = readString16(data)
	if err != nil {
		return nil, fmt.Errorf("reading LogID: %w", err)
	}
	a.LogNumber, data, err = readUint16(data)
	if err != nil {
		return nil, fmt.Errorf("reading LogNumber: %w", err)
	}
	if len(data) < 1 {
		return nil, errors.New("missing HashAlgorithm byte")
	}
	a.HashAlgorithm = crypto.Hash(data[0])
	data = data[1:]

	var n uint32
	n, data, err = readUint32(data)
	if err != nil {
		return nil, fmt.Errorf("reading cosigner count: %w", err)
	}
	a.CosignerKeys = make(map[string]crypto.PublicKey, n)
	for i := range int(n) {
		var id string
		id, data, err = readString16(data)
		if err != nil {
			return nil, fmt.Errorf("reading cosigner[%d] ID: %w", i, err)
		}
		var keyDER []byte
		keyDER, data, err = readBytes32(data)
		if err != nil {
			return nil, fmt.Errorf("reading cosigner[%d] key: %w", i, err)
		}
		key, err := cryptoutils.UnmarshalDERToPublicKey(keyDER)
		if err != nil {
			return nil, fmt.Errorf("parsing cosigner[%d] key: %w", i, err)
		}
		a.CosignerKeys[id] = key
	}
	a.LogOrigin, data, err = readString16(data)
	if err != nil {
		return nil, fmt.Errorf("reading LogOrigin: %w", err)
	}
	if len(data) != 0 {
		return nil, errors.New("trailing bytes in anchor encoding")
	}
	return &a, nil
}
