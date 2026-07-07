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

// Wire encoding for MTCProof, using the TLS presentation language defined in
// section 6.2 of the MTC spec:
//
//	extensions<0..2^16-1>           (uint16 byte-count; always 0 for now)
//	uint48  Start
//	uint48  End
//	HashValue inclusion_proof<0..2^16-1>   (uint16 byte-count + N×32 bytes)
//	MTCSignature signatures<0..2^16-1>     (uint16 byte-count)
//	  for each MTCSignature:
//	    TrustAnchorID cosigner_id<1..2^8-1>  (uint8 byte-count)
//	    opaque signature<0..2^16-1>           (uint16 byte-count)
//	[optional] uint48 LeafIndex
//
// LeafIndex is only present for non-certificate entries (e.g. Rekor SETs)
// where the message cannot carry the leaf index internally. Certificate entries
// omit it as the index is encoded in the TBS serial number per the MTC spec
// ((log_number << 48) | index).

package mtccrypto

import (
	"errors"
	"fmt"
)

// hashSize is the SHA-256 output size (HASH_SIZE in the spec).
const hashSize = 32

// MTCProof is the spec MTCProof structure stored in signatureValue.
type MTCProof struct {
	// Extensions carries optional out-of-band metadata. For non-certificate
	// entries (alt-slot / Rekor SETs) the first two bytes encode the logNumber
	// as big-endian uint16, so the verifier can reconstruct the log origin
	// without the serial-number encoding.
	Extensions   []byte
	Start        uint64 // first leaf index in the log covered by this batch (uint48)
	End          uint64 // last leaf index in the log covered by this batch (uint48)
	Path         [][]byte
	Cosignatures []MTCSignature
	// LeafIndex is the absolute leaf index within the log. Nil for certificate
	// entries where the index is embedded in the TBS serial number per the MTC
	// spec ((log_number << 48) | index). Set for non-certificate entries (e.g.
	// Rekor SETs) where the message cannot carry the index internally.
	LeafIndex *uint64
}

// MTCSignature is one cosignature over the batch's subtree root.
type MTCSignature struct {
	CosignerID string
	Signature  []byte
}

// Encode serialises p to a byte slice per the MTCProof wire format.
func (p MTCProof) Encode() []byte {
	var b []byte

	// extensions
	b = appendUint16(b, uint16(len(p.Extensions)))
	b = append(b, p.Extensions...)

	b = appendUint48(b, p.Start)
	b = appendUint48(b, p.End)

	// inclusion_proof: flat concatenation of hashSize-byte values, uint16 byte-count
	var proofBuf []byte
	for _, h := range p.Path {
		proofBuf = append(proofBuf, h...)
	}
	b = appendUint16(b, uint16(len(proofBuf)))
	b = append(b, proofBuf...)

	// signatures: serialised MTCSignature values, uint16 byte-count
	var sigsBuf []byte
	for _, cs := range p.Cosignatures {
		sigsBuf = appendString8(sigsBuf, cs.CosignerID)
		sigsBuf = appendUint16(sigsBuf, uint16(len(cs.Signature)))
		sigsBuf = append(sigsBuf, cs.Signature...)
	}
	b = appendUint16(b, uint16(len(sigsBuf)))
	b = append(b, sigsBuf...)

	// optional LeafIndex extension (non-cert path only)
	if p.LeafIndex != nil {
		b = appendUint48(b, *p.LeafIndex)
	}
	return b
}

// DecodeMTCProof deserialises b into an MTCProof.
func DecodeMTCProof(b []byte) (MTCProof, error) {
	var (
		p   MTCProof
		err error
	)

	// extensions
	var extLen uint16
	extLen, b, err = readUint16(b)
	if err != nil {
		return MTCProof{}, fmt.Errorf("reading extensions length: %w", err)
	}
	if len(b) < int(extLen) {
		return MTCProof{}, errors.New("not enough bytes for extensions")
	}
	if extLen > 0 {
		p.Extensions = make([]byte, extLen)
		copy(p.Extensions, b[:extLen])
	}
	b = b[extLen:]

	p.Start, b, err = readUint48(b)
	if err != nil {
		return MTCProof{}, fmt.Errorf("reading Start: %w", err)
	}
	p.End, b, err = readUint48(b)
	if err != nil {
		return MTCProof{}, fmt.Errorf("reading End: %w", err)
	}

	// inclusion_proof: uint16 byte-count + flat hashSize-byte values
	var proofLen uint16
	proofLen, b, err = readUint16(b)
	if err != nil {
		return MTCProof{}, fmt.Errorf("reading inclusion_proof length: %w", err)
	}
	if len(b) < int(proofLen) {
		return MTCProof{}, errors.New("not enough bytes for inclusion_proof")
	}
	if int(proofLen)%hashSize != 0 {
		return MTCProof{}, fmt.Errorf("inclusion_proof length %d is not a multiple of %d", proofLen, hashSize)
	}
	proofData := b[:proofLen]
	b = b[proofLen:]
	p.Path = make([][]byte, int(proofLen)/hashSize)
	for i := range p.Path {
		h := make([]byte, hashSize)
		copy(h, proofData[i*hashSize:])
		p.Path[i] = h
	}

	// signatures: uint16 byte-count + concatenated MTCSignature values
	var sigsLen uint16
	sigsLen, b, err = readUint16(b)
	if err != nil {
		return MTCProof{}, fmt.Errorf("reading signatures length: %w", err)
	}
	if len(b) < int(sigsLen) {
		return MTCProof{}, errors.New("not enough bytes for signatures")
	}
	sigsData := b[:sigsLen]
	b = b[sigsLen:]
	for len(sigsData) > 0 {
		var cs MTCSignature
		cs.CosignerID, sigsData, err = readString8(sigsData)
		if err != nil {
			return MTCProof{}, fmt.Errorf("reading cosigner_id: %w", err)
		}
		var sigLen uint16
		sigLen, sigsData, err = readUint16(sigsData)
		if err != nil {
			return MTCProof{}, fmt.Errorf("reading signature length: %w", err)
		}
		if len(sigsData) < int(sigLen) {
			return MTCProof{}, errors.New("not enough bytes for signature data")
		}
		cs.Signature = make([]byte, sigLen)
		copy(cs.Signature, sigsData[:sigLen])
		sigsData = sigsData[sigLen:]
		p.Cosignatures = append(p.Cosignatures, cs)
	}

	// optional LeafIndex (non-cert extension, appended after spec fields)
	if len(b) > 0 {
		var idx uint64
		idx, b, err = readUint48(b)
		if err != nil {
			return MTCProof{}, fmt.Errorf("reading LeafIndex: %w", err)
		}
		p.LeafIndex = &idx
	}
	if len(b) != 0 {
		return MTCProof{}, errors.New("trailing bytes in MTCProof")
	}
	return p, nil
}

func appendUint48(b []byte, v uint64) []byte {
	return append(b,
		byte(v>>40), byte(v>>32), byte(v>>24),
		byte(v>>16), byte(v>>8), byte(v),
	)
}

func readUint48(b []byte) (uint64, []byte, error) {
	if len(b) < 6 {
		return 0, b, errors.New("not enough bytes for uint48")
	}
	v := uint64(b[0])<<40 | uint64(b[1])<<32 | uint64(b[2])<<24 |
		uint64(b[3])<<16 | uint64(b[4])<<8 | uint64(b[5])
	return v, b[6:], nil
}

func appendUint64(b []byte, v uint64) []byte {
	return append(b,
		byte(v>>56), byte(v>>48), byte(v>>40), byte(v>>32),
		byte(v>>24), byte(v>>16), byte(v>>8), byte(v),
	)
}

func appendUint16(b []byte, v uint16) []byte {
	return append(b, byte(v>>8), byte(v))
}

func readUint16(b []byte) (uint16, []byte, error) {
	if len(b) < 2 {
		return 0, b, errors.New("not enough bytes for uint16")
	}
	v := uint16(b[0])<<8 | uint16(b[1])
	return v, b[2:], nil
}

// appendString8 encodes s as uint8-length-prefixed UTF-8 (TrustAnchorID wire form).
func appendString8(b []byte, s string) []byte {
	sb := []byte(s)
	b = append(b, byte(len(sb)))
	return append(b, sb...)
}

func readString8(b []byte) (string, []byte, error) {
	if len(b) < 1 {
		return "", b, errors.New("not enough bytes for uint8 string length")
	}
	length := int(b[0])
	b = b[1:]
	if len(b) < length {
		return "", b, errors.New("not enough bytes for string data")
	}
	return string(b[:length]), b[length:], nil
}

func appendUint32(b []byte, v uint32) []byte {
	return append(b, byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

func readUint32(b []byte) (uint32, []byte, error) {
	if len(b) < 4 {
		return 0, b, errors.New("not enough bytes for uint32")
	}
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	return v, b[4:], nil
}

func appendString16(b []byte, s string) []byte {
	sb := []byte(s)
	b = appendUint16(b, uint16(len(sb)))
	return append(b, sb...)
}

func readString16(b []byte) (string, []byte, error) {
	n, b, err := readUint16(b)
	if err != nil {
		return "", b, errors.New("not enough bytes for uint16 string length")
	}
	if len(b) < int(n) {
		return "", b, errors.New("not enough bytes for string data")
	}
	return string(b[:n]), b[n:], nil
}

func appendBytes32(b, data []byte) []byte {
	b = appendUint32(b, uint32(len(data)))
	return append(b, data...)
}

func readBytes32(b []byte) ([]byte, []byte, error) {
	n, b, err := readUint32(b)
	if err != nil {
		return nil, b, err
	}
	if len(b) < int(n) {
		return nil, b, errors.New("not enough bytes for byte slice data")
	}
	return b[:n], b[n:], nil
}

// BuildCosignatureMessage returns the canonical CosignedMessage a cosigner
// signs over a batch subtree, per section 5.3.1 of the MTC spec:
//
//	uint8[12] label = "subtree/v1\n\0"
//	cosigner_name<1..2^8-1>   (uint8 byte-count)
//	uint64 timestamp = 0       (subtree proofs require timestamp=0 per spec)
//	log_origin<1..2^8-1>      (uint8 byte-count)
//	uint64 start
//	uint64 end
//	HashValue subtree_hash     (fixed hashSize bytes, no length prefix)
func BuildCosignatureMessage(cosignerName, logOrigin string, start, end uint64, subtreeHash []byte) []byte {
	const label = "subtree/v1\n\x00"
	b := []byte(label)
	b = appendString8(b, cosignerName)
	b = appendUint64(b, 0) // timestamp = 0 (required for subtree proofs)
	b = appendString8(b, logOrigin)
	b = appendUint64(b, start)
	b = appendUint64(b, end)
	b = append(b, subtreeHash...)
	return b
}
