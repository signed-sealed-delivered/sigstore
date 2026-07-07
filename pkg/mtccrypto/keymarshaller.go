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
	"encoding/asn1"
	"encoding/pem"
	"fmt"

	"github.com/sigstore/sigstore/pkg/cryptoutils"
)

// MTCKeyMarshaller implements cryptoutils.KeyMarshaller with support for
// MTCTrustAnchor keys encoded as SubjectPublicKeyInfo with OIDMTCCertificationAuthority.
// All other operations are delegated to the wrapped marshaller.
type MTCKeyMarshaller struct {
	wrapped cryptoutils.KeyMarshaller
}

// NewMTCKeyMarshaller creates a new MTC-aware key marshaller that delegates to
// wrapped for all key types it does not handle. If wrapped is nil, it uses the
// current global marshaller.
func NewMTCKeyMarshaller(wrapped cryptoutils.KeyMarshaller) *MTCKeyMarshaller {
	if wrapped == nil {
		wrapped = cryptoutils.GetKeyMarshaller()
	}
	return &MTCKeyMarshaller{wrapped: wrapped}
}

// MarshalPublicKeyToPEM encodes an MTCTrustAnchor as a PEM-wrapped SPKI DER block.
// Other keys are delegated to the wrapped marshaller.
func (m *MTCKeyMarshaller) MarshalPublicKeyToPEM(pub crypto.PublicKey) ([]byte, error) {
	if _, ok := pub.(*MTCTrustAnchor); ok {
		derBytes, err := m.MarshalPublicKeyToDER(pub)
		if err != nil {
			return nil, fmt.Errorf("marshalling MTCTrustAnchor to DER: %w", err)
		}
		return cryptoutils.PEMEncode(cryptoutils.PublicKeyPEMType, derBytes), nil
	}
	return m.wrapped.MarshalPublicKeyToPEM(pub)
}

// UnmarshalPEMToPublicKey decodes a PEM public key. If the SPKI DER inside the
// block carries OIDMTCCertificationAuthority it is decoded as an MTCTrustAnchor,
// otherwise the wrapped marshaller handles it.
func (m *MTCKeyMarshaller) UnmarshalPEMToPublicKey(pemBytes []byte) (crypto.PublicKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block != nil && block.Type == string(cryptoutils.PublicKeyPEMType) {
		if pub, err := m.UnmarshalDERToPublicKey(block.Bytes); err == nil {
			if _, ok := pub.(*MTCTrustAnchor); ok {
				return pub, nil
			}
		}
	}
	return m.wrapped.UnmarshalPEMToPublicKey(pemBytes)
}

// MarshalPublicKeyToDER encodes an MTCTrustAnchor as a SubjectPublicKeyInfo DER
// with algorithm OID OIDMTCCertificationAuthority. Other keys are delegated.
func (m *MTCKeyMarshaller) MarshalPublicKeyToDER(pub crypto.PublicKey) ([]byte, error) {
	anchor, ok := pub.(*MTCTrustAnchor)
	if !ok {
		return m.wrapped.MarshalPublicKeyToDER(pub)
	}
	anchorBytes, err := EncodeAnchor(anchor)
	if err != nil {
		return nil, fmt.Errorf("encoding MTCTrustAnchor: %w", err)
	}
	spki := struct {
		Algorithm struct {
			Algorithm  asn1.ObjectIdentifier
			Parameters asn1.RawValue `asn1:"optional"`
		}
		PublicKey asn1.BitString
	}{
		Algorithm: struct {
			Algorithm  asn1.ObjectIdentifier
			Parameters asn1.RawValue `asn1:"optional"`
		}{Algorithm: OIDMTCCertificationAuthority},
		PublicKey: asn1.BitString{Bytes: anchorBytes, BitLength: len(anchorBytes) * 8},
	}
	return asn1.Marshal(spki)
}

// UnmarshalDERToPublicKey decodes a SubjectPublicKeyInfo DER. If the algorithm
// OID is OIDMTCCertificationAuthority it returns an MTCTrustAnchor, otherwise it
// delegates to the wrapped marshaller.
func (m *MTCKeyMarshaller) UnmarshalDERToPublicKey(derBytes []byte) (crypto.PublicKey, error) {
	var spki struct {
		Algorithm struct {
			Algorithm  asn1.ObjectIdentifier
			Parameters asn1.RawValue `asn1:"optional"`
		}
		PublicKey asn1.BitString
	}
	if rest, err := asn1.Unmarshal(derBytes, &spki); err == nil && len(rest) == 0 {
		if spki.Algorithm.Algorithm.Equal(OIDMTCCertificationAuthority) {
			return DecodeAnchor(spki.PublicKey.Bytes)
		}
	}
	return m.wrapped.UnmarshalDERToPublicKey(derBytes)
}

// MarshalPrivateKeyToPEM delegates to the wrapped marshaller.
func (m *MTCKeyMarshaller) MarshalPrivateKeyToPEM(priv crypto.PrivateKey) ([]byte, error) {
	return m.wrapped.MarshalPrivateKeyToPEM(priv)
}

// MarshalPrivateKeyToDER delegates to the wrapped marshaller.
func (m *MTCKeyMarshaller) MarshalPrivateKeyToDER(priv crypto.PrivateKey) ([]byte, error) {
	return m.wrapped.MarshalPrivateKeyToDER(priv)
}

// UnmarshalPEMToPrivateKey delegates to the wrapped marshaller.
func (m *MTCKeyMarshaller) UnmarshalPEMToPrivateKey(pemBytes []byte, pf cryptoutils.PassFunc) (crypto.PrivateKey, error) {
	return m.wrapped.UnmarshalPEMToPrivateKey(pemBytes, pf)
}

// UnmarshalDERToPrivateKey delegates to the wrapped marshaller.
func (m *MTCKeyMarshaller) UnmarshalDERToPrivateKey(derBytes []byte) (crypto.PrivateKey, error) {
	return m.wrapped.UnmarshalDERToPrivateKey(derBytes)
}
