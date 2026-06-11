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

package cryptoutils

import (
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
)

func init() {
	// Wrap the default keymarshaller with legacy support for backwards compatibility
	SetKeyMarshaller(NewLegacyKeyMarshaller(&defaultKeyMarshaller{}))
}

// LegacyKeyMarshaller is a decorator that handles legacy OpenSSL-style encrypted
// PEM files (Proc-Type: 4,ENCRYPTED) and delegates to an underlying KeyMarshaller.
// This provides backwards compatibility for keys encrypted with older tools.
type LegacyKeyMarshaller struct {
	delegate KeyMarshaller
}

// NewLegacyKeyMarshaller creates a new LegacyKeyMarshaller that wraps the provided
// KeyMarshaller, adding support for legacy encrypted PEM formats.
func NewLegacyKeyMarshaller(delegate KeyMarshaller) *LegacyKeyMarshaller {
	return &LegacyKeyMarshaller{delegate: delegate}
}

// MarshalPublicKeyToPEM delegates to the underlying marshaller
func (m *LegacyKeyMarshaller) MarshalPublicKeyToPEM(pub crypto.PublicKey) ([]byte, error) {
	return m.delegate.MarshalPublicKeyToPEM(pub)
}

// UnmarshalPEMToPublicKey delegates to the underlying marshaller
func (m *LegacyKeyMarshaller) UnmarshalPEMToPublicKey(pemBytes []byte) (crypto.PublicKey, error) {
	return m.delegate.UnmarshalPEMToPublicKey(pemBytes)
}

// MarshalPublicKeyToDER delegates to the underlying marshaller
func (m *LegacyKeyMarshaller) MarshalPublicKeyToDER(pub crypto.PublicKey) ([]byte, error) {
	return m.delegate.MarshalPublicKeyToDER(pub)
}

// UnmarshalDERToPublicKey delegates to the underlying marshaller
func (m *LegacyKeyMarshaller) UnmarshalDERToPublicKey(derBytes []byte) (crypto.PublicKey, error) {
	return m.delegate.UnmarshalDERToPublicKey(derBytes)
}

// MarshalPrivateKeyToPEM delegates to the underlying marshaller
func (m *LegacyKeyMarshaller) MarshalPrivateKeyToPEM(priv crypto.PrivateKey) ([]byte, error) {
	return m.delegate.MarshalPrivateKeyToPEM(priv)
}

// MarshalPrivateKeyToDER delegates to the underlying marshaller
func (m *LegacyKeyMarshaller) MarshalPrivateKeyToDER(priv crypto.PrivateKey) ([]byte, error) {
	return m.delegate.MarshalPrivateKeyToDER(priv)
}

// UnmarshalPEMToPrivateKey handles legacy OpenSSL-style encrypted PEM files
// (Proc-Type: 4,ENCRYPTED) by decrypting them first, then delegates to the
// underlying marshaller for parsing.
func (m *LegacyKeyMarshaller) UnmarshalPEMToPrivateKey(pemBytes []byte, pf PassFunc) (crypto.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("PEM decoding failed")
	}

	// Check for legacy OpenSSL-style encryption (Proc-Type: 4,ENCRYPTED header)
	//nolint:staticcheck // x509.IsEncryptedPEMBlock is deprecated but needed for legacy format support
	if x509.IsEncryptedPEMBlock(block) {
		if pf == nil {
			return nil, errors.New("encrypted PEM block requires password")
		}
		password, err := pf(false)
		if err != nil {
			return nil, err
		}

		//nolint:staticcheck // x509.DecryptPEMBlock is deprecated but needed for legacy format support
		decryptedBytes, err := x509.DecryptPEMBlock(block, password)
		if err != nil {
			return nil, err
		}

		// Re-encode as unencrypted PEM and delegate to the underlying marshaller
		plainPEM := pem.EncodeToMemory(&pem.Block{
			Type:  block.Type,
			Bytes: decryptedBytes,
		})
		return m.delegate.UnmarshalPEMToPrivateKey(plainPEM, nil)
	}

	// Not legacy encrypted, delegate directly
	return m.delegate.UnmarshalPEMToPrivateKey(pemBytes, pf)
}

// UnmarshalDERToPrivateKey delegates to the underlying marshaller
func (m *LegacyKeyMarshaller) UnmarshalDERToPrivateKey(derBytes []byte) (crypto.PrivateKey, error) {
	return m.delegate.UnmarshalDERToPrivateKey(derBytes)
}
