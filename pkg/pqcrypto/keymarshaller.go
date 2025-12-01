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

package pqcrypto

import (
	"crypto"
	"encoding/pem"
	"errors"

	"github.com/sigstore/sigstore/pkg/cryptoutils"
)

// PQCKeyMarshaller implements the KeyMarshaler interface with support for
// post-quantum algorithms (ML-DSA), with others provided through delegation.
type PQCKeyMarshaller struct {
	marshaller cryptoutils.KeyMarshaller
}

// NewPQCKeyMarshaller creates a new PQC-aware key provider that defers other
// algorithms to the provided marshaler. If marshaller is nil, it uses the
// current global key marshaler.
func NewPQCKeyMarshaller(marshaller cryptoutils.KeyMarshaller) *PQCKeyMarshaller {
	if marshaller == nil {
		marshaller = cryptoutils.GetKeyMarshaller()
	}
	return &PQCKeyMarshaller{
		marshaller: marshaller,
	}
}

// MarshalPublicKeyToPEM converts a crypto.PublicKey to PEM format.
func (pqp *PQCKeyMarshaller) MarshalPublicKeyToPEM(pub crypto.PublicKey) ([]byte, error) {
	if mldsaPub, ok := pub.(*PQPublicKey); ok {
		return MarshalMLDSAPublicKeyToPEM(mldsaPub)
	}

	return pqp.marshaller.MarshalPublicKeyToPEM(pub)
}

// UnmarshalPEMToPublicKey converts PEM bytes to crypto.PublicKey.
func (pqp *PQCKeyMarshaller) UnmarshalPEMToPublicKey(pemBytes []byte) (crypto.PublicKey, error) {
	if mldsaKey, err := UnmarshalMLDSAPublicKeyFromPEM(pemBytes); err == nil {
		return mldsaKey, nil
	}

	return pqp.marshaller.UnmarshalPEMToPublicKey(pemBytes)
}

// MarshalPublicKeyToDER converts a crypto.PublicKey to DER format.
func (pqp *PQCKeyMarshaller) MarshalPublicKeyToDER(pub crypto.PublicKey) ([]byte, error) {
	if mldsaPub, ok := pub.(*PQPublicKey); ok {
		return MarshalMLDSAPublicKeyToDER(mldsaPub)
	}

	return pqp.marshaller.MarshalPublicKeyToDER(pub)
}

// UnmarshalDERToPublicKey converts DER bytes to crypto.PublicKey.
func (pqp *PQCKeyMarshaller) UnmarshalDERToPublicKey(derBytes []byte) (crypto.PublicKey, error) {
	if mldsaKey, err := UnmarshalMLDSAPublicKeyFromDER(derBytes); err == nil {
		return mldsaKey, nil
	}

	return pqp.marshaller.UnmarshalDERToPublicKey(derBytes)
}

// MarshalPrivateKeyToPEM converts a crypto.PrivateKey to PEM format.
func (pqp *PQCKeyMarshaller) MarshalPrivateKeyToPEM(priv crypto.PrivateKey) ([]byte, error) {
	if mldsaPriv, ok := priv.(*PQPrivateKey); ok {
		return MarshalMLDSAPrivateKeyToPEM(mldsaPriv)
	}

	return pqp.marshaller.MarshalPrivateKeyToPEM(priv)
}

// MarshalPrivateKeyToDER converts a crypto.PrivateKey to DER format
func (pqp *PQCKeyMarshaller) MarshalPrivateKeyToDER(priv crypto.PrivateKey) ([]byte, error) {
	if mldsaPriv, ok := priv.(*PQPrivateKey); ok {
		return MarshalMLDSAPrivateKeyToDER(mldsaPriv)
	}

	return pqp.marshaller.MarshalPrivateKeyToDER(priv)
}

// UnmarshalPEMToPrivateKey converts PEM bytes to crypto.PrivateKey.
func (pqp *PQCKeyMarshaller) UnmarshalPEMToPrivateKey(pemBytes []byte, pf cryptoutils.PassFunc) (crypto.PrivateKey, error) {
	derBlock, _ := pem.Decode(pemBytes)
	if derBlock == nil {
		return nil, errors.New("PEM decoding failed")
	}

	switch derBlock.Type {
	case "PRIVATE KEY":
		if mldsaKey, err := UnmarshalMLDSAPrivateKeyFromPEM(pemBytes); err == nil {
			return mldsaKey, nil
		}
	}

	return pqp.marshaller.UnmarshalPEMToPrivateKey(pemBytes, pf)
}

// UnmarshalDERToPrivateKey converts DER bytes to crypto.PrivateKey.
func (pqp *PQCKeyMarshaller) UnmarshalDERToPrivateKey(derBytes []byte) (crypto.PrivateKey, error) {
	if mldsaKey, err := UnmarshalMLDSAPrivateKeyFromDER(derBytes); err == nil {
		return mldsaKey, nil
	}

	return pqp.marshaller.UnmarshalDERToPrivateKey(derBytes)
}

// NewPQCEqualKeys creates a PQC-aware key comparison function that handles
// ML-DSA keys and defers other algorithms to the provided fallback function.
// If fallback is nil, it uses the current global EqualKeys function.
func NewPQCEqualKeys(fallback cryptoutils.EqualKeysFunc) cryptoutils.EqualKeysFunc {
	if fallback == nil {
		fallback = cryptoutils.GetEqualKeys()
	}

	return func(first, second crypto.PublicKey) error {
		if pqPub, ok := first.(*PQPublicKey); ok {
			if pqPub.Equal(second) {
				return nil
			}
			return errors.New("ml-dsa public keys are not equal")
		}

		return fallback(first, second)
	}
}
