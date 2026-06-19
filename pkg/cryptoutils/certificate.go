//
// Copyright 2021 The Sigstore Authors.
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

// Package cryptoutils implements support for working with encoded certificates, public keys, and private keys
package cryptoutils

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"time"
)

const (
	// CertificatePEMType is the string "CERTIFICATE" to be used during PEM encoding and decoding
	CertificatePEMType PEMType = "CERTIFICATE"
)

var (
	// OIDSubjectAltPublicKeyInfo (2.5.29.72) carries the subject's alternative public key.
	OIDSubjectAltPublicKeyInfo = asn1.ObjectIdentifier{2, 5, 29, 72}

	// OIDAlternativeSignatureAlgorithm (2.5.29.73) identifies the algorithm used for
	// the CA's alternative signature over the certificate.
	OIDAlternativeSignatureAlgorithm = asn1.ObjectIdentifier{2, 5, 29, 73}

	// OIDAlternativeSignatureValue (2.5.29.74) contains the CA's alternative signature
	// over the pre-TBS certificate (TBS without this extension present).
	OIDAlternativeSignatureValue = asn1.ObjectIdentifier{2, 5, 29, 74}
)

// SubjectAltPublicKeyInfo is the ASN.1 structure for a subject's alternative public key,
// matching the SubjectPublicKeyInfo encoding defined in RFC 5280.
type SubjectAltPublicKeyInfo struct {
	Algorithm        pkix.AlgorithmIdentifier
	SubjectPublicKey asn1.BitString
}

// AlternativeSignatureAlgorithm is the ASN.1 AlgorithmIdentifier structure for the
// CA's alternative signature algorithm (carried in OIDAlternativeSignatureAlgorithm).
type AlternativeSignatureAlgorithm struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

// MarshalCertificateToPEM converts the provided X509 certificate into PEM format
func MarshalCertificateToPEM(cert *x509.Certificate) ([]byte, error) {
	if cert == nil {
		return nil, errors.New("nil certificate provided")
	}
	return PEMEncode(CertificatePEMType, cert.Raw), nil
}

// MarshalCertificatesToPEM converts the provided X509 certificates into PEM format
func MarshalCertificatesToPEM(certs []*x509.Certificate) ([]byte, error) {
	buf := bytes.Buffer{}
	for _, cert := range certs {
		pemBytes, err := MarshalCertificateToPEM(cert)
		if err != nil {
			return nil, err
		}
		_, _ = buf.Write(pemBytes)
	}
	return buf.Bytes(), nil
}

// UnmarshalCertificatesFromPEM extracts one or more X509 certificates from the provided
// byte slice, which is assumed to be in PEM-encoded format.
func UnmarshalCertificatesFromPEM(pemBytes []byte) ([]*x509.Certificate, error) {
	result := []*x509.Certificate{}
	remaining := pemBytes
	remaining = bytes.TrimSpace(remaining)

	for len(remaining) > 0 {
		var certDer *pem.Block
		certDer, remaining = pem.Decode(remaining)

		if certDer == nil {
			return nil, errors.New("error during PEM decoding")
		}

		cert, err := x509.ParseCertificate(certDer.Bytes)
		if err != nil {
			return nil, err
		}
		result = append(result, cert)
	}
	return result, nil
}

// UnmarshalCertificatesFromPEMLimited extracts one or more X509 certificates from the provided
// byte slice, which is assumed to be in PEM-encoded format. Fails after a specified
// number of iterations. A reasonable limit is 10 iterations.
func UnmarshalCertificatesFromPEMLimited(pemBytes []byte, iterations int) ([]*x509.Certificate, error) {
	result := []*x509.Certificate{}
	remaining := pemBytes
	remaining = bytes.TrimSpace(remaining)

	count := 0
	for len(remaining) > 0 {
		if count == iterations {
			return nil, errors.New("too many certificates specified in PEM block")
		}
		var certDer *pem.Block
		certDer, remaining = pem.Decode(remaining)

		if certDer == nil {
			return nil, errors.New("error during PEM decoding")
		}

		cert, err := x509.ParseCertificate(certDer.Bytes)
		if err != nil {
			return nil, err
		}
		result = append(result, cert)
		count++
	}
	return result, nil
}

// LoadCertificatesFromPEM extracts one or more X509 certificates from the provided
// io.Reader.
func LoadCertificatesFromPEM(pem io.Reader) ([]*x509.Certificate, error) {
	fileBytes, err := io.ReadAll(pem)
	if err != nil {
		return nil, err
	}
	return UnmarshalCertificatesFromPEM(fileBytes)
}

func formatTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}

// CheckExpiration verifies that epoch is during the validity period of
// the certificate provided.
//
// It returns nil if issueTime < epoch < expirationTime, and error otherwise.
func CheckExpiration(cert *x509.Certificate, epoch time.Time) error {
	if cert == nil {
		return errors.New("certificate is nil")
	}
	if cert.NotAfter.Before(epoch) {
		return fmt.Errorf("certificate expiration time %s is before %s", formatTime(cert.NotAfter), formatTime(epoch))
	}
	if cert.NotBefore.After(epoch) {
		return fmt.Errorf("certificate issued time %s is before %s", formatTime(cert.NotBefore), formatTime(epoch))
	}
	return nil
}

// ParseCSR parses a PKCS#10 PEM-encoded CSR.
func ParseCSR(csr []byte) (*x509.CertificateRequest, error) {
	derBlock, _ := pem.Decode(csr)
	if derBlock == nil || derBlock.Bytes == nil {
		return nil, errors.New("no CSR found while decoding")
	}
	correctType := false
	acceptedHeaders := []string{"CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"}
	for _, v := range acceptedHeaders {
		if derBlock.Type == v {
			correctType = true
		}
	}
	if !correctType {
		return nil, fmt.Errorf("DER type %v is not of any type %v for CSR", derBlock.Type, acceptedHeaders)
	}

	return x509.ParseCertificateRequest(derBlock.Bytes)
}

// GenerateSerialNumber creates a compliant serial number as per RFC 5280 4.1.2.2.
// Serial numbers must be positive, and can be no longer than 20 bytes.
// The serial number is generated with 159 bits, so that the first bit will always
// be 0, resulting in a positive serial number.
func GenerateSerialNumber() (*big.Int, error) {
	// Pick a random number from 0 to 2^159.
	serial, err := rand.Int(rand.Reader, (&big.Int{}).Exp(big.NewInt(2), big.NewInt(159), nil))
	if err != nil {
		return nil, errors.New("error generating serial number")
	}
	return serial, nil
}

// tbsCertificate mirrors the ASN.1 TBSCertificate structure for re-encoding.
type tbsCertificate struct {
	Raw                asn1.RawContent
	Version            int `asn1:"optional,explicit,default:0,tag:0"`
	SerialNumber       *big.Int
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Issuer             asn1.RawValue
	Validity           tbsCertificateValidity
	Subject            asn1.RawValue
	PublicKey          tbsCertificatePublicKeyInfo
	IssuerUniqueId     asn1.BitString   `asn1:"optional,tag:1"`
	SubjectUniqueId    asn1.BitString   `asn1:"optional,tag:2"`
	Extensions         []pkix.Extension `asn1:"optional,explicit,tag:3"`
}

type tbsCertificateValidity struct {
	NotBefore time.Time
	NotAfter  time.Time
}

type tbsCertificatePublicKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// AltExtensions contains the CA-side ITU-T X.509 (2019) clause 9.8 dual-key extensions.
// SubjectAltPublicKeyInfo (the subject's alt key, OID 2.5.29.72) is not included
// here; use GetEmbeddedAltPublicKey to retrieve it directly from the certificate.
type AltExtensions struct {
	AltSignatureAlgorithm *AlternativeSignatureAlgorithm
	AltSignatureValue     []byte
	HasAltExtensions      bool
}

// IsComplete returns true if the extensions required to verify the alternative
// signature are present.
func (a *AltExtensions) IsComplete() bool {
	return a.AltSignatureAlgorithm != nil && len(a.AltSignatureValue) > 0
}

// ParseAltExtensions extracts the CA-side dual-key extensions from a certificate.
func ParseAltExtensions(cert *x509.Certificate) (*AltExtensions, error) {
	result := &AltExtensions{}
	for _, ext := range cert.Extensions {
		switch {
		case ext.Id.Equal(OIDAlternativeSignatureAlgorithm):
			var alg AlternativeSignatureAlgorithm
			if _, err := asn1.Unmarshal(ext.Value, &alg); err != nil {
				return nil, fmt.Errorf("failed to parse AltSignatureAlgorithm: %w", err)
			}
			result.AltSignatureAlgorithm = &alg
			result.HasAltExtensions = true
		case ext.Id.Equal(OIDAlternativeSignatureValue):
			var sig asn1.BitString
			if _, err := asn1.Unmarshal(ext.Value, &sig); err != nil {
				return nil, fmt.Errorf("failed to parse AltSignatureValue: %w", err)
			}
			result.AltSignatureValue = sig.Bytes
			result.HasAltExtensions = true
		}
	}
	return result, nil
}

// HasSubjectAltPublicKey reports whether a certificate contains a
// SubjectAltPublicKeyInfo extension (OID 2.5.29.72), without attempting to
// parse the key. Use this to distinguish "extension present but algorithm
// unsupported" from "extension absent" when GetEmbeddedAltPublicKey returns nil.
func HasSubjectAltPublicKey(cert *x509.Certificate) bool {
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(OIDSubjectAltPublicKeyInfo) {
			return true
		}
	}
	return false
}

// HasAltSignature reports whether a certificate contains CA-side dual-key
// extensions (AltSignatureAlgorithm or AltSignatureValue).
func HasAltSignature(cert *x509.Certificate) bool {
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(OIDAlternativeSignatureAlgorithm) ||
			ext.Id.Equal(OIDAlternativeSignatureValue) {
			return true
		}
	}
	return false
}

// BuildPreTBSCertificate reconstructs the TBS certificate without the
// AltSignatureValue extension, as required for alternative signature
// verification per ITU-T X.509 (2019) clause 7.2.2.
func BuildPreTBSCertificate(cert *x509.Certificate) ([]byte, error) {
	var tbs tbsCertificate
	rest, err := asn1.Unmarshal(cert.RawTBSCertificate, &tbs)
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal TBS certificate: %w", err)
	}
	if len(rest) > 0 {
		return nil, errors.New("trailing data after TBS certificate")
	}

	var filtered []pkix.Extension
	for _, ext := range tbs.Extensions {
		if !ext.Id.Equal(OIDAlternativeSignatureValue) {
			filtered = append(filtered, ext)
		}
	}
	tbs.Extensions = filtered
	tbs.Raw = nil

	return asn1.Marshal(tbs)
}

// GetEmbeddedAltPublicKey extracts the alternative public key from the
// SubjectAltPublicKeyInfo extension of a certificate.
func GetEmbeddedAltPublicKey(cert *x509.Certificate) (crypto.PublicKey, error) {
	if cert == nil {
		return nil, errors.New("nil certificate")
	}
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(OIDSubjectAltPublicKeyInfo) {
			continue
		}
		var spki SubjectAltPublicKeyInfo
		if _, err := asn1.Unmarshal(ext.Value, &spki); err != nil {
			return nil, fmt.Errorf("failed to parse SubjectAltPublicKeyInfo: %w", err)
		}
		derBytes, err := asn1.Marshal(spki)
		if err != nil {
			return nil, fmt.Errorf("failed to re-marshal SubjectAltPublicKeyInfo: %w", err)
		}
		return UnmarshalDERToPublicKey(derBytes)
	}
	return nil, errors.New("certificate has no SubjectAltPublicKeyInfo extension")
}
