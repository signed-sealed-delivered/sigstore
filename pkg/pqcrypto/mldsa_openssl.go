//go:build pq_openssl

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

/*
#cgo CFLAGS: -I.
#cgo LDFLAGS: -L/usr/local/lib -lssl -lcrypto
#include <stdlib.h> //for C.free
#include <stdio.h>
#include <openssl/evp.h>
#include <openssl/bio.h>
#include <openssl/err.h>
*/
import "C"

import (
	"crypto"
	"fmt"
	"unsafe"
)

// easy checking of C array sizes so no funny business
const (
	mldsa65PubSize = 1952
	mldsa65PrivSize = 4032
	mldsa87PubSize = 2592
	mldsa87PrivSize = 4896 
	seedSize = 32
)

/*
CHECK WHETHER THESE INTERFACES NEED TO BE HERE
They have counterparts in mldsa_circle.go
*/

// private key interface

// public key interface

// getPublicKeySize65()

// getPublicKeySize87()

// getPrivateKeySize65()

// getPrivateKeySize87()

// getPrivateKeyAndSize()

// getPublicKeyAndSize()

// Public() # returns public key that corresponds to this private key

// 
type OSSLPublicKey struct {
	
}

// 
func unpackOSSLKey() {
		
}



// Signs a message with the existing private key
func (priv *PQPrivateKey) Sign(message []byte) ([]byte, error) {

	// extract KeyData (private key) from PQPrivateKey struct
	// Can't use mldsa_circl.go because it allocates new keys with CIRCL
	// privKey, expectedSize, sigSize := getPrivateKeyAndSizes(priv.Algorithm)

	// type cast Go PQPrivateKey into C-based EVP_PKEY
	*key C.EVP_PKEY := PQPrivateKey.toEVP()

	// call C.signMessage(EVP_PKEY *key, unsigned char *msg, size_t msg_len)
	
}


func GenerateMLDSAKeyPair(algorithm string) (*PQPrivateKey, *PQPublicKey, error) {

	// convert Go string to char*
	algorithm_name := C.Cstring(algorithm)
	defer C.free(unsafe.Pointer(algorithm_name))

	// check for valid OpenSSL key_type, then allocate C arrays,
	// then set aside appropriately-C-typed size for later freeing
	switch algorithm_name {
	case AlgorithmMLDSA65: // "ML-DSA-65"
		pubC *C.uint_8 := C.malloc(C.sizeof(mldsa65PubSize))
		privC *C.uint_8 := C.malloc(C.sizeof mldsa65PrivSize))
		pub_len := C.size_t(mldsa65PubSize)
		priv_len := C.size_t(mldsa65PrivSize)
	
	case AlgorithmMLDSA87: // "ML-DSA-87"
		pubC *C.uint_8 := C.malloc(C.sizeof(mldsa87PubSize))
		privC *C.uint_8 := C.malloc(C.sizeof(mldsa87PrivSize))
		pub_len := C.size_t(mldsa87PubSize))
		priv_len := C.size_t(mldsa87PrivSize))

	// future cleanup
	defer C.free(unsafe.Pointer(pubC))
	defer C.free(unsafe.Pointer(privC))
	defer C.free(unsafe.Pointer(pub_len))
	defer C.free(unsafe.Pointer(priv_len))

	// function requires (char*, uint8_t*, uint8_t*)
	C.generateKeyPair(algorithm_name, pubC, privC)
	
	// convert uint8_t arrays to Go byte arrays
	// careful, modifying this Go slice would modify the C memory
	// Go arrays will be cleaned up by Go at runtime
	pubKey := unsafe.Slice(pubC, pub_len)
	privKey := unsafe.Slice(privC, priv_len)
	defer C.free(unsafe.Pointer(pubC))
	defer C.free(unsafe.Pointer(privC))

	// marshalling
	privKeyData, err := privKey.MarshalBinary()
	if err != nil {
		return nil, nil, fmt.Errorf(" failed to marshal private key: %w", err)
	}
	pubKeyData, err = pubKey.MarshalBinary()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to marshal private key: %w", err)
	}

	return &PQPrivateKey{
		Algorithm: algorithm,
		KeyData:   pubGo,
	}, &PQPublicKey{
		Algorithm: algorithm,
		KeyData:   privGo,
	}, nil
}








/*


// * Sign() # signs message with the private key
//  *
//  * Large OCI artifacts should be hashed (SHA-256 or SHA-512) but it is unclear
//  * whether OpenSSL will handle this neatly with DigestSign functions.  This demo,
//  * therefore, does not hash before signing, but this functionality should be
//  * added before prod.

func (priv *PQPrivateKey) Sign(message []byte) ([]byte, error) {
	// get algorithm from PQPrivateKey
	algorithm := &PQPrivateKey.Algorithm
	msg_len := len(message)

	// parameters
	C.size_t sig_len // passed to EVP_PKEY_sign to calculate required buffer size
	C.unsigned_char *sig = nil // will hold address of signature buffer
	const C.OSSL_PARAM params[] = {} // PUT SOMETHING HERE

	// create key context and fetch signature algorithm
	// Check that var definitions work
	C.EVP_PKEY_CTX *sctx := C.EVP_PKEY_CTX_new_from_pkey(nil, pkey, nil)
	C.EVP_SIGNATURE *sig_alg := C.EVP_SIGNATURE_fetch(nil, algorithm, nil)
	
	// Sign message
	EVP_PKEY_sign_message_init(sctx, algorithm, params)
	EVP_PKEY_sign(sctx, nil, &sig_len, message, msg_len) // calculate sig size by NULL buffer
	sig = OPENSSL_zalloc(sig_len)
	EVP_PKEY_sign(sctx, sig, &sig_len, message, msg_len)

	// Clean up C, convert C array to Go bytes
	signature := (*[sig_len]byte)(unsafe.Pointer(sig))[:sig_len:sig_len]
	C.OPENSSL_free(sig)
	C.EVP_SIGNATURE_free(algorithm)
	C.EVP_PKEY_CTX_free(sctx)

	return signature, nil
}

// Verify() # verifies a signature againts a message with the public key
func (pub *PQPublicKey) Verify(message []byte, signature []byte) bool {

	
	EVP_PKEY_CTX *ctx
	unsigned char *sig
	size_t sig_len
	EVP_PKEY *verify_key // must be set up as ML-DSA

	// error check everything before formal verification
	
	// actual verification
	ret = EVP_PKEY_verify(ctx, sig, sig_len, md

	return true
}



// GenerateMLDSAKeyPair() # generates new ML-DSA key pair
func GenerateMLDSAKeyPair(algorithm string) (*PQPrivateKey, *PQPublicKey, error) {

		priv := C.size_t(make([]byte, priv_len))
	//
	var pub_len *C.char
	var priv_len *C.char

	// check for valid algo name, allocate C memory because
	// OpenSSL funcs require C types
	switch algorithm {
	case AlgorithmMLDSA65: // "ML-DSA-65"
		pub_len = mldsa65PubSize
		priv_len = mldsa65PrivSize
		pub := C.size_t(make([]byte, pub_len))
		priv := C.size_t(make([]byte, priv_len))
		
		//Defer free here!	
		

	case AlgorithmMLDSA87: // "ML-DSA-87"
		pub_len = mldsa87PubSize
		priv_len = mldsa87PrivSize
		pub := C.size_t(make([]byte, pub_len))
		
		//Defer free here!
		
	default:
		return nil, nil, fmt.Errorf("unsupported ML-DSA algorithm %s", algorithm)
	}

	// convert algo name to Cstring for OpenSSL funcs
	algorithmCS := C.CString(algorithm)
	defer C.free(unsafe.Pointer(algorithmCS))

	// OpenSSL special parameters used during key pair component extraction
	// Must be UTF8 C string
	privParam := "OSSL_PKEY_PARAM_PRIV_KEY"
	pubParam := "OSSL_PKEY_PARAM_PUB_KEY"

	// generate key pair context for dynamically generating keys
	C.EVP_PKEY_CTX *pctx = C.EVP_PKEY_CTX_new_from_name(nil, algorithm, nil) // check NULL works	
	if (ctx = nil) {
		// clean up previous C params if needed
		goto(err) // need to specify error
	}

	// generate key, then extract key pair components
	pkey := C.EVP_PKEY_Q_keygen(nil, nil, algorithm) // generates random key
	C.EVP_PKEY_get_octet_string_param(pkey, privParam, priv, C.sizeof(priv), &priv_len)
	C.EVP_Pkey_get_octet_string_param(pkey, pubParam, pub, C.sizeof(pub), &pub_len)

	// convert from C arrays to Go slices
	privKeyData := (*[priv_len]byte)(unsafe.Pointer(priv))[:priv_len:priv_len]
	pubKeyData := (*[pub_len]byte)(unsafe.Pointer(pub))[:pub_len:pub_len]

	&PQPrivateKey = {
		Algorithm: algorithm,
		KeyData: privKeyData
	}
	&PQPublicKey = {
		Algorithm: algorithm,
		KeyData: pubKeyData
	}

	
	//Free all here!
	
	
	return &PQPrivateKey, &PQPublicKey, nil

}
*/
