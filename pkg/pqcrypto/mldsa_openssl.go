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



// Sign() # signs message with the private key

// Verify() # verifies a signature againts a message with the public key


// GenerateMLDSAKeyPair() # generates new ML-DSA key pair
func GenerateMLDSAKeyPair(algorithm string) (*PQPrivateKey, *PQPublicKey, error) {

	// check for valid algo name, allocate C memory because
	// OpenSSL funcs require C types
	switch algorithm {
	case AlgorithmMLDSA65:
		pub_len := mldsa65PubSize
		priv_len := mldsa65PrivSize
		pub := C.size_t(make([]byte, pub_len))
		priv := C.size_t(make([]byte, priv_len))
		/*
		Defer free here!	
		*/

	case AlgorithmMLDSA87:
		pub_len := mldsa87PubSize
		priv_len := mldsa87PrivSize
		pub := C.size_t(make([]byte, pub_len))
		priv := C.size_t(make([]byte, priv_len))
		/*
		Defer free here!
		*/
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
	C.EVP_PKEY_CTX *pctx = C.EVP_PKEY_CTZ_new_from_name(nil, algorithm, nil) // check NULL works	

	// generate key, then extract key pair components
	pkey := C.EVP_PKEY_Q_keygen(nil, nil, algorithm)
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

	/*
	Free all here!
	*/
	
	return &PQPrivateKey, &PQPublicKey, nil

}
