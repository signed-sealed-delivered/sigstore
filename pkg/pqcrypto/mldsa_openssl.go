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

// #cgo CFLAGS: -I${SRCDIR}
// #cgo LDFLAGS: -lssl -lcrypto
// #include <stdlib.h>
// #include <stdio.h>
// #include <string.h>
// #include <openssl/evp.h>
// #include <openssl/bio.h>
// #include <openssl/err.h>
// #include <osslplugin.h>
import "C"

import (
	"crypto"
	"fmt"
	"unsafe"
)

// easy checking of C array sizes so no funny business
const (
	mldsa65PubSize  = 1952
	mldsa65PrivSize = 4032
	mldsa87PubSize  = 2592
	mldsa87PrivSize = 4896
	sigSize65       = 3309
	sigSize87       = 4627
	seedSize        = 32
)

// helper function to cast Go byte KeyData into char*, required by OSSL API
func BytesToCCharStar(b []byte) *C.char {
	ptr := C.malloc(C.size_t(len(b)))
	C.memcpy(ptr, unsafe.Pointer(&b[0]), C.size_t(len(b)))
	return (*C.char)(ptr)
}

// helper function to allocate C.uint8_t arrays of a specific size
func CUint8tStar(i int) *C.uint8_t {
	ptr := C.malloc(C.size_t(i))
	return (*C.uint8_t)(ptr)
}

// These getters mirror those in mldsa_circl
// Currently, they're set at fixed values, but after testing I will
// update them to draw from OSSL API (there is no easy parameter to call)
func getPublicKeySize65() int {
	return mldsa65PubSize
}
func getPrivateKeySize65() int {
	return mldsa65PrivSize
}
func getPublicKeySize87() int {
	return mldsa87PubSize
}
func getPrivateKeySize87() int {
	return mldsa87PrivSize
}

func getPublicAndPrivateKeySizes(algorithm string) (int, int) {
	switch algorithm {
	case AlgorithmMLDSA65:
		return getPublicKeySize65(), getPrivateKeySize65()
	case AlgorithmMLDSA87:
		return getPublicKeySize87(), getPrivateKeySize87()
	default: // Shouldn't happen, since algorithm is checked before creating the key struct
		return -1, -1
	}
}

// Public returns the public key corresponding to this private key
func (priv *PQPrivateKey) Public() crypto.PublicKey {
	pub_size, expected_priv_size := getPublicAndPrivateKeySizes(priv.Algorithm)

	if len(priv.KeyData) != expected_priv_size {
		return nil
	}

	pub_key := CUint8tStar(pub_size)
	defer C.free(unsafe.Pointer(pub_key))

	priv_key := BytesToCCharStar(priv.KeyData)
	defer C.free(unsafe.Pointer(priv_key))

	algo_name := C.CString(priv.Algorithm)
	defer C.free(unsafe.Pointer(algo_name))

	result := C.extractPublicKey(priv_key, C.size_t(len(priv.KeyData)), algo_name, pub_key, C.size_t(pub_size))

	if result != 1 {
		return nil
	}

	pubSlice := C.GoBytes(unsafe.Pointer(pub_key), C.int(pub_size))

	return &PQPublicKey{
		Algorithm: priv.Algorithm,
		KeyData:   pubSlice,
	}
}

// Verifies a signature against a message with a public key
func (pub *PQPublicKey) Verify(message []byte, signature []byte) bool {

	// type conversions
	algo_name := C.CString(pub.Algorithm)
	defer C.free(unsafe.Pointer(algo_name))

	pub_key := BytesToCCharStar(pub.KeyData)
	defer C.free(unsafe.Pointer(pub_key))

	msg := BytesToCCharStar(message)
	defer C.free(unsafe.Pointer(msg))

	sig := BytesToCCharStar(signature)
	defer C.free(unsafe.Pointer(sig))

	err := (*C.char)(C.malloc(C.size_t(40)))
	defer C.free(unsafe.Pointer(err))

	res := C.verify(pub_key, C.size_t(len(pub.KeyData)), algo_name, msg, C.size_t(len(message)), sig, C.size_t(len(signature)), err)

	return res == 1
}

// signs a message with existing private key
// origin of key (CIRCL vs OSSL) is irrelevant
func (priv *PQPrivateKey) Sign(message []byte) ([]byte, error) {

	var sigSize int

	switch priv.Algorithm {
	case AlgorithmMLDSA65:
		sigSize = sigSize65
	case AlgorithmMLDSA87:
		sigSize = sigSize87
	default:
		return nil, fmt.Errorf("unsupported ML-DSA algorithm: %s", priv.Algorithm)
	}

	sig := BytesToCCharStar(make([]byte, sigSize))
	defer C.free(unsafe.Pointer(sig))

	// casting to correct types for OSSL API
	priv_key := BytesToCCharStar(priv.KeyData)
	defer C.free(unsafe.Pointer(priv_key))

	msg := BytesToCCharStar(message)
	defer C.free(unsafe.Pointer(msg))

	algorithm_name := C.CString(priv.Algorithm)
	defer C.free(unsafe.Pointer(algorithm_name))

	var actual_sig_len C.size_t
	result := C.signMessage(priv_key, algorithm_name, msg, C.size_t(len(message)), sig, C.size_t(sigSize), &actual_sig_len)

	if result <= 0 {
		return nil, fmt.Errorf("failed to sign message with %s", priv.Algorithm)
	}

	return C.GoBytes(unsafe.Pointer(sig), C.int(actual_sig_len)), nil
}

func GenerateMLDSAKeyPair(algorithm string) (*PQPrivateKey, *PQPublicKey, error) {

	// casting to correct types for OSSL API
	algorithm_name := C.CString(algorithm)
	defer C.free(unsafe.Pointer(algorithm_name))

	pub_size, priv_size := getPublicAndPrivateKeySizes(algorithm)

	// check for valid OpenSSL key_type, then allocate C arrays,
	// then set aside appropriately-C-typed size for later freeing

	pub := CUint8tStar(pub_size)
	defer C.free(unsafe.Pointer(pub))
	priv := CUint8tStar(priv_size)
	defer C.free(unsafe.Pointer(priv))

	// function requires (char*, uint8_t*, uint8_t*)
	C.generateKeyPair(algorithm_name, pub, priv)

	// convert uint8_t arrays to Go byte arrays
	// careful, modifying this Go slice would modify the C memory
	// Go arrays will be cleaned up by Go at runtime
	pubSlice := C.GoBytes(unsafe.Pointer(pub), C.int(pub_size))
	privSlice := C.GoBytes(unsafe.Pointer(priv), C.int(priv_size))

	// create draft PQKeys for marshalling
	pubKey := &PQPublicKey{
		Algorithm: algorithm,
		KeyData:   pubSlice,
	}
	privKey := &PQPrivateKey{
		Algorithm: algorithm,
		KeyData:   privSlice,
	}

	return privKey, pubKey, nil
}
