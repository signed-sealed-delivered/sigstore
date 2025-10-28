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
// #cgo LDFLAGS: -L/usr/local/openssl/lib64 -lssl -lcrypto
// #include <stdlib.h>
// #include <stdio.h>
// #include <string.h>
// #include <openssl/evp.h>
// #include <openssl/bio.h>
// #include <openssl/err.h>
// #include <osslplugin.h>
import "C"

import (
	"unsafe"
	"fmt"
)

// easy checking of C array sizes so no funny business
const (
	mldsa65PubSize = 1952
	mldsa65PrivSize = 4032
	mldsa87PubSize = 2592
	mldsa87PrivSize = 4896
	sigSize65 = 3309
	sigSize87 = 4627 
	seedSize = 32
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

// Verifies a signature against a message with a public key
func (pub *PQPublicKey) Verify(message []byte, signature []byte) bool {

	// type conversions
	algo_name := C.CString(pub.Algorithm)
	pub_key := BytesToCCharStar(pub.KeyData)
	keylen := C.size_t(len(pub.KeyData))
	msg := BytesToCCharStar(message)
	msg_len := C.size_t(len(message))
	sig := BytesToCCharStar(signature)
	sig_len := C.size_t(len(signature))
	err := (*C.char)(C.malloc(C.size_t(40)))

	// memory management
	defer C.free(unsafe.Pointer(algo_name))
	defer C.free(unsafe.Pointer(pub_key))
	defer C.free(unsafe.Pointer(sig))
	// free size_t objects here
	
	// verification step, C runtime provides error message
	// (char *pub_key, size_t keylen, char *algo_name, char *msg, size_t msg_len, char *sig, size_t sig_len, char* err)
	res := C.verify(pub_key, keylen, algo_name, msg, msg_len, sig, sig_len, err)
	fmt.Println(C.GoString(err))
	switch res {
	case 1:
		return true
	case 0:
		fmt.Println("Execution complete: verified as FALSE")
		return false
	default:
		fmt.Println(C.GoString(err))
		return false
	}
}



// signs a message with existing private key
// origin of key (CIRCL vs OSSL) is irrelevant
func (priv *PQPrivateKey) Sign(message []byte) ([]byte, error) {
	
	var sig *(C.char)
	var sigSize C.size_t

	// casting to correct types for OSSL API
	priv_key := BytesToCCharStar(priv.KeyData)
	msg := BytesToCCharStar(message)
	algorithm_name := C.CString(priv.Algorithm)
	msg_len := C.size_t(len(message)) // free this later

	defer C.free(unsafe.Pointer(algorithm_name))
	defer C.free(unsafe.Pointer(priv_key))
	defer C.free(unsafe.Pointer(msg))

	switch algorithm_name {
	case C.CString(AlgorithmMLDSA65):
		// C types: (char*, char*, char*, size_t, size_T)
		sig = BytesToCCharStar(make([]byte, sigSize65))
		sigSize = C.size_t(sigSize65) 
	case C.CString(AlgorithmMLDSA87):
		sig = BytesToCCharStar(make([]byte, sigSize87))
		sigSize = C.size_t(sigSize87)
	}

	i := C.signMessage(priv_key, algorithm_name, msg, msg_len, sig, sigSize)
	fmt.Println(i)
	
	return C.GoBytes(unsafe.Pointer(sig), C.int(sigSize)), nil
}

func GenerateMLDSAKeyPair(algorithm string) (*PQPrivateKey, *PQPublicKey, error) {

	// casting to correct types for OSSL API
	algorithm_name := C.CString(algorithm)
	var pub_size int
	var priv_size int	

	defer C.free(unsafe.Pointer(algorithm_name))

	// check for valid OpenSSL key_type, then allocate C arrays,
	// then set aside appropriately-C-typed size for later freeing
	switch algorithm_name {
	case C.CString(AlgorithmMLDSA65):
		pub_size = mldsa65PubSize
		priv_size = mldsa65PrivSize
	
	case C.CString(AlgorithmMLDSA87):
		pub_size = mldsa87PubSize
		priv_size = mldsa87PrivSize
	}

	pub := CUint8tStar(pub_size)
	priv := CUint8tStar(priv_size)

	// function requires (char*, uint8_t*, uint8_t*)
	C.generateKeyPair(algorithm_name, pub, priv)
	
	// convert uint8_t arrays to Go byte arrays
	// careful, modifying this Go slice would modify the C memory
	// Go arrays will be cleaned up by Go at runtime
	pubSlice := C.GoBytes(unsafe.Pointer(pub), C.int(pub_size))
	privSlice := C.GoBytes(unsafe.Pointer(priv), C.int(priv_size))
	defer C.free(unsafe.Pointer(pub))
	defer C.free(unsafe.Pointer(priv))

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
