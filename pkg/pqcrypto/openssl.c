#include <stdio.h>
#include <openssl/evp.h>
#include <openssl/bio.h>
#include <openssl/err.h>

//
const int mldsa65PubSize = 1952
const int mldsa65PrivSize = 4032
const int mldsa87PubSize = 2592
const int mldsa87PrivSize = 4896
const int seedSize = 32

void internalGenerateKeyPair(char* algorithm_name, int pub_size, int priv_size, 
			    uint8_t* pub, uint8_t* priv) {

	// generate default context for global provider
	// algorithm_name is "key_type"
	EVP_PKEY_CTX * pctx = EVP_PKEY_CTX_new_from_name(NULL, algorithm_name, NULL);

	// generate keypair the 'shorthand' way that does not require params
	EVP_PKEY pkey = EVP_PKEY_Q_keygen(NULL, NULL, algorithm_name);

	// extract keypair components into variables
	size_t priv_len, pub_len, seed_len; // these will be populated by getters below
	EVP_PKEY_get_octet_string_param(pkey, OSSL_PARAM_PRIV_KEY, priv, sizeof(priv),
					&priv_len); // OSS_PARAMs are flags, not vars
	EVP_PKEY_get_octet_string_param(pkey, OSSL_PARAM_PUB_KEY, pub, sizeof(pub),
					&pub_len);
	
	// clean up context, but not keys
	EVP_PKEY_CTX_free(pctx);

}

// accepts input from GenerateKeyPair in mldsa_openssl.go
void generateKeyPair(char* algorithm_name, uint8_t* pub, uint8_t* priv) {

	// Figure out whether ML-DSA-65 or ML-DSA-87
	if (algorithm_name == "ML-DSA-65") {
		internalGenerateKeyPair(algorithm_name, mldsa65PubSize, mldsa65PrivSize,
					pub, priv); 
	}
	else if (algorithm_name == "ML-DSA-87") {
		internalGenerateKeyPair(algorithm_name, mldsa87PubSize, mldsa87PrivSize,
					pub, priv);
	}
	else {
		//error
		printf("unrecognized algorithm %s", algorithm_name);
	}

	// memory cleanup by Go runtime, not here
}

// converts Go Pub/Priv key structures to EVP_PKEYs
// EVP_PKEY* toPKEY() {
// }

// takes keypair
void signMessage(EVP_PKEY *key, unsigned char *msg, size_t msg_len) {
	size_t sig_len;
	unsigned char *sig = NULL;
	
	// EVP_PKEY_CTX *sctx = EVP_PKEY_CTX_new_from
}


/*

// this won't return void, just a placeholder
// a = pointer to the algorithm name
void generateKeyPair(char* a) {
	
	char algorithm[9] = *a; // get algorithm name
	size_t priv_len, pub_len, seed_len; // populated later by get_octet_string_param funcs
	uint8_t seed[32]; // sizeof ML-DSA seed

	// check for valid algorithm name, allocate memory
	if (algorithm == "ML-DSA-65") {
		uint8_t pub[1952], priv[4032];
	}
	else if (algorithm == "ML-DSA-87") {
		uint8_t pub[2592], priv[4896]
	}
	else {
		goto err; // return better error here
	}

	//create key pair context for dynamically generating keys
	EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_name(NULL, algorithm, NULL);
	if (pctx == NULL) {
		goto err;
	}
	
	// generate key then extract key pair components
	pkey = EVP_PKEY_Q_keygen(NULL, NULL, algorithm);
	EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY, priv, sizeof(priv), &priv_len);
	EVP_PKEY_get_octet_string_param(pkey, OSS_PKEY_PARAM_PUB_KEY, pub, sizeof(pub), &pub_len);

	// clean up
	EVP_PKEY_CTX_free(pctx)
	
}

*/
