#include <stdio.h>
#include <openssl/evp.h>
#include <openssl/bio.h>
#include <openssl/err.h>

/* These functions all have Go counterparts in mldsa_openssl.go
 *
 *
 *
*/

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


