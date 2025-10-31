//go:build pq_openssl
#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <osslplugin.h>
//
const int mldsa65PubSize = 1952;
const int mldsa65PrivSize = 4032;
const int mldsa87PubSize = 2592;
const int mldsa87PrivSize = 4896;

void internalGenerateKeyPair(char* algorithm_name, int pub_size, int priv_size,
			    uint8_t* pub, uint8_t* priv) {

	// generate default context for global provider
	// algorithm_name is "key_type"
	EVP_PKEY_CTX * pctx = EVP_PKEY_CTX_new_from_name(NULL, algorithm_name, NULL);
	if (pctx == NULL) {
		return;
	}

	// generate keypair the 'shorthand' way that does not require params
	EVP_PKEY *pkey = NULL;
	pkey = EVP_PKEY_Q_keygen(NULL, NULL, algorithm_name);
	if (pkey == NULL) {
		EVP_PKEY_CTX_free(pctx);
		return;
	}

	// extract keypair components into variables
	size_t priv_len = 0, pub_len = 0; // these will be populated by getters below
	EVP_PKEY_get_octet_string_param(pkey, "priv", priv, priv_size, &priv_len);
	EVP_PKEY_get_octet_string_param(pkey, "pub", pub, pub_size, &pub_len);

	// clean up context and pkey
	EVP_PKEY_CTX_free(pctx);
	EVP_PKEY_free(pkey);

}

// accepts input from GenerateKeyPair in mldsa_openssl.go
void generateKeyPair(char* algorithm_name, uint8_t* pub, uint8_t* priv) {

	// Figure out whether ML-DSA-65 or ML-DSA-87
	if (strcmp(algorithm_name, "ML-DSA-65") == 0) {
		internalGenerateKeyPair(algorithm_name, mldsa65PubSize, mldsa65PrivSize,
					pub, priv);
	}
	else if (strcmp(algorithm_name, "ML-DSA-87") == 0) {
		internalGenerateKeyPair(algorithm_name, mldsa87PubSize, mldsa87PrivSize,
					pub, priv);
	}
	else {
		//error
		printf("unrecognized algorithm %s\n", algorithm_name);
	}

	// memory cleanup by Go runtime, not here
}

// priv_key is PrivKeyData from PQPrivateKey as char*
int signMessage(char *priv_key, char *algorithm_name, char *msg,
		 size_t msg_len, char *sig, size_t sigSize, size_t *actual_sig_len) {

	size_t priv_key_size;

	// check size and content of algorithm_name and assign priv_key_size based off this:
	if (strcmp(algorithm_name, "ML-DSA-65") == 0) {
		priv_key_size = mldsa65PrivSize;
	}
	else if (strcmp(algorithm_name, "ML-DSA-87") == 0) {
		priv_key_size = mldsa87PrivSize;
	}
	else {
		printf("unrecognized algorithm %s\n", algorithm_name);
		return -1;
	}

	// Create the private key from the incoming raw bytes
	EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key_ex(NULL, algorithm_name, NULL,
	                                                   (unsigned char*)priv_key, priv_key_size);
	if (pkey == NULL) {
		return -1;
	}

	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pkey, NULL);
	if (ctx == NULL) {
		EVP_PKEY_free(pkey);
		return -1;
	}

	if (EVP_PKEY_sign_message_init(ctx, NULL, NULL) <= 0) {
		EVP_PKEY_CTX_free(ctx);
		EVP_PKEY_free(pkey);
		return -1;
	}

	size_t sig_len = sigSize;
	int ret = EVP_PKEY_sign(ctx, (unsigned char*)sig, &sig_len, (unsigned char*)msg, msg_len);

	// Return the actual signature length to the caller.
	// This should be constant, however the sign method above will overwrite it so play safe.
	if (ret > 0 && actual_sig_len != NULL) {
		*actual_sig_len = sig_len;
	}

	// memory management
	EVP_PKEY_CTX_free(ctx);
	EVP_PKEY_free(pkey);

	return ret;

}

// extractPublicKey extracts the public key from a private key
// Returns 1 on success, 0 on failure
int extractPublicKey(char *priv_key, size_t priv_key_len, char *algo_name,
                     uint8_t *pub_key, size_t pub_key_size) {

	// Create the private key from the incoming raw bytes
	EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key_ex(NULL, algo_name, NULL,
	                                                   (unsigned char*)priv_key, priv_key_len);
	if (pkey == NULL) {
		return 0;
	}

	// Extract the public key component
	size_t actual_pub_len = 0;
	if (EVP_PKEY_get_octet_string_param(pkey, "pub", pub_key, pub_key_size, &actual_pub_len) <= 0) {
		EVP_PKEY_free(pkey);
		return 0;
	}

	EVP_PKEY_free(pkey);
	return 1;
}

int verify(char *pub_key, size_t keylen, char *algo_name, char *msg, size_t msg_len, char *sig, size_t sig_len, char* err) {

	// Create the public key from the incoming raw bytes
	EVP_PKEY *pkey = EVP_PKEY_new_raw_public_key_ex(NULL, algo_name, NULL,
	                                                  (unsigned char*)pub_key, keylen);
	if (pkey == NULL) {
		return 0;
	}

	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pkey, NULL);
	if (ctx == NULL) {
		EVP_PKEY_free(pkey);
		return 0;
	}

	if (EVP_PKEY_verify_message_init(ctx, NULL, NULL) <= 0) {
		EVP_PKEY_CTX_free(ctx);
		EVP_PKEY_free(pkey);
		return 0;
	}

	int ret = EVP_PKEY_verify(ctx, (unsigned char*)sig, sig_len, (unsigned char*)msg, msg_len);

	// memory management
	EVP_PKEY_CTX_free(ctx);
	EVP_PKEY_free(pkey);

	return ret;
}
