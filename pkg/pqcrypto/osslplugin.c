#include <stdio.h>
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
	//OSSL_PARAM OSSL_PARAMS* EVP_PKEY_CTX_gettable_params(pctx);
	//OSSL_PKEY_PARAM_PRIV_KEY = 
	//OSSL_PKEY_PARAM_PUB_KEY = 

	// generate keypair the 'shorthand' way that does not require params
	EVP_PKEY *pkey = NULL;
	pkey = EVP_PKEY_Q_keygen(NULL, NULL, algorithm_name);

	// extract keypair components into variables
	size_t priv_len, pub_len, seed_len; // these will be populated by getters below
	EVP_PKEY_get_octet_string_param(pkey, "priv", priv, sizeof(priv),
					&priv_len); // OSS_PARAMs are flags, not vars
	EVP_PKEY_get_octet_string_param(pkey, "pub", pub, sizeof(pub),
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

// priv_key is PrivKeyData from PQPrivateKey as char* 
int signMessage(char *priv_key, char *algorithm_name, char *msg, 
		 size_t msg_len, char *sig, size_t sigSize) {

	// might need to cast to const unsigned char here for priv_key, algorithm_name, and msg
	
	// params cannot be NULL? 
	//const OSSL_PARAM params[] = {
	//	OSSL_PARAM_octet_string("context-string", (unsigned char*)"A context string", 16),
	//	OSSL_PARAM_END
	//};
	size_t sig_len; // depends on size of ML-DSA, will be populated at signing step
	//unsigned char *sig = NULL; // will hold location of signing structure
	size_t priv_key_size;

	// check size and content of algorithm_name and assign priv_key_size based off this:
	if (algorithm_name == "ML-DSA-65") {
		priv_key_size = mldsa65PrivSize;
	}
	else if (algorithm_name == "ML-DSA-87") {
		priv_key_size = mldsa87PrivSize;
	}
	else {
		printf("unrecognized algorithm %s", algorithm_name);
	}

	// allocates PKEY context using default libctx and propquery
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, algorithm_name, NULL);
 
	// populating EVP_PKEY structure with priv-only KeyData from PQPrivateKey
	EVP_PKEY *pkey = EVP_PKEY_new();
	EVP_PKEY_set_octet_string_param(pkey,
					algorithm_name, // ML-DSA-65 or ML-DSA-87 
					priv_key, // buffer containing key
					priv_key_size); //size of private key

	// initialize algorithm signing structure
	EVP_SIGNATURE *sig_alg = EVP_SIGNATURE_fetch(NULL, algorithm_name, NULL);

	// signing flow
	EVP_PKEY_sign_message_init(ctx, sig_alg, NULL); // NULL=params

	// PKEY_sign twice, first to calculate buffer size by passing NULL buffer
	EVP_PKEY_sign(ctx, NULL, &sig_len, msg, msg_len);
	sig = OPENSSL_zalloc(sig_len);
	int i = EVP_PKEY_sign(ctx, sig, &sig_len, msg, msg_len); // actual signing operation
	sigSize = sig_len;	

	// memory management
	EVP_SIGNATURE_free(sig_alg);
	EVP_PKEY_CTX_free(ctx);
	// sig is freed by Go runtime, so don't call OPENSSL_free(sig) here.
	return i;

}

int verify(char *pub_key, size_t keylen, char *algo_name, char *msg, size_t msg_len, char *sig, size_t sig_len, char* err) {
	
	// initialize structures with default contexts and properties
	EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key_ex(NULL, algo_name, NULL, pub_key, keylen);
	EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new(pkey, NULL);
	EVP_SIGNATURE *algo = EVP_SIGNATURE_fetch(NULL, algo_name, NULL);

	err = "No error allocated                      ";
	// error checking
	if (pctx == NULL || algo == NULL) {
		err = "Context memory allocation failed        ";
		return 0;
	}
	if (EVP_PKEY_verify_message_init(pctx, algo, NULL) <= 0) {
		err = "Verification initialization failed      ";
		return 0;
	}
	// tbs=input, tbslen=size of input
	int ret = EVP_PKEY_verify(pctx, sig, sig_len, msg, msg_len); 
	if (ret == 0) {
		err = "Verification failed                     ";
		return ret;
	}
	if (ret < 0) {
		err = "Other error occured during verification ";
		return ret;
	}
	return ret;	
}
