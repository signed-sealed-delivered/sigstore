//go:build pq_openssl
#ifndef OSSLPLUGIN_
#define OSSLPLUGIN_

extern const int mldsa65PubSize;
extern const int mldsa65PrivSize;
extern const int mldsa87PubSize;
extern const int mldsa87PrivSize;

void internalGenerateKeyPair(char* algorithm_name, int pub_size, int priv_size, uint8_t* pub, uint8_t* priv);
void generateKeyPair(char* algorithm_name, uint8_t* pub, uint8_t* priv);
int signMessage(char *priv_key, char *algorithm_name, char *msg, size_t msg_len, char* sig, size_t sigSize, size_t *actual_sig_len);
int extractPublicKey(char *priv_key, size_t priv_key_len, char *algo_name, uint8_t *pub_key, size_t pub_key_size);
int verify(char *pub_key, size_t keylen, char *algo_name, char *sig, size_t sig_len, char *msg, size_t msg_len, char *err);
#endif
