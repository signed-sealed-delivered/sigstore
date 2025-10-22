#ifndef OSSLPLUGIN_
#define OSSLPLUGIN_

extern const int mldsa65PubSize;
extern const int mldsa65PrivSize;
extern const int mldsa87PubSize;
extern const int mldsa87PrivSize;

void internalGenerateKeyPair(char* algorithm_name, int pub_size, int priv_size, uint8_t* pub, uint8_t* priv);
void generateKeyPair(char* algorithm_name, uint8_t* pub, uint8_t* priv);
void signMessage(const unsigned char *priv_key, const char *algorithm_name, unsigned char *msg, size_t msg_len, size_t sigSize);

#endif
