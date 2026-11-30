
//gcc -I $(echo openssl-*/include) -Wall -o pqkx pqkx.c $(echo openssl-*/libcrypto*a)

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>

#include <openssl/core_names.h>
#include <openssl/param_build.h>

#define HEXC(c) (('0' <= c && c <= '9') ? c - '0' : ('A' <= c && c <= 'F') ? (c - 'A') + 10 : ('a' <= c && c <= 'f') ? (c - 'a') + 10 : -1)

void hexp(char *p, char *h)
{
	if ((!p) || (!h)) { return; }
	for (int x = 0; x < (16 - strlen(p)); ++x)
	{
		printf(" ");
	}
	for (int x = 0; x < strlen(p); ++x)
	{
		printf("%c", p[x]);
	}
	printf(" ");
	for (int x = 0; x < strlen(h); ++x)
	{
		//if ((x > 0) && ((x % 256) == 0)) { printf("\n"); for (int y = 0; y < (16 + 1); ++y) { printf(" "); } }
		printf("%c", h[x]);
	}
	printf("\n");
	//printf("\n");
}

char *btoh(const unsigned char *buf, size_t len)
{
	if ((!buf) || (len < 1)) { return NULL; }

	char *hex = malloc((len * 2) + 1);
	if (!hex) { return NULL; }

	for (size_t i = 0; i < len; ++i)
	{
		snprintf(hex + (i * 2), 3, "%02x", buf[i]);
	}
	hex[len * 2] = '\0';

	return hex;
}

int htob(unsigned char **buf, const char *hex)
{
	if ((!hex) || (!buf)) { return 0; }

	size_t hexs_len = strlen(hex);
	if ((hexs_len < 1) || ((hexs_len % 2) != 0)) { return 0; }

	size_t outp_len = (hexs_len / 2);
	unsigned char *out = malloc(outp_len + 1);
	if (!out) { return 0; }

	for (size_t i = 0; i < outp_len; ++i)
	{
		int hi = HEXC(hex[(i * 2)]);
		int lo = HEXC(hex[(i * 2) + 1]);
		if ((hi < 0) || (lo < 0)) { free(out); return 0; }
		out[i] = ((hi << 4) | lo);
	}
	*buf = out;

	return outp_len;
}

int mlkem_extract_raw_keys(unsigned char **publ_out, size_t *publ_len, unsigned char **priv_out, size_t *priv_len, EVP_PKEY *pkey)
{
	size_t plen = 0;
	size_t klen = 0;
	unsigned char *publ = NULL;
	unsigned char *priv = NULL;

	if (!EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0, &klen)) { goto stop; }
	priv = OPENSSL_malloc(klen);
	if ((!priv) || (!EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY, priv, klen, &klen))) { goto stop; }

	if (!EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, NULL, 0, &plen)) { goto stop; }
	publ = OPENSSL_malloc(plen);
	if ((!publ) || (!EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, publ, plen, &plen))) { goto stop; }

	*priv_out = priv;
	*priv_len = klen;

	*publ_out = publ;
	*publ_len = plen;

	return 0;

stop:
	free(priv);
	free(publ);
	return 1;
}

EVP_PKEY *mlkem_key_from_priv(const char *priv_hex)
{
	unsigned char *priv_dat = NULL;
	size_t priv_len = 0;
	OSSL_PARAM_BLD *bld = NULL;
	OSSL_PARAM *params = NULL;
	EVP_PKEY_CTX *ctx = NULL;
	EVP_PKEY *pkey = NULL;

	priv_len = htob(&priv_dat, priv_hex);
	if (!priv_len) { return NULL; }

	bld = OSSL_PARAM_BLD_new();
	if (!bld) { goto stop; }

	if (!OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PRIV_KEY, priv_dat, priv_len)) { goto stop; }

	params = OSSL_PARAM_BLD_to_param(bld);
	if (!params) { goto stop; }

	ctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-1024", NULL);
	if ((!ctx) || (EVP_PKEY_fromdata_init(ctx) <= 0) || (EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_KEYPAIR, params) <= 0)) { EVP_PKEY_free(pkey); pkey = NULL; goto stop; }

stop:
	OSSL_PARAM_free(params);
	OSSL_PARAM_BLD_free(bld);
	EVP_PKEY_CTX_free(ctx);
	free(priv_dat);
	return pkey;
}

EVP_PKEY *mlkem_key_from_publ(const char *publ_hex)
{
	unsigned char *publ_dat = NULL;
	size_t publ_len = 0;
	OSSL_PARAM_BLD *bld = NULL;
	OSSL_PARAM *params = NULL;
	EVP_PKEY_CTX *ctx = NULL;
	EVP_PKEY *pkey = NULL;

	publ_len = htob(&publ_dat, publ_hex);
	if (!publ_len) { return NULL; }

	bld = OSSL_PARAM_BLD_new();
	if (!bld) { goto stop; }

	if (!OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, publ_dat, publ_len)) { goto stop; }

	params = OSSL_PARAM_BLD_to_param(bld);
	if (!params) { goto stop; }

	ctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-1024", NULL);
	if ((!ctx) || (EVP_PKEY_fromdata_init(ctx) <= 0) || (EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) <= 0))
	{
		EVP_PKEY_free(pkey);
		pkey = NULL;
		goto stop;
	}

stop:
	OSSL_PARAM_free(params);
	OSSL_PARAM_BLD_free(bld);
	EVP_PKEY_CTX_free(ctx);
	free(publ_dat);
	return pkey;
}

char *macs(const char *hexa, const char *hexb)
{
	unsigned char *hexa_dat = NULL;
	unsigned char *hexb_dat = NULL;
	size_t hexa_len = 0;
	size_t hexb_len = 0;
	unsigned char hash_dat[EVP_MAX_MD_SIZE];
	unsigned int hash_len = 0;
	EVP_MD_CTX *hash_ctx = NULL;
	EVP_MD *hash_obj = NULL;
	char *outp_hex = NULL;

	if ((!hexa) || (!hexb)) { return NULL; }

	hexa_len = htob(&hexa_dat, hexa);
	if (!hexa_len) { goto stop; }

	hexb_len = htob(&hexb_dat, hexb);
	if (!hexb_len) { goto stop; }

	hash_obj = EVP_MD_fetch(NULL, "SHA512", NULL);
	if (!hash_obj) { goto stop; }

	hash_ctx = EVP_MD_CTX_new();
	if (!hash_ctx) { goto stop; }

	if (EVP_DigestInit_ex2(hash_ctx, hash_obj, NULL) <= 0) { goto stop; }
	if (EVP_DigestUpdate(hash_ctx, hexa_dat, hexa_len) <= 0) { goto stop; }
	if (EVP_DigestUpdate(hash_ctx, hexb_dat, hexb_len) <= 0) { goto stop; }
	if (EVP_DigestFinal_ex(hash_ctx, hash_dat, &hash_len) <= 0) { goto stop; }

	outp_hex = btoh(hash_dat, hash_len);

stop:
	free(hexa_dat);
	free(hexb_dat);
	EVP_MD_CTX_free(hash_ctx);
	EVP_MD_free(hash_obj);
	return outp_hex;
}

int encs(char **outp, char **inpt, char **skey, char mode)
{
	int rc = 1;
	unsigned char iv[16];
	EVP_CIPHER_CTX *ctx = NULL;
	unsigned char *inpt_dat = NULL;
	unsigned char *skey_dat = NULL;
	unsigned char *outp_dat = NULL;
	char *outp_hex = NULL;
	size_t inpt_len = 0;
	size_t skey_len = 0;
	int updt_len = 0;
	int finl_len = 0;

	if ((!outp) || (!inpt) || (!*inpt) || (!skey) || (!*skey)) { goto stop; }

	skey_len = htob(&skey_dat, *skey);
	if (skey_len < 32) { goto stop; }

	inpt_len = htob(&inpt_dat, *inpt);
	if (!inpt_len) { goto stop; }

	ctx = EVP_CIPHER_CTX_new();
	if (!ctx) { goto stop; }

	if (mode == 'e')
	{
		if (RAND_bytes(iv, sizeof(iv)) != 1) { goto stop; }

		outp_dat = OPENSSL_malloc(sizeof(iv) + inpt_len + EVP_MAX_BLOCK_LENGTH);
		if (!outp_dat) { goto stop; }

		memcpy(outp_dat, iv, sizeof(iv));

		if (EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, skey_dat, iv) != 1) { goto stop; }
		if (EVP_EncryptUpdate(ctx, outp_dat + sizeof(iv), &updt_len, inpt_dat, (int)inpt_len) != 1) { goto stop; }
		if (EVP_EncryptFinal_ex(ctx, outp_dat + sizeof(iv) + updt_len, &finl_len) != 1) { goto stop; }

		size_t outp_len = (sizeof(iv) + (size_t)updt_len + (size_t)finl_len);
		outp_hex = btoh(outp_dat, outp_len);
		if (!outp_hex) { goto stop; }

		hexp("(p) Encrypt", outp_hex);

		free(*outp); *outp = strdup(outp_hex);
		if (!*outp) { goto stop; }

		rc = 0;
	}

	if (mode == 'd')
	{
		if (inpt_len <= sizeof(iv)) { goto stop; }

		memcpy(iv, inpt_dat, sizeof(iv));
		unsigned char *ciph_ptr = (inpt_dat + sizeof(iv));
		size_t ciph_len = (inpt_len - sizeof(iv));

		outp_dat = OPENSSL_malloc(ciph_len + EVP_MAX_BLOCK_LENGTH);
		if (!outp_dat) { goto stop; }

		if (EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, skey_dat, iv) != 1) { goto stop; }
		if (EVP_DecryptUpdate(ctx, outp_dat, &updt_len, ciph_ptr, (int)ciph_len) != 1) { goto stop; }
		if (EVP_DecryptFinal_ex(ctx, outp_dat + updt_len, &finl_len) != 1) { goto stop; }

		size_t outp_len = ((size_t)updt_len + (size_t)finl_len);
		outp_hex = btoh(outp_dat, outp_len);
		if (!outp_hex) { goto stop; }

		hexp("Decrypt", outp_hex);

		free(*outp); *outp = strdup(outp_hex);
		if (!*outp) { goto stop; }

		rc = 0;
	}

stop:
	free(skey_dat);
	free(outp_dat);
	free(inpt_dat);
	free(outp_hex);
	EVP_CIPHER_CTX_free(ctx);
	return rc;
}

int keys(char **hash, char **ciph, char **secr, char *hexk, char mode)
{
	int rc = 1;
	EVP_PKEY *keys_ctx = NULL;
	EVP_PKEY_CTX *encr_ctx = NULL;
	EVP_PKEY_CTX *decr_ctx = NULL;
	unsigned char *ciph_dat = NULL;
	unsigned char *encr_dat = NULL;
	unsigned char *decr_dat = NULL;
	char *ciph_hex = NULL;
	char *encr_hex = NULL;
	char *decr_hex = NULL;
	char *hash_hex = NULL;
	size_t ciph_len = 0;
	size_t encr_len = 0;
	size_t decr_len = 0;

	if (mode == 'e')
	{
		keys_ctx = mlkem_key_from_publ(hexk);
		if (!keys_ctx) { goto stop; }

		encr_ctx = EVP_PKEY_CTX_new(keys_ctx, NULL);
		if (!encr_ctx) { goto stop; }

		if (EVP_PKEY_encapsulate_init(encr_ctx, NULL) <= 0) { goto stop; }
		if (EVP_PKEY_encapsulate(encr_ctx, NULL, &ciph_len, NULL, &encr_len) <= 0) { goto stop; }

		ciph_dat = OPENSSL_malloc(ciph_len);
		encr_dat = OPENSSL_malloc(encr_len);
		if ((!ciph_dat) || (!encr_dat)) { goto stop; }

		if (EVP_PKEY_encapsulate(encr_ctx, ciph_dat, &ciph_len, encr_dat, &encr_len) <= 0) { goto stop; }

		ciph_hex = btoh(ciph_dat, ciph_len);
		if (!ciph_hex) { goto stop; }

		hexp("(p) Encode", ciph_hex);

		encr_hex = btoh(encr_dat, encr_len);
		if (!encr_hex) { goto stop; }

		hash_hex = macs(ciph_hex, encr_hex);
		if (!hash_hex) { goto stop; }

		hexp("(p) Verify", hash_hex);

		free(*ciph); *ciph = strdup(ciph_hex);
		free(*secr); *secr = strdup(encr_hex);
		free(*hash); *hash = strdup(hash_hex);

		rc = 0;
	}

	if (mode == 'd')
	{
		ciph_len = htob(&ciph_dat, *ciph);
		if (!ciph_len) { goto stop; }

		keys_ctx = mlkem_key_from_priv(hexk);
		if (!keys_ctx) { goto stop; }

		decr_ctx = EVP_PKEY_CTX_new(keys_ctx, NULL);
		if (!decr_ctx) { goto stop; }

		if (EVP_PKEY_decapsulate_init(decr_ctx, NULL) <= 0) { goto stop; }
		if (EVP_PKEY_decapsulate(decr_ctx, NULL, &decr_len, ciph_dat, ciph_len) <= 0) { goto stop; }

		decr_dat = OPENSSL_malloc(decr_len);
		if (!decr_dat) { goto stop; }

		if (EVP_PKEY_decapsulate(decr_ctx, decr_dat, &decr_len, ciph_dat, ciph_len) <= 0) { goto stop; }

		ciph_hex = btoh(ciph_dat, ciph_len);
		if (!ciph_hex) { goto stop; }

		hexp("Decode", ciph_hex);

		decr_hex = btoh(decr_dat, decr_len);
		if (!decr_hex) { goto stop; }

		hash_hex = macs(ciph_hex, decr_hex);
		if (!hash_hex) { goto stop; }

		hexp("Verify", hash_hex);

		if ((hash == NULL) || (*hash == NULL) || (strlen(hash_hex) != strlen(*hash)) || (strncmp(hash_hex, *hash, strlen(*hash)) != 0)) { goto stop; }

		free(*ciph); *ciph = strdup(ciph_hex);
		free(*secr); *secr = strdup(decr_hex);
		free(*hash); *hash = strdup(hash_hex);

		rc = 0;
	}

stop:
	free(encr_hex);
	free(decr_hex);
	free(ciph_hex);
	free(hash_hex);
	free(encr_dat);
	free(decr_dat);
	free(ciph_dat);
	EVP_PKEY_CTX_free(encr_ctx);
	EVP_PKEY_CTX_free(decr_ctx);
	EVP_PKEY_free(keys_ctx);
	return rc;
}

int gens(char **priv_hex, char **publ_hex)
{
	int rc = 1;
	unsigned char *priv_dat = NULL;
	unsigned char *publ_dat = NULL;
	size_t priv_len = 0;
	size_t publ_len = 0;
	EVP_PKEY *pkey = NULL;

	pkey = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-1024");
	if (!pkey) { goto stop; }

	mlkem_extract_raw_keys(&publ_dat, &publ_len, &priv_dat, &priv_len, pkey);

	free(*priv_hex); *priv_hex = btoh(priv_dat, priv_len);
	free(*publ_hex); *publ_hex = btoh(publ_dat, publ_len);

	rc = 0;

stop:
	free(publ_dat);
	free(priv_dat);
	EVP_PKEY_free(pkey);
	return rc;
}

int main(int argc, char **argv)
{
	char *priv_srv_0 = NULL;
	char *publ_srv_0 = NULL;
	char *priv_cli_0 = NULL;
	char *publ_cli_0 = NULL;

	gens(&priv_srv_0, &publ_cli_0);
	gens(&priv_cli_0, &publ_srv_0);

	printf("[server]\n");

	hexp("Private", priv_srv_0);
	hexp("Public", publ_srv_0);

	printf("\n");

	printf("[client]\n");

	hexp("Private", priv_cli_0);
	hexp("Public", publ_cli_0);

	printf("\n");
	printf("\n");

	char *priv_srv_1 = NULL;
	char *publ_srv_1 = NULL;
	char *ciph_srv_1 = NULL;
	char *skey_srv_1 = NULL;
	char *hash_srv_1 = NULL;
	char *encr_srv_1 = NULL;

	printf("[server-to-client]\n");

	gens(&priv_srv_1, &publ_srv_1);
	hexp("Private", priv_srv_1);
	hexp("Public", publ_srv_1);

	keys(&hash_srv_1, &ciph_srv_1, &skey_srv_1, publ_srv_0, 'e');
	encs(&encr_srv_1, &publ_srv_1, &skey_srv_1, 'e');
	hexp("(x) Key", skey_srv_1);

	printf("\n");

	char *priv_cli_1 = NULL;
	char *publ_cli_1 = NULL;
	char *ciph_cli_1 = NULL;
	char *skey_cli_1 = NULL;
	char *hash_cli_1 = NULL;
	char *encr_cli_1 = NULL;

	printf("[client-to-server]\n");

	gens(&priv_cli_1, &publ_cli_1);
	hexp("Private", priv_cli_1);
	hexp("Public", publ_cli_1);

	keys(&hash_cli_1, &ciph_cli_1, &skey_cli_1, publ_cli_0, 'e');
	encs(&encr_cli_1, &publ_cli_1, &skey_cli_1, 'e');
	hexp("(x) Key", skey_cli_1);

	printf("\n");
	printf("\n");

	printf("[server-from-client]\n");

	char *skey_srv_2 = NULL;
	char *publ_srv_2 = NULL;
	char *ciph_srv_2 = NULL;
	char *secr_srv_2 = NULL;
	char *hash_srv_2 = NULL;

	keys(&hash_cli_1, &ciph_cli_1, &skey_srv_2, priv_srv_0, 'd');
	encs(&publ_srv_2, &encr_cli_1, &skey_srv_2, 'd');
	keys(&hash_srv_2, &ciph_srv_2, &secr_srv_2, publ_srv_2, 'e');

	hexp("(x) Key", skey_srv_2);
	hexp("(x) Secret", secr_srv_2);

	printf("\n");

	printf("[client-from-server]\n");

	char *skey_cli_2 = NULL;
	char *publ_cli_2 = NULL;
	char *ciph_cli_2 = NULL;
	char *secr_cli_2 = NULL;
	char *hash_cli_2 = NULL;

	keys(&hash_srv_1, &ciph_srv_1, &skey_cli_2, priv_cli_0, 'd');
	encs(&publ_cli_2, &encr_srv_1, &skey_cli_2, 'd');
	keys(&hash_cli_2, &ciph_cli_2, &secr_cli_2, publ_cli_2, 'e');

	hexp("(x) Key", skey_cli_2);
	hexp("(x) Secret", secr_cli_2);

	printf("\n");
	printf("\n");

	printf("[server-end-client]\n");

	char *secr_srv_3 = NULL;

	keys(&hash_cli_2, &ciph_cli_2, &secr_srv_3, priv_srv_1, 'd');

	hexp("(x) Secret", secr_srv_3);

	printf("\n");

	printf("[client-end-server]\n");

	char *secr_cli_3 = NULL;

	keys(&hash_srv_2, &ciph_srv_2, &secr_cli_3, priv_cli_1, 'd');

	hexp("(x) Secret", secr_cli_3);

	printf("\n");
	printf("\n");

	printf("[server]");
	printf("\n");

	char *xkey_srv_4 = macs(secr_srv_2, secr_srv_3);

	hexp("Exchange", xkey_srv_4);

	printf("\n");

	printf("[client]\n");

	char *xkey_cli_4 = macs(secr_cli_3, secr_cli_2);

	hexp("Exchange", xkey_cli_4);

	printf("\n");

	free(xkey_cli_4);

	free(xkey_srv_4);

	free(secr_cli_3);

	free(secr_srv_3);

	free(hash_cli_2);
	free(secr_cli_2);
	free(ciph_cli_2);
	free(publ_cli_2);
	free(skey_cli_2);

	free(hash_srv_2);
	free(secr_srv_2);
	free(ciph_srv_2);
	free(publ_srv_2);
	free(skey_srv_2);

	free(encr_cli_1);
	free(hash_cli_1);
	free(skey_cli_1);
	free(ciph_cli_1);
	free(publ_cli_1);
	free(priv_cli_1);

	free(encr_srv_1);
	free(hash_srv_1);
	free(skey_srv_1);
	free(ciph_srv_1);
	free(publ_srv_1);
	free(priv_srv_1);

	free(publ_cli_0);
	free(priv_cli_0);

	free(publ_srv_0);
	free(priv_srv_0);
}
