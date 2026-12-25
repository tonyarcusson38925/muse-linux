/*
 * libmuse_noise.so — Noise_XX_25519_AESGCM_SHA256 and hybrid PQ CVM
 * Noise_NX1mlkem_MLKEM{768,1024}+P521_AESGCM_SHA512 implementation.
 *
 * Uses OpenSSL 3.5+ / 4.x EVP APIs exclusively (zero deprecated calls).
 */
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define NOISE_KEY_LEN     32
#define NOISE_HASH256_LEN 32
#define NOISE_HASH512_LEN 64
#define NOISE_TAG_LEN     16
#define NOISE_NONCE_LEN   12

#define P521_PUB_LEN      133
#define P521_SHARED_LEN   66

#define MLKEM768_PUB_LEN  1184
#define MLKEM768_CT_LEN   1088
#define MLKEM1024_PUB_LEN 1568
#define MLKEM1024_CT_LEN  1568
#define MLKEM_SS_LEN      32

static const char PROTOCOL_XX[] = "Noise_XX_25519_AESGCM_SHA256";
static const char PROTOCOL_PQ768[] = "Noise_NX1mlkem_MLKEM768+P521_AESGCM_SHA512";
static const char PROTOCOL_PQ1024[] = "Noise_NX1mlkem_MLKEM1024+P521_AESGCM_SHA512";

enum {
    PHASE_INIT = 0,
    PHASE_MSG1 = 1,
    PHASE_MSG2 = 2,
    PHASE_MSG3 = 3,
    PHASE_TRANSPORT = 4,
    PHASE_ERROR = 5
};

enum {
    PQ_SUITE_MLKEM768_P521 = 1,
    PQ_SUITE_MLKEM1024_P521 = 2
};

typedef struct {
    uint8_t key[NOISE_KEY_LEN];
    uint64_t nonce;
    int has_key;
    int poisoned;
} cipher_state_t;

struct muse_noise_session {
    int initiator;
    int phase;

    uint8_t h[NOISE_HASH256_LEN];
    uint8_t ck[NOISE_HASH256_LEN];
    cipher_state_t cs_hs;
    cipher_state_t cs_send;
    cipher_state_t cs_recv;

    EVP_PKEY *s;
    EVP_PKEY *e;
    uint8_t s_pub[NOISE_KEY_LEN];
    uint8_t e_pub[NOISE_KEY_LEN];
    uint8_t rs_pub[NOISE_KEY_LEN];
    uint8_t re_pub[NOISE_KEY_LEN];
    int has_rs;
    int has_re;
};

struct muse_pq_noise_session {
    int suite;
    int initiator;
    int phase;

    const char *kem_name;
    size_t kem_pub_len;
    size_t kem_ct_len;

    uint8_t h[NOISE_HASH512_LEN];
    uint8_t ck[NOISE_HASH512_LEN];
    cipher_state_t cs_hs;
    cipher_state_t cs_send;
    cipher_state_t cs_recv;

    EVP_PKEY *s_ec;
    EVP_PKEY *e_ec;
    EVP_PKEY *e_kem;
    uint8_t s_ec_pub[P521_PUB_LEN];
    uint8_t e_ec_pub[P521_PUB_LEN];
    uint8_t rs_ec_pub[P521_PUB_LEN];
    uint8_t re_ec_pub[P521_PUB_LEN];
    uint8_t e_kem_pub[MLKEM1024_PUB_LEN];
    uint8_t re_kem_pub[MLKEM1024_PUB_LEN];
    int has_rs;
    int has_re;
};

/* ---- Common Helpers ---- */

static void make_nonce(uint64_t n, uint8_t out[NOISE_NONCE_LEN]) {
    memset(out, 0, 4);
    for (int i = 0; i < 8; i++) {
        out[11 - i] = (uint8_t)((n >> (8 * i)) & 0xffU);
    }
}

static int digest_two(
    const EVP_MD *md,
    const uint8_t *a, size_t alen,
    const uint8_t *b, size_t blen,
    uint8_t *out
) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return -1;
    unsigned int out_len = 0;
    int ok = EVP_DigestInit_ex(ctx, md, NULL) == 1 &&
             (alen == 0 || EVP_DigestUpdate(ctx, a, alen) == 1) &&
             (blen == 0 || EVP_DigestUpdate(ctx, b, blen) == 1) &&
             EVP_DigestFinal_ex(ctx, out, &out_len) == 1;
    EVP_MD_CTX_free(ctx);
    return ok ? 0 : -1;
}

static int hmac_digest(
    const char *digest_name,
    size_t hash_len,
    const uint8_t *key, size_t key_len,
    const uint8_t *msg1, size_t msg1_len,
    const uint8_t *msg2, size_t msg2_len,
    uint8_t *out
) {
    EVP_MAC *mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
    if (!mac) return -1;
    EVP_MAC_CTX *ctx = EVP_MAC_CTX_new(mac);
    EVP_MAC_free(mac);
    if (!ctx) return -1;

    char dname[16];
    strncpy(dname, digest_name, sizeof(dname) - 1);
    dname[sizeof(dname) - 1] = '\0';

    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, dname, 0),
        OSSL_PARAM_construct_end()
    };

    size_t out_len = 0;
    int ok = EVP_MAC_init(ctx, key, key_len, params) == 1 &&
             (msg1_len == 0 || EVP_MAC_update(ctx, msg1, msg1_len) == 1) &&
             (msg2_len == 0 || EVP_MAC_update(ctx, msg2, msg2_len) == 1) &&
             EVP_MAC_final(ctx, out, &out_len, hash_len) == 1 &&
             out_len == hash_len;
    EVP_MAC_CTX_free(ctx);
    return ok ? 0 : -1;
}

static int hkdf2_generic(
    const char *digest_name,
    size_t hash_len,
    const uint8_t *ck,
    const uint8_t *ikm, size_t ikm_len,
    uint8_t *out1,
    uint8_t *out2
) {
    uint8_t temp[NOISE_HASH512_LEN];
    uint8_t one = 0x01;
    uint8_t two = 0x02;
    int rc = -1;
    if (hmac_digest(digest_name, hash_len, ck, hash_len, ikm, ikm_len, NULL, 0, temp) != 0) goto done;
    if (hmac_digest(digest_name, hash_len, temp, hash_len, &one, 1, NULL, 0, out1) != 0) goto done;
    if (hmac_digest(digest_name, hash_len, temp, hash_len, out1, hash_len, &two, 1, out2) != 0) goto done;
    rc = 0;
done:
    OPENSSL_cleanse(temp, sizeof(temp));
    return rc;
}

static void cs_init_key(cipher_state_t *cs, const uint8_t key[NOISE_KEY_LEN]) {
    memcpy(cs->key, key, NOISE_KEY_LEN);
    cs->nonce = 0;
    cs->has_key = 1;
    cs->poisoned = 0;
}

static int cs_encrypt_with_ad(
    cipher_state_t *cs,
    const uint8_t *ad, size_t ad_len,
    const uint8_t *pt, size_t pt_len,
    uint8_t *ct_out
) {
    if (cs->poisoned) return -1;
    if (!cs->has_key) {
        if (pt_len > 0) memcpy(ct_out, pt, pt_len);
        return (int)pt_len;
    }
    if (cs->nonce == UINT64_MAX) {
        cs->poisoned = 1;
        return -1;
    }

    uint8_t iv[NOISE_NONCE_LEN];
    make_nonce(cs->nonce++, iv);

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        cs->poisoned = 1;
        return -1;
    }

    int len = 0, total = 0;
    int ok = EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, NOISE_NONCE_LEN, NULL) == 1 &&
             EVP_EncryptInit_ex(ctx, NULL, NULL, cs->key, iv) == 1 &&
             (ad_len == 0 || EVP_EncryptUpdate(ctx, NULL, &len, ad, (int)ad_len) == 1) &&
             (pt_len == 0 || EVP_EncryptUpdate(ctx, ct_out, &len, pt, (int)pt_len) == 1);
    if (ok) {
        total = len;
        ok = EVP_EncryptFinal_ex(ctx, ct_out + total, &len) == 1;
        total += len;
    }
    if (ok) {
        ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, NOISE_TAG_LEN, ct_out + total) == 1;
        total += NOISE_TAG_LEN;
    }
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) {
        cs->poisoned = 1;
        return -1;
    }
    return total;
}

static int cs_decrypt_with_ad(
    cipher_state_t *cs,
    const uint8_t *ad, size_t ad_len,
    const uint8_t *ct, size_t ct_len,
    uint8_t *pt_out
) {
    if (cs->poisoned) return -1;
    if (!cs->has_key) {
        if (ct_len > 0) memcpy(pt_out, ct, ct_len);
        return (int)ct_len;
    }
    if (ct_len < NOISE_TAG_LEN || cs->nonce == UINT64_MAX) {
        cs->poisoned = 1;
        return -1;
    }

    size_t body_len = ct_len - NOISE_TAG_LEN;
    uint8_t iv[NOISE_NONCE_LEN];
    make_nonce(cs->nonce++, iv);

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        cs->poisoned = 1;
        return -1;
    }

    uint8_t tag_copy[NOISE_TAG_LEN];
    memcpy(tag_copy, ct + body_len, NOISE_TAG_LEN);

    int len = 0, total = 0;
    int ok = EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, NOISE_NONCE_LEN, NULL) == 1 &&
             EVP_DecryptInit_ex(ctx, NULL, NULL, cs->key, iv) == 1 &&
             (ad_len == 0 || EVP_DecryptUpdate(ctx, NULL, &len, ad, (int)ad_len) == 1) &&
             (body_len == 0 || EVP_DecryptUpdate(ctx, pt_out, &len, ct, (int)body_len) == 1);
    if (ok) {
        total = len;
        ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, NOISE_TAG_LEN, tag_copy) == 1 &&
             EVP_DecryptFinal_ex(ctx, pt_out + total, &len) == 1;
        total += len;
    }
    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(tag_copy, sizeof(tag_copy));
    if (!ok) {
        cs->poisoned = 1;
        return -1;
    }
    return total;
}

/* ---- Standard Noise_XX_25519_AESGCM_SHA256 ---- */

static int mix_hash(struct muse_noise_session *s, const uint8_t *data, size_t len) {
    uint8_t next[NOISE_HASH256_LEN];
    if (digest_two(EVP_sha256(), s->h, NOISE_HASH256_LEN, data, len, next) != 0) return -1;
    memcpy(s->h, next, NOISE_HASH256_LEN);
    return 0;
}

static int mix_key(struct muse_noise_session *s, const uint8_t *ikm, size_t ikm_len) {
    uint8_t new_ck[NOISE_HASH256_LEN];
    uint8_t temp_k[NOISE_HASH256_LEN];
    int rc = hkdf2_generic("SHA256", NOISE_HASH256_LEN, s->ck, ikm, ikm_len, new_ck, temp_k);
    if (rc == 0) {
        memcpy(s->ck, new_ck, NOISE_HASH256_LEN);
        cs_init_key(&s->cs_hs, temp_k);
    }
    OPENSSL_cleanse(new_ck, sizeof(new_ck));
    OPENSSL_cleanse(temp_k, sizeof(temp_k));
    return rc;
}

static int encrypt_and_hash(struct muse_noise_session *s, const uint8_t *pt, size_t pt_len, uint8_t *out) {
    int n = cs_encrypt_with_ad(&s->cs_hs, s->h, NOISE_HASH256_LEN, pt, pt_len, out);
    if (n < 0) return -1;
    if (mix_hash(s, out, (size_t)n) != 0) return -1;
    return n;
}

static int decrypt_and_hash(struct muse_noise_session *s, const uint8_t *ct, size_t ct_len, uint8_t *out) {
    int n = cs_decrypt_with_ad(&s->cs_hs, s->h, NOISE_HASH256_LEN, ct, ct_len, out);
    if (n < 0) return -1;
    if (mix_hash(s, ct, ct_len) != 0) return -1;
    return n;
}

static int x25519_keygen(EVP_PKEY **pkey_out, uint8_t pub_out[NOISE_KEY_LEN]) {
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    if (!kctx) return -1;
    EVP_PKEY *pkey = NULL;
    size_t pub_len = NOISE_KEY_LEN;
    int ok = EVP_PKEY_keygen_init(kctx) == 1 &&
             EVP_PKEY_keygen(kctx, &pkey) == 1 &&
             EVP_PKEY_get_raw_public_key(pkey, pub_out, &pub_len) == 1 &&
             pub_len == NOISE_KEY_LEN;
    EVP_PKEY_CTX_free(kctx);
    if (!ok) {
        EVP_PKEY_free(pkey);
        return -1;
    }
    *pkey_out = pkey;
    return 0;
}

static int x25519_dh(EVP_PKEY *priv, const uint8_t peer_pub[NOISE_KEY_LEN], uint8_t shared[NOISE_KEY_LEN]) {
    EVP_PKEY *peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, peer_pub, NOISE_KEY_LEN);
    if (!peer) return -1;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(priv, NULL);
    if (!ctx) {
        EVP_PKEY_free(peer);
        return -1;
    }
    size_t len = NOISE_KEY_LEN;
    int ok = EVP_PKEY_derive_init(ctx) == 1 &&
             EVP_PKEY_derive_set_peer(ctx, peer) == 1 &&
             EVP_PKEY_derive(ctx, shared, &len) == 1 &&
             len == NOISE_KEY_LEN;
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(peer);
    return ok ? 0 : -1;
}

static int split_keys(struct muse_noise_session *s) {
    uint8_t k1[NOISE_HASH256_LEN], k2[NOISE_HASH256_LEN];
    if (hkdf2_generic("SHA256", NOISE_HASH256_LEN, s->ck, NULL, 0, k1, k2) != 0) return -1;
    if (s->initiator) {
        cs_init_key(&s->cs_send, k1);
        cs_init_key(&s->cs_recv, k2);
    } else {
        cs_init_key(&s->cs_recv, k1);
        cs_init_key(&s->cs_send, k2);
    }
    OPENSSL_cleanse(k1, sizeof(k1));
    OPENSSL_cleanse(k2, sizeof(k2));
    OPENSSL_cleanse(s->ck, sizeof(s->ck));
    OPENSSL_cleanse(&s->cs_hs, sizeof(s->cs_hs));
    if (s->e) { EVP_PKEY_free(s->e); s->e = NULL; }
    if (s->s) { EVP_PKEY_free(s->s); s->s = NULL; }
    s->phase = PHASE_TRANSPORT;
    return 0;
}

uint32_t muse_noise_abi_version(void) {
    return 2U;
}

struct muse_noise_session *muse_noise_new(int initiator) {
    struct muse_noise_session *s = calloc(1, sizeof(*s));
    if (!s) return NULL;
    s->initiator = initiator ? 1 : 0;
    s->phase = PHASE_INIT;

    memset(s->h, 0, NOISE_HASH256_LEN);
    memcpy(s->h, PROTOCOL_XX, strlen(PROTOCOL_XX));
    memcpy(s->ck, s->h, NOISE_HASH256_LEN);

    if (mix_hash(s, NULL, 0) != 0) {
        free(s);
        return NULL;
    }
    s->phase = PHASE_MSG1;
    return s;
}

void muse_noise_free(struct muse_noise_session *s) {
    if (!s) return;
    if (s->s) EVP_PKEY_free(s->s);
    if (s->e) EVP_PKEY_free(s->e);
    OPENSSL_cleanse(s, sizeof(*s));
    free(s);
}

int muse_noise_write_msg1(
    struct muse_noise_session *s,
    const uint8_t *payload, size_t payload_len,
    uint8_t *out, size_t out_cap, size_t *out_len
) {
    if (!s || !s->initiator || s->phase != PHASE_MSG1 || !out || !out_len) return -1;
    if (out_cap < NOISE_KEY_LEN + payload_len) return -1;
    if (x25519_keygen(&s->e, s->e_pub) != 0) goto err;
    memcpy(out, s->e_pub, NOISE_KEY_LEN);
    if (mix_hash(s, s->e_pub, NOISE_KEY_LEN) != 0) goto err;
    int enc_len = encrypt_and_hash(s, payload, payload_len, out + NOISE_KEY_LEN);
    if (enc_len < 0) goto err;
    *out_len = NOISE_KEY_LEN + (size_t)enc_len;
    s->phase = PHASE_MSG2;
    return 0;
err:
    s->phase = PHASE_ERROR;
    return -1;
}

int muse_noise_read_msg1(
    struct muse_noise_session *s,
    const uint8_t *msg, size_t msg_len,
    uint8_t *payload_out, size_t payload_cap, size_t *payload_len
) {
    if (!s || s->initiator || s->phase != PHASE_MSG1 || !msg || !payload_len) return -1;
    if (msg_len < NOISE_KEY_LEN) return -1;
    size_t ct_len = msg_len - NOISE_KEY_LEN;
    if (payload_cap < ct_len) return -1;
    memcpy(s->re_pub, msg, NOISE_KEY_LEN);
    s->has_re = 1;
    if (mix_hash(s, s->re_pub, NOISE_KEY_LEN) != 0) goto err;
    int dec_len = decrypt_and_hash(s, msg + NOISE_KEY_LEN, ct_len, payload_out);
    if (dec_len < 0) goto err;
    *payload_len = (size_t)dec_len;
    s->phase = PHASE_MSG2;
    return 0;
err:
    s->phase = PHASE_ERROR;
    return -1;
}

int muse_noise_write_msg2(
    struct muse_noise_session *s,
    const uint8_t *payload, size_t payload_len,
    uint8_t *out, size_t out_cap, size_t *out_len
) {
    if (!s || s->initiator || s->phase != PHASE_MSG2 || !out || !out_len) return -1;
    size_t needed = NOISE_KEY_LEN + (NOISE_KEY_LEN + NOISE_TAG_LEN) + (payload_len + NOISE_TAG_LEN);
    if (out_cap < needed) return -1;
    uint8_t dh[NOISE_KEY_LEN];
    size_t pos = 0;
    if (x25519_keygen(&s->e, s->e_pub) != 0) goto err;
    memcpy(out + pos, s->e_pub, NOISE_KEY_LEN);
    pos += NOISE_KEY_LEN;
    if (mix_hash(s, s->e_pub, NOISE_KEY_LEN) != 0) goto err;
    if (x25519_dh(s->e, s->re_pub, dh) != 0) goto err;
    if (mix_key(s, dh, NOISE_KEY_LEN) != 0) goto err;
    if (!s->s && x25519_keygen(&s->s, s->s_pub) != 0) goto err;
    int es_len = encrypt_and_hash(s, s->s_pub, NOISE_KEY_LEN, out + pos);
    if (es_len < 0) goto err;
    pos += (size_t)es_len;
    if (x25519_dh(s->s, s->re_pub, dh) != 0) goto err;
    if (mix_key(s, dh, NOISE_KEY_LEN) != 0) goto err;
    int ep_len = encrypt_and_hash(s, payload, payload_len, out + pos);
    if (ep_len < 0) goto err;
    pos += (size_t)ep_len;
    OPENSSL_cleanse(dh, sizeof(dh));
    *out_len = pos;
    s->phase = PHASE_MSG3;
    return 0;
err:
    OPENSSL_cleanse(dh, sizeof(dh));
    s->phase = PHASE_ERROR;
    return -1;
}

int muse_noise_read_msg2(
    struct muse_noise_session *s,
    const uint8_t *msg, size_t msg_len,
    uint8_t *payload_out, size_t payload_cap, size_t *payload_len
) {
    if (!s || !s->initiator || s->phase != PHASE_MSG2 || !msg || !payload_len) return -1;
    if (msg_len < NOISE_KEY_LEN + (NOISE_KEY_LEN + NOISE_TAG_LEN) + NOISE_TAG_LEN) return -1;
    uint8_t dh[NOISE_KEY_LEN];
    size_t pos = 0;
    memcpy(s->re_pub, msg + pos, NOISE_KEY_LEN);
    s->has_re = 1;
    pos += NOISE_KEY_LEN;
    if (mix_hash(s, s->re_pub, NOISE_KEY_LEN) != 0) goto err;
    if (x25519_dh(s->e, s->re_pub, dh) != 0) goto err;
    if (mix_key(s, dh, NOISE_KEY_LEN) != 0) goto err;
    int s_len = decrypt_and_hash(s, msg + pos, NOISE_KEY_LEN + NOISE_TAG_LEN, s->rs_pub);
    if (s_len != NOISE_KEY_LEN) goto err;
    s->has_rs = 1;
    pos += NOISE_KEY_LEN + NOISE_TAG_LEN;
    if (x25519_dh(s->e, s->rs_pub, dh) != 0) goto err;
    if (mix_key(s, dh, NOISE_KEY_LEN) != 0) goto err;
    size_t rem = msg_len - pos;
    if (payload_cap < rem - NOISE_TAG_LEN) goto err;
    int p_len = decrypt_and_hash(s, msg + pos, rem, payload_out);
    if (p_len < 0) goto err;
    OPENSSL_cleanse(dh, sizeof(dh));
    *payload_len = (size_t)p_len;
    s->phase = PHASE_MSG3;
    return 0;
err:
    OPENSSL_cleanse(dh, sizeof(dh));
    s->phase = PHASE_ERROR;
    return -1;
}

int muse_noise_write_msg3(
    struct muse_noise_session *s,
    const uint8_t *payload, size_t payload_len,
    uint8_t *out, size_t out_cap, size_t *out_len
) {
    if (!s || !s->initiator || s->phase != PHASE_MSG3 || !out || !out_len) return -1;
    size_t needed = (NOISE_KEY_LEN + NOISE_TAG_LEN) + (payload_len + NOISE_TAG_LEN);
    if (out_cap < needed) return -1;
    uint8_t dh[NOISE_KEY_LEN];
    size_t pos = 0;
    if (!s->s && x25519_keygen(&s->s, s->s_pub) != 0) goto err;
    int es_len = encrypt_and_hash(s, s->s_pub, NOISE_KEY_LEN, out + pos);
    if (es_len < 0) goto err;
    pos += (size_t)es_len;
    if (x25519_dh(s->s, s->re_pub, dh) != 0) goto err;
    if (mix_key(s, dh, NOISE_KEY_LEN) != 0) goto err;
    int ep_len = encrypt_and_hash(s, payload, payload_len, out + pos);
    if (ep_len < 0) goto err;
    pos += (size_t)ep_len;
    OPENSSL_cleanse(dh, sizeof(dh));
    if (split_keys(s) != 0) goto err;
    *out_len = pos;
    return 0;
err:
    OPENSSL_cleanse(dh, sizeof(dh));
    s->phase = PHASE_ERROR;
    return -1;
}

int muse_noise_read_msg3(
    struct muse_noise_session *s,
    const uint8_t *msg, size_t msg_len,
    uint8_t *payload_out, size_t payload_cap, size_t *payload_len
) {
    if (!s || s->initiator || s->phase != PHASE_MSG3 || !msg || !payload_len) return -1;
    if (msg_len < (NOISE_KEY_LEN + NOISE_TAG_LEN) + NOISE_TAG_LEN) return -1;
    uint8_t dh[NOISE_KEY_LEN];
    size_t pos = 0;
    int s_len = decrypt_and_hash(s, msg + pos, NOISE_KEY_LEN + NOISE_TAG_LEN, s->rs_pub);
    if (s_len != NOISE_KEY_LEN) goto err;
    s->has_rs = 1;
    pos += NOISE_KEY_LEN + NOISE_TAG_LEN;
    if (x25519_dh(s->e, s->rs_pub, dh) != 0) goto err;
    if (mix_key(s, dh, NOISE_KEY_LEN) != 0) goto err;
    size_t rem = msg_len - pos;
    if (payload_cap < rem - NOISE_TAG_LEN) goto err;
    int p_len = decrypt_and_hash(s, msg + pos, rem, payload_out);
    if (p_len < 0) goto err;
    OPENSSL_cleanse(dh, sizeof(dh));
    if (split_keys(s) != 0) goto err;
    *payload_len = (size_t)p_len;
    return 0;
err:
    OPENSSL_cleanse(dh, sizeof(dh));
    s->phase = PHASE_ERROR;
    return -1;
}

int muse_noise_encrypt(
    struct muse_noise_session *s,
    const uint8_t *pt, size_t pt_len,
    uint8_t *ct_out, size_t ct_cap, size_t *ct_len
) {
    if (!s || s->phase != PHASE_TRANSPORT || !ct_out || !ct_len) return -1;
    if (ct_cap < pt_len + NOISE_TAG_LEN) return -1;
    int n = cs_encrypt_with_ad(&s->cs_send, NULL, 0, pt, pt_len, ct_out);
    if (n < 0) return -1;
    *ct_len = (size_t)n;
    return 0;
}

int muse_noise_decrypt(
    struct muse_noise_session *s,
    const uint8_t *ct, size_t ct_len,
    uint8_t *pt_out, size_t pt_cap, size_t *pt_len
) {
    if (!s || s->phase != PHASE_TRANSPORT || !ct || !pt_out || !pt_len) return -1;
    if (ct_len < NOISE_TAG_LEN || pt_cap < ct_len - NOISE_TAG_LEN) return -1;
    int n = cs_decrypt_with_ad(&s->cs_recv, NULL, 0, ct, ct_len, pt_out);
    if (n < 0) return -1;
    *pt_len = (size_t)n;
    return 0;
}

int muse_noise_handshake_hash(const struct muse_noise_session *s, uint8_t out[NOISE_HASH256_LEN]) {
    if (!s || !out) return -1;
    memcpy(out, s->h, NOISE_HASH256_LEN);
    return 0;
}

int muse_noise_remote_static(const struct muse_noise_session *s, uint8_t out[NOISE_KEY_LEN]) {
    if (!s || !out || !s->has_rs) return -1;
    memcpy(out, s->rs_pub, NOISE_KEY_LEN);
    return 0;
}

/* ---- Hybrid Post-Quantum Noise_NX1mlkem_MLKEM{768,1024}+P521_AESGCM_SHA512 ---- */

static int pq_mix_hash(struct muse_pq_noise_session *s, const uint8_t *data, size_t len) {
    uint8_t next[NOISE_HASH512_LEN];
    if (digest_two(EVP_sha512(), s->h, NOISE_HASH512_LEN, data, len, next) != 0) return -1;
    memcpy(s->h, next, NOISE_HASH512_LEN);
    return 0;
}

static int pq_mix_key(struct muse_pq_noise_session *s, const uint8_t *ikm, size_t ikm_len) {
    uint8_t new_ck[NOISE_HASH512_LEN];
    uint8_t temp_k[NOISE_HASH512_LEN];
    int rc = hkdf2_generic("SHA512", NOISE_HASH512_LEN, s->ck, ikm, ikm_len, new_ck, temp_k);
    if (rc == 0) {
        memcpy(s->ck, new_ck, NOISE_HASH512_LEN);
        cs_init_key(&s->cs_hs, temp_k); /* first 32 bytes -> AES-256-GCM key */
    }
    OPENSSL_cleanse(new_ck, sizeof(new_ck));
    OPENSSL_cleanse(temp_k, sizeof(temp_k));
    return rc;
}

static int pq_encrypt_and_hash(struct muse_pq_noise_session *s, const uint8_t *pt, size_t pt_len, uint8_t *out) {
    int n = cs_encrypt_with_ad(&s->cs_hs, s->h, NOISE_HASH512_LEN, pt, pt_len, out);
    if (n < 0) return -1;
    if (pq_mix_hash(s, out, (size_t)n) != 0) return -1;
    return n;
}

static int pq_decrypt_and_hash(struct muse_pq_noise_session *s, const uint8_t *ct, size_t ct_len, uint8_t *out) {
    int n = cs_decrypt_with_ad(&s->cs_hs, s->h, NOISE_HASH512_LEN, ct, ct_len, out);
    if (n < 0) return -1;
    if (pq_mix_hash(s, ct, ct_len) != 0) return -1;
    return n;
}

static int p521_keygen(EVP_PKEY **pkey_out, uint8_t pub_out[P521_PUB_LEN]) {
    EVP_PKEY *pkey = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-521");
    if (!pkey) return -1;
    size_t pub_len = 0;
    if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, pub_out, P521_PUB_LEN, &pub_len) != 1 ||
        pub_len != P521_PUB_LEN) {
        EVP_PKEY_free(pkey);
        return -1;
    }
    *pkey_out = pkey;
    return 0;
}

static int p521_dh(EVP_PKEY *priv, const uint8_t peer_pub[P521_PUB_LEN], uint8_t shared[P521_SHARED_LEN]) {
    OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
    if (!bld) return -1;
    OSSL_PARAM *params = NULL;
    EVP_PKEY_CTX *fctx = NULL;
    EVP_PKEY *peer = NULL;
    EVP_PKEY_CTX *dctx = NULL;
    int rc = -1;

    if (OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, "P-521", 0) != 1 ||
        OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, peer_pub, P521_PUB_LEN) != 1) {
        goto done;
    }
    params = OSSL_PARAM_BLD_to_param(bld);
    if (!params) goto done;
    fctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    if (!fctx || EVP_PKEY_fromdata_init(fctx) != 1 ||
        EVP_PKEY_fromdata(fctx, &peer, EVP_PKEY_PUBLIC_KEY, params) != 1) {
        goto done;
    }
    dctx = EVP_PKEY_CTX_new(priv, NULL);
    size_t slen = P521_SHARED_LEN;
    if (!dctx || EVP_PKEY_derive_init(dctx) != 1 ||
        EVP_PKEY_derive_set_peer(dctx, peer) != 1 ||
        EVP_PKEY_derive(dctx, shared, &slen) != 1 ||
        slen != P521_SHARED_LEN) {
        goto done;
    }
    rc = 0;
done:
    EVP_PKEY_CTX_free(dctx);
    EVP_PKEY_free(peer);
    EVP_PKEY_CTX_free(fctx);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    return rc;
}

static int mlkem_keygen(const char *alg, EVP_PKEY **pkey_out, uint8_t *pub_out, size_t expected_pub_len) {
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
    if (!kctx) return -1;
    EVP_PKEY *pkey = NULL;
    size_t pub_len = 0;
    int ok = EVP_PKEY_keygen_init(kctx) == 1 &&
             EVP_PKEY_keygen(kctx, &pkey) == 1 &&
             EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, pub_out, expected_pub_len, &pub_len) == 1 &&
             pub_len == expected_pub_len;
    EVP_PKEY_CTX_free(kctx);
    if (!ok) {
        EVP_PKEY_free(pkey);
        return -1;
    }
    *pkey_out = pkey;
    return 0;
}

static int mlkem_encaps(
    const char *alg,
    const uint8_t *peer_pub, size_t peer_pub_len,
    uint8_t *ct_out, size_t expected_ct_len,
    uint8_t ss_out[MLKEM_SS_LEN]
) {
    OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
    if (!bld) return -1;
    OSSL_PARAM *params = NULL;
    EVP_PKEY_CTX *fctx = NULL;
    EVP_PKEY *peer = NULL;
    EVP_PKEY_CTX *ectx = NULL;
    int rc = -1;

    if (OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, peer_pub, peer_pub_len) != 1) goto done;
    params = OSSL_PARAM_BLD_to_param(bld);
    if (!params) goto done;
    fctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
    if (!fctx || EVP_PKEY_fromdata_init(fctx) != 1 ||
        EVP_PKEY_fromdata(fctx, &peer, EVP_PKEY_PUBLIC_KEY, params) != 1) {
        goto done;
    }
    ectx = EVP_PKEY_CTX_new(peer, NULL);
    size_t ct_len = expected_ct_len;
    size_t ss_len = MLKEM_SS_LEN;
    if (!ectx || EVP_PKEY_encapsulate_init(ectx, NULL) != 1 ||
        EVP_PKEY_encapsulate(ectx, ct_out, &ct_len, ss_out, &ss_len) != 1 ||
        ct_len != expected_ct_len || ss_len != MLKEM_SS_LEN) {
        goto done;
    }
    rc = 0;
done:
    EVP_PKEY_CTX_free(ectx);
    EVP_PKEY_free(peer);
    EVP_PKEY_CTX_free(fctx);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    return rc;
}

static int mlkem_decaps(
    EVP_PKEY *priv,
    const uint8_t *ct, size_t ct_len,
    uint8_t ss_out[MLKEM_SS_LEN]
) {
    EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new(priv, NULL);
    if (!dctx) return -1;
    size_t ss_len = MLKEM_SS_LEN;
    int ok = EVP_PKEY_decapsulate_init(dctx, NULL) == 1 &&
             EVP_PKEY_decapsulate(dctx, ss_out, &ss_len, ct, ct_len) == 1 &&
             ss_len == MLKEM_SS_LEN;
    EVP_PKEY_CTX_free(dctx);
    return ok ? 0 : -1;
}

static int pq_split_keys(struct muse_pq_noise_session *s) {
    uint8_t k1[NOISE_HASH512_LEN], k2[NOISE_HASH512_LEN];
    if (hkdf2_generic("SHA512", NOISE_HASH512_LEN, s->ck, NULL, 0, k1, k2) != 0) return -1;
    if (s->initiator) {
        cs_init_key(&s->cs_send, k1);
        cs_init_key(&s->cs_recv, k2);
    } else {
        cs_init_key(&s->cs_recv, k1);
        cs_init_key(&s->cs_send, k2);
    }
    OPENSSL_cleanse(k1, sizeof(k1));
    OPENSSL_cleanse(k2, sizeof(k2));
    OPENSSL_cleanse(s->ck, sizeof(s->ck));
    OPENSSL_cleanse(&s->cs_hs, sizeof(s->cs_hs));
    if (s->e_ec) { EVP_PKEY_free(s->e_ec); s->e_ec = NULL; }
    if (s->e_kem) { EVP_PKEY_free(s->e_kem); s->e_kem = NULL; }
    if (s->s_ec) { EVP_PKEY_free(s->s_ec); s->s_ec = NULL; }
    s->phase = PHASE_TRANSPORT;
    return 0;
}

struct muse_pq_noise_session *muse_pq_noise_new(int suite, int initiator) {
    const char *proto = NULL;
    const char *kem_name = NULL;
    size_t kem_pub_len = 0;
    size_t kem_ct_len = 0;

    if (suite == PQ_SUITE_MLKEM768_P521) {
        proto = PROTOCOL_PQ768;
        kem_name = "ML-KEM-768";
        kem_pub_len = MLKEM768_PUB_LEN;
        kem_ct_len = MLKEM768_CT_LEN;
    } else if (suite == PQ_SUITE_MLKEM1024_P521) {
        proto = PROTOCOL_PQ1024;
        kem_name = "ML-KEM-1024";
        kem_pub_len = MLKEM1024_PUB_LEN;
        kem_ct_len = MLKEM1024_CT_LEN;
    } else {
        return NULL;
    }

    struct muse_pq_noise_session *s = calloc(1, sizeof(*s));
    if (!s) return NULL;
    s->suite = suite;
    s->initiator = initiator ? 1 : 0;
    s->kem_name = kem_name;
    s->kem_pub_len = kem_pub_len;
    s->kem_ct_len = kem_ct_len;
    s->phase = PHASE_INIT;

    /* For SHA-512 (64B digest), protocol name (< 64B) is zero-padded to 64B */
    memset(s->h, 0, NOISE_HASH512_LEN);
    memcpy(s->h, proto, strlen(proto));
    memcpy(s->ck, s->h, NOISE_HASH512_LEN);

    if (pq_mix_hash(s, NULL, 0) != 0) {
        free(s);
        return NULL;
    }
    s->phase = PHASE_MSG1;
    return s;
}

void muse_pq_noise_free(struct muse_pq_noise_session *s) {
    if (!s) return;
    if (s->s_ec) EVP_PKEY_free(s->s_ec);
    if (s->e_ec) EVP_PKEY_free(s->e_ec);
    if (s->e_kem) EVP_PKEY_free(s->e_kem);
    OPENSSL_cleanse(s, sizeof(*s));
    free(s);
}

int muse_pq_noise_write_msg1(
    struct muse_pq_noise_session *s,
    const uint8_t *payload, size_t payload_len,
    uint8_t *out, size_t out_cap, size_t *out_len
) {
    if (!s || !s->initiator || s->phase != PHASE_MSG1 || !out || !out_len) return -1;
    size_t needed = P521_PUB_LEN + s->kem_pub_len + payload_len;
    if (out_cap < needed) return -1;

    size_t pos = 0;
    if (p521_keygen(&s->e_ec, s->e_ec_pub) != 0) goto err;
    memcpy(out + pos, s->e_ec_pub, P521_PUB_LEN);
    pos += P521_PUB_LEN;
    if (pq_mix_hash(s, s->e_ec_pub, P521_PUB_LEN) != 0) goto err;

    if (mlkem_keygen(s->kem_name, &s->e_kem, s->e_kem_pub, s->kem_pub_len) != 0) goto err;
    memcpy(out + pos, s->e_kem_pub, s->kem_pub_len);
    pos += s->kem_pub_len;
    if (pq_mix_hash(s, s->e_kem_pub, s->kem_pub_len) != 0) goto err;

    int enc_len = pq_encrypt_and_hash(s, payload, payload_len, out + pos);
    if (enc_len < 0) goto err;
    pos += (size_t)enc_len;

    *out_len = pos;
    s->phase = PHASE_MSG2;
    return 0;
err:
    s->phase = PHASE_ERROR;
    return -1;
}

int muse_pq_noise_read_msg1(
    struct muse_pq_noise_session *s,
    const uint8_t *msg, size_t msg_len,
    uint8_t *payload_out, size_t payload_cap, size_t *payload_len
) {
    if (!s || s->initiator || s->phase != PHASE_MSG1 || !msg || !payload_len) return -1;
    size_t prefix = P521_PUB_LEN + s->kem_pub_len;
    if (msg_len < prefix) return -1;
    size_t ct_len = msg_len - prefix;
    if (payload_cap < ct_len) return -1;

    size_t pos = 0;
    memcpy(s->re_ec_pub, msg + pos, P521_PUB_LEN);
    pos += P521_PUB_LEN;
    if (pq_mix_hash(s, s->re_ec_pub, P521_PUB_LEN) != 0) goto err;

    memcpy(s->re_kem_pub, msg + pos, s->kem_pub_len);
    pos += s->kem_pub_len;
    if (pq_mix_hash(s, s->re_kem_pub, s->kem_pub_len) != 0) goto err;
    s->has_re = 1;

    int dec_len = pq_decrypt_and_hash(s, msg + pos, ct_len, payload_out);
    if (dec_len < 0) goto err;
    *payload_len = (size_t)dec_len;
    s->phase = PHASE_MSG2;
    return 0;
err:
    s->phase = PHASE_ERROR;
    return -1;
}

int muse_pq_noise_write_msg2(
    struct muse_pq_noise_session *s,
    const uint8_t *payload, size_t payload_len,
    uint8_t *out, size_t out_cap, size_t *out_len
) {
    if (!s || s->initiator || s->phase != PHASE_MSG2 || !out || !out_len) return -1;
    size_t needed = P521_PUB_LEN + s->kem_ct_len + (P521_PUB_LEN + NOISE_TAG_LEN) + (payload_len + NOISE_TAG_LEN);
    if (out_cap < needed) return -1;

    uint8_t dh[P521_SHARED_LEN];
    uint8_t ss[MLKEM_SS_LEN];
    size_t pos = 0;

    if (p521_keygen(&s->e_ec, s->e_ec_pub) != 0) goto err;
    memcpy(out + pos, s->e_ec_pub, P521_PUB_LEN);
    pos += P521_PUB_LEN;
    if (pq_mix_hash(s, s->e_ec_pub, P521_PUB_LEN) != 0) goto err;

    if (p521_dh(s->e_ec, s->re_ec_pub, dh) != 0) goto err;
    if (pq_mix_key(s, dh, P521_SHARED_LEN) != 0) goto err;

    if (mlkem_encaps(s->kem_name, s->re_kem_pub, s->kem_pub_len, out + pos, s->kem_ct_len, ss) != 0) goto err;
    if (pq_mix_hash(s, out + pos, s->kem_ct_len) != 0) goto err;
    pos += s->kem_ct_len;
    if (pq_mix_key(s, ss, MLKEM_SS_LEN) != 0) goto err;

    if (!s->s_ec && p521_keygen(&s->s_ec, s->s_ec_pub) != 0) goto err;
    int es_len = pq_encrypt_and_hash(s, s->s_ec_pub, P521_PUB_LEN, out + pos);
    if (es_len < 0) goto err;
    pos += (size_t)es_len;

    if (p521_dh(s->s_ec, s->re_ec_pub, dh) != 0) goto err;
    if (pq_mix_key(s, dh, P521_SHARED_LEN) != 0) goto err;

    int ep_len = pq_encrypt_and_hash(s, payload, payload_len, out + pos);
    if (ep_len < 0) goto err;
    pos += (size_t)ep_len;

    OPENSSL_cleanse(dh, sizeof(dh));
    OPENSSL_cleanse(ss, sizeof(ss));
    if (pq_split_keys(s) != 0) goto err;
    *out_len = pos;
    return 0;
err:
    OPENSSL_cleanse(dh, sizeof(dh));
    OPENSSL_cleanse(ss, sizeof(ss));
    s->phase = PHASE_ERROR;
    return -1;
}

int muse_pq_noise_read_msg2(
    struct muse_pq_noise_session *s,
    const uint8_t *msg, size_t msg_len,
    uint8_t *payload_out, size_t payload_cap, size_t *payload_len
) {
    if (!s || !s->initiator || s->phase != PHASE_MSG2 || !msg || !payload_len) return -1;
    size_t min_len = P521_PUB_LEN + s->kem_ct_len + (P521_PUB_LEN + NOISE_TAG_LEN) + NOISE_TAG_LEN;
    if (msg_len < min_len) return -1;

    uint8_t dh[P521_SHARED_LEN];
    uint8_t ss[MLKEM_SS_LEN];
    size_t pos = 0;

    memcpy(s->re_ec_pub, msg + pos, P521_PUB_LEN);
    pos += P521_PUB_LEN;
    if (pq_mix_hash(s, s->re_ec_pub, P521_PUB_LEN) != 0) goto err;

    if (p521_dh(s->e_ec, s->re_ec_pub, dh) != 0) goto err;
    if (pq_mix_key(s, dh, P521_SHARED_LEN) != 0) goto err;

    const uint8_t *kem_ct = msg + pos;
    if (pq_mix_hash(s, kem_ct, s->kem_ct_len) != 0) goto err;
    pos += s->kem_ct_len;
    if (mlkem_decaps(s->e_kem, kem_ct, s->kem_ct_len, ss) != 0) goto err;
    if (pq_mix_key(s, ss, MLKEM_SS_LEN) != 0) goto err;

    int s_len = pq_decrypt_and_hash(s, msg + pos, P521_PUB_LEN + NOISE_TAG_LEN, s->rs_ec_pub);
    if (s_len != P521_PUB_LEN) goto err;
    s->has_rs = 1;
    pos += P521_PUB_LEN + NOISE_TAG_LEN;

    if (p521_dh(s->e_ec, s->rs_ec_pub, dh) != 0) goto err;
    if (pq_mix_key(s, dh, P521_SHARED_LEN) != 0) goto err;

    size_t rem = msg_len - pos;
    if (payload_cap < rem - NOISE_TAG_LEN) goto err;
    int p_len = pq_decrypt_and_hash(s, msg + pos, rem, payload_out);
    if (p_len < 0) goto err;

    OPENSSL_cleanse(dh, sizeof(dh));
    OPENSSL_cleanse(ss, sizeof(ss));
    if (pq_split_keys(s) != 0) goto err;
    *payload_len = (size_t)p_len;
    return 0;
err:
    OPENSSL_cleanse(dh, sizeof(dh));
    OPENSSL_cleanse(ss, sizeof(ss));
    s->phase = PHASE_ERROR;
    return -1;
}

int muse_pq_noise_encrypt(
    struct muse_pq_noise_session *s,
    const uint8_t *pt, size_t pt_len,
    uint8_t *ct_out, size_t ct_cap, size_t *ct_len
) {
    if (!s || s->phase != PHASE_TRANSPORT || !ct_out || !ct_len) return -1;
    if (ct_cap < pt_len + NOISE_TAG_LEN) return -1;
    int n = cs_encrypt_with_ad(&s->cs_send, NULL, 0, pt, pt_len, ct_out);
    if (n < 0) return -1;
    *ct_len = (size_t)n;
    return 0;
}

int muse_pq_noise_decrypt(
    struct muse_pq_noise_session *s,
    const uint8_t *ct, size_t ct_len,
    uint8_t *pt_out, size_t pt_cap, size_t *pt_len
) {
    if (!s || s->phase != PHASE_TRANSPORT || !ct || !pt_out || !pt_len) return -1;
    if (ct_len < NOISE_TAG_LEN || pt_cap < ct_len - NOISE_TAG_LEN) return -1;
    int n = cs_decrypt_with_ad(&s->cs_recv, NULL, 0, ct, ct_len, pt_out);
    if (n < 0) return -1;
    *pt_len = (size_t)n;
    return 0;
}

int muse_pq_noise_handshake_hash(const struct muse_pq_noise_session *s, uint8_t out[NOISE_HASH512_LEN]) {
    if (!s || !out) return -1;
    memcpy(out, s->h, NOISE_HASH512_LEN);
    return 0;
}

int muse_pq_noise_remote_static(const struct muse_pq_noise_session *s, uint8_t out[P521_PUB_LEN]) {
    if (!s || !out || !s->has_rs) return -1;
    memcpy(out, s->rs_ec_pub, P521_PUB_LEN);
    return 0;
}
