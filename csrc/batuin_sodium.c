#include <sodium.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>

int32_t batuin_sodium_init(void) {
    int rc = sodium_init();
    return rc < 0 ? -1 : 0;
}

int32_t batuin_sodium_random(uint8_t *out, size_t len) {
    if (sodium_init() < 0) return -1;
    if (len > 0 && !out) return -2;
    if (len > 0) randombytes_buf(out, len);
    return 0;
}

int32_t batuin_sodium_blake2b(
    uint8_t *out,
    size_t out_len,
    const uint8_t *msg,
    size_t msg_len,
    const uint8_t *key,
    size_t key_len
) {
    if (sodium_init() < 0) return -1;
    if (!out || out_len < crypto_generichash_BYTES_MIN || out_len > crypto_generichash_BYTES_MAX) {
        return -2;
    }
    if (key_len > 0 && (!key || key_len < crypto_generichash_KEYBYTES_MIN || key_len > crypto_generichash_KEYBYTES_MAX)) {
        return -3;
    }
    const unsigned char *k = (key_len > 0) ? (const unsigned char *)key : NULL;
    const unsigned char *m = (msg_len > 0) ? (const unsigned char *)msg : (const unsigned char *)"";
    int rc = crypto_generichash(out, out_len, m, (unsigned long long)msg_len, k, key_len);
    return rc == 0 ? 0 : -4;
}

int32_t batuin_sodium_xchacha20_xor(
    uint8_t *out,
    size_t out_len,
    const uint8_t *msg,
    size_t msg_len,
    const uint8_t *nonce,
    size_t nonce_len,
    const uint8_t *key,
    size_t key_len
) {
    if (sodium_init() < 0) return -1;
    if (out_len < msg_len) return -2;
    if (!nonce || nonce_len != crypto_stream_xchacha20_NONCEBYTES) return -3;
    if (!key || key_len != crypto_stream_xchacha20_KEYBYTES) return -4;
    if (msg_len == 0) return 0;
    if (!out || !msg) return -5;
    int rc = crypto_stream_xchacha20_xor(out, msg, (unsigned long long)msg_len, nonce, key);
    return rc == 0 ? 0 : -6;
}

int32_t batuin_sodium_aead_encrypt(
    uint8_t *out,
    size_t out_cap,
    uint64_t *out_len,
    const uint8_t *msg,
    size_t msg_len,
    const uint8_t *aad,
    size_t aad_len,
    const uint8_t *nonce,
    size_t nonce_len,
    const uint8_t *key,
    size_t key_len
) {
    if (sodium_init() < 0) return -1;
    if (!out || !out_len || !nonce || !key) return -2;
    if (nonce_len != crypto_aead_xchacha20poly1305_ietf_NPUBBYTES) return -3;
    if (key_len != crypto_aead_xchacha20poly1305_ietf_KEYBYTES) return -4;
    if (out_cap < msg_len + crypto_aead_xchacha20poly1305_ietf_ABYTES) return -5;
    unsigned long long clen = 0;
    const unsigned char *m = (msg_len > 0) ? msg : (const unsigned char *)"";
    const unsigned char *a = (aad_len > 0) ? aad : NULL;
    int rc = crypto_aead_xchacha20poly1305_ietf_encrypt(
        out, &clen, m, (unsigned long long)msg_len, a, (unsigned long long)aad_len, NULL, nonce, key
    );
    if (rc != 0) return -6;
    *out_len = (uint64_t)clen;
    return 0;
}

int32_t batuin_sodium_aead_decrypt(
    uint8_t *out,
    size_t out_cap,
    uint64_t *out_len,
    const uint8_t *ct,
    size_t ct_len,
    const uint8_t *aad,
    size_t aad_len,
    const uint8_t *nonce,
    size_t nonce_len,
    const uint8_t *key,
    size_t key_len
) {
    if (sodium_init() < 0) return -1;
    if (!out_len || !ct || !nonce || !key) return -2;
    if (nonce_len != crypto_aead_xchacha20poly1305_ietf_NPUBBYTES) return -3;
    if (key_len != crypto_aead_xchacha20poly1305_ietf_KEYBYTES) return -4;
    if (ct_len < crypto_aead_xchacha20poly1305_ietf_ABYTES) return -5;
    size_t need = ct_len - crypto_aead_xchacha20poly1305_ietf_ABYTES;
    if (out_cap < need) return -6;
    unsigned long long mlen = 0;
    const unsigned char *a = (aad_len > 0) ? aad : NULL;
    unsigned char dummy = 0;
    unsigned char *dst = (need > 0 && out) ? out : &dummy;
    int rc = crypto_aead_xchacha20poly1305_ietf_decrypt(
        dst, &mlen, NULL, ct, (unsigned long long)ct_len, a, (unsigned long long)aad_len, nonce, key
    );
    if (rc != 0) return -7;
    *out_len = (uint64_t)mlen;
    return 0;
}

int32_t batuin_sodium_argon2id(
    uint8_t *out,
    size_t out_len,
    const uint8_t *pw,
    size_t pw_len,
    const uint8_t *salt,
    size_t salt_len,
    uint64_t opslimit,
    uint64_t memlimit
) {
    if (sodium_init() < 0) return -1;
    if (!out || out_len < crypto_pwhash_BYTES_MIN) return -2;
    if (!salt || salt_len != crypto_pwhash_SALTBYTES) return -3;
    const char *p = (pw_len > 0 && pw) ? (const char *)pw : "";
    int rc = crypto_pwhash(
        out,
        (unsigned long long)out_len,
        p,
        (unsigned long long)pw_len,
        salt,
        (unsigned long long)opslimit,
        (size_t)memlimit,
        crypto_pwhash_ALG_ARGON2ID13
    );
    return rc == 0 ? 0 : -4;
}

int32_t batuin_sodium_sha256(
    uint8_t *out,
    size_t out_len,
    const uint8_t *msg,
    size_t msg_len
) {
    if (sodium_init() < 0) return -1;
    if (!out || out_len != crypto_hash_sha256_BYTES) return -2;
    const unsigned char *m = (msg_len > 0 && msg) ? msg : (const unsigned char *)"";
    int rc = crypto_hash_sha256(out, m, (unsigned long long)msg_len);
    return rc == 0 ? 0 : -3;
}

int32_t batuin_sodium_memcmp_ct(
    const uint8_t *a,
    size_t a_len,
    const uint8_t *b,
    size_t b_len
) {
    if (a_len != b_len) return 0;
    if (a_len == 0) return 1;
    if (!a || !b) return 0;
    return sodium_memcmp(a, b, a_len) == 0 ? 1 : 0;
}

void batuin_sodium_memzero(uint8_t *buf, size_t len) {
    if (buf && len > 0) sodium_memzero(buf, len);
}
