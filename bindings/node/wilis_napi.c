/*
 * Zero-NPM-Dependency Native Node-API (N-API) C Addon for Wilis v0.7.1 (`libwilis`).
 *
 * Compiles directly against Node's built-in `node_api.h` + `include/wilis.h` with zero npm deps:
 *   node-gyp rebuild   (or cc -shared -fPIC -I<node_include> -I../../include wilis_napi.c -L../../target/release -lwilis -o wilis_napi.node)
 */

#define NAPI_VERSION 8
#include <node_api.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "wilis.h"

static napi_value throw_err(napi_env env, const char *msg) {
    napi_throw_error(env, NULL, msg);
    return NULL;
}

#define NAPI_CHECK(env, expr, msg) \
    do {                           \
        if ((expr) != napi_ok) {   \
            return throw_err((env), (msg)); \
        }                          \
    } while (0)

static const uint8_t *opt_in_ptr(const void *ptr, size_t len) {
    return len > 0 ? (const uint8_t *)ptr : NULL;
}

static uint8_t *opt_out_ptr(void *ptr, size_t len) {
    return len > 0 ? (uint8_t *)ptr : NULL;
}

static napi_value fn_version(napi_env env, napi_callback_info info) {
    (void)info;
    napi_value out;
    NAPI_CHECK(env, napi_create_string_utf8(env, wilis_version(), NAPI_AUTO_LENGTH, &out),
               "failed to create version string");
    return out;
}

static napi_value fn_ct_eq(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    NAPI_CHECK(env, napi_get_cb_info(env, info, &argc, argv, NULL, NULL), "napi_get_cb_info failed");
    if (argc < 2) return throw_err(env, "ctEq(a, b) requires 2 Buffers");
    void *a = NULL, *b = NULL;
    size_t alen = 0, blen = 0;
    if (napi_get_buffer_info(env, argv[0], &a, &alen) != napi_ok ||
        napi_get_buffer_info(env, argv[1], &b, &blen) != napi_ok)
        return throw_err(env, "expected Buffers");
    bool eq = false;
    if (alen == blen) {
        int32_t rc = wilis_ct_eq(opt_in_ptr(a, alen), opt_in_ptr(b, blen), alen);
        if (rc < 0) return throw_err(env, "wilis_ct_eq failed");
        eq = (rc == 1);
    }
    napi_value res;
    NAPI_CHECK(env, napi_get_boolean(env, eq, &res), "napi_get_boolean failed");
    return res;
}

static napi_value fn_zeroize(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    NAPI_CHECK(env, napi_get_cb_info(env, info, &argc, argv, NULL, NULL), "napi_get_cb_info failed");
    if (argc < 1) return throw_err(env, "zeroize requires a Buffer argument");
    void *buf = NULL;
    size_t len = 0;
    if (napi_get_buffer_info(env, argv[0], &buf, &len) != napi_ok)
        return throw_err(env, "expected Buffer");
    if (len > 0 && wilis_zeroize((uint8_t *)buf, len) != WILIS_OK)
        return throw_err(env, "wilis_zeroize failed");
    napi_value undef;
    NAPI_CHECK(env, napi_get_undefined(env, &undef), "napi_get_undefined failed");
    return undef;
}

static napi_value fn_random_bytes(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    NAPI_CHECK(env, napi_get_cb_info(env, info, &argc, argv, NULL, NULL), "napi_get_cb_info failed");
    if (argc < 1) return throw_err(env, "randomBytes(len) requires a non-negative integer");
    int64_t n = 0;
    if (napi_get_value_int64(env, argv[0], &n) != napi_ok || n < 0 || n > (64 * 1024 * 1024))
        return throw_err(env, "len must be an integer in 0..=67108864");
    void *out_ptr = NULL;
    napi_value out_buf;
    NAPI_CHECK(env, napi_create_buffer(env, (size_t)n, &out_ptr, &out_buf), "napi_create_buffer failed");
    if (n > 0 && wilis_random_bytes((uint8_t *)out_ptr, (size_t)n) != WILIS_OK)
        return throw_err(env, "wilis_random_bytes failed");
    return out_buf;
}

static napi_value fn_hash256(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    NAPI_CHECK(env, napi_get_cb_info(env, info, &argc, argv, NULL, NULL), "napi_get_cb_info failed");
    if (argc < 1) return throw_err(env, "hash256 requires a Buffer argument");
    void *data = NULL;
    size_t len = 0;
    if (napi_get_buffer_info(env, argv[0], &data, &len) != napi_ok)
        return throw_err(env, "expected Buffer");
    void *out_ptr = NULL;
    napi_value out_buf;
    NAPI_CHECK(env, napi_create_buffer(env, WILIS_HASH_BYTES, &out_ptr, &out_buf), "napi_create_buffer failed");
    if (wilis_hash_256(opt_in_ptr(data, len), len, (uint8_t *)out_ptr) != WILIS_OK)
        return throw_err(env, "wilis_hash_256 failed");
    return out_buf;
}

static napi_value fn_tree_hash256(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    NAPI_CHECK(env, napi_get_cb_info(env, info, &argc, argv, NULL, NULL), "napi_get_cb_info failed");
    if (argc < 1) return throw_err(env, "treeHash256 requires a Buffer argument");
    void *data = NULL;
    size_t len = 0;
    if (napi_get_buffer_info(env, argv[0], &data, &len) != napi_ok)
        return throw_err(env, "expected Buffer");
    void *out_ptr = NULL;
    napi_value out_buf;
    NAPI_CHECK(env, napi_create_buffer(env, WILIS_HASH_BYTES, &out_ptr, &out_buf), "napi_create_buffer failed");
    if (wilis_tree_hash_256(opt_in_ptr(data, len), len, (uint8_t *)out_ptr) != WILIS_OK)
        return throw_err(env, "wilis_tree_hash_256 failed");
    return out_buf;
}

static napi_value fn_aead_seal(napi_env env, napi_callback_info info) {
    size_t argc = 4;
    napi_value argv[4];
    NAPI_CHECK(env, napi_get_cb_info(env, info, &argc, argv, NULL, NULL), "napi_get_cb_info failed");
    if (argc < 4) return throw_err(env, "aeadSeal(key, nonce, aad, pt) requires 4 Buffers");
    void *key = NULL, *nonce = NULL, *aad = NULL, *pt = NULL;
    size_t klen = 0, nlen = 0, alen = 0, plen = 0;
    if (napi_get_buffer_info(env, argv[0], &key, &klen) != napi_ok || klen != WILIS_KEY_BYTES ||
        napi_get_buffer_info(env, argv[1], &nonce, &nlen) != napi_ok || nlen != WILIS_NONCE_BYTES ||
        napi_get_buffer_info(env, argv[2], &aad, &alen) != napi_ok ||
        napi_get_buffer_info(env, argv[3], &pt, &plen) != napi_ok)
        return throw_err(env, "invalid Buffer lengths");

    void *ct_ptr = NULL, *tag_ptr = NULL;
    napi_value ct_buf, tag_buf, res;
    NAPI_CHECK(env, napi_create_buffer(env, plen, &ct_ptr, &ct_buf), "napi_create_buffer failed");
    NAPI_CHECK(env, napi_create_buffer(env, WILIS_TAG_BYTES, &tag_ptr, &tag_buf), "napi_create_buffer failed");
    if (wilis_aead_seal((const uint8_t *)key, (const uint8_t *)nonce,
                        opt_in_ptr(aad, alen), alen, opt_in_ptr(pt, plen), plen,
                        opt_out_ptr(ct_ptr, plen), (uint8_t *)tag_ptr) != WILIS_OK)
        return throw_err(env, "wilis_aead_seal failed");
    NAPI_CHECK(env, napi_create_object(env, &res), "napi_create_object failed");
    NAPI_CHECK(env, napi_set_named_property(env, res, "ciphertext", ct_buf), "napi_set_named_property failed");
    NAPI_CHECK(env, napi_set_named_property(env, res, "tag", tag_buf), "napi_set_named_property failed");
    return res;
}

static napi_value fn_aead_open(napi_env env, napi_callback_info info) {
    size_t argc = 5;
    napi_value argv[5];
    NAPI_CHECK(env, napi_get_cb_info(env, info, &argc, argv, NULL, NULL), "napi_get_cb_info failed");
    if (argc < 5) return throw_err(env, "aeadOpen(key, nonce, aad, ct, tag) requires 5 Buffers");
    void *key = NULL, *nonce = NULL, *aad = NULL, *ct = NULL, *tag = NULL;
    size_t klen = 0, nlen = 0, alen = 0, clen = 0, tlen = 0;
    if (napi_get_buffer_info(env, argv[0], &key, &klen) != napi_ok || klen != WILIS_KEY_BYTES ||
        napi_get_buffer_info(env, argv[1], &nonce, &nlen) != napi_ok || nlen != WILIS_NONCE_BYTES ||
        napi_get_buffer_info(env, argv[2], &aad, &alen) != napi_ok ||
        napi_get_buffer_info(env, argv[3], &ct, &clen) != napi_ok ||
        napi_get_buffer_info(env, argv[4], &tag, &tlen) != napi_ok || tlen != WILIS_TAG_BYTES)
        return throw_err(env, "invalid Buffer lengths");

    void *pt_ptr = NULL;
    napi_value pt_buf;
    NAPI_CHECK(env, napi_create_buffer(env, clen, &pt_ptr, &pt_buf), "napi_create_buffer failed");
    int32_t rc = wilis_aead_open((const uint8_t *)key, (const uint8_t *)nonce,
                                 opt_in_ptr(aad, alen), alen, opt_in_ptr(ct, clen), clen,
                                 (const uint8_t *)tag, opt_out_ptr(pt_ptr, clen));
    if (rc == WILIS_ERR_AUTH_FAILED) return throw_err(env, "authentication failed");
    if (rc != WILIS_OK) return throw_err(env, "wilis_aead_open failed");
    return pt_buf;
}

static napi_value fn_siv_seal(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    NAPI_CHECK(env, napi_get_cb_info(env, info, &argc, argv, NULL, NULL), "napi_get_cb_info failed");
    if (argc < 3) return throw_err(env, "sivSeal(key, aad, pt) requires 3 Buffers");
    void *key = NULL, *aad = NULL, *pt = NULL;
    size_t klen = 0, alen = 0, plen = 0;
    if (napi_get_buffer_info(env, argv[0], &key, &klen) != napi_ok || klen != WILIS_KEY_BYTES ||
        napi_get_buffer_info(env, argv[1], &aad, &alen) != napi_ok ||
        napi_get_buffer_info(env, argv[2], &pt, &plen) != napi_ok)
        return throw_err(env, "invalid Buffer lengths");

    void *ct_ptr = NULL, *tag_ptr = NULL;
    napi_value ct_buf, tag_buf, res;
    NAPI_CHECK(env, napi_create_buffer(env, plen, &ct_ptr, &ct_buf), "napi_create_buffer failed");
    NAPI_CHECK(env, napi_create_buffer(env, WILIS_SIV_TAG_BYTES, &tag_ptr, &tag_buf), "napi_create_buffer failed");
    if (wilis_siv_seal((const uint8_t *)key, opt_in_ptr(aad, alen), alen,
                       opt_in_ptr(pt, plen), plen, opt_out_ptr(ct_ptr, plen),
                       (uint8_t *)tag_ptr) != WILIS_OK)
        return throw_err(env, "wilis_siv_seal failed");
    NAPI_CHECK(env, napi_create_object(env, &res), "napi_create_object failed");
    NAPI_CHECK(env, napi_set_named_property(env, res, "ciphertext", ct_buf), "napi_set_named_property failed");
    NAPI_CHECK(env, napi_set_named_property(env, res, "tag", tag_buf), "napi_set_named_property failed");
    return res;
}

static napi_value fn_siv_open(napi_env env, napi_callback_info info) {
    size_t argc = 4;
    napi_value argv[4];
    NAPI_CHECK(env, napi_get_cb_info(env, info, &argc, argv, NULL, NULL), "napi_get_cb_info failed");
    if (argc < 4) return throw_err(env, "sivOpen(key, aad, ct, sivTag) requires 4 Buffers");
    void *key = NULL, *aad = NULL, *ct = NULL, *tag = NULL;
    size_t klen = 0, alen = 0, clen = 0, tlen = 0;
    if (napi_get_buffer_info(env, argv[0], &key, &klen) != napi_ok || klen != WILIS_KEY_BYTES ||
        napi_get_buffer_info(env, argv[1], &aad, &alen) != napi_ok ||
        napi_get_buffer_info(env, argv[2], &ct, &clen) != napi_ok ||
        napi_get_buffer_info(env, argv[3], &tag, &tlen) != napi_ok || tlen != WILIS_SIV_TAG_BYTES)
        return throw_err(env, "invalid Buffer lengths");

    void *pt_ptr = NULL;
    napi_value pt_buf;
    NAPI_CHECK(env, napi_create_buffer(env, clen, &pt_ptr, &pt_buf), "napi_create_buffer failed");
    int32_t rc = wilis_siv_open((const uint8_t *)key, opt_in_ptr(aad, alen), alen,
                                opt_in_ptr(ct, clen), clen, (const uint8_t *)tag,
                                opt_out_ptr(pt_ptr, clen));
    if (rc == WILIS_ERR_AUTH_FAILED) return throw_err(env, "SIV authentication failed");
    if (rc != WILIS_OK) return throw_err(env, "wilis_siv_open failed");
    return pt_buf;
}

static napi_value fn_siv_seal_nonce(napi_env env, napi_callback_info info) {
    size_t argc = 4;
    napi_value argv[4];
    NAPI_CHECK(env, napi_get_cb_info(env, info, &argc, argv, NULL, NULL), "napi_get_cb_info failed");
    if (argc < 4) return throw_err(env, "sivSealNonce(key, nonce, aad, pt) requires 4 Buffers");
    void *key = NULL, *nonce = NULL, *aad = NULL, *pt = NULL;
    size_t klen = 0, nlen = 0, alen = 0, plen = 0;
    if (napi_get_buffer_info(env, argv[0], &key, &klen) != napi_ok || klen != WILIS_KEY_BYTES ||
        napi_get_buffer_info(env, argv[1], &nonce, &nlen) != napi_ok || nlen != WILIS_NONCE_BYTES ||
        napi_get_buffer_info(env, argv[2], &aad, &alen) != napi_ok ||
        napi_get_buffer_info(env, argv[3], &pt, &plen) != napi_ok)
        return throw_err(env, "invalid Buffer lengths");

    void *ct_ptr = NULL, *tag_ptr = NULL;
    napi_value ct_buf, tag_buf, res;
    NAPI_CHECK(env, napi_create_buffer(env, plen, &ct_ptr, &ct_buf), "napi_create_buffer failed");
    NAPI_CHECK(env, napi_create_buffer(env, WILIS_SIV_TAG_BYTES, &tag_ptr, &tag_buf), "napi_create_buffer failed");
    if (wilis_siv_seal_nonce((const uint8_t *)key, (const uint8_t *)nonce,
                             opt_in_ptr(aad, alen), alen, opt_in_ptr(pt, plen), plen,
                             opt_out_ptr(ct_ptr, plen), (uint8_t *)tag_ptr) != WILIS_OK)
        return throw_err(env, "wilis_siv_seal_nonce failed");
    NAPI_CHECK(env, napi_create_object(env, &res), "napi_create_object failed");
    NAPI_CHECK(env, napi_set_named_property(env, res, "ciphertext", ct_buf), "napi_set_named_property failed");
    NAPI_CHECK(env, napi_set_named_property(env, res, "tag", tag_buf), "napi_set_named_property failed");
    return res;
}

static napi_value fn_siv_open_nonce(napi_env env, napi_callback_info info) {
    size_t argc = 5;
    napi_value argv[5];
    NAPI_CHECK(env, napi_get_cb_info(env, info, &argc, argv, NULL, NULL), "napi_get_cb_info failed");
    if (argc < 5) return throw_err(env, "sivOpenNonce(key, nonce, aad, ct, sivTag) requires 5 Buffers");
    void *key = NULL, *nonce = NULL, *aad = NULL, *ct = NULL, *tag = NULL;
    size_t klen = 0, nlen = 0, alen = 0, clen = 0, tlen = 0;
    if (napi_get_buffer_info(env, argv[0], &key, &klen) != napi_ok || klen != WILIS_KEY_BYTES ||
        napi_get_buffer_info(env, argv[1], &nonce, &nlen) != napi_ok || nlen != WILIS_NONCE_BYTES ||
        napi_get_buffer_info(env, argv[2], &aad, &alen) != napi_ok ||
        napi_get_buffer_info(env, argv[3], &ct, &clen) != napi_ok ||
        napi_get_buffer_info(env, argv[4], &tag, &tlen) != napi_ok || tlen != WILIS_SIV_TAG_BYTES)
        return throw_err(env, "invalid Buffer lengths");

    void *pt_ptr = NULL;
    napi_value pt_buf;
    NAPI_CHECK(env, napi_create_buffer(env, clen, &pt_ptr, &pt_buf), "napi_create_buffer failed");
    int32_t rc = wilis_siv_open_nonce((const uint8_t *)key, (const uint8_t *)nonce,
                                      opt_in_ptr(aad, alen), alen, opt_in_ptr(ct, clen), clen,
                                      (const uint8_t *)tag, opt_out_ptr(pt_ptr, clen));
    if (rc == WILIS_ERR_AUTH_FAILED) return throw_err(env, "SIV authentication failed");
    if (rc != WILIS_OK) return throw_err(env, "wilis_siv_open_nonce failed");
    return pt_buf;
}

static napi_value fn_kem_keygen(napi_env env, napi_callback_info info) {
    (void)info;
    void *pk_ptr = NULL, *sk_ptr = NULL;
    napi_value pk_buf, sk_buf, res;
    NAPI_CHECK(env, napi_create_buffer(env, WILIS_KEM_PK_BYTES, &pk_ptr, &pk_buf), "napi_create_buffer failed");
    NAPI_CHECK(env, napi_create_buffer(env, WILIS_KEM_SK_BYTES, &sk_ptr, &sk_buf), "napi_create_buffer failed");
    if (wilis_kem_keygen((uint8_t *)pk_ptr, (uint8_t *)sk_ptr) != WILIS_OK)
        return throw_err(env, "wilis_kem_keygen failed");
    NAPI_CHECK(env, napi_create_object(env, &res), "napi_create_object failed");
    NAPI_CHECK(env, napi_set_named_property(env, res, "publicKey", pk_buf), "napi_set_named_property failed");
    NAPI_CHECK(env, napi_set_named_property(env, res, "secretKey", sk_buf), "napi_set_named_property failed");
    return res;
}

static napi_value fn_kem_encapsulate(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    NAPI_CHECK(env, napi_get_cb_info(env, info, &argc, argv, NULL, NULL), "napi_get_cb_info failed");
    if (argc < 1) return throw_err(env, "kemEncapsulate(pk) requires a Buffer");
    void *pk = NULL;
    size_t pklen = 0;
    if (napi_get_buffer_info(env, argv[0], &pk, &pklen) != napi_ok || pklen != WILIS_KEM_PK_BYTES)
        return throw_err(env, "invalid KEM public key length");
    void *ct_ptr = NULL, *ss_ptr = NULL;
    napi_value ct_buf, ss_buf, res;
    NAPI_CHECK(env, napi_create_buffer(env, WILIS_KEM_CT_BYTES, &ct_ptr, &ct_buf), "napi_create_buffer failed");
    NAPI_CHECK(env, napi_create_buffer(env, WILIS_KEM_SS_BYTES, &ss_ptr, &ss_buf), "napi_create_buffer failed");
    if (wilis_kem_encapsulate((const uint8_t *)pk, (uint8_t *)ct_ptr, (uint8_t *)ss_ptr) != WILIS_OK)
        return throw_err(env, "wilis_kem_encapsulate failed");
    NAPI_CHECK(env, napi_create_object(env, &res), "napi_create_object failed");
    NAPI_CHECK(env, napi_set_named_property(env, res, "ciphertext", ct_buf), "napi_set_named_property failed");
    NAPI_CHECK(env, napi_set_named_property(env, res, "sharedSecret", ss_buf), "napi_set_named_property failed");
    return res;
}

static napi_value fn_kem_decapsulate(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    NAPI_CHECK(env, napi_get_cb_info(env, info, &argc, argv, NULL, NULL), "napi_get_cb_info failed");
    if (argc < 2) return throw_err(env, "kemDecapsulate(sk, ct) requires 2 Buffers");
    void *sk = NULL, *ct = NULL;
    size_t sklen = 0, ctlen = 0;
    if (napi_get_buffer_info(env, argv[0], &sk, &sklen) != napi_ok || sklen != WILIS_KEM_SK_BYTES ||
        napi_get_buffer_info(env, argv[1], &ct, &ctlen) != napi_ok || ctlen != WILIS_KEM_CT_BYTES)
        return throw_err(env, "invalid KEM key or ciphertext length");
    void *ss_ptr = NULL;
    napi_value ss_buf;
    NAPI_CHECK(env, napi_create_buffer(env, WILIS_KEM_SS_BYTES, &ss_ptr, &ss_buf), "napi_create_buffer failed");
    if (wilis_kem_decapsulate((const uint8_t *)sk, (const uint8_t *)ct, (uint8_t *)ss_ptr) != WILIS_OK)
        return throw_err(env, "wilis_kem_decapsulate failed");
    return ss_buf;
}

static napi_value fn_slh_keygen(napi_env env, napi_callback_info info) {
    (void)info;
    void *pk_ptr = NULL, *sk_ptr = NULL;
    napi_value pk_buf, sk_buf, res;
    NAPI_CHECK(env, napi_create_buffer(env, WILIS_SLH_PK_BYTES, &pk_ptr, &pk_buf), "napi_create_buffer failed");
    NAPI_CHECK(env, napi_create_buffer(env, WILIS_SLH_SK_BYTES, &sk_ptr, &sk_buf), "napi_create_buffer failed");
    if (wilis_slh_keygen((uint8_t *)pk_ptr, (uint8_t *)sk_ptr) != WILIS_OK)
        return throw_err(env, "wilis_slh_keygen failed");
    NAPI_CHECK(env, napi_create_object(env, &res), "napi_create_object failed");
    NAPI_CHECK(env, napi_set_named_property(env, res, "publicKey", pk_buf), "napi_set_named_property failed");
    NAPI_CHECK(env, napi_set_named_property(env, res, "secretKey", sk_buf), "napi_set_named_property failed");
    return res;
}

static napi_value fn_slh_sign(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    NAPI_CHECK(env, napi_get_cb_info(env, info, &argc, argv, NULL, NULL), "napi_get_cb_info failed");
    if (argc < 2) return throw_err(env, "slhSign(sk, msg) requires 2 Buffers");
    void *sk = NULL, *msg = NULL;
    size_t sklen = 0, mlen = 0;
    if (napi_get_buffer_info(env, argv[0], &sk, &sklen) != napi_ok || sklen != WILIS_SLH_SK_BYTES ||
        napi_get_buffer_info(env, argv[1], &msg, &mlen) != napi_ok)
        return throw_err(env, "invalid SLH secret key or message");
    void *sig_ptr = NULL;
    napi_value sig_buf;
    NAPI_CHECK(env, napi_create_buffer(env, WILIS_SLH_SIG_BYTES, &sig_ptr, &sig_buf), "napi_create_buffer failed");
    if (wilis_slh_sign((const uint8_t *)sk, opt_in_ptr(msg, mlen), mlen, (uint8_t *)sig_ptr) != WILIS_OK)
        return throw_err(env, "wilis_slh_sign failed");
    return sig_buf;
}

static napi_value fn_slh_verify(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    NAPI_CHECK(env, napi_get_cb_info(env, info, &argc, argv, NULL, NULL), "napi_get_cb_info failed");
    if (argc < 3) return throw_err(env, "slhVerify(pk, msg, sig) requires 3 Buffers");
    void *pk = NULL, *msg = NULL, *sig = NULL;
    size_t pklen = 0, mlen = 0, slen = 0;
    if (napi_get_buffer_info(env, argv[0], &pk, &pklen) != napi_ok || pklen != WILIS_SLH_PK_BYTES ||
        napi_get_buffer_info(env, argv[1], &msg, &mlen) != napi_ok ||
        napi_get_buffer_info(env, argv[2], &sig, &slen) != napi_ok || slen != WILIS_SLH_SIG_BYTES)
        return throw_err(env, "invalid SLH public key, message, or signature length");
    int32_t rc = wilis_slh_verify((const uint8_t *)pk, opt_in_ptr(msg, mlen), mlen, (const uint8_t *)sig);
    if (rc != WILIS_OK && rc != WILIS_ERR_AUTH_FAILED)
        return throw_err(env, "wilis_slh_verify failed");
    napi_value res;
    NAPI_CHECK(env, napi_get_boolean(env, rc == WILIS_OK, &res), "napi_get_boolean failed");
    return res;
}

static napi_value init(napi_env env, napi_value exports) {
    napi_property_descriptor props[] = {
        {"version", NULL, fn_version, NULL, NULL, NULL, napi_default, NULL},
        {"ctEq", NULL, fn_ct_eq, NULL, NULL, NULL, napi_default, NULL},
        {"zeroize", NULL, fn_zeroize, NULL, NULL, NULL, napi_default, NULL},
        {"randomBytes", NULL, fn_random_bytes, NULL, NULL, NULL, napi_default, NULL},
        {"hash256", NULL, fn_hash256, NULL, NULL, NULL, napi_default, NULL},
        {"treeHash256", NULL, fn_tree_hash256, NULL, NULL, NULL, napi_default, NULL},
        {"aeadSeal", NULL, fn_aead_seal, NULL, NULL, NULL, napi_default, NULL},
        {"aeadOpen", NULL, fn_aead_open, NULL, NULL, NULL, napi_default, NULL},
        {"sivSeal", NULL, fn_siv_seal, NULL, NULL, NULL, napi_default, NULL},
        {"sivOpen", NULL, fn_siv_open, NULL, NULL, NULL, napi_default, NULL},
        {"sivSealNonce", NULL, fn_siv_seal_nonce, NULL, NULL, NULL, napi_default, NULL},
        {"sivOpenNonce", NULL, fn_siv_open_nonce, NULL, NULL, NULL, napi_default, NULL},
        {"kemKeygen", NULL, fn_kem_keygen, NULL, NULL, NULL, napi_default, NULL},
        {"kemEncapsulate", NULL, fn_kem_encapsulate, NULL, NULL, NULL, napi_default, NULL},
        {"kemDecapsulate", NULL, fn_kem_decapsulate, NULL, NULL, NULL, napi_default, NULL},
        {"slhKeygen", NULL, fn_slh_keygen, NULL, NULL, NULL, napi_default, NULL},
        {"slhSign", NULL, fn_slh_sign, NULL, NULL, NULL, napi_default, NULL},
        {"slhVerify", NULL, fn_slh_verify, NULL, NULL, NULL, napi_default, NULL},
    };
    NAPI_CHECK(env, napi_define_properties(env, exports, sizeof(props) / sizeof(props[0]), props),
               "napi_define_properties failed");
    return exports;
}

NAPI_MODULE(NODE_GYP_MODULE_NAME, init)
