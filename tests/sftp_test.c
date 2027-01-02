/* Host unit tests for the SSH-2/SFTP codec + crypto in src/CMP/sftp.c.
 *
 * Compile (build/libbearssl.a comes from `make`, the bearssl target):
 *   cc -D_BSD_SOURCE -std=gnu11 -Isrc -Isrc/CMP -Ithird_party/bearssl/inc \
 *      tests/sftp_test.c src/CMP/sftp.c build/libbearssl.a -o /tmp/sftp_test
 *   /tmp/sftp_test
 *
 * The X25519 vectors are RFC 7748 section 6.1; BearSSL's c25519 scalars are
 * big-endian and unclamped, so the RFC's little-endian scalars are reversed
 * before being passed in. The host key vectors were generated with OpenSSL
 * over H = 0x01..0x20: ssh-rsa uses SHA-1 DigestInfo (RFC 4253 §6.6),
 * rsa-sha2-256 uses SHA-256 DigestInfo, rsa-sha2-512 uses SHA-512 DigestInfo,
 * and ecdsa-sha2-nistp256 signs SHA-256(H).
 */
#include "internal/sftp_codec.h"
#include "gdrive_direct.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

/* Host-provided TCP connect stub: the codec tests never open a session. */
int gdrive_host_tcp_connect(const char *host, int port, char *err, size_t err_sz) {
    (void)host; (void)port; (void)err; (void)err_sz;
    return -1;
}

static size_t unhex(const char *hex, unsigned char *out, size_t out_sz) {
    size_t n = 0;
    for (size_t i = 0; hex[2 * i] && hex[2 * i + 1]; i++) {
        unsigned v;
        sscanf(hex + 2 * i, "%2x", &v);
        if (n < out_sz) out[n] = (unsigned char)v;
        n++;
    }
    return n;
}

static void test_packet_pad(void) {
    for (size_t len = 0; len <= 300; len++) {
        size_t pad = sftp_packet_pad(len);
        assert(pad >= 4);
        assert((1 + len + pad) % 8 == 0);
    }
}

static void test_b64(void) {
    char out[1024];
    sftp_b64((const unsigned char *)"", 0, out);
    assert(!strcmp(out, ""));
    sftp_b64((const unsigned char *)"f", 1, out);
    assert(!strcmp(out, "Zg=="));
    sftp_b64((const unsigned char *)"fo", 2, out);
    assert(!strcmp(out, "Zm8="));
    sftp_b64((const unsigned char *)"foo", 3, out);
    assert(!strcmp(out, "Zm9v"));
    sftp_b64((const unsigned char *)"foobar", 6, out);
    assert(!strcmp(out, "Zm9vYmFy"));
    /* Alphabet boundaries: 0x00 and 0xff groups. */
    sftp_b64((const unsigned char *)"\x00", 1, out);
    assert(!strcmp(out, "AA=="));
    sftp_b64((const unsigned char *)"\xff\xff", 2, out);
    assert(!strcmp(out, "//8="));
    sftp_b64((const unsigned char *)"\xff\xff\xff", 3, out);
    assert(!strcmp(out, "////"));
    /* All 256 byte values: 86 groups -> 344 chars, ends in "==". */
    unsigned char all[256];
    for (int i = 0; i < 256; i++) all[i] = (unsigned char)i;
    sftp_b64(all, 256, out);
    assert(strlen(out) == 344);
    assert(!strncmp(out, "AAEC", 4));
    assert(out[342] == '=' && out[343] == '=');
}

static void test_mpint(void) {
    unsigned char out[16], back[16];
    /* High bit set -> 0x00 sign prefix. */
    size_t n = sftp_mpint_encode(out, sizeof out, (const unsigned char *)"\x80", 1);
    assert(n == 6 && !memcmp(out, "\0\0\0\x02\0\x80", 6));
    /* High bit clear -> no prefix. */
    n = sftp_mpint_encode(out, sizeof out, (const unsigned char *)"\x7f", 1);
    assert(n == 5 && !memcmp(out, "\0\0\0\x01\x7f", 5));
    /* Leading zeros are stripped on encode. */
    const unsigned char v0[3] = { 0, 0, 1 };
    n = sftp_mpint_encode(out, sizeof out, v0, 3);
    assert(n == 5 && !memcmp(out, "\0\0\0\x01\x01", 5));
    /* Round trip. */
    const unsigned char v[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    n = sftp_mpint_encode(out, sizeof out, v, 8);
    assert(n == 12);
    size_t bn = sftp_mpint_decode(out, n, back, sizeof back);
    assert(bn == 8 && !memcmp(back, v, 8));
    /* Decode strips one leading sign byte. */
    const unsigned char enc[] = { 0, 0, 0, 2, 0x00, 0x80 };
    bn = sftp_mpint_decode(enc, sizeof enc, back, sizeof back);
    assert(bn == 1 && back[0] == 0x80);
    /* Truncated input -> 0. */
    assert(sftp_mpint_decode(enc, 3, back, sizeof back) == 0);
    /* Output buffer too small -> 0. */
    assert(sftp_mpint_encode(out, 3, v, 8) == 0);
}

static void test_list_has(void) {
    assert(sftp_list_has("a,b,c", "b"));
    assert(sftp_list_has("a", "a"));
    assert(!sftp_list_has("a,b,c", "d"));
    assert(!sftp_list_has("a,b,c", ""));
    assert(!sftp_list_has("", "a"));
    /* No substring matches: token boundaries are exact. */
    assert(!sftp_list_has("hmac-sha2-256-etm@openssh.com", "hmac-sha2-256"));
    assert(sftp_list_has("hmac-sha2-256-etm@openssh.com", "hmac-sha2-256-etm@openssh.com"));
    assert(sftp_list_has("aes128-ctr,aes192-ctr,aes256-ctr", "aes256-ctr"));
    assert(!sftp_list_has("aes128-ctr,aes192-ctr", "aes256-ctr"));
}

static void test_pick_algo(void) {
    char out[64];
    /* First token of `theirs` that appears in `ours` wins. */
    assert(sftp_pick_algo("aes256-ctr,aes128-ctr", "aes128-ctr", out, sizeof out));
    assert(!strcmp(out, "aes128-ctr"));
    /* Server order decides when both are offered. */
    assert(sftp_pick_algo("aes128-ctr,aes256-ctr", "aes256-ctr,aes128-ctr", out, sizeof out));
    assert(!strcmp(out, "aes128-ctr"));
    assert(!sftp_pick_algo("x,y", "z", out, sizeof out));
    assert(!sftp_pick_algo("", "z", out, sizeof out));
    assert(!sftp_pick_algo("x", "", out, sizeof out));
}

static void test_x25519(void) {
    /* RFC 7748 section 6.1, scalars reversed for BearSSL's big-endian form. */
    unsigned char a_le[32], a_priv[32], pub[32], exp_pub[32];
    unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", a_le, 32);
    for (int i = 0; i < 32; i++) a_priv[i] = a_le[31 - i];
    assert(sftp_x25519_public(pub, a_priv) == 32);
    unhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", exp_pub, 32);
    assert(!memcmp(pub, exp_pub, 32));

    unsigned char b_le[32], b_priv[32], b_pub[32];
    unhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb", b_le, 32);
    for (int i = 0; i < 32; i++) b_priv[i] = b_le[31 - i];
    assert(sftp_x25519_public(b_pub, b_priv) == 32);

    /* Shared secret: both directions agree and match the RFC value. */
    unsigned char k[32], k2[32], exp_k[32];
    assert(sftp_x25519_shared(k, b_pub, 32, a_priv) == 32);
    assert(sftp_x25519_shared(k2, pub, 32, b_priv) == 32);
    unhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", exp_k, 32);
    assert(!memcmp(k, exp_k, 32));
    assert(!memcmp(k2, exp_k, 32));

    /* Wrong point length is rejected (wire form is the 32-byte octet string). */
    assert(sftp_x25519_shared(k, b_pub, 65, a_priv) == 0);
    assert(sftp_x25519_shared(k, b_pub, 31, a_priv) == 0);
}

static void test_exchange_hash(void) {
    /* Pins the component order and string/mpint encodings of RFC 5656
     * section 4 against a precomputed digest. */
    unsigned char got[32], exp[32];
    const unsigned char ic[] = { 1, 2, 3 }, is_[] = { 4, 5 };
    const unsigned char ks[] = { 9, 8, 7 }, qc[] = { 0xAA, 0xBB }, qs[] = { 0xCC };
    const unsigned char k[] = { 0x7F, 0x01 };
    sftp_exchange_hash(got, "SSH-2.0-garlic_test", "SSH-2.0-testserver",
                       ic, 3, is_, 2, ks, 3, qc, 2, qs, 1, k, 2);
    unhex("3c7b2730b179b086e3f395a8da18f260088d068ea3cf10b35a3a8296814f9251", exp, 32);
    assert(!memcmp(got, exp, 32));
}

static void test_derive_hash(void) {
    unsigned char H[32], k[2] = { 0x7F, 0x01 }, out[33], exp[32];
    for (int i = 0; i < 32; i++) H[i] = (unsigned char)(i + 1);
    /* Initial KEX: session_id == H. */
    assert(sftp_derive_hash(k, 2, H, H, 'A', out, 16) == 0);
    unhex("1f17d51e317f9d34448001a167fa80b267bf999060fcfba195f77e34b1ee4a1d", exp, 32);
    assert(!memcmp(out, exp, 16));
    /* Full 32-byte output matches the whole digest. */
    assert(sftp_derive_hash(k, 2, H, H, 'A', out, 32) == 0);
    assert(!memcmp(out, exp, 32));
    /* Output larger than the digest is rejected. */
    assert(sftp_derive_hash(k, 2, H, H, 'A', out, 33) == -1);
    /* Different letters derive different keys. */
    assert(sftp_derive_hash(k, 2, H, H, 'B', out, 32) == 0);
    assert(memcmp(out, exp, 32) != 0);
    /* Rekey: a different session_id must change the derived key. */
    unsigned char sid[32];
    for (int i = 0; i < 32; i++) sid[i] = (unsigned char)(0x40 + i);
    assert(sftp_derive_hash(k, 2, H, sid, 'A', out, 32) == 0);
    assert(memcmp(out, exp, 32) != 0);
}

/* OpenSSL-generated vectors over H = 0x01..0x20. */
#define RSA_BLOB_HEX \
    "000000077373682d727361000000030100010000010100cdd03558933d5a80f816af4edc0014" \
    "7368a5c8beccff8a13523a9cec528048da0eab5d79c81eeacd340a3d913ab743b472d4b96f18" \
    "49f939f6e86261ecb3a7310af2039046ae808b62e1aef830c71b20792eddf76e32090e4b5594" \
    "a0751b4e02f528145f53456b12e68e19d7a6b31d27c30777821db17fcb2f2b3b65cb8cf666d5" \
    "a0674019a844aa348f2b2c7fdc780a73bc4e747da1a9d892db311b14e5a375b1715e958dba63" \
    "06d91273e4cf46fef5c761c282952ffd5b3333f529ca3eff8ff2a95b381cd16e1d9a9fe82238" \
    "2b7c43acc9c8520275676840cf7155ad3d13092a1ebf16acabda66547899e413e35950807a01" \
    "58d9fcfa38af9ac4e488fcb125"
#define EC_BLOB_HEX \
    "0000001365636473612d736861322d6e69737470323536000000086e69737470323536" \
    "00000041046179011b41ee3727c013dcf4865df2120d7c1ef2cbbaa202289a02cf6d660e6d1" \
    "620f6e84bd445e83f29452b5ae189f0be7b28ce9826b389517995241af837fa"
/* ssh-rsa: RFC 4253 §6.6 RSASSA-PKCS1-v1_5 with SHA-1 DigestInfo over H.
 * Generated with: openssl dgst -sha1 -sign rsa.pem h.bin */
#define RSA_SHA1_SIG_HEX \
    "8af882922b6d2e413f8abfc0dde6014a91b966b5a1e1832a4cd247f6e4ed1326fd375cebc497" \
    "63ee1920e18f3f2437d14e11d3bbfd0a3e5b1c1845319f8789c272afaa4fd5e2aeee759ce1df" \
    "e900a905a6b347e83890a56a814ab6d0e9f95d96189c89ecd62de071e0cc603f1a83bb7d17b7" \
    "2074c2fadfd59da02a34bce3d0710f61cb39677abc7df2c635763989451d8db754a16bd5f49f" \
    "51613d8183fbb61a741e56c7afca4d157ea08844ad2284085035c8f0120747bc4cb2d8852844" \
    "846757026a98e03ba827c5fda9a1f74836c8c601f40dcece03ad5879011fa38b1997db7d3272" \
    "a08a61720a66287c04ddec219ff1f53ffbd1a59f5ba27ca98b032432"
/* rsa-sha2-256: PKCS#1 v1.5 DigestInfo signature over sha256(H).
 * Generated with: openssl dgst -sha256 -sign rsa.pem h.bin */
#define RSA_SHA256_SIG_HEX \
    "07add64e5b400b5b674d5eef8a726215fe653b64a5375730e700d6cba005cacf59259a87a964" \
    "58363f41204c56f4501ebc25910b44e34f89c93f5ddc4a2a1200d036ae7f640a2722c2abf021" \
    "f64a353d8f828e2b55ecc1f981da9da5c64bf79c5539bd5c7482931fe96750736b25ec7f5f96" \
    "3333fc79b19974af078767daefc6d7be6db440ace0bcbc091ef90d9628ab3d3b86512999cb0e" \
    "514be864899c29ba4a1bfab7a1bc06f6d29f2fe4a15a7b5072987c29be02f47b058ae0e2290a" \
    "8c796400650c7952f7401c06f40e8351e0ce970758402ebfca5c6b6d46258c036480f7365de7" \
    "46400ff023e2ddc05c2a726cad372de6477cb4a409c580242bf51cc8"
/* rsa-sha2-512: PKCS#1 v1.5 DigestInfo signature over sha512(H).
 * Generated with: openssl dgst -sha512 -sign rsa.pem h.bin */
#define RSA_SHA512_SIG_HEX \
    "92a58482360ed4415955ca450c99890e1064b42b1ad678eaa8ed561240c6e6605362ad772691" \
    "b79010ba000d450a3d8b1e93d44c374348ad7b8d38f4e89c3e7d72f40ed9fa6461e62c7caf0c" \
    "52c8c94797699051a9c9db8ac9f4ce8b77c5c5e6046abd6645def94097e1bf0942e94baf3e82" \
    "07f81447af2ee87ff6492f336c3a097e40e5559a9396dbcef19f47e1413d1e71712e6d316871" \
    "cb4181a1e0238124d93daa3d41f587c06807642c3c178c8e4c70794b55d263158945c3ad15d4" \
    "341fae6c8da7de287f7ad1c0d2916d66af2650e18e0963d2ed3270ae6fe71aeb53f487f8732d" \
    "8d270f6458d4ff701b9c39e61a10d9378da774f07f826a2e9dbc1bd2"
/* ecdsa-sha2-nistp256: signature is mpint r || mpint s over SHA256(H).
 * Generated with: openssl pkeyutl -sign -inkey ec.pem -in <sha256-of-h.bin> */
#define EC_SIG_HEX \
    "0000002009fec00a82b5b5f6fb34d23a79557662ec1e9a1a3c59589169a6527a9fa7ace7" \
    "00000020447d5e91c59cd1fb86a459803e486f16e66c935f5c58cd1714708e88bd26bcca"

static void test_verify_host_key(void) {
    unsigned char H[32];
    for (int i = 0; i < 32; i++) H[i] = (unsigned char)(i + 1);
    unsigned char blob[512], sig[512];
    char alg[64], err[128];

    /* ssh-rsa: RFC 4253 §6.6 RSASSA-PKCS1-v1_5 with SHA-1 DigestInfo over H. */
    size_t bn = unhex(RSA_BLOB_HEX, blob, sizeof blob);
    size_t sn = unhex(RSA_SHA1_SIG_HEX, sig, sizeof sig);
    assert(sftp_verify_host_key(blob, bn, "ssh-rsa", H, sig, sn,
                                alg, sizeof alg, err, sizeof err) == 1);
    assert(!strcmp(alg, "ssh-rsa"));
    assert(sftp_verify_host_key(blob, bn, "rsa-sha2-256", H, sig, sn,
                                alg, sizeof alg, err, sizeof err) == 0);
    sig[0] ^= 0xff; /* tamper -> reject */
    assert(sftp_verify_host_key(blob, bn, "ssh-rsa", H, sig, sn,
                                alg, sizeof alg, err, sizeof err) == 0);
    sig[0] ^= 0xff;

    /* rsa-sha2-256: same key, signature over SHA256(H) with DigestInfo. */
    sn = unhex(RSA_SHA256_SIG_HEX, sig, sizeof sig);
    assert(sftp_verify_host_key(blob, bn, "rsa-sha2-256", H, sig, sn,
                                alg, sizeof alg, err, sizeof err) == 1);
    assert(!strcmp(alg, "rsa-sha2-256"));
    /* The sha256 signature must not verify as ssh-rsa (SHA1) or rsa-sha2-512. */
    assert(sftp_verify_host_key(blob, bn, "ssh-rsa", H, sig, sn,
                                alg, sizeof alg, err, sizeof err) == 0);
    assert(sftp_verify_host_key(blob, bn, "rsa-sha2-512", H, sig, sn,
                                alg, sizeof alg, err, sizeof err) == 0);

    /* rsa-sha2-512: same key, signature over SHA512(H) with DigestInfo. */
    sn = unhex(RSA_SHA512_SIG_HEX, sig, sizeof sig);
    assert(sftp_verify_host_key(blob, bn, "rsa-sha2-512", H, sig, sn,
                                alg, sizeof alg, err, sizeof err) == 1);
    assert(!strcmp(alg, "rsa-sha2-512"));
    assert(sftp_verify_host_key(blob, bn, "rsa-sha2-256", H, sig, sn,
                                alg, sizeof alg, err, sizeof err) == 0);
    assert(sftp_verify_host_key(blob, bn, "ssh-rsa", H, sig, sn,
                                alg, sizeof alg, err, sizeof err) == 0);

    /* ecdsa-sha2-nistp256: signature is mpint r || mpint s over SHA256(H). */
    bn = unhex(EC_BLOB_HEX, blob, sizeof blob);
    sn = unhex(EC_SIG_HEX, sig, sizeof sig);
    assert(sftp_verify_host_key(blob, bn, "ecdsa-sha2-nistp256", H, sig, sn,
                                alg, sizeof alg, err, sizeof err) == 1);
    assert(!strcmp(alg, "ecdsa-sha2-nistp256"));
    sig[0] ^= 0xff; /* tamper -> reject */
    assert(sftp_verify_host_key(blob, bn, "ecdsa-sha2-nistp256", H, sig, sn,
                                alg, sizeof alg, err, sizeof err) == 0);
    sig[0] ^= 0xff;

    /* Blob/signature algorithm mismatch is rejected. */
    assert(sftp_verify_host_key(blob, bn, "ssh-rsa", H, sig, sn,
                                alg, sizeof alg, err, sizeof err) == 0);
    /* Unsupported algorithm. */
    bn = unhex(RSA_BLOB_HEX, blob, sizeof blob);
    sn = unhex(RSA_SHA1_SIG_HEX, sig, sizeof sig);
    assert(sftp_verify_host_key(blob, bn, "ssh-ed25519", H, sig, sn,
                                alg, sizeof alg, err, sizeof err) == 0);
    /* Malformed blob. */
    assert(sftp_verify_host_key(blob, 2, "ssh-rsa", H, sig, sn,
                                alg, sizeof alg, err, sizeof err) == 0);
}

int main(void) {
    test_packet_pad();
    test_b64();
    test_mpint();
    test_list_has();
    test_pick_algo();
    test_x25519();
    test_exchange_hash();
    test_derive_hash();
    test_verify_host_key();
    printf("sftp_test: all tests passed\n");
    return 0;
}