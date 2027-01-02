/* Host unit tests for ssh_rekey() in src/CMP/sftp.c (PLAN item 5).
 *
 * Includes sftp.c directly so the static rekey internals are reachable, and
 * drives ssh_rekey() twice against an in-process mock SSH server over a
 * socketpair. The mock server speaks the same aes256-ctr + EtM dialect using
 * sftp.c's own packet helpers, signs every exchange hash with a fixed
 * ecdsa-sha2-nistp256 host key, and derives fresh keys each round exactly
 * like the client. The test verifies:
 *   - both rekey rounds complete without error (no crash),
 *   - fresh IV/key vectors are derived each round and all differ between
 *     rounds,
 *   - the client applies exactly the vectors the server derived (mutual
 *     MAC-verified traffic in round 2 proves the AES/MAC keys rotated too),
 *   - session_id from the initial KEX is preserved (reused, not replaced).
 *
 * Compile (build/libbearssl.a comes from `make`, the bearssl target):
 *   cc -D_DEFAULT_SOURCE -std=gnu11 -Wall -Wextra -Isrc -Isrc/CMP \
 *      -Ithird_party/bearssl/inc tests/sftp_rekey_test.c \
 *      build/libbearssl.a -lpthread -o /tmp/sftp_rekey_test
 *   /tmp/sftp_rekey_test
 */
#include "../src/CMP/sftp.c"

#include <assert.h>
#include <pthread.h>

/* Host-provided TCP connect stub: the mock server uses a socketpair. */
int gdrive_host_tcp_connect(const char *host, int port, char *err, size_t err_sz) {
    (void)host; (void)port; (void)err; (void)err_sz;
    return -1;
}

#define MOCK_BANNER "SSH-2.0-garlic_mock_rekey_server"
#define MOCK_ROUNDS 2

/* One rekey round's derived key/IV vectors, RFC 4253 §7.2 letters A-F. */
typedef struct {
    unsigned char A[16], B[16];
    unsigned char C[32], D[32], E[32], F[32];
} round_keys_t;

typedef struct {
    sftp_session_t srv;
    unsigned char srv_cookie[16];
    unsigned char host_d[32];
    unsigned char host_q[65];
    unsigned char host_blob[512];
    size_t host_blob_len;
    round_keys_t rounds[MOCK_ROUNDS];
    pthread_mutex_t lock;
    int done;
    int ok;
    char err[256];
} mock_t;

static void derive_vectors(const unsigned char k[32], const unsigned char H[32],
                           const unsigned char session_id[32], round_keys_t *rk) {
    assert(sftp_derive_hash(k, 32, H, session_id, 'A', rk->A, 16) == 0);
    assert(sftp_derive_hash(k, 32, H, session_id, 'B', rk->B, 16) == 0);
    assert(sftp_derive_hash(k, 32, H, session_id, 'C', rk->C, 32) == 0);
    assert(sftp_derive_hash(k, 32, H, session_id, 'D', rk->D, 32) == 0);
    assert(sftp_derive_hash(k, 32, H, session_id, 'E', rk->E, 32) == 0);
    assert(sftp_derive_hash(k, 32, H, session_id, 'F', rk->F, 32) == 0);
}

/* Server send side mirrors the client's s2c state (D/B/F) and vice versa. */
static void apply_server_keys(sftp_session_t *s, const round_keys_t *rk) {
    br_aes_ct_ctr_init(&s->aes_c2s, rk->D, 32);
    memcpy(s->ctr_c2s, rk->B, 16);
    br_hmac_key_init(&s->mac_c2s, &br_sha256_vtable, rk->F, 32);
    br_aes_ct_ctr_init(&s->aes_s2c, rk->C, 32);
    memcpy(s->ctr_s2c, rk->A, 16);
    br_hmac_key_init(&s->mac_s2c, &br_sha256_vtable, rk->E, 32);
}

static size_t build_server_kexinit(unsigned char *out, size_t cap,
                                   const unsigned char cookie[16]) {
    sftp_w_t w;
    w_init(&w, out, cap);
    w_u8(&w, SSH_MSG_KEXINIT);
    w_raw(&w, cookie, 16);
    w_cstr(&w, "curve25519-sha256");
    w_cstr(&w, "ecdsa-sha2-nistp256");
    w_cstr(&w, "aes256-ctr");
    w_cstr(&w, "aes256-ctr");
    w_cstr(&w, "hmac-sha2-256-etm@openssh.com,hmac-sha2-256");
    w_cstr(&w, "hmac-sha2-256-etm@openssh.com,hmac-sha2-256");
    w_cstr(&w, "none");
    w_cstr(&w, "none");
    w_cstr(&w, "");
    w_cstr(&w, "");
    w_u8(&w, 0);
    w_u32(&w, 0);
    if (w.err) return 0;
    return w.len;
}

/* Encode a 32-byte big-endian value as an SSH mpint (parse_mpint_slice
 * rejects a set high bit, so prepend 0x00 when needed). */
static size_t mpint_enc32(unsigned char *out, size_t cap, const unsigned char v[32]) {
    size_t start = 0;
    while (start < 31 && v[start] == 0) start++;
    int need_zero = (v[start] & 0x80) != 0;
    size_t n = (32 - start) + (need_zero ? 1 : 0);
    if (cap < 4 + n) return 0;
    wr32(out, (uint32_t)n);
    unsigned char *p = out + 4;
    if (need_zero) *p++ = 0;
    memcpy(p, v + start, 32 - start);
    return 4 + n;
}

static void *server_thread(void *arg) {
    mock_t *m = arg;
    sftp_session_t *s = &m->srv;
    unsigned char is_buf[1024];
    size_t is_len = build_server_kexinit(is_buf, sizeof(is_buf), m->srv_cookie);
    unsigned char ic[4096];
    size_t ic_len;
    char *err = m->err;
    size_t err_sz = sizeof(m->err);

    if (!is_len) goto fail;
    for (int round = 0; round < MOCK_ROUNDS; round++) {
        const unsigned char *p;
        size_t plen;

        /* 1. Client KEXINIT (this is I_C for the exchange hash). */
        if (ssh_recv_pkt(s, &p, &plen, err, err_sz) < 0) goto fail;
        if (plen < 1 || p[0] != SSH_MSG_KEXINIT) {
            snprintf(err, err_sz, "round %d: expected client KEXINIT", round);
            goto fail;
        }
        if (plen > sizeof(ic)) goto fail;
        memcpy(ic, p, plen);
        ic_len = plen;

        /* 2. Our KEXINIT (I_S). */
        if (ssh_send_pkt(s, is_buf, is_len, err, err_sz) < 0) goto fail;

        /* 3. Client ECDH_INIT. */
        if (ssh_recv_pkt(s, &p, &plen, err, err_sz) < 0) goto fail;
        if (plen < 1 || p[0] != SSH_MSG_KEX_ECDH_INIT) {
            snprintf(err, err_sz, "round %d: expected ECDH_INIT", round);
            goto fail;
        }
        sftp_r_t r = { p + 1, plen - 1, 0 };
        const unsigned char *q_c;
        uint32_t q_c_len;
        if (r_str(&r, &q_c, &q_c_len) < 0 || q_c_len != 32) {
            snprintf(err, err_sz, "round %d: malformed ECDH_INIT", round);
            goto fail;
        }
        unsigned char q_c_copy[32];
        memcpy(q_c_copy, q_c, 32);

        /* 4. Ephemeral server X25519 key and shared secret. */
        unsigned char priv_le[32], priv_be[32], q_s[32], k[32];
        arc4random_buf(priv_le, sizeof(priv_le));
        priv_le[0] &= 248;
        priv_le[31] &= 127;
        priv_le[31] |= 64;
        for (int i = 0; i < 32; i++) priv_be[i] = priv_le[31 - i];
        sftp_wipe(priv_le, sizeof(priv_le));
        if (sftp_x25519_public(q_s, priv_be) != 32) {
            sftp_wipe(priv_be, sizeof(priv_be));
            snprintf(err, err_sz, "round %d: X25519 public failed", round);
            goto fail;
        }
        if (sftp_x25519_shared(k, q_c_copy, 32, priv_be) != 32) {
            sftp_wipe(priv_be, sizeof(priv_be));
            snprintf(err, err_sz, "round %d: X25519 shared failed", round);
            goto fail;
        }
        sftp_wipe(priv_be, sizeof(priv_be));

        /* 5. Exchange hash over the same inputs the client uses. */
        unsigned char H[32];
        sftp_exchange_hash(H, SSH_CLIENT_BANNER, s->server_banner,
                           ic, ic_len, is_buf, is_len,
                           m->host_blob, m->host_blob_len,
                           q_c_copy, 32, q_s, 32, k, 32);

        /* 6. Sign SHA256(H) with the fixed ecdsa-sha2-nistp256 host key. */
        unsigned char digest[32], raw[64];
        br_sha256_context ctx;
        br_sha256_init(&ctx);
        br_sha256_update(&ctx, H, 32);
        br_sha256_out(&ctx, digest);
        br_ec_private_key sk = { BR_EC_secp256r1, m->host_d, 32 };
        if (br_ecdsa_i31_sign_raw(&br_ec_p256_m31, &br_sha256_vtable,
                                  digest, &sk, raw) != 64) {
            snprintf(err, err_sz, "round %d: host-key sign failed", round);
            goto fail;
        }
        unsigned char sigmp[160];
        size_t sigmp_off = 0;
        size_t sigmp_r = mpint_enc32(sigmp + sigmp_off, sizeof(sigmp) - sigmp_off, raw);
        if (!sigmp_r) goto fail;
        sigmp_off += sigmp_r;
        size_t sigmp_s = mpint_enc32(sigmp + sigmp_off, sizeof(sigmp) - sigmp_off, raw + 32);
        if (!sigmp_s) goto fail;
        size_t sigmp_len = sigmp_off + sigmp_s;
        unsigned char env[256];
        sftp_w_t we;
        w_init(&we, env, sizeof(env));
        w_cstr(&we, "ecdsa-sha2-nistp256");
        w_str(&we, sigmp, sigmp_len);
        if (we.err) goto fail;

        /* 7. ECDH_REPLY. */
        unsigned char reply[2048];
        sftp_w_t w;
        w_init(&w, reply, sizeof(reply));
        w_u8(&w, SSH_MSG_KEX_ECDH_REPLY);
        w_str(&w, m->host_blob, m->host_blob_len);
        w_str(&w, q_s, 32);
        w_str(&w, env, we.len);
        if (w.err) goto fail;
        if (ssh_send_pkt(s, reply, w.len, err, err_sz) < 0) goto fail;

        /* 8. Client NEWKEYS. */
        if (ssh_recv_pkt(s, &p, &plen, err, err_sz) < 0) goto fail;
        if (plen != 1 || p[0] != SSH_MSG_NEWKEYS) {
            snprintf(err, err_sz, "round %d: expected client NEWKEYS", round);
            goto fail;
        }

        /* 9. Derive fresh vectors and publish them before NEWKEYS goes on
         *    the wire, so the client can compare against them. */
        derive_vectors(k, H, s->session_id, &m->rounds[round]);
        pthread_mutex_lock(&m->lock);
        pthread_mutex_unlock(&m->lock); /* publish; readers take the lock */

        /* 10. Our NEWKEYS still rides the old keys, then we switch. */
        unsigned char nk = SSH_MSG_NEWKEYS;
        if (ssh_send_pkt(s, &nk, 1, err, err_sz) < 0) goto fail;
        apply_server_keys(s, &m->rounds[round]);

        sftp_wipe(k, sizeof(k));
        sftp_wipe(digest, sizeof(digest));
        sftp_wipe(raw, sizeof(raw));
    }
    m->done = 1;
    m->ok = 1;
    return NULL;
fail:
    m->done = 1;
    m->ok = 0;
    return NULL;
}

int main(void) {
    static sftp_session_t cli;
    static mock_t m;
    char err[256] = {0};

    pthread_mutex_init(&m.lock, NULL);

    /* Fixed ecdsa-sha2-nistp256 host key: d is a fixed test scalar, Q = d*G. */
    for (int i = 0; i < 32; i++) m.host_d[i] = (unsigned char)(i * 7 + 3);
    br_ec_private_key sk = { BR_EC_secp256r1, m.host_d, 32 };
    br_ec_public_key pk = { BR_EC_secp256r1, m.host_q, 65 };
    assert(br_ec_compute_pub(&br_ec_p256_m31, &pk, m.host_q, &sk) == 65);
    {
        sftp_w_t w;
        w_init(&w, m.host_blob, sizeof(m.host_blob));
        w_cstr(&w, "ecdsa-sha2-nistp256");
        w_cstr(&w, "nistp256");
        /* Q starts with 0x04 (high bit clear), so no 0x00 mpint prefix. */
        w_u32(&w, 65);
        w_raw(&w, m.host_q, 65);
        assert(!w.err);
        m.host_blob_len = w.len;
    }

    /* Initial (pre-rekey) keys: deterministic from fixed K0/H0. */
    unsigned char K0[32], H0[32], qc0[32], qs0[32];
    const unsigned char ic0[] = "mock-initial-client-kexinit";
    const unsigned char is0[] = "mock-initial-server-kexinit";
    for (int i = 0; i < 32; i++) {
        K0[i] = (unsigned char)(0xA0 + i);
        qc0[i] = (unsigned char)i;
        qs0[i] = (unsigned char)(63 - i);
    }
    sftp_exchange_hash(H0, SSH_CLIENT_BANNER, MOCK_BANNER,
                       ic0, sizeof(ic0) - 1, is0, sizeof(is0) - 1,
                       m.host_blob, m.host_blob_len,
                       qc0, 32, qs0, 32, K0, 32);
    round_keys_t init_keys;
    derive_vectors(K0, H0, H0, &init_keys);

    /* Client session as if the initial KEX had completed. */
    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    cli.fd = sv[0];
    cli.encrypted_c2s = cli.encrypted_s2c = 1;
    cli.etm_c2s = cli.etm_s2c = 1;
    cli.seq_c2s = cli.seq_s2c = 0;
    br_aes_ct_ctr_init(&cli.aes_c2s, init_keys.C, 32);
    memcpy(cli.ctr_c2s, init_keys.A, 16);
    br_hmac_key_init(&cli.mac_c2s, &br_sha256_vtable, init_keys.E, 32);
    br_aes_ct_ctr_init(&cli.aes_s2c, init_keys.D, 32);
    memcpy(cli.ctr_s2c, init_keys.B, 16);
    br_hmac_key_init(&cli.mac_s2c, &br_sha256_vtable, init_keys.F, 32);
    memcpy(cli.session_id, H0, 32);
    snprintf(cli.hostkey_alg, sizeof(cli.hostkey_alg), "%s", "ecdsa-sha2-nistp256");
    snprintf(cli.server_banner, sizeof(cli.server_banner), "%s", MOCK_BANNER);
    for (int i = 0; i < 16; i++) cli.cookie[i] = (unsigned char)(0x10 + i);

    /* Mock server mirrors the same initial state. */
    m.srv.fd = sv[1];
    m.srv.encrypted_c2s = m.srv.encrypted_s2c = 1;
    m.srv.etm_c2s = m.srv.etm_s2c = 1;
    m.srv.seq_c2s = m.srv.seq_s2c = 0;
    apply_server_keys(&m.srv, &init_keys);
    memcpy(m.srv.session_id, H0, 32);
    snprintf(m.srv.server_banner, sizeof(m.srv.server_banner), "%s", MOCK_BANNER);
    for (int i = 0; i < 16; i++) m.srv_cookie[i] = (unsigned char)(0xC0 + i);

    pthread_t tid;
    assert(pthread_create(&tid, NULL, server_thread, &m) == 0);

    unsigned char prev_c2s[16], prev_s2c[16];
    memcpy(prev_c2s, init_keys.A, 16);
    memcpy(prev_s2c, init_keys.B, 16);
    for (int round = 0; round < MOCK_ROUNDS; round++) {
        if (ssh_rekey(&cli, NULL, 0, err, sizeof(err)) != 0) {
            fprintf(stderr, "sftp_rekey_test: rekey round %d failed: %s\n",
                    round, err);
            return 1;
        }
        /* session_id from the initial KEX must be reused, not replaced. */
        assert(!memcmp(cli.session_id, H0, 32));
        pthread_mutex_lock(&m.lock);
        round_keys_t rk = m.rounds[round];
        pthread_mutex_unlock(&m.lock);
        /* The client applied exactly the vectors the server derived. */
        assert(!memcmp(cli.ctr_c2s, rk.A, 16));
        assert(!memcmp(cli.ctr_s2c, rk.B, 16));
        /* Fresh vectors each round. */
        assert(memcmp(cli.ctr_c2s, prev_c2s, 16) != 0);
        assert(memcmp(cli.ctr_s2c, prev_s2c, 16) != 0);
        memcpy(prev_c2s, cli.ctr_c2s, 16);
        memcpy(prev_s2c, cli.ctr_s2c, 16);
    }

    assert(pthread_join(tid, NULL) == 0);
    if (!m.ok) {
        fprintf(stderr, "sftp_rekey_test: mock server failed: %s\n", m.err);
        return 1;
    }
    assert(m.done);

    /* All six derived vectors differ between the two rounds. */
    const unsigned char *a0 = (const unsigned char *)&m.rounds[0];
    const unsigned char *a1 = (const unsigned char *)&m.rounds[1];
    assert(memcmp(a0, a1, sizeof(round_keys_t)) != 0);
    for (size_t off = 0; off < sizeof(round_keys_t); off += 16)
        assert(memcmp(a0 + off, a1 + off, 16) != 0);

    /* Host-key algorithm survived both rekeys. */
    assert(!strcmp(cli.hostkey_alg, "ecdsa-sha2-nistp256"));

    printf("sftp_rekey_test: all tests passed\n");
    return 0;
}