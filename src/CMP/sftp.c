/* SSH-2 transport + SFTP v3 client for Garlic SaveMgr.
 *
 * Implements the public contract in src/CMP/sftp.h and the internal test
 * codec/crypto seam in src/CMP/internal/sftp_codec.h using BearSSL only.
 */
#include "sftp.h"
#include "internal/sftp_codec.h"
#include "gdrive_direct.h"
#include "json_escape.h"

#include <bearssl.h>
#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

/* ---- Protocol constants -------------------------------------------------- */

#define SSH_CLIENT_BANNER "SSH-2.0-garlic_savemgr"

#define SSH_MSG_DISCONNECT                1
#define SSH_MSG_IGNORE                    2
#define SSH_MSG_UNIMPLEMENTED             3
#define SSH_MSG_DEBUG                     4
#define SSH_MSG_SERVICE_REQUEST           5
#define SSH_MSG_SERVICE_ACCEPT            6
#define SSH_MSG_KEXINIT                  20
#define SSH_MSG_NEWKEYS                  21
#define SSH_MSG_KEX_ECDH_INIT            30
#define SSH_MSG_KEX_ECDH_REPLY           31
#define SSH_MSG_USERAUTH_REQUEST         50
#define SSH_MSG_USERAUTH_FAILURE         51
#define SSH_MSG_USERAUTH_SUCCESS         52
#define SSH_MSG_USERAUTH_BANNER          53
#define SSH_MSG_USERAUTH_INFO_REQUEST    54
#define SSH_MSG_USERAUTH_INFO_RESPONSE   61
#define SSH_MSG_GLOBAL_REQUEST           80
#define SSH_MSG_REQUEST_FAILURE          82
#define SSH_MSG_CHANNEL_OPEN             90
#define SSH_MSG_CHANNEL_OPEN_CONF        91
#define SSH_MSG_CHANNEL_OPEN_FAIL        92
#define SSH_MSG_CHANNEL_WINDOW_ADJUST    93
#define SSH_MSG_CHANNEL_DATA             94
#define SSH_MSG_CHANNEL_EXTENDED_DATA    95
#define SSH_MSG_CHANNEL_EOF              96
#define SSH_MSG_CHANNEL_CLOSE            97
#define SSH_MSG_CHANNEL_REQUEST          98
#define SSH_MSG_CHANNEL_SUCCESS          99
#define SSH_MSG_CHANNEL_FAILURE         100

#define SSH_DISCONNECT_BY_APPLICATION    11

#define SSH_FXP_INIT                      1
#define SSH_FXP_VERSION                   2
#define SSH_FXP_OPEN                      3
#define SSH_FXP_CLOSE                     4
#define SSH_FXP_WRITE                     6
#define SSH_FXP_OPENDIR                  11
#define SSH_FXP_READDIR                  12
#define SSH_FXP_MKDIR                    14
#define SSH_FXP_STAT                     17
#define SSH_FXP_STATUS                  101
#define SSH_FXP_HANDLE                  102
#define SSH_FXP_NAME                    104
#define SSH_FXP_ATTRS                   105

#define SSH_FX_OK                         0
#define SSH_FX_EOF                        1
#define SSH_FX_NO_SUCH_FILE               2
#define SSH_FX_PERMISSION_DENIED          3
#define SSH_FX_FAILURE                    4

#define SSH_FXF_WRITE            0x00000002U
#define SSH_FXF_CREAT            0x00000008U
#define SSH_FXF_TRUNC            0x00000010U

#define SSH_FILEXFER_ATTR_SIZE        0x00000001U
#define SSH_FILEXFER_ATTR_UIDGID      0x00000002U
#define SSH_FILEXFER_ATTR_PERMISSIONS 0x00000004U
#define SSH_FILEXFER_ATTR_ACMODTIME   0x00000008U
#define SSH_FILEXFER_ATTR_EXTENDED    0x80000000U

#define SFTP_IFMT   0170000U
#define SFTP_IFDIR  0040000U

#define SFTP_IO_TIMEOUT_SEC    60
#define SFTP_MAX_PKT_SIZE      (64U * 1024U)
#define SFTP_WRITE_CHUNK       (16U * 1024U)
#define SFTP_LOCAL_WINDOW      (2U * 1024U * 1024U)
#define SFTP_LOCAL_MAXPKT      (32U * 1024U)
#define SFTP_CHAN_BUF_MAX      (128U * 1024U)

static const char *KEX_ALGS     = "curve25519-sha256,curve25519-sha256@libssh.org";
static const char *HOSTKEY_ALGS = "ecdsa-sha2-nistp256,rsa-sha2-256,rsa-sha2-512,ssh-rsa";
static const char *CIPHER_ALGS  = "aes256-ctr,aes192-ctr,aes128-ctr";
static const char *MAC_ALGS     = "hmac-sha2-256-etm@openssh.com,hmac-sha2-256";
static const char *COMP_ALGS    = "none";

/* ---- Session state ------------------------------------------------------- */

struct sftp_session {
    int fd;
    int encrypted_c2s;
    int encrypted_s2c;
    int etm_c2s;
    int etm_s2c;

    uint32_t seq_c2s;
    uint32_t seq_s2c;

    br_aes_ct_ctr_keys aes_c2s;
    br_aes_ct_ctr_keys aes_s2c;
    unsigned char ctr_c2s[16];
    unsigned char ctr_s2c[16];
    br_hmac_key_context mac_c2s;
    br_hmac_key_context mac_s2c;

    unsigned char session_id[32];
    char hostkey_alg[64];
    char fingerprint[128];
    unsigned char cookie[16];
    char server_banner[256];

    uint32_t local_chan;
    uint32_t remote_chan;
    uint32_t local_window;
    uint32_t remote_window;
    uint32_t remote_maxpkt;
    int chan_open;
    int chan_eof;

    uint32_t sftp_version;
    uint32_t next_req_id;

    unsigned char *chan_buf;
    size_t chan_len;
    size_t chan_off;
    size_t chan_cap;

    unsigned char pkt_in[SFTP_MAX_PKT_SIZE + 512];
    unsigned char pkt_out[SFTP_MAX_PKT_SIZE + 512];
};

/* ---- Utility helpers ----------------------------------------------------- */

static void set_err(char *err, size_t err_sz, const char *fmt, ...) {
    if (!err || !err_sz) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, err_sz, fmt, ap);
    va_end(ap);
}

static void sftp_wipe(void *p, size_t n) {
    volatile unsigned char *v = (volatile unsigned char *)p;
    while (n--) *v++ = 0;
}

static int sftp_ct_eq(const unsigned char *a, const unsigned char *b, size_t n) {
    unsigned char diff = 0;
    for (size_t i = 0; i < n; i++) diff |= (unsigned char)(a[i] ^ b[i]);
    return diff == 0;
}

static uint32_t rd32(const unsigned char *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |  (uint32_t)p[3];
}

static uint64_t rd64(const unsigned char *p) {
    return ((uint64_t)rd32(p) << 32) | (uint64_t)rd32(p + 4);
}

static void wr32(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v >> 24);
    p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8);
    p[3] = (unsigned char)v;
}

static void wr64(unsigned char *p, uint64_t v) {
    wr32(p, (uint32_t)(v >> 32));
    wr32(p + 4, (uint32_t)v);
}

/* ---- Cursor buffer reader / writer --------------------------------------- */

typedef struct {
    const unsigned char *p;
    size_t len;
    size_t off;
} sftp_r_t;

static int r_bytes(sftp_r_t *r, const unsigned char **out, size_t n) {
    if (n > r->len - r->off) return -1;
    *out = r->p + r->off;
    r->off += n;
    return 0;
}

static int r_u8(sftp_r_t *r, uint8_t *out) {
    const unsigned char *b;
    if (r_bytes(r, &b, 1) < 0) return -1;
    *out = b[0];
    return 0;
}

static int r_u32(sftp_r_t *r, uint32_t *out) {
    const unsigned char *b;
    if (r_bytes(r, &b, 4) < 0) return -1;
    *out = rd32(b);
    return 0;
}

static int r_u64(sftp_r_t *r, uint64_t *out) {
    const unsigned char *b;
    if (r_bytes(r, &b, 8) < 0) return -1;
    *out = rd64(b);
    return 0;
}

static int r_str(sftp_r_t *r, const unsigned char **out, uint32_t *out_len) {
    uint32_t n;
    if (r_u32(r, &n) < 0) return -1;
    if (n > r->len - r->off) return -1;
    *out = r->p + r->off;
    *out_len = n;
    r->off += n;
    return 0;
}

static int r_cstr(sftp_r_t *r, char *out, size_t out_sz) {
    const unsigned char *b;
    uint32_t n;
    if (r_str(r, &b, &n) < 0) return -1;
    if (n >= out_sz) return -1;
    memcpy(out, b, n);
    out[n] = 0;
    return 0;
}

typedef struct {
    unsigned char *p;
    size_t cap;
    size_t len;
    int err;
} sftp_w_t;

static void w_init(sftp_w_t *w, unsigned char *buf, size_t cap) {
    w->p = buf;
    w->cap = cap;
    w->len = 0;
    w->err = 0;
}

static void w_u8(sftp_w_t *w, uint8_t v) {
    if (w->err || w->cap - w->len < 1) { w->err = 1; return; }
    w->p[w->len++] = v;
}

static void w_u32(sftp_w_t *w, uint32_t v) {
    if (w->err || w->cap - w->len < 4) { w->err = 1; return; }
    wr32(w->p + w->len, v);
    w->len += 4;
}

static void w_u64(sftp_w_t *w, uint64_t v) {
    if (w->err || w->cap - w->len < 8) { w->err = 1; return; }
    wr64(w->p + w->len, v);
    w->len += 8;
}

static void w_raw(sftp_w_t *w, const void *data, size_t n) {
    if (w->err || w->cap - w->len < n) { w->err = 1; return; }
    if (n > 0) memcpy(w->p + w->len, data, n);
    w->len += n;
}

static void w_str(sftp_w_t *w, const void *data, size_t n) {
    if (w->err || n > 0xFFFFFFFFU) { w->err = 1; return; }
    w_u32(w, (uint32_t)n);
    w_raw(w, data, n);
}

static void w_cstr(sftp_w_t *w, const char *s) {
    w_str(w, s, strlen(s));
}

/* ---- Exported codec helpers (internal/sftp_codec.h) ---------------------- */

size_t sftp_packet_pad(size_t payload_len) {
    size_t rem = (1 + payload_len) % 8;
    size_t pad = rem ? (8 - rem) : 0;
    if (pad < 4) pad += 8;
    return pad;
}

void sftp_b64(const unsigned char *in, size_t len, char *out) {
    static const char T[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i = 0, o = 0;
    while (i + 3 <= len) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];
        out[o++] = T[(v >> 18) & 63];
        out[o++] = T[(v >> 12) & 63];
        out[o++] = T[(v >> 6) & 63];
        out[o++] = T[v & 63];
        i += 3;
    }
    if (i < len) {
        uint32_t v = (uint32_t)in[i] << 16;
        if (i + 1 < len) v |= (uint32_t)in[i + 1] << 8;
        out[o++] = T[(v >> 18) & 63];
        out[o++] = T[(v >> 12) & 63];
        out[o++] = (i + 1 < len) ? T[(v >> 6) & 63] : '=';
        out[o++] = '=';
    }
    out[o] = 0;
}

static void sftp_b64_nopad(const unsigned char *in, size_t len, char *out) {
    sftp_b64(in, len, out);
    size_t n = strlen(out);
    while (n > 0 && out[n - 1] == '=') out[--n] = 0;
}

size_t sftp_mpint_encode(unsigned char *out, size_t out_sz,
                         const unsigned char *v, size_t len) {
    size_t i = 0;
    while (i < len && v[i] == 0) i++;
    size_t rem = len - i;
    size_t need_zero = (rem > 0 && (v[i] & 0x80)) ? 1 : 0;
    size_t body = rem + need_zero;
    if (out_sz < 4 + body) return 0;
    wr32(out, (uint32_t)body);
    size_t pos = 4;
    if (need_zero) out[pos++] = 0;
    if (rem > 0) memcpy(out + pos, v + i, rem);
    return 4 + body;
}

size_t sftp_mpint_decode(const unsigned char *in, size_t in_len,
                         unsigned char *out, size_t out_sz) {
    if (in_len < 4) return 0;
    uint32_t n = rd32(in);
    if (n > in_len - 4) return 0;
    const unsigned char *p = in + 4;
    if (n > 0 && (p[0] & 0x80)) return 0; /* negative mpint not allowed */
    if (n > 0 && p[0] == 0) {
        p++;
        n--;
    }
    if (n > out_sz) return 0;
    if (n > 0) memcpy(out, p, n);
    return n;
}

int sftp_list_has(const char *list, const char *name) {
    if (!list || !name || !name[0]) return 0;
    size_t nlen = strlen(name);
    const char *p = list;
    while (*p) {
        const char *comma = strchr(p, ',');
        size_t tlen = comma ? (size_t)(comma - p) : strlen(p);
        if (tlen == nlen && memcmp(p, name, nlen) == 0) return 1;
        if (!comma) break;
        p = comma + 1;
    }
    return 0;
}

int sftp_pick_algo(const char *theirs, const char *ours, char *out, size_t out_sz) {
    if (!theirs || !ours || !out || !out_sz) return 0;
    const char *p = theirs;
    while (*p) {
        const char *comma = strchr(p, ',');
        size_t tlen = comma ? (size_t)(comma - p) : strlen(p);
        if (tlen > 0 && tlen < out_sz) {
            memcpy(out, p, tlen);
            out[tlen] = 0;
            if (sftp_list_has(ours, out)) return 1;
        }
        if (!comma) break;
        p = comma + 1;
    }
    out[0] = 0;
    return 0;
}

/* ---- Crypto helpers ------------------------------------------------------ */

static void sha256_update_u32(br_sha256_context *ctx, uint32_t v) {
    unsigned char b[4];
    wr32(b, v);
    br_sha256_update(ctx, b, 4);
}

static void sha256_update_str(br_sha256_context *ctx, const void *data, size_t len) {
    sha256_update_u32(ctx, (uint32_t)len);
    if (len > 0) br_sha256_update(ctx, data, len);
}

static void sha256_update_mpint(br_sha256_context *ctx, const unsigned char *v, size_t len) {
    size_t i = 0;
    while (i < len && v[i] == 0) i++;
    size_t rem = len - i;
    size_t need_zero = (rem > 0 && (v[i] & 0x80)) ? 1 : 0;
    sha256_update_u32(ctx, (uint32_t)(rem + need_zero));
    if (need_zero) {
        unsigned char z = 0;
        br_sha256_update(ctx, &z, 1);
    }
    if (rem > 0) br_sha256_update(ctx, v + i, rem);
}

size_t sftp_x25519_public(unsigned char *q, const unsigned char *priv) {
    if (!q || !priv) return 0;
    return br_ec_c25519_m31.mulgen(q, priv, 32, BR_EC_curve25519);
}

int sftp_x25519_shared(unsigned char *x, const unsigned char *q, size_t q_len,
                       const unsigned char *priv) {
    if (!x || !q || !priv || q_len != 32) return 0;
    memcpy(x, q, 32);
    if (!br_ec_c25519_m31.mul(x, 32, priv, 32, BR_EC_curve25519)) {
        sftp_wipe(x, 32);
        return 0;
    }
    unsigned char acc = 0;
    for (int i = 0; i < 32; i++) acc |= x[i];
    if (acc == 0) return 0; /* RFC 7748: reject low-order peer points */
    return 32;
}

void sftp_exchange_hash(unsigned char out[32], const char *v_c, const char *v_s,
                        const unsigned char *ic, size_t ic_len,
                        const unsigned char *is_, size_t is_len,
                        const unsigned char *k_s, size_t k_s_len,
                        const unsigned char *q_c, size_t q_c_len,
                        const unsigned char *q_s, size_t q_s_len,
                        const unsigned char *k, size_t k_len) {
    br_sha256_context ctx;
    br_sha256_init(&ctx);
    sha256_update_str(&ctx, v_c, strlen(v_c));
    sha256_update_str(&ctx, v_s, strlen(v_s));
    sha256_update_str(&ctx, ic, ic_len);
    sha256_update_str(&ctx, is_, is_len);
    sha256_update_str(&ctx, k_s, k_s_len);
    sha256_update_str(&ctx, q_c, q_c_len);
    sha256_update_str(&ctx, q_s, q_s_len);
    sha256_update_mpint(&ctx, k, k_len);
    br_sha256_out(&ctx, out);
}

int sftp_derive_hash(const unsigned char *k, size_t klen,
                     const unsigned char *H, const unsigned char *session_id,
                     unsigned char letter,
                     unsigned char *out, size_t out_len) {
    if (!k || !H || !session_id || !out || out_len > 32) return -1;
    unsigned char digest[32];
    br_sha256_context ctx;
    br_sha256_init(&ctx);
    sha256_update_mpint(&ctx, k, klen);
    br_sha256_update(&ctx, H, 32);
    br_sha256_update(&ctx, &letter, 1);
    br_sha256_update(&ctx, session_id, 32);
    br_sha256_out(&ctx, digest);
    memcpy(out, digest, out_len);
    sftp_wipe(digest, sizeof(digest));
    return 0;
}

static int parse_mpint_slice(sftp_r_t *r, const unsigned char **out, size_t *out_len) {
    const unsigned char *b;
    uint32_t n;
    if (r_str(r, &b, &n) < 0) return -1;
    if (n > 0 && (b[0] & 0x80)) return -1;
    if (n > 0 && b[0] == 0) {
        b++;
        n--;
    }
    *out = b;
    *out_len = n;
    return 0;
}

int sftp_verify_host_key(const unsigned char *blob, size_t blob_len,
                         const char *sig_alg,
                         const unsigned char *H, const unsigned char *sig,
                         size_t sig_len, char *alg_out, size_t alg_out_sz,
                         char *err, size_t err_sz) {
    if (alg_out && alg_out_sz) alg_out[0] = 0;
    if (!blob || !sig_alg || !H || !sig) {
        set_err(err, err_sz, "Missing host-key verification input");
        return 0;
    }

    sftp_r_t br = { blob, blob_len, 0 };
    char key_type[64];
    if (r_cstr(&br, key_type, sizeof(key_type)) < 0) {
        set_err(err, err_sz, "Malformed host-key blob");
        return 0;
    }

    if (strcmp(sig_alg, "ecdsa-sha2-nistp256") == 0) {
        if (strcmp(key_type, "ecdsa-sha2-nistp256") != 0) {
            set_err(err, err_sz, "Host-key blob type mismatch (%s vs %s)", key_type, sig_alg);
            return 0;
        }
        char curve[32];
        const unsigned char *q;
        uint32_t qlen;
        if (r_cstr(&br, curve, sizeof(curve)) < 0 ||
            strcmp(curve, "nistp256") != 0 ||
            r_str(&br, &q, &qlen) < 0 ||
            br.off != br.len ||
            qlen != 65 || q[0] != 0x04) {
            set_err(err, err_sz, "Malformed ECDSA P-256 host key");
            return 0;
        }

        sftp_r_t sr = { sig, sig_len, 0 };
        const unsigned char *rp, *sp;
        size_t rlen, slen;
        if (parse_mpint_slice(&sr, &rp, &rlen) < 0 ||
            parse_mpint_slice(&sr, &sp, &slen) < 0 ||
            sr.off != sr.len ||
            rlen == 0 || rlen > 32 || slen == 0 || slen > 32) {
            set_err(err, err_sz, "Malformed ECDSA signature");
            return 0;
        }
        unsigned char raw[64] = {0};
        memcpy(raw + (32 - rlen), rp, rlen);
        memcpy(raw + 32 + (32 - slen), sp, slen);

        unsigned char digest[32];
        br_sha256_context ctx;
        br_sha256_init(&ctx);
        br_sha256_update(&ctx, H, 32);
        br_sha256_out(&ctx, digest);

        br_ec_public_key pk;
        pk.curve = BR_EC_secp256r1;
        pk.q = (unsigned char *)q;
        pk.qlen = qlen;
        if (!br_ecdsa_i31_vrfy_raw(&br_ec_p256_m31, digest, 32, &pk, raw, 64)) {
            set_err(err, err_sz, "ECDSA host-key signature verification failed");
            return 0;
        }
        if (alg_out && alg_out_sz) snprintf(alg_out, alg_out_sz, "%s", sig_alg);
        return 1;
    }

    if (strcmp(sig_alg, "rsa-sha2-256") == 0 ||
        strcmp(sig_alg, "rsa-sha2-512") == 0 ||
        strcmp(sig_alg, "ssh-rsa") == 0) {
        if (strcmp(key_type, "ssh-rsa") != 0) {
            set_err(err, err_sz, "Host-key blob type mismatch (%s vs %s)", key_type, sig_alg);
            return 0;
        }
        const unsigned char *ep, *np;
        size_t elen, nlen;
        if (parse_mpint_slice(&br, &ep, &elen) < 0 ||
            parse_mpint_slice(&br, &np, &nlen) < 0 ||
            br.off != br.len ||
            elen == 0 || nlen < 64 || nlen > 1024) {
            set_err(err, err_sz, "Malformed RSA host key");
            return 0;
        }
        if (sig_len != nlen) {
            set_err(err, err_sz, "RSA signature length mismatch");
            return 0;
        }

        unsigned char digest[64];
        unsigned char recovered[64];
        const unsigned char *oid;
        size_t hlen;
        if (strcmp(sig_alg, "rsa-sha2-256") == 0) {
            br_sha256_context ctx;
            br_sha256_init(&ctx);
            br_sha256_update(&ctx, H, 32);
            br_sha256_out(&ctx, digest);
            oid = BR_HASH_OID_SHA256;
            hlen = 32;
        } else if (strcmp(sig_alg, "rsa-sha2-512") == 0) {
            br_sha512_context ctx;
            br_sha512_init(&ctx);
            br_sha512_update(&ctx, H, 32);
            br_sha512_out(&ctx, digest);
            oid = BR_HASH_OID_SHA512;
            hlen = 64;
        } else {
            br_sha1_context ctx;
            br_sha1_init(&ctx);
            br_sha1_update(&ctx, H, 32);
            br_sha1_out(&ctx, digest);
            oid = BR_HASH_OID_SHA1;
            hlen = 20;
        }

        br_rsa_public_key pk;
        pk.n = (unsigned char *)np;
        pk.nlen = nlen;
        pk.e = (unsigned char *)ep;
        pk.elen = elen;

        br_rsa_pkcs1_vrfy vrfy = br_rsa_pkcs1_vrfy_get_default();
        if (!vrfy(sig, sig_len, oid, hlen, &pk, recovered) ||
            !sftp_ct_eq(recovered, digest, hlen)) {
            set_err(err, err_sz, "RSA host-key signature verification failed");
            return 0;
        }
        if (alg_out && alg_out_sz) snprintf(alg_out, alg_out_sz, "%s", sig_alg);
        return 1;
    }

    set_err(err, err_sz, "Unsupported host-key algorithm: %s", sig_alg);
    return 0;
}

static void ctr_xor(const br_aes_ct_ctr_keys *ctx, unsigned char ctr[16],
                    unsigned char *data, size_t len) {
    while (len > 0) {
        uint32_t cc = rd32(ctr + 12);
        size_t nblocks = len / 16;
        uint64_t avail = (uint64_t)(0xFFFFFFFFU - cc) + 1ULL;
        if ((uint64_t)nblocks > avail) nblocks = (size_t)avail;
        size_t chunk = nblocks * 16;
        uint32_t new_cc = br_aes_ct_ctr_run(ctx, ctr, cc, data, chunk);
        wr32(ctr + 12, new_cc);
        if (new_cc < cc || ((uint64_t)nblocks == avail && new_cc == 0)) {
            for (int i = 11; i >= 0; i--) {
                if (++ctr[i] != 0) break;
            }
        }
        data += chunk;
        len -= chunk;
    }
}

static void hmac_sha256_pkt(const br_hmac_key_context *kc, uint32_t seq,
                            const unsigned char *data, size_t len,
                            unsigned char out[32]) {
    unsigned char seqb[4];
    wr32(seqb, seq);
    br_hmac_context ctx;
    br_hmac_init(&ctx, kc, 32);
    br_hmac_update(&ctx, seqb, 4);
    br_hmac_update(&ctx, data, len);
    br_hmac_out(&ctx, out);
}

static size_t cipher_key_len(const char *alg) {
    if (strcmp(alg, "aes256-ctr") == 0) return 32;
    if (strcmp(alg, "aes192-ctr") == 0) return 24;
    if (strcmp(alg, "aes128-ctr") == 0) return 16;
    return 0;
}

/* ---- Socket I/O ---------------------------------------------------------- */

static int read_all(int fd, void *buf, size_t len) {
    unsigned char *p = (unsigned char *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t r = recv(fd, p + off, len - off, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return -1;
        off += (size_t)r;
    }
    return 0;
}

static int write_all(int fd, const void *buf, size_t len) {
    const unsigned char *p = (const unsigned char *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t r = send(fd, p + off, len - off, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return -1;
        off += (size_t)r;
    }
    return 0;
}

static int read_line(int fd, char *out, size_t out_sz) {
    size_t n = 0;
    while (n + 1 < out_sz) {
        char c;
        ssize_t r = recv(fd, &c, 1, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return -1;
        if (c == '\n') {
            if (n > 0 && out[n - 1] == '\r') n--;
            out[n] = 0;
            return (int)n;
        }
        out[n++] = c;
    }
    out[out_sz - 1] = 0;
    return -1;
}

/* ---- SSH binary packet transport ----------------------------------------- */

static int ssh_send_pkt(sftp_session_t *s, const unsigned char *payload,
                        size_t payload_len, char *err, size_t err_sz) {
    size_t block = s->encrypted_c2s ? 16 : 8;
    size_t aligned_base = s->etm_c2s ? (1 + payload_len) : (4 + 1 + payload_len);
    size_t rem = aligned_base % block;
    size_t pad = rem ? (block - rem) : 0;
    if (pad < 4) pad += block;

    size_t pkt_len = 1 + payload_len + pad;
    size_t total = 4 + pkt_len;
    size_t mac_len = s->encrypted_c2s ? 32 : 0;
    if (total + mac_len > sizeof(s->pkt_out)) {
        set_err(err, err_sz, "Outgoing SSH packet too large");
        return -1;
    }

    wr32(s->pkt_out, (uint32_t)pkt_len);
    s->pkt_out[4] = (unsigned char)pad;
    memcpy(s->pkt_out + 5, payload, payload_len);
    if (s->encrypted_c2s)
        arc4random_buf(s->pkt_out + 5 + payload_len, pad);
    else
        memset(s->pkt_out + 5 + payload_len, 0, pad);

    if (s->encrypted_c2s) {
        if (s->etm_c2s) {
            ctr_xor(&s->aes_c2s, s->ctr_c2s, s->pkt_out + 4, pkt_len);
            hmac_sha256_pkt(&s->mac_c2s, s->seq_c2s, s->pkt_out, total, s->pkt_out + total);
        } else {
            hmac_sha256_pkt(&s->mac_c2s, s->seq_c2s, s->pkt_out, total, s->pkt_out + total);
            ctr_xor(&s->aes_c2s, s->ctr_c2s, s->pkt_out, total);
        }
    }

    s->seq_c2s++;
    if (write_all(s->fd, s->pkt_out, total + mac_len) < 0) {
        set_err(err, err_sz, "SSH write failed");
        return -1;
    }
    return 0;
}

static int ssh_recv_pkt(sftp_session_t *s, const unsigned char **payload,
                        size_t *payload_len, char *err, size_t err_sz) {
    unsigned char hdr[16];
    uint32_t pkt_len;
    size_t body_off, rem_len;

    if (!s->encrypted_s2c) {
        if (read_all(s->fd, s->pkt_in, 8) < 0) {
            set_err(err, err_sz, "SSH read failed");
            return -1;
        }
        pkt_len = rd32(s->pkt_in);
        body_off = 8;
    } else if (s->etm_s2c) {
        if (read_all(s->fd, s->pkt_in, 4) < 0) {
            set_err(err, err_sz, "SSH read failed");
            return -1;
        }
        pkt_len = rd32(s->pkt_in);
        body_off = 4;
    } else {
        if (read_all(s->fd, hdr, 16) < 0) {
            set_err(err, err_sz, "SSH read failed");
            return -1;
        }
        memcpy(s->pkt_in, hdr, 16);
        ctr_xor(&s->aes_s2c, s->ctr_s2c, s->pkt_in, 16);
        pkt_len = rd32(s->pkt_in);
        body_off = 16;
    }

    if (pkt_len < 5 || pkt_len > SFTP_MAX_PKT_SIZE) {
        set_err(err, err_sz, "Invalid SSH packet length (%u)", pkt_len);
        return -1;
    }
    size_t total = 4 + (size_t)pkt_len;
    if (total < body_off) {
        set_err(err, err_sz, "Truncated SSH packet length");
        return -1;
    }
    rem_len = total - body_off;
    if (s->encrypted_s2c) {
        if (s->etm_s2c && (pkt_len % 16) != 0) {
            set_err(err, err_sz, "Unaligned EtM SSH packet");
            return -1;
        }
        if (!s->etm_s2c && (total % 16) != 0) {
            set_err(err, err_sz, "Unaligned SSH packet");
            return -1;
        }
    }

    if (rem_len > 0 && read_all(s->fd, s->pkt_in + body_off, rem_len) < 0) {
        set_err(err, err_sz, "SSH packet body read failed");
        return -1;
    }

    if (s->encrypted_s2c) {
        unsigned char rx_mac[32], calc_mac[32];
        if (read_all(s->fd, rx_mac, 32) < 0) {
            set_err(err, err_sz, "SSH MAC read failed");
            return -1;
        }
        if (s->etm_s2c) {
            hmac_sha256_pkt(&s->mac_s2c, s->seq_s2c, s->pkt_in, total, calc_mac);
            if (!sftp_ct_eq(rx_mac, calc_mac, 32)) {
                set_err(err, err_sz, "SSH MAC verification failed");
                return -1;
            }
            ctr_xor(&s->aes_s2c, s->ctr_s2c, s->pkt_in + 4, pkt_len);
        } else {
            if (rem_len > 0)
                ctr_xor(&s->aes_s2c, s->ctr_s2c, s->pkt_in + 16, rem_len);
            hmac_sha256_pkt(&s->mac_s2c, s->seq_s2c, s->pkt_in, total, calc_mac);
            if (!sftp_ct_eq(rx_mac, calc_mac, 32)) {
                set_err(err, err_sz, "SSH MAC verification failed");
                return -1;
            }
        }
    }

    s->seq_s2c++;
    uint8_t pad = s->pkt_in[4];
    if (pad < 4 || (size_t)pad >= (size_t)pkt_len) {
        set_err(err, err_sz, "Invalid SSH padding length (%u)", pad);
        return -1;
    }
    *payload = s->pkt_in + 5;
    *payload_len = (size_t)pkt_len - 1 - pad;
    return 0;
}

static int ssh_rekey(sftp_session_t *s, const unsigned char *server_kexinit,
                     size_t server_kexinit_len, char *err, size_t err_sz);

static int ssh_handle_transport_msg(sftp_session_t *s, const unsigned char *p,
                                    size_t len, char *err, size_t err_sz) {
    if (len == 0) return 0;
    uint8_t msg = p[0];
    if (msg == SSH_MSG_IGNORE || msg == SSH_MSG_DEBUG) return 1;
    if (msg == SSH_MSG_DISCONNECT) {
        sftp_r_t r = { p + 1, len - 1, 0 };
        uint32_t code = 0;
        char desc[160] = {0};
        (void)r_u32(&r, &code);
        (void)r_cstr(&r, desc, sizeof(desc));
        set_err(err, err_sz, "SSH disconnect (%u): %s", code, desc[0] ? desc : "closed");
        return -1;
    }
    /* GLOBAL_REQUEST can arrive at any point after KEX (OpenSSH sends
     * hostkeys-00@openssh.com right after auth, before the channel-open
     * confirmation), so handle it unconditionally. */
    if (msg == SSH_MSG_GLOBAL_REQUEST) {
        sftp_r_t r = { p + 1, len - 1, 0 };
        char req_name[64];
        uint8_t want_reply = 0;
        if (r_cstr(&r, req_name, sizeof(req_name)) == 0 && r_u8(&r, &want_reply) == 0 && want_reply) {
            unsigned char rep = SSH_MSG_REQUEST_FAILURE;
            if (ssh_send_pkt(s, &rep, 1, err, err_sz) < 0) return -1;
        }
        return 1;
    }
    if (msg == SSH_MSG_KEXINIT) return 3;
    return 0;
}

static int ssh_recv_app_pkt(sftp_session_t *s, const unsigned char **payload,
                            size_t *payload_len, char *err, size_t err_sz,
                            int kex_init_allowed) {

    for (;;) {
        if (ssh_recv_pkt(s, payload, payload_len, err, err_sz) < 0) return -1;
        int rc = ssh_handle_transport_msg(s, *payload, *payload_len, err, err_sz);
        if (rc < 0) return -1;
        if (rc == 3) {
            if (kex_init_allowed) return 0;
            if (ssh_rekey(s, *payload, *payload_len, err, err_sz) < 0) return -1;
            continue;
        }
        if (rc == 0) return 0;
    }
}



/* ---- Handshake, auth, channel setup -------------------------------------- */

static int ssh_rekey(sftp_session_t *s, const unsigned char *server_kexinit,
                     size_t server_kexinit_len, char *err, size_t err_sz);

static int ssh_kex(sftp_session_t *s, const char *server_banner,
                   const char *expect_fp, char *err, size_t err_sz) {
    unsigned char ic[512], is_buf[4096];
    size_t ic_len = 0, is_len = 0;

    arc4random_buf(s->cookie, sizeof(s->cookie));
    sftp_w_t w;
    w_init(&w, ic, sizeof(ic));
    w_u8(&w, SSH_MSG_KEXINIT);
    w_raw(&w, s->cookie, 16);
    w_cstr(&w, KEX_ALGS);
    w_cstr(&w, HOSTKEY_ALGS);
    w_cstr(&w, CIPHER_ALGS);
    w_cstr(&w, CIPHER_ALGS);
    w_cstr(&w, MAC_ALGS);
    w_cstr(&w, MAC_ALGS);
    w_cstr(&w, COMP_ALGS);
    w_cstr(&w, COMP_ALGS);
    w_cstr(&w, "");
    w_cstr(&w, "");
    w_u8(&w, 0);
    w_u32(&w, 0);
    if (w.err) {
        set_err(err, err_sz, "Failed to encode KEXINIT");
        return -1;
    }
    ic_len = w.len;
    snprintf(s->server_banner, sizeof(s->server_banner), "%s", server_banner);
    if (ssh_send_pkt(s, ic, ic_len, err, err_sz) < 0) return -1;

    const unsigned char *p;
    size_t plen;
    if (ssh_recv_app_pkt(s, &p, &plen, err, err_sz, 1) < 0) return -1;
    if (plen < 17 || p[0] != SSH_MSG_KEXINIT) {
        set_err(err, err_sz, "Expected SSH_MSG_KEXINIT");
        return -1;
    }
    if (plen > sizeof(is_buf)) {
        set_err(err, err_sz, "Server KEXINIT too large");
        return -1;
    }
    memcpy(is_buf, p, plen);
    is_len = plen;

    sftp_r_t r = { is_buf + 17, is_len - 17, 0 };
    char srv_kex[1024], srv_hk[512], srv_enc_c2s[512], srv_enc_s2c[512];
    char srv_mac_c2s[512], srv_mac_s2c[512], srv_comp_c2s[256], srv_comp_s2c[256];
    if (r_cstr(&r, srv_kex, sizeof(srv_kex)) < 0 ||
        r_cstr(&r, srv_hk, sizeof(srv_hk)) < 0 ||
        r_cstr(&r, srv_enc_c2s, sizeof(srv_enc_c2s)) < 0 ||
        r_cstr(&r, srv_enc_s2c, sizeof(srv_enc_s2c)) < 0 ||
        r_cstr(&r, srv_mac_c2s, sizeof(srv_mac_c2s)) < 0 ||
        r_cstr(&r, srv_mac_s2c, sizeof(srv_mac_s2c)) < 0 ||
        r_cstr(&r, srv_comp_c2s, sizeof(srv_comp_c2s)) < 0 ||
        r_cstr(&r, srv_comp_s2c, sizeof(srv_comp_s2c)) < 0) {
        set_err(err, err_sz, "Malformed server KEXINIT");
        return -1;
    }

    /* RFC 4253 §7.1: scan the client's name-list in order and pick the first
     * algorithm also offered by the server. */
    char kex[64], hk[64], enc_c2s[64], enc_s2c[64], mac_c2s[64], mac_s2c[64], comp[32];
    if (!sftp_pick_algo(KEX_ALGS, srv_kex, kex, sizeof(kex))) {
        set_err(err, err_sz, "No common SSH KEX algorithm (server: %.160s)", srv_kex);
        return -1;
    }
    if (!sftp_pick_algo(HOSTKEY_ALGS, srv_hk, hk, sizeof(hk))) {
        set_err(err, err_sz, "No common host-key algorithm (server: %.160s)", srv_hk);
        return -1;
    }
    if (!sftp_pick_algo(CIPHER_ALGS, srv_enc_c2s, enc_c2s, sizeof(enc_c2s)) ||
        !sftp_pick_algo(CIPHER_ALGS, srv_enc_s2c, enc_s2c, sizeof(enc_s2c))) {
        set_err(err, err_sz, "No common SSH cipher (server: %.160s)", srv_enc_c2s);
        return -1;
    }
    if (!sftp_pick_algo(MAC_ALGS, srv_mac_c2s, mac_c2s, sizeof(mac_c2s)) ||
        !sftp_pick_algo(MAC_ALGS, srv_mac_s2c, mac_s2c, sizeof(mac_s2c))) {
        set_err(err, err_sz, "No common SSH MAC (server: %.160s)", srv_mac_c2s);
        return -1;
    }
    if (!sftp_pick_algo(COMP_ALGS, srv_comp_c2s, comp, sizeof(comp)) ||
        !sftp_pick_algo(COMP_ALGS, srv_comp_s2c, comp, sizeof(comp))) {
        set_err(err, err_sz, "Server requires SSH compression");
        return -1;
    }

    /* Generate X25519 ephemeral keypair (RFC 7748 clamp, reverse for BearSSL). */
    unsigned char priv_le[32], priv_be[32], q_c[32];
    arc4random_buf(priv_le, sizeof(priv_le));
    priv_le[0] &= 248;
    priv_le[31] &= 127;
    priv_le[31] |= 64;
    for (int i = 0; i < 32; i++) priv_be[i] = priv_le[31 - i];
    sftp_wipe(priv_le, sizeof(priv_le));

    if (sftp_x25519_public(q_c, priv_be) != 32) {
        sftp_wipe(priv_be, sizeof(priv_be));
        set_err(err, err_sz, "X25519 public key generation failed");
        return -1;
    }

    unsigned char kex_init[64];
    w_init(&w, kex_init, sizeof(kex_init));
    w_u8(&w, SSH_MSG_KEX_ECDH_INIT);
    w_str(&w, q_c, 32);
    if (ssh_send_pkt(s, kex_init, w.len, err, err_sz) < 0) {
        sftp_wipe(priv_be, sizeof(priv_be));
        return -1;
    }

    if (ssh_recv_app_pkt(s, &p, &plen, err, err_sz, 0) < 0) {
        sftp_wipe(priv_be, sizeof(priv_be));
        return -1;
    }
    if (plen < 1 || p[0] != SSH_MSG_KEX_ECDH_REPLY) {
        sftp_wipe(priv_be, sizeof(priv_be));
        set_err(err, err_sz, "Expected SSH_MSG_KEX_ECDH_REPLY");
        return -1;
    }

    sftp_r_t kr = { p + 1, plen - 1, 0 };
    const unsigned char *k_s, *q_s, *sig_outer;
    uint32_t k_s_len, q_s_len, sig_outer_len;
    if (r_str(&kr, &k_s, &k_s_len) < 0 ||
        r_str(&kr, &q_s, &q_s_len) < 0 ||
        r_str(&kr, &sig_outer, &sig_outer_len) < 0 ||
        kr.off != kr.len) {
        sftp_wipe(priv_be, sizeof(priv_be));
        set_err(err, err_sz, "Malformed KEX_ECDH_REPLY");
        return -1;
    }

    unsigned char k[32];
    int k_len = sftp_x25519_shared(k, q_s, q_s_len, priv_be);
    sftp_wipe(priv_be, sizeof(priv_be));
    if (k_len != 32) {
        set_err(err, err_sz, "Invalid server X25519 public key");
        return -1;
    }

    unsigned char H[32];
    sftp_exchange_hash(H, SSH_CLIENT_BANNER, s->server_banner,
                       ic, ic_len, is_buf, is_len,
                       k_s, k_s_len, q_c, 32, q_s, q_s_len,
                       k, 32);

    /* Unwrap outer signature blob: string sig_alg || string sig_inner. */
    sftp_r_t sr = { sig_outer, sig_outer_len, 0 };
    char sig_alg[64];
    const unsigned char *sig_inner;
    uint32_t sig_inner_len;
    if (r_cstr(&sr, sig_alg, sizeof(sig_alg)) < 0 ||
        r_str(&sr, &sig_inner, &sig_inner_len) < 0 ||
        sr.off != sr.len) {
        sftp_wipe(k, sizeof(k));
        set_err(err, err_sz, "Malformed host-key signature envelope");
        return -1;
    }
    if (strcmp(sig_alg, hk) != 0) {
        sftp_wipe(k, sizeof(k));
        set_err(err, err_sz, "Host-key signature algorithm mismatch (%s vs %s)", sig_alg, hk);
        return -1;
    }
    if (!sftp_verify_host_key(k_s, k_s_len, sig_alg, H, sig_inner, sig_inner_len,
                              s->hostkey_alg, sizeof(s->hostkey_alg), err, err_sz)) {
        sftp_wipe(k, sizeof(k));
        return -1;
    }

    /* Compute OpenSSH SHA256:<base64-no-pad> fingerprint. */
    unsigned char fp_hash[32];
    br_sha256_context fctx;
    br_sha256_init(&fctx);
    br_sha256_update(&fctx, k_s, k_s_len);
    br_sha256_out(&fctx, fp_hash);
    strcpy(s->fingerprint, "SHA256:");
    sftp_b64_nopad(fp_hash, 32, s->fingerprint + 7);

    if (expect_fp && expect_fp[0]) {
        size_t elen = strlen(expect_fp), flen = strlen(s->fingerprint);
        if (elen != flen ||
            !sftp_ct_eq((const unsigned char *)expect_fp,
                        (const unsigned char *)s->fingerprint, flen)) {
            sftp_wipe(k, sizeof(k));
            set_err(err, err_sz, "Host-key fingerprint mismatch (got %s)", s->fingerprint);
            return -1;
        }
    }

    memcpy(s->session_id, H, 32);

    /* Exchange NEWKEYS. */
    unsigned char nk = SSH_MSG_NEWKEYS;
    if (ssh_send_pkt(s, &nk, 1, err, err_sz) < 0) {
        sftp_wipe(k, sizeof(k));
        return -1;
    }
    if (ssh_recv_app_pkt(s, &p, &plen, err, err_sz, 0) < 0) {
        sftp_wipe(k, sizeof(k));
        return -1;
    }
    if (plen != 1 || p[0] != SSH_MSG_NEWKEYS) {
        sftp_wipe(k, sizeof(k));
        set_err(err, err_sz, "Expected SSH_MSG_NEWKEYS");
        return -1;
    }

    /* Derive keys A–F (first KEX so session_id == H). */
    unsigned char iv_c2s[16], iv_s2c[16], key_c2s[32], key_s2c[32], mkey_c2s[32], mkey_s2c[32];
    size_t kc_len = cipher_key_len(enc_c2s);
    size_t ks_len = cipher_key_len(enc_s2c);
    if (sftp_derive_hash(k, 32, H, s->session_id, 'A', iv_c2s, 16) < 0 ||
        sftp_derive_hash(k, 32, H, s->session_id, 'B', iv_s2c, 16) < 0 ||
        sftp_derive_hash(k, 32, H, s->session_id, 'C', key_c2s, kc_len) < 0 ||
        sftp_derive_hash(k, 32, H, s->session_id, 'D', key_s2c, ks_len) < 0 ||
        sftp_derive_hash(k, 32, H, s->session_id, 'E', mkey_c2s, 32) < 0 ||
        sftp_derive_hash(k, 32, H, s->session_id, 'F', mkey_s2c, 32) < 0) {
        sftp_wipe(k, sizeof(k));
        set_err(err, err_sz, "SSH key derivation failed");
        return -1;
    }
    sftp_wipe(k, sizeof(k));

    memcpy(s->ctr_c2s, iv_c2s, 16);
    memcpy(s->ctr_s2c, iv_s2c, 16);
    br_aes_ct_ctr_init(&s->aes_c2s, key_c2s, kc_len);
    br_aes_ct_ctr_init(&s->aes_s2c, key_s2c, ks_len);
    br_hmac_key_init(&s->mac_c2s, &br_sha256_vtable, mkey_c2s, 32);
    br_hmac_key_init(&s->mac_s2c, &br_sha256_vtable, mkey_s2c, 32);

    sftp_wipe(iv_c2s, sizeof(iv_c2s));
    sftp_wipe(iv_s2c, sizeof(iv_s2c));
    sftp_wipe(key_c2s, sizeof(key_c2s));
    sftp_wipe(key_s2c, sizeof(key_s2c));
    sftp_wipe(mkey_c2s, sizeof(mkey_c2s));
    sftp_wipe(mkey_s2c, sizeof(mkey_s2c));

    s->encrypted_c2s = 1;
    s->encrypted_s2c = 1;
    s->etm_c2s = (strcmp(mac_c2s, "hmac-sha2-256-etm@openssh.com") == 0);
    s->etm_s2c = (strcmp(mac_s2c, "hmac-sha2-256-etm@openssh.com") == 0);
    return 0;
}

/* Rekey: exchange KEXINIT + ECDH + NEWKEYS to derive fresh keys.
 * session_id is already set from the initial KEX and is reused. */
static int ssh_rekey(sftp_session_t *s, const unsigned char *server_kexinit,
                     size_t server_kexinit_len, char *err, size_t err_sz) {
    /* Send our KEXINIT. */
    unsigned char ic[512];
    sftp_w_t w;
    w_init(&w, ic, sizeof(ic));
    w_u8(&w, SSH_MSG_KEXINIT);
    w_raw(&w, s->cookie, 16);
    w_cstr(&w, KEX_ALGS);
    w_cstr(&w, HOSTKEY_ALGS);
    w_cstr(&w, CIPHER_ALGS);
    w_cstr(&w, CIPHER_ALGS);
    w_cstr(&w, MAC_ALGS);
    w_cstr(&w, MAC_ALGS);
    w_cstr(&w, COMP_ALGS);
    w_cstr(&w, COMP_ALGS);
    w_cstr(&w, "");
    w_cstr(&w, "");
    w_u8(&w, 0);
    w_u32(&w, 0);
    if (w.err) {
        set_err(err, err_sz, "Failed to encode KEXINIT");
        return -1;
    }
    size_t ic_len = w.len; /* w is reused for ECDH_INIT below */
    if (ssh_send_pkt(s, ic, w.len, err, err_sz) < 0) return -1;

    /* Read server KEXINIT (if not already provided by the caller). */
    unsigned char is_buf[4096];
    const unsigned char *p;
    size_t plen;
    if (server_kexinit) {
        p = server_kexinit;
        plen = server_kexinit_len;
    } else {
        if (ssh_recv_app_pkt(s, &p, &plen, err, err_sz, 1) < 0) return -1;
    }
    if (plen < 17 || p[0] != SSH_MSG_KEXINIT) {
        set_err(err, err_sz, "Expected SSH_MSG_KEXINIT");
        return -1;
    }
    if (plen > sizeof(is_buf)) {
        set_err(err, err_sz, "Server KEXINIT too large");
        return -1;
    }
    memcpy(is_buf, p, plen);
    size_t is_len = plen; /* p/plen are reused for ECDH_REPLY below */

    /* Parse server algorithms. */
    sftp_r_t r = { is_buf + 17, plen - 17, 0 };
    char srv_kex[1024], srv_hk[512], srv_enc_c2s[512], srv_enc_s2c[512];
    char srv_mac_c2s[512], srv_mac_s2c[512], srv_comp_c2s[256], srv_comp_s2c[256];
    if (r_cstr(&r, srv_kex, sizeof(srv_kex)) < 0 ||
        r_cstr(&r, srv_hk, sizeof(srv_hk)) < 0 ||
        r_cstr(&r, srv_enc_c2s, sizeof(srv_enc_c2s)) < 0 ||
        r_cstr(&r, srv_enc_s2c, sizeof(srv_enc_s2c)) < 0 ||
        r_cstr(&r, srv_mac_c2s, sizeof(srv_mac_c2s)) < 0 ||
        r_cstr(&r, srv_mac_s2c, sizeof(srv_mac_s2c)) < 0 ||
        r_cstr(&r, srv_comp_c2s, sizeof(srv_comp_c2s)) < 0 ||
        r_cstr(&r, srv_comp_s2c, sizeof(srv_comp_s2c)) < 0) {
        set_err(err, err_sz, "Malformed server KEXINIT");
        return -1;
    }
    char hk[64], enc_c2s[64], enc_s2c[64], mac_c2s[64], mac_s2c[64], comp[32];
    if (!sftp_pick_algo(HOSTKEY_ALGS, srv_hk, hk, sizeof(hk)) ||
        !sftp_pick_algo(CIPHER_ALGS, srv_enc_c2s, enc_c2s, sizeof(enc_c2s)) ||
        !sftp_pick_algo(CIPHER_ALGS, srv_enc_s2c, enc_s2c, sizeof(enc_s2c)) ||
        !sftp_pick_algo(MAC_ALGS, srv_mac_c2s, mac_c2s, sizeof(mac_c2s)) ||
        !sftp_pick_algo(MAC_ALGS, srv_mac_s2c, mac_s2c, sizeof(mac_s2c)) ||
        !sftp_pick_algo(COMP_ALGS, srv_comp_c2s, comp, sizeof(comp))) {
        set_err(err, err_sz, "No common algorithms for rekey");
        return -1;
    }

    /* X25519 exchange. */
    unsigned char priv_le[32], priv_be[32], q_c[32];
    arc4random_buf(priv_le, sizeof(priv_le));
    priv_le[0] &= 248;
    priv_le[31] &= 127;
    priv_le[31] |= 64;
    for (int i = 0; i < 32; i++) priv_be[i] = priv_le[31 - i];
    sftp_wipe(priv_le, sizeof(priv_le));
    if (sftp_x25519_public(q_c, priv_be) != 32) {
        sftp_wipe(priv_be, sizeof(priv_be));
        set_err(err, err_sz, "X25519 public key generation failed");
        return -1;
    }

    unsigned char kex_init[64];
    w_init(&w, kex_init, sizeof(kex_init));
    w_u8(&w, SSH_MSG_KEX_ECDH_INIT);
    w_str(&w, q_c, 32);
    if (ssh_send_pkt(s, kex_init, w.len, err, err_sz) < 0) {
        sftp_wipe(priv_be, sizeof(priv_be));
        return -1;
    }
    if (ssh_recv_app_pkt(s, &p, &plen, err, err_sz, 0) < 0) {
        sftp_wipe(priv_be, sizeof(priv_be));
        return -1;
    }
    if (plen < 1 || p[0] != SSH_MSG_KEX_ECDH_REPLY) {
        sftp_wipe(priv_be, sizeof(priv_be));
        set_err(err, err_sz, "Expected SSH_MSG_KEX_ECDH_REPLY");
        return -1;
    }

    sftp_r_t kr = { p + 1, plen - 1, 0 };
    const unsigned char *k_s, *q_s, *sig_outer;
    uint32_t k_s_len, q_s_len, sig_outer_len;
    if (r_str(&kr, &k_s, &k_s_len) < 0 ||
        r_str(&kr, &q_s, &q_s_len) < 0 ||
        r_str(&kr, &sig_outer, &sig_outer_len) < 0 ||
        kr.off != kr.len) {
        sftp_wipe(priv_be, sizeof(priv_be));
        set_err(err, err_sz, "Malformed KEX_ECDH_REPLY");
        return -1;
    }

    unsigned char k[32];
    int k_len = sftp_x25519_shared(k, q_s, q_s_len, priv_be);
    sftp_wipe(priv_be, sizeof(priv_be));
    if (k_len != 32) {
        set_err(err, err_sz, "Invalid server X25519 public key");
        return -1;
    }

    unsigned char H[32];
    sftp_exchange_hash(H, SSH_CLIENT_BANNER, s->server_banner,
                       ic, ic_len, is_buf, is_len,
                       k_s, k_s_len, q_c, 32, q_s, q_s_len,
                       k, 32);

    sftp_r_t sr = { sig_outer, sig_outer_len, 0 };
    char sig_alg[64];
    const unsigned char *sig_inner;
    uint32_t sig_inner_len;
    if (r_cstr(&sr, sig_alg, sizeof(sig_alg)) < 0 ||
        r_str(&sr, &sig_inner, &sig_inner_len) < 0 ||
        sr.off != sr.len) {
        sftp_wipe(k, sizeof(k));
        set_err(err, err_sz, "Malformed host-key signature envelope");
        return -1;
    }
    if (strcmp(sig_alg, hk) != 0) {
        sftp_wipe(k, sizeof(k));
        set_err(err, err_sz, "Host-key signature algorithm mismatch");
        return -1;
    }
    if (!sftp_verify_host_key(k_s, k_s_len, sig_alg, H, sig_inner, sig_inner_len,
                              s->hostkey_alg, sizeof(s->hostkey_alg), err, err_sz)) {
        sftp_wipe(k, sizeof(k));
        return -1;
    }

    /* Exchange NEWKEYS. */
    unsigned char nk = SSH_MSG_NEWKEYS;
    if (ssh_send_pkt(s, &nk, 1, err, err_sz) < 0) {
        sftp_wipe(k, sizeof(k));
        return -1;
    }
    if (ssh_recv_app_pkt(s, &p, &plen, err, err_sz, 0) < 0) {
        sftp_wipe(k, sizeof(k));
        return -1;
    }
    if (plen != 1 || p[0] != SSH_MSG_NEWKEYS) {
        sftp_wipe(k, sizeof(k));
        set_err(err, err_sz, "Expected SSH_MSG_NEWKEYS");
        return -1;
    }

    /* Derive fresh keys. */
    unsigned char iv_c2s[16], iv_s2c[16], key_c2s[32], key_s2c[32], mkey_c2s[32], mkey_s2c[32];
    size_t kc_len = cipher_key_len(enc_c2s);
    size_t ks_len = cipher_key_len(enc_s2c);
    if (sftp_derive_hash(k, 32, H, s->session_id, 'A', iv_c2s, 16) < 0 ||
        sftp_derive_hash(k, 32, H, s->session_id, 'B', iv_s2c, 16) < 0 ||
        sftp_derive_hash(k, 32, H, s->session_id, 'C', key_c2s, kc_len) < 0 ||
        sftp_derive_hash(k, 32, H, s->session_id, 'D', key_s2c, ks_len) < 0 ||
        sftp_derive_hash(k, 32, H, s->session_id, 'E', mkey_c2s, 32) < 0 ||
        sftp_derive_hash(k, 32, H, s->session_id, 'F', mkey_s2c, 32) < 0) {
        sftp_wipe(k, sizeof(k));
        set_err(err, err_sz, "SSH key derivation failed");
        return -1;
    }
    sftp_wipe(k, sizeof(k));

    memcpy(s->ctr_c2s, iv_c2s, 16);
    memcpy(s->ctr_s2c, iv_s2c, 16);
    br_aes_ct_ctr_init(&s->aes_c2s, key_c2s, kc_len);
    br_aes_ct_ctr_init(&s->aes_s2c, key_s2c, ks_len);
    br_hmac_key_init(&s->mac_c2s, &br_sha256_vtable, mkey_c2s, 32);
    br_hmac_key_init(&s->mac_s2c, &br_sha256_vtable, mkey_s2c, 32);

    sftp_wipe(iv_c2s, sizeof(iv_c2s));
    sftp_wipe(iv_s2c, sizeof(iv_s2c));
    sftp_wipe(key_c2s, sizeof(key_c2s));
    sftp_wipe(key_s2c, sizeof(key_s2c));
    sftp_wipe(mkey_c2s, sizeof(mkey_c2s));
    sftp_wipe(mkey_s2c, sizeof(mkey_s2c));
    return 0;
}

/* Read a comma-separated SSH name-list (e.g. "publickey,password") into out.
 * Returns 1 when a non-empty list was read. */
static int ssh_read_methods(const unsigned char *p, size_t plen, char *out, size_t out_sz) {
    sftp_r_t r = { p + 1, plen - 1, 0 };
    (void)r_cstr(&r, out, out_sz);
    return out[0] != 0;
}

static int ssh_auth(sftp_session_t *s, const char *user, const char *pass,
                    char *err, size_t err_sz) {
    unsigned char buf[1024];
    sftp_w_t w;

    w_init(&w, buf, sizeof(buf));
    w_u8(&w, SSH_MSG_SERVICE_REQUEST);
    w_cstr(&w, "ssh-userauth");
    if (ssh_send_pkt(s, buf, w.len, err, err_sz) < 0) return -1;

    const unsigned char *p;
    size_t plen;
    if (ssh_recv_app_pkt(s, &p, &plen, err, err_sz, 0) < 0) return -1;
    if (plen < 1 || p[0] != SSH_MSG_SERVICE_ACCEPT) {
        set_err(err, err_sz, "ssh-userauth service rejected");
        return -1;
    }

    /* Probe with "none" first: the server's USERAUTH_FAILURE name-list is the
     * authoritative set of methods it accepts for this user (OpenSSH omits
     * methods disabled by config/Match blocks, e.g. password-only,
     * keyboard-interactive-only, or publickey-only servers). */
    w_init(&w, buf, sizeof(buf));
    w_u8(&w, SSH_MSG_USERAUTH_REQUEST);
    w_cstr(&w, user);
    w_cstr(&w, "ssh-connection");
    w_cstr(&w, "none");
    if (ssh_send_pkt(s, buf, w.len, err, err_sz) < 0) return -1;

    char methods[256] = {0};
    int have_list = 0;
    for (;;) {
        if (ssh_recv_app_pkt(s, &p, &plen, err, err_sz, 0) < 0) return -1;
        if (plen < 1) {
            set_err(err, err_sz, "Empty auth response");
            return -1;
        }
        if (p[0] == SSH_MSG_USERAUTH_BANNER) continue;
        if (p[0] == SSH_MSG_USERAUTH_SUCCESS) return 0; /* "none" accepted outright */
        if (p[0] == SSH_MSG_USERAUTH_FAILURE) {
            have_list = ssh_read_methods(p, plen, methods, sizeof(methods));
            break;
        }
        set_err(err, err_sz, "Unexpected SSH auth message (%u)", p[0]);
        return -1;
    }

    int use_password = 0, use_kbdint = 0;
    if (have_list) {
        use_password = sftp_list_has(methods, "password");
        use_kbdint = sftp_list_has(methods, "keyboard-interactive");
        if (!use_password && !use_kbdint) {
            if (sftp_list_has(methods, "publickey"))
                set_err(err, err_sz,
                        "SFTP server allows only publickey "
                        "(password/keyboard-interactive not enabled for this user)");
            else
                set_err(err, err_sz, "SFTP authentication failed (allowed: %s)", methods);
            return -1;
        }
    } else {
        /* Non-standard server with no method list: try password directly. */
        use_password = 1;
    }

    if (use_password) {
        w_init(&w, buf, sizeof(buf));
        w_u8(&w, SSH_MSG_USERAUTH_REQUEST);
        w_cstr(&w, user);
        w_cstr(&w, "ssh-connection");
        w_cstr(&w, "password");
        w_u8(&w, 0); /* FALSE: not a password change */
        w_cstr(&w, pass);
        if (w.err) {
            set_err(err, err_sz, "Credentials too long");
            return -1;
        }
        if (ssh_send_pkt(s, buf, w.len, err, err_sz) < 0) return -1;
        sftp_wipe(buf, sizeof(buf));
    } else {
        w_init(&w, buf, sizeof(buf));
        w_u8(&w, SSH_MSG_USERAUTH_REQUEST);
        w_cstr(&w, user);
        w_cstr(&w, "ssh-connection");
        w_cstr(&w, "keyboard-interactive");
        w_cstr(&w, "en-US"); /* language tag */
        w_u8(&w, 0);         /* no submethods */
        if (w.err) {
            set_err(err, err_sz, "Credentials too long");
            return -1;
        }
        if (ssh_send_pkt(s, buf, w.len, err, err_sz) < 0) return -1;
        sftp_wipe(buf, sizeof(buf));
    }

    int rc = -1;
    for (;;) {
        if (ssh_recv_app_pkt(s, &p, &plen, err, err_sz, 0) < 0) goto out;
        if (plen < 1) {
            set_err(err, err_sz, "Empty auth response");
            goto out;
        }
        if (p[0] == SSH_MSG_USERAUTH_BANNER) continue;
        if (p[0] == SSH_MSG_USERAUTH_SUCCESS) {
            rc = 0;
            goto out;
        }
        if (p[0] == SSH_MSG_USERAUTH_FAILURE) {
            char methods2[256] = {0};
            ssh_read_methods(p, plen, methods2, sizeof(methods2));
            set_err(err, err_sz, "SFTP authentication failed (allowed: %s)",
                    methods2[0] ? methods2 : "none");
            goto out;
        }
        if (p[0] == SSH_MSG_USERAUTH_INFO_REQUEST && use_kbdint) {
            /* RFC 4256: answer every prompt with the password. */
            sftp_r_t r = { p + 1, plen - 1, 0 };
            char name[128] = {0}, instr[256] = {0}, lang[64] = {0};
            (void)r_cstr(&r, name, sizeof(name));
            (void)r_cstr(&r, instr, sizeof(instr));
            (void)r_cstr(&r, lang, sizeof(lang));
            uint32_t nprompts = 0;
            if (!r_u32(&r, &nprompts)) {
                set_err(err, err_sz, "Malformed keyboard-interactive request");
                goto out;
            }
            if (nprompts > 16) nprompts = 16;
            w_init(&w, buf, sizeof(buf));
            w_u8(&w, SSH_MSG_USERAUTH_INFO_RESPONSE);
            w_u32(&w, nprompts);
            for (uint32_t i = 0; i < nprompts; i++) {
                char prompt[256] = {0};
                (void)r_cstr(&r, prompt, sizeof(prompt));
                uint32_t echo = 0;
                (void)r_u32(&r, &echo);
                w_cstr(&w, pass);
            }
            if (w.err) {
                set_err(err, err_sz, "Credentials too long");
                goto out;
            }
            if (ssh_send_pkt(s, buf, w.len, err, err_sz) < 0) goto out;
            sftp_wipe(buf, sizeof(buf));
            continue;
        }
        set_err(err, err_sz, "Unexpected SSH auth message (%u)", p[0]);
        goto out;
    }

out:
    sftp_wipe(buf, sizeof(buf));
    return rc;
}

static int ssh_open_sftp_channel(sftp_session_t *s, char *err, size_t err_sz) {
    unsigned char buf[256];
    sftp_w_t w;
    s->local_chan = 0;
    s->local_window = SFTP_LOCAL_WINDOW;

    w_init(&w, buf, sizeof(buf));
    w_u8(&w, SSH_MSG_CHANNEL_OPEN);
    w_cstr(&w, "session");
    w_u32(&w, s->local_chan);
    w_u32(&w, s->local_window);
    w_u32(&w, SFTP_LOCAL_MAXPKT);
    if (ssh_send_pkt(s, buf, w.len, err, err_sz) < 0) return -1;

    /* Wait for the confirmation, tolerating transient packets the server may
     * interleave (hostkeys-00@openssh.com global requests, window adjusts,
     * ignores) before it sends CHANNEL_OPEN_CONFIRMATION. */
    const unsigned char *p = NULL;
    size_t plen = 0;
    for (;;) {
        if (ssh_recv_app_pkt(s, &p, &plen, err, err_sz, 0) < 0) return -1;
        if (plen < 1) continue;
        if (p[0] == SSH_MSG_CHANNEL_OPEN_CONF) break;
        if (p[0] == SSH_MSG_CHANNEL_OPEN_FAIL) {
            sftp_r_t fr = { p + 1, plen - 1, 0 };
            uint32_t rc_chan = 0, reason = 0;
            char desc[160] = {0};
            (void)r_u32(&fr, &rc_chan);
            (void)r_u32(&fr, &reason);
            (void)r_cstr(&fr, desc, sizeof(desc));
            set_err(err, err_sz, "SSH channel open failed (%u): %s", reason, desc);
            return -1;
        }
        if (p[0] == SSH_MSG_CHANNEL_WINDOW_ADJUST && plen >= 9) {
            s->remote_window += rd32(p + 5);
            continue;
        }
        /* Unknown/transient packet: keep waiting for the confirmation. */
    }
    sftp_r_t r = { p + 1, plen - 1, 0 };
    uint32_t recip = 0;
    if (r_u32(&r, &recip) < 0 ||
        r_u32(&r, &s->remote_chan) < 0 ||
        r_u32(&r, &s->remote_window) < 0 ||
        r_u32(&r, &s->remote_maxpkt) < 0) {
        set_err(err, err_sz, "Malformed CHANNEL_OPEN_CONFIRMATION");
        return -1;
    }
    if (s->remote_maxpkt == 0 || s->remote_maxpkt > SFTP_LOCAL_MAXPKT)
        s->remote_maxpkt = SFTP_LOCAL_MAXPKT;
    s->chan_open = 1;

    w_init(&w, buf, sizeof(buf));
    w_u8(&w, SSH_MSG_CHANNEL_REQUEST);
    w_u32(&w, s->remote_chan);
    w_cstr(&w, "subsystem");
    w_u8(&w, 1); /* want_reply */
    w_cstr(&w, "sftp");
    if (ssh_send_pkt(s, buf, w.len, err, err_sz) < 0) return -1;

    for (;;) {
        if (ssh_recv_app_pkt(s, &p, &plen, err, err_sz, 0) < 0) return -1;
        if (plen < 1) continue;
        if (p[0] == SSH_MSG_CHANNEL_WINDOW_ADJUST && plen >= 9) {
            s->remote_window += rd32(p + 5);
            continue;
        }
        if (p[0] == SSH_MSG_CHANNEL_SUCCESS) return 0;
        if (p[0] == SSH_MSG_CHANNEL_FAILURE) {
            set_err(err, err_sz, "Server rejected sftp subsystem request");
            return -1;
        }
        if (p[0] == SSH_MSG_CHANNEL_CLOSE || p[0] == SSH_MSG_CHANNEL_EOF) {
            set_err(err, err_sz, "SSH channel closed while starting sftp");
            return -1;
        }
    }
}

/* ---- Channel streaming & SFTP framing ------------------------------------ */

static int chan_buf_append(sftp_session_t *s, const unsigned char *data, size_t len,
                           char *err, size_t err_sz) {
    if (len == 0) return 0;
    if (s->chan_off > 0 && s->chan_len > 0) {
        memmove(s->chan_buf, s->chan_buf + s->chan_off, s->chan_len);
        s->chan_off = 0;
    } else if (s->chan_len == 0) {
        s->chan_off = 0;
    }
    if (s->chan_len + len > s->chan_cap) {
        size_t need = s->chan_len + len;
        if (need > SFTP_CHAN_BUF_MAX) {
            set_err(err, err_sz, "SFTP receive buffer overflow");
            return -1;
        }
        size_t ncap = s->chan_cap ? s->chan_cap : 8192;
        while (ncap < need) ncap *= 2;
        if (ncap > SFTP_CHAN_BUF_MAX) ncap = SFTP_CHAN_BUF_MAX;
        unsigned char *nb = realloc(s->chan_buf, ncap);
        if (!nb) {
            set_err(err, err_sz, "Out of memory");
            return -1;
        }
        s->chan_buf = nb;
        s->chan_cap = ncap;
    }
    memcpy(s->chan_buf + s->chan_len, data, len);
    s->chan_len += len;
    return 0;
}

static int chan_pump(sftp_session_t *s, char *err, size_t err_sz) {
    const unsigned char *p;
    size_t plen;
    if (ssh_recv_app_pkt(s, &p, &plen, err, err_sz, 0) < 0) return -1;
    if (plen < 1) return 0;

    uint8_t msg = p[0];
    if (msg == SSH_MSG_CHANNEL_WINDOW_ADJUST) {
        if (plen >= 9) s->remote_window += rd32(p + 5);
        return 0;
    }
    if (msg == SSH_MSG_CHANNEL_DATA) {
        sftp_r_t r = { p + 1, plen - 1, 0 };
        uint32_t recip = 0, dlen = 0;
        const unsigned char *d = NULL;
        if (r_u32(&r, &recip) < 0 || r_str(&r, &d, &dlen) < 0) {
            set_err(err, err_sz, "Malformed CHANNEL_DATA");
            return -1;
        }
        if (dlen > s->local_window) s->local_window = 0;
        else s->local_window -= dlen;
        if (s->local_window < SFTP_LOCAL_WINDOW / 2) {
            uint32_t add = SFTP_LOCAL_WINDOW - s->local_window;
            unsigned char adj[9];
            adj[0] = SSH_MSG_CHANNEL_WINDOW_ADJUST;
            wr32(adj + 1, s->remote_chan);
            wr32(adj + 5, add);
            if (ssh_send_pkt(s, adj, sizeof(adj), err, err_sz) < 0) return -1;
            s->local_window += add;
        }
        return chan_buf_append(s, d, dlen, err, err_sz);
    }
    if (msg == SSH_MSG_CHANNEL_EXTENDED_DATA) {
        return 0; /* drain stderr */
    }
    if (msg == SSH_MSG_CHANNEL_EOF || msg == SSH_MSG_CHANNEL_CLOSE) {
        s->chan_eof = 1;
        set_err(err, err_sz, "SFTP channel closed by server");
        return -1;
    }
    if (msg == SSH_MSG_CHANNEL_REQUEST) {
        /* Handle keepalive/exit-status requests gracefully. */
        sftp_r_t r = { p + 1, plen - 1, 0 };
        uint32_t recip = 0;
        char rtype[64];
        uint8_t want_reply = 0;
        if (r_u32(&r, &recip) == 0 && r_cstr(&r, rtype, sizeof(rtype)) == 0 &&
            r_u8(&r, &want_reply) == 0 && want_reply) {
            unsigned char fail[5];
            fail[0] = SSH_MSG_CHANNEL_FAILURE;
            wr32(fail + 1, s->remote_chan);
            if (ssh_send_pkt(s, fail, sizeof(fail), err, err_sz) < 0) return -1;
        }
        return 0;
    }
    return 0;
}

static int chan_write(sftp_session_t *s, const unsigned char *data, size_t len,
                      char *err, size_t err_sz) {
    unsigned char buf[SFTP_LOCAL_MAXPKT + 16];
    size_t off = 0;
    while (off < len) {
        while (s->remote_window == 0) {
            if (chan_pump(s, err, err_sz) < 0) return -1;
        }
        size_t chunk = len - off;
        if (chunk > s->remote_window) chunk = s->remote_window;
        if (chunk > s->remote_maxpkt) chunk = s->remote_maxpkt;
        if (chunk > SFTP_LOCAL_MAXPKT) chunk = SFTP_LOCAL_MAXPKT;

        buf[0] = SSH_MSG_CHANNEL_DATA;
        wr32(buf + 1, s->remote_chan);
        wr32(buf + 5, (uint32_t)chunk);
        memcpy(buf + 9, data + off, chunk);
        if (ssh_send_pkt(s, buf, 9 + chunk, err, err_sz) < 0) return -1;
        s->remote_window -= (uint32_t)chunk;
        off += chunk;
    }
    return 0;
}

static int chan_read(sftp_session_t *s, unsigned char *out, size_t len,
                     char *err, size_t err_sz) {
    size_t got = 0;
    while (got < len) {
        while (s->chan_len == 0) {
            if (chan_pump(s, err, err_sz) < 0) return -1;
        }
        size_t take = len - got;
        if (take > s->chan_len) take = s->chan_len;
        memcpy(out + got, s->chan_buf + s->chan_off, take);
        s->chan_off += take;
        s->chan_len -= take;
        if (s->chan_len == 0) s->chan_off = 0;
        got += take;
    }
    return 0;
}

static int fxp_send(sftp_session_t *s, uint8_t type, const unsigned char *body,
                    size_t body_len, char *err, size_t err_sz) {
    unsigned char hdr[5];
    wr32(hdr, (uint32_t)(1 + body_len));
    hdr[4] = type;
    if (chan_write(s, hdr, 5, err, err_sz) < 0) return -1;
    if (body_len > 0 && chan_write(s, body, body_len, err, err_sz) < 0) return -1;
    return 0;
}

static int fxp_recv(sftp_session_t *s, uint8_t *type_out, unsigned char **body_out,
                    size_t *body_len_out, char *err, size_t err_sz) {
    unsigned char hdr[5];
    if (chan_read(s, hdr, 5, err, err_sz) < 0) return -1;
    uint32_t flen = rd32(hdr);
    if (flen < 1 || flen > 256U * 1024U) {
        set_err(err, err_sz, "Invalid SFTP packet length (%u)", flen);
        return -1;
    }
    *type_out = hdr[4];
    size_t blen = (size_t)flen - 1;
    unsigned char *buf = NULL;
    if (blen > 0) {
        buf = malloc(blen);
        if (!buf) {
            set_err(err, err_sz, "Out of memory");
            return -1;
        }
        if (chan_read(s, buf, blen, err, err_sz) < 0) {
            free(buf);
            return -1;
        }
    }
    *body_out = buf;
    *body_len_out = blen;
    return 0;
}

static int fxp_parse_status(const unsigned char *body, size_t blen,
                            uint32_t expect_id, uint32_t *code_out,
                            char *msg_out, size_t msg_sz) {
    sftp_r_t r = { body, blen, 0 };
    uint32_t id = 0, code = 0;
    if (r_u32(&r, &id) < 0 || id != expect_id || r_u32(&r, &code) < 0) return -1;
    if (code_out) *code_out = code;
    if (msg_out && msg_sz) {
        msg_out[0] = 0;
        (void)r_cstr(&r, msg_out, msg_sz);
    }
    return 0;
}

static int fxp_parse_attrs(sftp_r_t *r, uint64_t *size_out, uint32_t *perms_out,
                           int *has_perms_out) {
    uint32_t flags = 0;
    if (r_u32(r, &flags) < 0) return -1;
    if (size_out) *size_out = 0;
    if (perms_out) *perms_out = 0;
    if (has_perms_out) *has_perms_out = 0;

    if (flags & SSH_FILEXFER_ATTR_SIZE) {
        uint64_t sz = 0;
        if (r_u64(r, &sz) < 0) return -1;
        if (size_out) *size_out = sz;
    }
    if (flags & SSH_FILEXFER_ATTR_UIDGID) {
        uint32_t tmp;
        if (r_u32(r, &tmp) < 0 || r_u32(r, &tmp) < 0) return -1;
    }
    if (flags & SSH_FILEXFER_ATTR_PERMISSIONS) {
        uint32_t perms = 0;
        if (r_u32(r, &perms) < 0) return -1;
        if (perms_out) *perms_out = perms;
        if (has_perms_out) *has_perms_out = 1;
    }
    if (flags & SSH_FILEXFER_ATTR_ACMODTIME) {
        uint32_t tmp;
        if (r_u32(r, &tmp) < 0 || r_u32(r, &tmp) < 0) return -1;
    }
    if (flags & SSH_FILEXFER_ATTR_EXTENDED) {
        uint32_t count = 0;
        if (r_u32(r, &count) < 0) return -1;
        for (uint32_t i = 0; i < count; i++) {
            const unsigned char *k, *v;
            uint32_t kl, vl;
            if (r_str(r, &k, &kl) < 0 || r_str(r, &v, &vl) < 0) return -1;
        }
    }
    return 0;
}

static void fxp_close_handle(sftp_session_t *s, const unsigned char *handle,
                             uint32_t hlen) {
    if (!handle || hlen == 0 || hlen > 256) return;
    unsigned char body[270];
    sftp_w_t w;
    uint32_t id = s->next_req_id++;
    w_init(&w, body, sizeof(body));
    w_u32(&w, id);
    w_str(&w, handle, hlen);
    char ign[64];
    if (fxp_send(s, SSH_FXP_CLOSE, body, w.len, ign, sizeof(ign)) < 0) return;
    uint8_t rtype;
    unsigned char *rb = NULL;
    size_t rlen = 0;
    if (fxp_recv(s, &rtype, &rb, &rlen, ign, sizeof(ign)) == 0) free(rb);
}

static int fxp_init(sftp_session_t *s, char *err, size_t err_sz) {
    unsigned char ver[4];
    wr32(ver, 3);
    if (fxp_send(s, SSH_FXP_INIT, ver, 4, err, err_sz) < 0) return -1;

    uint8_t rtype;
    unsigned char *rb = NULL;
    size_t rlen = 0;
    if (fxp_recv(s, &rtype, &rb, &rlen, err, err_sz) < 0) return -1;
    if (rtype != SSH_FXP_VERSION || rlen < 4) {
        free(rb);
        set_err(err, err_sz, "Expected SSH_FXP_VERSION");
        return -1;
    }
    s->sftp_version = rd32(rb);
    free(rb);
    if (s->sftp_version < 3) {
        set_err(err, err_sz, "Unsupported SFTP version %u", s->sftp_version);
        return -1;
    }
    s->next_req_id = 1;
    return 0;
}

static int fxp_stat_is_dir(sftp_session_t *s, const char *path) {
    unsigned char body[1024];
    sftp_w_t w;
    uint32_t id = s->next_req_id++;
    w_init(&w, body, sizeof(body));
    w_u32(&w, id);
    w_cstr(&w, path);
    if (w.err) return 0;

    char ign[64];
    if (fxp_send(s, SSH_FXP_STAT, body, w.len, ign, sizeof(ign)) < 0) return 0;
    uint8_t rtype;
    unsigned char *rb = NULL;
    size_t rlen = 0;
    if (fxp_recv(s, &rtype, &rb, &rlen, ign, sizeof(ign)) < 0) return 0;
    int is_dir = 0;
    if (rtype == SSH_FXP_ATTRS && rb) {
        sftp_r_t r = { rb, rlen, 0 };
        uint32_t rid = 0, perms = 0;
        int has_perms = 0;
        if (r_u32(&r, &rid) == 0 && rid == id &&
            fxp_parse_attrs(&r, NULL, &perms, &has_perms) == 0 &&
            has_perms && ((perms & SFTP_IFMT) == SFTP_IFDIR)) {
            is_dir = 1;
        }
    }
    free(rb);
    return is_dir;
}

/* ---- Public API (src/CMP/sftp.h) ----------------------------------------- */

sftp_session_t *sftp_open(const sftp_config_t *cfg, const char *expect_fp,
                          char *err, size_t err_sz) {
    if (!cfg || !cfg->host[0] || !cfg->user[0]) {
        set_err(err, err_sz, "SFTP host and user are required");
        return NULL;
    }
    int port = cfg->port > 0 ? cfg->port : 22;
    int fd = gdrive_host_tcp_connect(cfg->host, port, err, err_sz);
    if (fd < 0) {
        if (err && err_sz && !err[0])
            set_err(err, err_sz, "TCP connect to %s:%d failed", cfg->host, port);
        return NULL;
    }

    struct timeval tv;
    tv.tv_sec = SFTP_IO_TIMEOUT_SEC;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    sftp_session_t *s = calloc(1, sizeof(*s));
    if (!s) {
        close(fd);
        set_err(err, err_sz, "Out of memory");
        return NULL;
    }
    s->fd = fd;

    /* Exchange SSH-2.0 banners. */
    char client_line[64];
    int clen = snprintf(client_line, sizeof(client_line), "%s\r\n", SSH_CLIENT_BANNER);
    if (write_all(s->fd, client_line, (size_t)clen) < 0) {
        set_err(err, err_sz, "Failed to send SSH version banner");
        goto fail;
    }
    char server_banner[256] = {0};
    int got_banner = 0;
    for (int i = 0; i < 16; i++) {
        if (read_line(s->fd, server_banner, sizeof(server_banner)) < 0) {
            set_err(err, err_sz, "Failed to read SSH server banner");
            goto fail;
        }
        if (strncmp(server_banner, "SSH-2.0-", 8) == 0 ||
            strncmp(server_banner, "SSH-1.99-", 9) == 0) {
            got_banner = 1;
            break;
        }
    }
    if (!got_banner) {
        set_err(err, err_sz, "Server did not send an SSH-2.0 banner");
        goto fail;
    }

    if (ssh_kex(s, server_banner, expect_fp, err, err_sz) < 0) goto fail;
    if (ssh_auth(s, cfg->user, cfg->pass, err, err_sz) < 0) goto fail;
    if (ssh_open_sftp_channel(s, err, err_sz) < 0) goto fail;
    if (fxp_init(s, err, err_sz) < 0) goto fail;
    return s;

fail:
    sftp_close(s);
    return NULL;
}

void sftp_close(sftp_session_t *s) {
    if (!s) return;
    if (s->fd >= 0) {
        char ign[64];
        if (s->chan_open && s->encrypted_c2s) {
            unsigned char cc[5];
            cc[0] = SSH_MSG_CHANNEL_CLOSE;
            wr32(cc + 1, s->remote_chan);
            (void)ssh_send_pkt(s, cc, sizeof(cc), ign, sizeof(ign));
        }
        if (s->encrypted_c2s) {
            unsigned char disc[64];
            sftp_w_t w;
            w_init(&w, disc, sizeof(disc));
            w_u8(&w, SSH_MSG_DISCONNECT);
            w_u32(&w, SSH_DISCONNECT_BY_APPLICATION);
            w_cstr(&w, "bye");
            w_cstr(&w, "");
            (void)ssh_send_pkt(s, disc, w.len, ign, sizeof(ign));
        }
        close(s->fd);
        s->fd = -1;
    }
    free(s->chan_buf);
    sftp_wipe(s, sizeof(*s));
    free(s);
}

int sftp_fingerprint(sftp_session_t *s, char *out, size_t out_sz) {
    if (!s || !out || !out_sz || !s->fingerprint[0]) return -1;
    if (strlen(s->fingerprint) >= out_sz) return -1;
    strcpy(out, s->fingerprint);
    return 0;
}

int sftp_mkdirs(sftp_session_t *s, const char *path, char *err, size_t err_sz) {
    if (!s || !path || !path[0]) {
        set_err(err, err_sz, "Invalid SFTP directory path");
        return -1;
    }
    char norm[1024];
    size_t len = strlen(path);
    if (len >= sizeof(norm)) {
        set_err(err, err_sz, "SFTP directory path too long");
        return -1;
    }
    /* Collapse repeated slashes, drop trailing slash (except root "/"). */
    size_t j = 0;
    for (size_t i = 0; i < len && j + 1 < sizeof(norm); i++) {
        if (path[i] == '/' && j > 0 && norm[j - 1] == '/') continue;
        norm[j++] = path[i];
    }
    while (j > 1 && norm[j - 1] == '/') j--;
    norm[j] = 0;
    if (strcmp(norm, "/") == 0) return 0;

    char seg[1024];
    size_t start = (norm[0] == '/') ? 1 : 0;
    for (size_t i = start; i <= j; i++) {
        if (norm[i] != '/' && norm[i] != 0) continue;
        if (i == 0) continue;
        memcpy(seg, norm, i);
        seg[i] = 0;
        if (strcmp(seg, ".") == 0) continue;

        unsigned char body[1100];
        sftp_w_t w;
        uint32_t id = s->next_req_id++;
        w_init(&w, body, sizeof(body));
        w_u32(&w, id);
        w_cstr(&w, seg);
        w_u32(&w, 0); /* empty ATTRS */
        if (w.err) {
            set_err(err, err_sz, "SFTP MKDIR path too long");
            return -1;
        }
        if (fxp_send(s, SSH_FXP_MKDIR, body, w.len, err, err_sz) < 0) return -1;

        uint8_t rtype;
        unsigned char *rb = NULL;
        size_t rlen = 0;
        if (fxp_recv(s, &rtype, &rb, &rlen, err, err_sz) < 0) return -1;
        uint32_t code = SSH_FX_FAILURE;
        char msg[160] = {0};
        int ok = (rtype == SSH_FXP_STATUS &&
                  fxp_parse_status(rb, rlen, id, &code, msg, sizeof(msg)) == 0);
        free(rb);
        if (!ok) {
            set_err(err, err_sz, "Unexpected SFTP MKDIR response");
            return -1;
        }
        if (code != SSH_FX_OK) {
            if (!fxp_stat_is_dir(s, seg)) {
                set_err(err, err_sz, "SFTP MKDIR %s failed (%u): %s",
                        seg, code, msg[0] ? msg : "error");
                return -1;
            }
        }
    }
    return 0;
}

static int sftp_open_write_handle(sftp_session_t *s, const char *path,
                                  unsigned char handle[256], uint32_t *hlen_out,
                                  char *err, size_t err_sz) {
    unsigned char body[1100];
    sftp_w_t w;
    uint32_t id = s->next_req_id++;
    w_init(&w, body, sizeof(body));
    w_u32(&w, id);
    w_cstr(&w, path);
    w_u32(&w, SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_TRUNC);
    w_u32(&w, SSH_FILEXFER_ATTR_PERMISSIONS);
    w_u32(&w, 0100644U);
    if (w.err) {
        set_err(err, err_sz, "SFTP remote path too long");
        return -1;
    }
    if (fxp_send(s, SSH_FXP_OPEN, body, w.len, err, err_sz) < 0) return -1;

    uint8_t rtype;
    unsigned char *rb = NULL;
    size_t rlen = 0;
    if (fxp_recv(s, &rtype, &rb, &rlen, err, err_sz) < 0) return -1;
    if (rtype == SSH_FXP_HANDLE) {
        sftp_r_t r = { rb, rlen, 0 };
        uint32_t rid = 0, hl = 0;
        const unsigned char *hp = NULL;
        if (r_u32(&r, &rid) < 0 || rid != id || r_str(&r, &hp, &hl) < 0 ||
            hl == 0 || hl > 256) {
            free(rb);
            set_err(err, err_sz, "Malformed SFTP OPEN handle");
            return -1;
        }
        memcpy(handle, hp, hl);
        *hlen_out = hl;
        free(rb);
        return 0;
    }
    if (rtype == SSH_FXP_STATUS) {
        uint32_t code = SSH_FX_FAILURE;
        char msg[160] = {0};
        (void)fxp_parse_status(rb, rlen, id, &code, msg, sizeof(msg));
        free(rb);
        set_err(err, err_sz, "SFTP OPEN %s failed (%u): %s",
                path, code, msg[0] ? msg : "error");
        return -1;
    }
    free(rb);
    set_err(err, err_sz, "Unexpected SFTP OPEN response");
    return -1;
}

static int sftp_write_chunk(sftp_session_t *s, const unsigned char *handle,
                            uint32_t hlen, uint64_t offset,
                            const unsigned char *data, size_t len,
                            char *err, size_t err_sz) {
    unsigned char body[SFTP_WRITE_CHUNK + 280];
    sftp_w_t w;
    uint32_t id = s->next_req_id++;
    w_init(&w, body, sizeof(body));
    w_u32(&w, id);
    w_str(&w, handle, hlen);
    w_u64(&w, offset);
    w_str(&w, data, len);
    if (w.err) {
        set_err(err, err_sz, "SFTP WRITE packet overflow");
        return -1;
    }
    if (fxp_send(s, SSH_FXP_WRITE, body, w.len, err, err_sz) < 0) return -1;

    uint8_t rtype;
    unsigned char *rb = NULL;
    size_t rlen = 0;
    if (fxp_recv(s, &rtype, &rb, &rlen, err, err_sz) < 0) return -1;
    uint32_t code = SSH_FX_FAILURE;
    char msg[160] = {0};
    int ok = (rtype == SSH_FXP_STATUS &&
              fxp_parse_status(rb, rlen, id, &code, msg, sizeof(msg)) == 0);
    free(rb);
    if (!ok || code != SSH_FX_OK) {
        set_err(err, err_sz, "SFTP WRITE failed (%u): %s",
                code, msg[0] ? msg : "error");
        return -1;
    }
    return 0;
}

int sftp_put(sftp_session_t *s, const char *path, const char *data, size_t size,
             char *err, size_t err_sz) {
    if (!s || !path || !path[0]) {
        set_err(err, err_sz, "Invalid SFTP upload arguments");
        return -1;
    }
    unsigned char handle[256];
    uint32_t hlen = 0;
    if (sftp_open_write_handle(s, path, handle, &hlen, err, err_sz) < 0) return -1;

    int rc = 0;
    size_t off = 0;
    while (off < size) {
        size_t chunk = size - off;
        if (chunk > SFTP_WRITE_CHUNK) chunk = SFTP_WRITE_CHUNK;
        if (sftp_write_chunk(s, handle, hlen, (uint64_t)off,
                             (const unsigned char *)data + off, chunk,
                             err, err_sz) < 0) {
            rc = -1;
            break;
        }
        off += chunk;
    }
    fxp_close_handle(s, handle, hlen);
    return rc;
}

int sftp_put_fd(sftp_session_t *s, const char *path, int fd, char *err, size_t err_sz) {
    if (!s || !path || !path[0] || fd < 0) {
        set_err(err, err_sz, "Invalid SFTP upload arguments");
        return -1;
    }
    unsigned char handle[256];
    uint32_t hlen = 0;
    if (sftp_open_write_handle(s, path, handle, &hlen, err, err_sz) < 0) return -1;

    unsigned char buf[SFTP_WRITE_CHUNK];
    uint64_t off = 0;
    int rc = 0;
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            set_err(err, err_sz, "Local file read failed");
            rc = -1;
            break;
        }
        if (n == 0) break;
        if (sftp_write_chunk(s, handle, hlen, off, buf, (size_t)n, err, err_sz) < 0) {
            rc = -1;
            break;
        }
        off += (uint64_t)n;
    }
    fxp_close_handle(s, handle, hlen);
    return rc;
}

int sftp_list(sftp_session_t *s, const char *path, char *out, size_t max,
              char *err, size_t err_sz) {
    if (!s || !path || !path[0] || !out || max < 3) {
        set_err(err, err_sz, "Invalid SFTP list arguments");
        return -1;
    }

    unsigned char body[1100];
    sftp_w_t w;
    uint32_t id = s->next_req_id++;
    w_init(&w, body, sizeof(body));
    w_u32(&w, id);
    w_cstr(&w, path);
    if (w.err) {
        set_err(err, err_sz, "SFTP directory path too long");
        return -1;
    }
    if (fxp_send(s, SSH_FXP_OPENDIR, body, w.len, err, err_sz) < 0) return -1;

    uint8_t rtype;
    unsigned char *rb = NULL;
    size_t rlen = 0;
    if (fxp_recv(s, &rtype, &rb, &rlen, err, err_sz) < 0) return -1;
    unsigned char handle[256];
    uint32_t hlen = 0;
    if (rtype == SSH_FXP_HANDLE) {
        sftp_r_t r = { rb, rlen, 0 };
        uint32_t rid = 0;
        const unsigned char *hp = NULL;
        if (r_u32(&r, &rid) < 0 || rid != id || r_str(&r, &hp, &hlen) < 0 ||
            hlen == 0 || hlen > 256) {
            free(rb);
            set_err(err, err_sz, "Malformed SFTP OPENDIR handle");
            return -1;
        }
        memcpy(handle, hp, hlen);
        free(rb);
    } else if (rtype == SSH_FXP_STATUS) {
        uint32_t code = SSH_FX_FAILURE;
        char msg[160] = {0};
        (void)fxp_parse_status(rb, rlen, id, &code, msg, sizeof(msg));
        free(rb);
        set_err(err, err_sz, "SFTP OPENDIR %s failed (%u): %s",
                path, code, msg[0] ? msg : "error");
        return -1;
    } else {
        free(rb);
        set_err(err, err_sz, "Unexpected SFTP OPENDIR response");
        return -1;
    }

    size_t pos = 0;
    out[pos++] = '[';
    int first = 1;
    int rc = 0;

    for (;;) {
        id = s->next_req_id++;
        w_init(&w, body, sizeof(body));
        w_u32(&w, id);
        w_str(&w, handle, hlen);
        if (fxp_send(s, SSH_FXP_READDIR, body, w.len, err, err_sz) < 0) {
            rc = -1;
            break;
        }
        rb = NULL;
        rlen = 0;
        if (fxp_recv(s, &rtype, &rb, &rlen, err, err_sz) < 0) {
            rc = -1;
            break;
        }
        if (rtype == SSH_FXP_STATUS) {
            uint32_t code = SSH_FX_FAILURE;
            char msg[160] = {0};
            (void)fxp_parse_status(rb, rlen, id, &code, msg, sizeof(msg));
            free(rb);
            if (code == SSH_FX_EOF) break;
            set_err(err, err_sz, "SFTP READDIR failed (%u): %s",
                    code, msg[0] ? msg : "error");
            rc = -1;
            break;
        }
        if (rtype != SSH_FXP_NAME) {
            free(rb);
            set_err(err, err_sz, "Unexpected SFTP READDIR response");
            rc = -1;
            break;
        }
        sftp_r_t r = { rb, rlen, 0 };
        uint32_t rid = 0, count = 0;
        if (r_u32(&r, &rid) < 0 || rid != id || r_u32(&r, &count) < 0) {
            free(rb);
            set_err(err, err_sz, "Malformed SFTP NAME packet");
            rc = -1;
            break;
        }
        for (uint32_t i = 0; i < count; i++) {
            const unsigned char *np = NULL, *lp = NULL;
            uint32_t nl = 0, ll = 0, perms = 0;
            uint64_t fsz = 0;
            int has_perms = 0;
            if (r_str(&r, &np, &nl) < 0 ||
                r_str(&r, &lp, &ll) < 0 ||
                fxp_parse_attrs(&r, &fsz, &perms, &has_perms) < 0) {
                set_err(err, err_sz, "Malformed SFTP directory entry");
                rc = -1;
                break;
            }
            if ((nl == 1 && np[0] == '.') ||
                (nl == 2 && np[0] == '.' && np[1] == '.')) {
                continue;
            }
            char raw_name[512];
            size_t cn = nl < sizeof(raw_name) - 1 ? nl : sizeof(raw_name) - 1;
            memcpy(raw_name, np, cn);
            raw_name[cn] = 0;
            char esc[1024];
            json_escape(raw_name, esc, sizeof(esc));
            int is_dir = has_perms && ((perms & SFTP_IFMT) == SFTP_IFDIR);
            int wrote = snprintf(out + pos, max - pos,
                                 "%s{\"name\":\"%s\",\"dir\":%s,\"size\":%llu}",
                                 first ? "" : ",", esc, is_dir ? "true" : "false",
                                 (unsigned long long)fsz);
            if (wrote < 0 || (size_t)wrote >= max - pos - 1) {
                set_err(err, err_sz, "SFTP directory listing truncated");
                rc = -1;
                break;
            }
            pos += (size_t)wrote;
            first = 0;
        }
        free(rb);
        if (rc < 0) break;
    }

    fxp_close_handle(s, handle, hlen);
    if (rc < 0) return -1;
    if (pos + 2 > max) {
        set_err(err, err_sz, "SFTP directory listing buffer too small");
        return -1;
    }
    out[pos++] = ']';
    out[pos] = 0;
    return 0;
}
