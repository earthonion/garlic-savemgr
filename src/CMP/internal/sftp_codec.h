/* Wire/codec helpers of sftp.c exposed for host unit tests
 * (tests/sftp_test.c). Not part of the public module API. */
#ifndef CMP_SFTP_CODEC_H
#define CMP_SFTP_CODEC_H

#include <stddef.h>
#include <stdint.h>

/* Padding length so that 1 + payload_len + pad is a multiple of 8, pad >= 4. */
size_t sftp_packet_pad(size_t payload_len);

/* Standard base64 encoding (with '=' padding) into out. */
void sftp_b64(const unsigned char *in, size_t len, char *out);

/* Encode v as an SSH mpint (u32 length + bytes, 0x00 prefix when the high
 * bit is set). Returns bytes written, or 0 when out is too small. */
size_t sftp_mpint_encode(unsigned char *out, size_t out_sz,
                         const unsigned char *v, size_t len);

/* Decode an SSH mpint. Returns the value length, or 0 when truncated. */
size_t sftp_mpint_decode(const unsigned char *in, size_t in_len,
                         unsigned char *out, size_t out_sz);

/* Exact comma-separated token match within a name-list. */
int sftp_list_has(const char *list, const char *name);

/* Pick the first token of `theirs` (server order) that appears in `ours`. */
int sftp_pick_algo(const char *theirs, const char *ours, char *out, size_t out_sz);

/* X25519 public key (RFC 7748). Returns 32, or 0 on error. */
size_t sftp_x25519_public(unsigned char *q, const unsigned char *priv);

/* X25519 shared secret; q is the peer's 32-byte octet string (the
 * curve25519-sha256 public-key form, RFC 8731 section 3).
 * Returns 32, or 0 on error. */
int sftp_x25519_shared(unsigned char *x, const unsigned char *q, size_t q_len,
                       const unsigned char *priv);

/* Exchange hash H = SHA256(V_C || V_S || I_C || I_S || K_S || Q_C || Q_S
 * || mpint K), per RFC 4253 §8 / RFC 8731 §4. */
void sftp_exchange_hash(unsigned char out[32], const char *v_c, const char *v_s,
                        const unsigned char *ic, size_t ic_len,
                        const unsigned char *is_, size_t is_len,
                        const unsigned char *k_s, size_t k_s_len,
                        const unsigned char *q_c, size_t q_c_len,
                        const unsigned char *q_s, size_t q_s_len,
                        const unsigned char *k, size_t k_len);

/* Derive one key/IV/MAC-key vector per RFC 4253 §7.2:
 * HASH(K_mpint || H || letter || session_id). session_id is from the first
 * KEX and stays fixed across rekeys. */
int sftp_derive_hash(const unsigned char *k, size_t klen,
                     const unsigned char *H, const unsigned char *session_id,
                     unsigned char letter,
                     unsigned char *out, size_t out_len);

/* Verify a host key signature over H. sig_alg is the negotiated host key
 * algorithm (decides the signature format); blob decides the key format.
 * Returns 1 on success. */
int sftp_verify_host_key(const unsigned char *blob, size_t blob_len,
                         const char *sig_alg,
                         const unsigned char *H, const unsigned char *sig,
                         size_t sig_len, char *alg_out, size_t alg_out_sz,
                         char *err, size_t err_sz);

#endif