/* SSH-2 transport + SFTP v3 client for SFTP backup destinations (port 22).
 *
 * Contract:
 *  - Each sftp_session_t * is single-threaded (do not share one session across
 *    threads). Blocking socket I/O via gdrive_host_tcp_connect (provided by
 *    main.c), with explicit SO_RCVTIMEO/SO_SNDTIMEO applied in sftp_open.
 *    Network transfers run outside the save mutex g_mtx; callers persist the
 *    TOFU host-key file under their own lightweight mutex.
 *  - Phase 1 scope: password auth only; curve25519-sha256 KEX;
 *    aes128/192/256-ctr ciphers; hmac-sha2-256 and
 *    hmac-sha2-256-etm@openssh.com MACs; ecdsa-sha2-nistp256 / rsa-sha2-256 /
 *    rsa-sha2-512 / ssh-rsa (RFC 4253 SHA-1) host keys, checked against a
 *    caller-persisted fingerprint (TOFU) obtained from sftp_fingerprint.
 *  - Rekey: KEXINIT re-exchange is supported and triggered automatically by
 *    the server (OpenSSH rekeys after ~1 GiB or time limits).
 *  - All functions return 0 on success and -1 on failure, filling err.
 */
#ifndef GARLIC_SFTP_H
#define GARLIC_SFTP_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    char host[256];
    int port;              /* 0 → default 22 */
    char user[128];
    char pass[128];
    char remote_path[512]; /* base directory for backups on the server */
} sftp_config_t;

typedef struct sftp_session sftp_session_t;

/* TCP connect, version exchange, curve25519-sha256 KEX, host key check
 * (expect_fp: "" accepts the key and reports it via sftp_fingerprint;
 * otherwise it must match), password auth, session channel + sftp
 * subsystem, and SFTP INIT/VERSION. On success returns the session;
 * on failure returns NULL and fills err. */
sftp_session_t *sftp_open(const sftp_config_t *cfg, const char *expect_fp,
                          char *err, size_t err_sz);
void sftp_close(sftp_session_t *s);

/* Fingerprint of the negotiated host key as "SHA256:<base64>" without '='
 * padding (the ssh-keygen -lf format). Valid after a successful sftp_open. */
int sftp_fingerprint(sftp_session_t *s, char *out, size_t out_sz);

/* Create each missing segment of path with SFTP MKDIR. */
int sftp_mkdirs(sftp_session_t *s, const char *path, char *err, size_t err_sz);

/* Write in-memory data to a remote file (truncating), in <=16 KiB WRITEs. */
int sftp_put(sftp_session_t *s, const char *path, const char *data, size_t size,
             char *err, size_t err_sz);

/* Stream an open file descriptor to a remote file (truncating). */
int sftp_put_fd(sftp_session_t *s, const char *path, int fd, char *err, size_t err_sz);

/* List one directory level as a JSON array [{"name","dir","size"}, ...]
 * (same shape as json_file_list.h). */
int sftp_list(sftp_session_t *s, const char *path, char *out, size_t max,
              char *err, size_t err_sz);

#endif
