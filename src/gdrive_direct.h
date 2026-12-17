/* Direct Google Drive uploads from the PS5 (HTTPS via BearSSL). */
#ifndef GDRIVE_DIRECT_H
#define GDRIVE_DIRECT_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    const char *client_id;
    const char *client_secret;
    const char *refresh_token;
    const char *access_token; /* used only when no refresh credentials are set */
    const char *folder_id;
} gdrive_direct_creds_t;

/* Called while the file body is streamed; return non-zero to abort. */
typedef int (*gdrive_progress_cb)(uint64_t sent, uint64_t total, void *user);

/* Provided by the host program: plain TCP connect with timeout, returns fd or -1. */
int gdrive_host_tcp_connect(const char *host, int port, char *err, size_t err_sz);

/* Exchange the refresh token for an access token, then check the folder.
 * On success writes a short human readable description into info. */
int gdrive_direct_test(const gdrive_direct_creds_t *creds, char *info, size_t info_sz,
                       char *err, size_t err_sz);

/* Upload local_path to the configured folder as remote_name (resumable session,
 * streamed in one PUT). On success file_id receives the new Drive file id. */
int gdrive_direct_upload(const gdrive_direct_creds_t *creds, const char *local_path,
                         const char *remote_name, gdrive_progress_cb progress, void *user,
                         char *file_id, size_t file_id_sz, char *err, size_t err_sz);

#endif
