#ifndef GARLICSAVES_H
#define GARLICSAVES_H
#include <stdio.h>
#include "gdrive_direct.h"

#define GS_HOST "garlicsaves.com"
#define GS_STORE "garlicsaves-backups-test.us-iad-18.linodeobjects.com"
#define GS_RESTORE_LIMIT (512U * 1024U * 1024U)

int gs_https(const char *host, const char *method, const char *path, const char *proof,
             const char *json, FILE *file, uint64_t length, gdrive_progress_cb progress,
             void *ctx, int stream_fd, char **reply, char *err, size_t err_sz);
int gs_upload(const char *path, const char *name, const char *title, const char *uid,
              gdrive_progress_cb progress, void *ctx, char *err, size_t err_sz);
int gs_action(const char *action, const char *uid, const char *id, int sock, char **json, char *err, size_t err_sz);
#endif
