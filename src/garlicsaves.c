/* GarlicSaves backup and Save DB client. No device proof or signed URL is sent to the UI. */
#include "garlicsaves.h"
#include "json_escape.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define DB_DEVICE "/api/v1/savedb/device/"
#define DB_API "/api/v1/savedb/console/"
#define GS_DEVICE "/api/v1/cloud/device/"
#define GS_API "/api/v1/cloud/console/"
#define GS_PART (32U * 1024U * 1024U)
#define GS_MAX_BYTES UINT64_C(25000000000)
#ifndef GS_FOLDER
#define GS_FOLDER "/data/garlic"
#endif

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static char pending[44], pending_uid[11];

static int valid_hex(const char *s, size_t n) {
    if (!s || strlen(s) != n) return 0;
    for (size_t i = 0; i < n; i++) if (!isxdigit((unsigned char)s[i])) return 0;
    return 1;
}

static int valid_proof(const char *p) {
    return strlen(p) == 43 && strspn(p, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") == 43;
}

/* Strings used for protocol fields are deliberately restricted to unescaped ASCII. */
static const char *field(const char *json, const char *name) {
    char key[48];
    snprintf(key, sizeof(key), "\"%s\"", name);
    const char *p = strstr(json, key);
    if (!p) return NULL;
    p += strlen(key);
    while (isspace((unsigned char)*p)) p++;
    if (*p++ != ':') return NULL;
    while (isspace((unsigned char)*p)) p++;
    return p;
}

static int string_value(const char *p, char *out, size_t cap) {
    if (!p || *p++ != '"') return -1;
    size_t n = strcspn(p, "\"\\\r\n");
    if (!n || n >= cap || p[n] != '"') return -1;
    memcpy(out, p, n);
    out[n] = 0;
    return 0;
}

/* Save DB uses a separate local credential and a distinct server-side scope. */
static int key_path(const char *uid, char path[128]) {
    if (!valid_hex(uid, 8) && (strncmp(uid, "db", 2) || !valid_hex(uid + 2, 8))) return -1;
    int n = snprintf(path, 128, GS_FOLDER "/.garlicsaves-%s", uid);
    return n > 0 && n < 128 ? 0 : -1;
}

static int read_proof(const char *uid, char proof[44]) {
    char path[128];
    if (key_path(uid, path)) return -1;
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return -1;
    struct stat st;
    int ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size == 43 &&
             read(fd, proof, 43) == 43;
    close(fd);
    proof[43] = 0;
    return ok && valid_proof(proof) ? 0 : -1;
}

static int save_proof(const char *uid) {
    char path[128];
    if (key_path(uid, path)) return -1;
    if (mkdir(GS_FOLDER, 0700) != 0 && errno != EEXIST) return -1;
    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW, 0600);
    if (fd < 0) return -1;
    int ok = write(fd, pending, 43) == 43 && fsync(fd) == 0;
    if (close(fd)) ok = 0;
    if (!ok) unlink(path);
    return ok ? 0 : -1;
}

static int api(const char *endpoint, const char *proof, const char *body, char **reply,
               char *err, size_t cap) {
    int status = gs_https(GS_HOST, body ? "POST" : "GET", endpoint, proof, body, NULL, 0,
                          NULL, NULL, -1, reply, err, cap);
    if (status >= 200 && status < 300) return status;
    if (status == 401 && (!strcmp(endpoint, GS_API "disconnect") || !strcmp(endpoint, DB_API "disconnect"))) return 200;
    if (status == 401) snprintf(err, cap, "Device revoked. Disconnect and reconnect GarlicSaves.");
    else if (status == 404) snprintf(err, cap, "Save unavailable or account is not eligible.");
    else if (status == 403) snprintf(err, cap, "Authorization denied or access is read-only.");
    else if (status == 410) snprintf(err, cap, "Code expired. Connect again.");
    else if (status == 429) snprintf(err, cap, "Too many attempts. Try again later.");
    else if (status == 409) snprintf(err, cap, "Backup incomplete or storage allowance exceeded.");
    else if (status >= 0) snprintf(err, cap, "GarlicSaves request failed (HTTP %d)", status);
    return -1;
}

static int connect_device(const char *uid, char **json, char *err, size_t cap) {
    char *reply = NULL, code[12], proof[44], path[128];
    if (key_path(uid, path) || access(path, F_OK) == 0) {
        snprintf(err, cap, "Disconnect this console user first.");
        return -1;
    }
    if (api(strlen(uid) == 10 ? DB_DEVICE "code" : GS_DEVICE "code", NULL, "{}", &reply, err, cap) < 0) {
        free(reply);
        return -1;
    }
    int valid = !string_value(field(reply, "device_code"), proof, sizeof(proof)) &&
                valid_proof(proof) && !string_value(field(reply, "user_code"), code, sizeof(code)) &&
                strlen(code) == 9 && code[4] == '-' && strspn(code, "ABCDEFGHIJKLMNOPQRSTUVWXYZ23456789-") == 9;
    free(reply);
    if (!valid) {
        snprintf(err, cap, "Invalid device authorization response");
        return -1;
    }
    memcpy(pending, proof, sizeof(proof));
    snprintf(pending_uid, sizeof(pending_uid), "%s", uid);
    char buf[80];
    snprintf(buf, sizeof(buf), "{\"code\":\"%s\"}", code);
    *json = strdup(buf);
    return *json ? 0 : -1;
}

static int poll_device(const char *uid, char **json, char *err, size_t cap) {
    if (!pending[0] || strcmp(uid, pending_uid)) {
        snprintf(err, cap, "Start a new connection first.");
        return -1;
    }
    char body[80], *reply = NULL, status[24], scope[16];
    snprintf(body, sizeof(body), "{\"device_code\":\"%s\"}", pending);
    int result = api(strlen(uid) == 10 ? DB_DEVICE "token" : GS_DEVICE "token", NULL, body, &reply, err, cap);
    if (result == 202) {
        free(reply);
        *json = strdup("{\"pending\":true}");
        return *json ? 0 : -1;
    }
    if (result == 200 && !string_value(field(reply, "status"), status, sizeof(status)) &&
        !strcmp(status, "authorized") && !string_value(field(reply, "scope"), scope, sizeof(scope)) &&
        !strcmp(scope, strlen(uid) == 10 ? "savedb" : "backups")) {
        if (save_proof(uid) == 0) *json = strdup("{\"connected\":true}");
        else snprintf(err, cap, "Could not save console authorization.");
    }
    free(reply);
    memset(pending, 0, sizeof(pending));
    pending_uid[0] = 0;
    return *json ? 0 : -1;
}

static const char *storage_path(const char *url, const char *id) {
    const char prefix[] = "https://" GS_STORE "/pilot/";
    if (strncmp(url, prefix, sizeof(prefix) - 1)) return NULL;
    const char *key = url + sizeof(prefix) - 1;
    if (strncmp(key, id, 32) || key[32] != '?') return NULL;
    for (const char *s = key; *s; s++) {
        if ((unsigned char)*s <= 32 || (unsigned char)*s >= 127 || *s == '#' || *s == '\\') return NULL;
    }
    return url + sizeof("https://" GS_STORE) - 1;
}

static int download(const char *proof, const char *id, int sock, char *err, size_t cap) {
    if (!valid_hex(id, 32)) return -1;
    char data[64], *reply = NULL, url[4096];
    snprintf(data, sizeof(data), "{\"id\":\"%s\"}", id);
    int result = api(GS_API "download", proof, data, &reply, err, cap);
    if (result < 0 || string_value(field(reply, "url"), url, sizeof(url))) {
        free(reply);
        return -1;
    }
    free(reply);
    const char *path = storage_path(url, id);
    if (!path) return -1;
    return gs_https(GS_STORE, "GET", path, NULL, NULL, NULL, 0, NULL, NULL,
                    sock, NULL, err, cap) == 200 ? 0 : -1;
}

static int savedb_download(const char *proof, const char *selection, int sock, char *err, size_t cap) {
    size_t n = strspn(selection, "0123456789");
    if (!n || n > 15 || selection[n] != ':' || strlen(selection + n + 1) != 9) return -1;
    const char *title = selection + n + 1;
    if ((strncmp(title, "PPSA", 4) && strncmp(title, "CUSA", 4)) ||
        strspn(title + 4, "0123456789") != 5) return -1;
    char path[112];
    snprintf(path, sizeof(path), DB_API "download?id=%.*s&title_id=%s", (int)n, selection, title);
    return gs_https(GS_HOST, "GET", path, proof, NULL, NULL, 0, NULL, NULL,
                    sock, NULL, err, cap) == 200 ? 0 : -1;
}

int gs_action(const char *action, const char *uid, const char *id, int sock,
              char **json, char *err, size_t cap) {
    *json = NULL;
    if (!valid_hex(uid, 8)) return -1;
    int savedb = !strncmp(action, "db", 2);
    char db_uid[11];
    if (savedb) {
        snprintf(db_uid, sizeof(db_uid), "db%s", uid);
        uid = db_uid;
        action += 2;
    }
    if (!strcmp(action, "connect") || !strcmp(action, "poll") || !strcmp(action, "disconnect")) {
        if (pthread_mutex_trylock(&lock)) {
            snprintf(err, cap, "Another connection is in progress.");
            return -1;
        }
        int result;
        if (!strcmp(action, "connect")) result = connect_device(uid, json, err, cap);
        else if (!strcmp(action, "poll")) result = poll_device(uid, json, err, cap);
        else {
            char path[128];
            if (!strcmp(uid, pending_uid)) {
                pending_uid[0] = 0;
                memset(pending, 0, sizeof(pending));
            }
            char proof[44] = {0}, *reply = NULL;
            if (read_proof(uid, proof) == 0 &&
                api(savedb ? DB_API "disconnect" : GS_API "disconnect", proof, "{}", &reply, err, cap) < 0) {
                free(reply);
                memset(proof, 0, sizeof(proof));
                pthread_mutex_unlock(&lock);
                return -1;
            }
            free(reply);
            memset(proof, 0, sizeof(proof));
            result = key_path(uid, path) == 0 && (unlink(path) == 0 || errno == ENOENT) ? 0 : -1;
            if (!result) *json = strdup("{\"connected\":false}");
        }
        pthread_mutex_unlock(&lock);
        return result;
    }

    char proof[44] = {0};
    int result = -1;
    if (read_proof(uid, proof)) {
        if (!strcmp(action, savedb ? "catalog" : "list")) {
            *json = strdup("{\"connected\":false}");
            return *json ? 0 : -1;
        }
        snprintf(err, cap, "Link this PS5 user to GarlicSaves first.");
    } else if (!strcmp(action, savedb ? "catalog" : "list")) {
        result = api(savedb ? DB_API "catalog" : GS_API "list", proof, savedb ? id : NULL,
                     json, err, cap) < 0 ? -1 : 0;
        if (result) {
            free(*json);
            *json = NULL;
        }
    } else if (!strcmp(action, "download")) {
        result = savedb ? savedb_download(proof, id, sock, err, cap) : download(proof, id, sock, err, cap);
    }
    memset(proof, 0, sizeof(proof));
    return result;
}

typedef struct {
    gdrive_progress_cb progress;
    void *ctx;
    uint64_t offset, total;
} progress_t;

static int part_progress(uint64_t sent, uint64_t part_size, void *ctx) {
    (void)part_size;
    progress_t *p = ctx;
    return p->progress(p->offset + sent, p->total, p->ctx);
}

static int upload_parts(const char *reply, const char *id, FILE *file, progress_t *p,
                        char *err, size_t cap) {
    const char *urls = field(reply, "urls"), *part = field(reply, "part_size");
    if (!urls || *urls++ != '[' || !part || strtoul(part, NULL, 10) != GS_PART) return -1;
    char url[4096];
    while (p->offset < p->total) {
        while (isspace((unsigned char)*urls)) urls++;
        if (string_value(urls, url, sizeof(url))) return -1;
        const char *path = storage_path(url, id);
        if (!path) return -1;
        uint64_t remaining = p->total - p->offset;
        uint64_t bytes = remaining < GS_PART ? remaining : GS_PART;
        int status = gs_https(GS_STORE, "PUT", path, NULL, NULL, file, bytes,
                              p->progress ? part_progress : NULL, p, -1, NULL, err, cap);
        if (status != 200) {
            if (status >= 0) snprintf(err, cap, "Storage upload failed (HTTP %d)", status);
            return -1;
        }
        p->offset += bytes;
        urls += strlen(url) + 2;
        while (isspace((unsigned char)*urls)) urls++;
        if (*urls++ != (p->offset == p->total ? ']' : ',')) return -1;
    }
    return 0;
}

int gs_upload(const char *path, const char *name, const char *title, const char *uid,
              gdrive_progress_cb progress, void *ctx, char *err, size_t cap) {
    char proof[44] = {0}, data[512], escaped[400], id[33] = {0}, *reply = NULL;
    int result = -1;
    FILE *file = fopen(path, "rb");
    struct stat st;
    if (!file || fstat(fileno(file), &st) || st.st_size <= 0 || (uint64_t)st.st_size > GS_MAX_BYTES) {
        snprintf(err, cap, "Backup missing or exceeds 25 GB.");
        goto out;
    }
    if (read_proof(uid, proof)) {
        snprintf(err, cap, "Connect GarlicSaves for this PS5 user in Settings.");
        goto out;
    }
    if (strlen(name) > 200 || strlen(title) != 9 ||
        (strncmp(title, "CUSA", 4) && strncmp(title, "PPSA", 4)) ||
        strspn(title + 4, "0123456789") != 5) {
        snprintf(err, cap, "Invalid backup name or title ID");
        goto out;
    }
    json_escape(name, escaped, sizeof(escaped));
    snprintf(data, sizeof(data), "{\"name\":\"%s\",\"title_id\":\"%s\",\"size\":%llu}",
             escaped, title, (unsigned long long)st.st_size);
    if (api(GS_API "start", proof, data, &reply, err, cap) < 0 ||
        string_value(field(reply, "id"), id, sizeof(id)) || !valid_hex(id, 32)) goto out;
    snprintf(data, sizeof(data), "{\"id\":\"%s\"}", id);
    progress_t p = {progress, ctx, 0, (uint64_t)st.st_size};
    if (upload_parts(reply, id, file, &p, err, cap)) goto cancel;
    free(reply);
    reply = NULL;
    if (api(GS_API "finish", proof, data, &reply, err, cap) == 200 &&
        field(reply, "ok") && !strncmp(field(reply, "ok"), "true", 4)) {
        result = 0;
        goto out;
    }
cancel:
    /* The server only permits cleanup of incomplete uploads. */
    free(reply);
    reply = NULL;
    char ignored[96];
    api(GS_API "delete", proof, data, &reply, ignored, sizeof(ignored));
out:
    if (file) fclose(file);
    free(reply);
    memset(proof, 0, sizeof(proof));
    if (result && !err[0]) snprintf(err, cap, "Invalid GarlicSaves response.");
    return result;
}
