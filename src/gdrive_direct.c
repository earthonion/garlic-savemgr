/* Direct Google Drive uploads from the PS5.
 *
 * TLS is provided by BearSSL (third_party/bearssl) on top of plain SceNet
 * sockets. Server certificates are verified against the Google Trust Services
 * and GlobalSign roots embedded in gdrive_trust_anchors.h, with SNI and host
 * name checks. Only what the Drive upload path needs is implemented: OAuth2
 * refresh-token exchange, a folder metadata check, and a resumable upload
 * session whose body is streamed straight from disk. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>

#include "bearssl.h"
#include "gdrive_direct.h"
#include "gdrive_trust_anchors.h"
#include "garlicsaves_trust_anchors.h"
#include "garlicsaves.h"

#define GD_OAUTH_HOST "oauth2.googleapis.com"
#define GD_API_HOST "www.googleapis.com"
#define GD_IO_TIMEOUT_SEC 60
#define GD_RESP_MAX (32 * 1024)
#define GD_CHUNK (64 * 1024)

typedef struct {
    int fd;
    char tls_error[96];
    br_ssl_client_context sc;
    br_x509_minimal_context xc;
    br_sslio_context io;
    unsigned char iobuf[BR_SSL_BUFSIZE_BIDI];
} gd_tls_t;

typedef struct {
    int status;
    char location[2048];
    char *body; /* NUL terminated, malloc'd */
    size_t body_len;
} gd_resp_t;


static int gd_sock_read(void *ctx, unsigned char *buf, size_t len) {
    int fd = *(int *)ctx;
    for (;;) {
        ssize_t r = recv(fd, buf, len, 0);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return -1;
        return (int)r;
    }
}

static int gd_sock_write(void *ctx, const unsigned char *buf, size_t len) {
    int fd = *(int *)ctx;
    for (;;) {
        ssize_t w = send(fd, buf, len, 0);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return -1;
        return (int)w;
    }
}

static void gd_tls_close(gd_tls_t *t) {
    if (!t) return;
    if (t->fd >= 0) close(t->fd);
    free(t);
}

static gd_tls_t *gd_tls_open(const char *host, char *err, size_t err_sz) {
    gd_tls_t *t = calloc(1, sizeof(*t));
    if (!t) { snprintf(err, err_sz, "out of memory"); return NULL; }
    t->fd = gdrive_host_tcp_connect(host, 443, err, err_sz);
    if (t->fd < 0) { free(t); return NULL; }

    struct timeval tv = { .tv_sec = GD_IO_TIMEOUT_SEC, .tv_usec = 0 };
    setsockopt(t->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(t->fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    if (!strcmp(host, GS_HOST) || !strcmp(host, GS_STORE))
        br_ssl_client_init_full(&t->sc, &t->xc, GS_TAs, GS_TAs_NUM);
    else
        br_ssl_client_init_full(&t->sc, &t->xc, GDRIVE_TAs, GDRIVE_TAs_NUM);
    br_ssl_engine_set_buffer(&t->sc.eng, t->iobuf, sizeof(t->iobuf), 1);

    /* The payload has no /dev/urandom; seed the engine explicitly. */
    unsigned char seed[32];
    arc4random_buf(seed, sizeof(seed));
    br_ssl_engine_inject_entropy(&t->sc.eng, seed, sizeof(seed));

    if (!br_ssl_client_reset(&t->sc, host, 0)) {
        snprintf(err, err_sz, "TLS reset failed for %s (%d)", host,
                 br_ssl_engine_last_error(&t->sc.eng));
        gd_tls_close(t);
        return NULL;
    }
    br_sslio_init(&t->io, &t->sc.eng, gd_sock_read, &t->fd, gd_sock_write, &t->fd);
    return t;
}

static int gd_tls_write_all(gd_tls_t *t, const void *data, size_t len) {
    return br_sslio_write_all(&t->io, data, len);
}

static int gd_tls_flush(gd_tls_t *t) {
    return br_sslio_flush(&t->io);
}

static const char *gd_tls_errstr(gd_tls_t *t) {
    int e = br_ssl_engine_last_error(&t->sc.eng);
    switch (e) {
    case BR_ERR_X509_EXPIRED:
        return "server certificate expired or PS5 clock is wrong";
    case BR_ERR_X509_NOT_TRUSTED:
        return "server certificate not trusted";
    case BR_ERR_X509_BAD_SERVER_NAME:
        return "server certificate name mismatch";
    case BR_ERR_OK:
        return "connection closed";
    default:
        snprintf(t->tls_error, sizeof(t->tls_error), "TLS error %d", e);
        return t->tls_error;
    }
}

/* Find a header value (case-insensitive name) inside a raw header block. */
static int gd_header_value(const char *hdrs, const char *name, char *out, size_t out_sz) {
    size_t nl = strlen(name);
    const char *p = hdrs;
    while (p && *p) {
        const char *eol = strstr(p, "\r\n");
        if (!eol) eol = p + strlen(p);
        if ((size_t)(eol - p) > nl && strncasecmp(p, name, nl) == 0 && p[nl] == ':') {
            const char *v = p + nl + 1;
            while (v < eol && (*v == ' ' || *v == '\t')) v++;
            size_t vl = (size_t)(eol - v);
            if (vl >= out_sz) vl = out_sz - 1;
            memcpy(out, v, vl);
            out[vl] = 0;
            return 0;
        }
        p = *eol ? eol + 2 : eol;
    }
    return -1;
}

/* Read one HTTP/1.1 response. Handles Content-Length, chunked and close-delimited bodies. */
static int gd_read_response(gd_tls_t *t, gd_resp_t *resp, size_t limit, int stream_fd,
                            char *err, size_t err_sz) {
    memset(resp, 0, sizeof(*resp));
    char hdr[8192];
    size_t hl = 0;
    /* Byte-wise until end of headers; headers are small. */
    while (hl + 1 < sizeof(hdr)) {
        unsigned char c;
        if (br_sslio_read(&t->io, &c, 1) != 1) {
            snprintf(err, err_sz, "HTTPS read failed: %s", gd_tls_errstr(t));
            return -1;
        }
        hdr[hl++] = (char)c;
        if (hl >= 4 && memcmp(hdr + hl - 4, "\r\n\r\n", 4) == 0) break;
    }
    hdr[hl] = 0;
    if (strncmp(hdr, "HTTP/1.", 7) != 0 || hl < 12 || !strstr(hdr, "\r\n\r\n")) {
        snprintf(err, err_sz, "Invalid HTTP response");
        return -1;
    }
    resp->status = atoi(hdr + 9);
    char *hdr_lines = strstr(hdr, "\r\n");
    hdr_lines = hdr_lines ? hdr_lines + 2 : hdr + hl;
    gd_header_value(hdr_lines, "Location", resp->location, sizeof(resp->location));

    char val[64];
    long content_len = -1;
    int chunked = 0;
    if (gd_header_value(hdr_lines, "Content-Length", val, sizeof(val)) == 0) content_len = atol(val);
    if (gd_header_value(hdr_lines, "Transfer-Encoding", val, sizeof(val)) == 0 &&
        strcasestr(val, "chunked"))
        chunked = 1;

    if (stream_fd >= 0) {
        if (resp->status == 401) {
            snprintf(err, err_sz, "Device revoked. Disconnect and reconnect GarlicSaves.");
            return -1;
        }
        if (resp->status != 200 || chunked || content_len <= 0 || (uint64_t)content_len > GS_RESTORE_LIMIT) {
            snprintf(err, err_sz, "Download unavailable or too large for browser import");
            return -1;
        }
        char headers[256];
        int n = snprintf(headers, sizeof(headers),
            "HTTP/1.1 200 OK\r\nContent-Type: application/zip\r\nContent-Length: %ld\r\n"
            "Cache-Control: no-store\r\nConnection: close\r\n\r\n", content_len);
        if (gd_sock_write(&stream_fd, (unsigned char *)headers, n) != n) goto broken_stream;
        unsigned char buf[16384];
        while (content_len > 0) {
            size_t want = content_len > (long)sizeof(buf) ? sizeof(buf) : (size_t)content_len;
            int got = br_sslio_read(&t->io, buf, want);
            if (got <= 0) goto broken_stream;
            for (int off = 0; off < got;) {
                int written = gd_sock_write(&stream_fd, buf + off, (size_t)(got - off));
                if (written <= 0) goto broken_stream;
                off += written;
            }
            content_len -= got;
        }
        return 0;
broken_stream:
        /* The response has started. A short body must fail the browser download. */
        shutdown(stream_fd, SHUT_WR);
        return -1;
    }

    if (content_len > (long)limit) {
        snprintf(err, err_sz, "HTTPS response exceeds limit");
        return -1;
    }
    size_t cap = content_len >= 0 ? (size_t)content_len : limit;
    resp->body = malloc(cap + 1);
    if (!resp->body) { snprintf(err, err_sz, "out of memory"); return -1; }
    size_t bl = 0;

    if (chunked) {
        for (;;) {
            char line[32];
            size_t ll = 0;
            unsigned char c;
            while (ll + 1 < sizeof(line)) {
                if (br_sslio_read(&t->io, &c, 1) != 1) goto bad_body;
                if (c == '\n') break;
                if (c != '\r') line[ll++] = (char)c;
            }
            line[ll] = 0;
            char *end;
            unsigned long n = strtoul(line, &end, 16);
            if (end == line || (*end && *end != ';') || n > cap - bl) goto bad_body;
            if (!n) break;
            if (br_sslio_read_all(&t->io, resp->body + bl, n) != 0) goto bad_body;
            bl += n;
            unsigned char crlf[2];
            if (br_sslio_read_all(&t->io, crlf, 2) != 0 || memcmp(crlf, "\r\n", 2)) goto bad_body;
        }
    } else if (content_len >= 0) {
        if (br_sslio_read_all(&t->io, resp->body, cap) != 0) goto bad_body;
        bl = cap;
    } else {
        while (bl < cap) {
            int n = br_sslio_read(&t->io, resp->body + bl, cap - bl);
            if (n <= 0) break;
            bl += n;
        }
        if (bl == cap) goto bad_body;
    }
    resp->body[bl] = 0;
    resp->body_len = bl;
    return 0;
bad_body:
    free(resp->body);
    resp->body = NULL;
    snprintf(err, err_sz, "Incomplete or oversized HTTPS response");
    return -1;
}

static void gd_resp_free(gd_resp_t *resp) {
    free(resp->body);
    resp->body = NULL;
}

/* One request on a fresh connection. body may be NULL; file streams a body from disk. */
static int gd_request(const char *host, const char *method, const char *path,
                      const char *extra_headers, const char *body, size_t body_len,
                      FILE *file, uint64_t file_len, gdrive_progress_cb progress, void *user,
                      gd_resp_t *resp, int stream_fd, char *err, size_t err_sz) {
    gd_tls_t *t = gd_tls_open(host, err, err_sz);
    if (!t) return -1;
    if (!strcmp(host, GS_HOST) || !strcmp(host, GS_STORE)) {
        struct timeval timeout = { .tv_sec = 45 };
        setsockopt(t->fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
        setsockopt(t->fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
    }

    uint64_t clen = file ? file_len : (uint64_t)body_len;
    size_t hsz = strlen(method) + strlen(path) + strlen(host) +
                 (extra_headers ? strlen(extra_headers) : 0) + 256;
    char *req = malloc(hsz);
    if (!req) { gd_tls_close(t); snprintf(err, err_sz, "out of memory"); return -1; }
    int n = snprintf(req, hsz,
                     "%s %s HTTP/1.1\r\n"
                     "Host: %s\r\n"
                     "User-Agent: garlic-savemgr\r\n"
                     "Connection: close\r\n"
                     "Content-Length: %llu\r\n"
                     "%s"
                     "\r\n",
                     method, path, host, (unsigned long long)clen,
                     extra_headers ? extra_headers : "");
    int rc = gd_tls_write_all(t, req, (size_t)n);
    if (!strcmp(host, GS_HOST) || !strcmp(host, GS_STORE)) memset(req, 0, hsz);
    free(req);
    if (rc == 0 && body && body_len) rc = gd_tls_write_all(t, body, body_len);

    if (rc == 0 && file) {
        unsigned char *buf = malloc(GD_CHUNK);
        uint64_t sent = 0;
        if (!buf) rc = -1;
        while (rc == 0 && sent < file_len) {
            size_t remaining = (file_len - sent < GD_CHUNK) ? (size_t)(file_len - sent) : GD_CHUNK;
            size_t r = fread(buf, 1, remaining, file);
            if (r == 0) { rc = -2; break; }
            if (gd_tls_write_all(t, buf, r) != 0) { rc = -1; break; }
            sent += r;
            if (progress && progress(sent, file_len, user)) { rc = -3; break; }
        }
        free(buf);
        if (rc == -2) {
            snprintf(err, err_sz, "Local read failed after %llu bytes", (unsigned long long)sent);
            gd_tls_close(t);
            return -1;
        }
        if (rc == -3) {
            snprintf(err, err_sz, "Upload cancelled");
            gd_tls_close(t);
            return -1;
        }
    }
    if (rc == 0) rc = gd_tls_flush(t);
    if (rc != 0) {
        snprintf(err, err_sz, "HTTPS send to %s failed: %s", host, gd_tls_errstr(t));
        gd_tls_close(t);
        return -1;
    }
    rc = gd_read_response(t, resp, !strcmp(host, GS_HOST) ? 2 * 1024 * 1024 : GD_RESP_MAX,
                          stream_fd, err, err_sz);
    gd_tls_close(t);
    return rc;
}

/* Extract a top-level-ish JSON string value ("key": "value"); good enough for Google replies. */
static int gd_json_str(const char *json, const char *key, char *out, size_t out_sz) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = json ? strstr(json, pat) : NULL;
    if (!p) return -1;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' || *p == ':') p++;
    if (*p != '"') return -1;
    p++;
    size_t o = 0;
    while (*p && *p != '"' && o + 1 < out_sz) {
        if (*p == '\\' && p[1]) p++;
        out[o++] = *p++;
    }
    out[o] = 0;
    return 0;
}

static void gd_urlenc(const char *in, char *out, size_t out_sz) {
    static const char hex[] = "0123456789ABCDEF";
    size_t o = 0;
    for (; in && *in && o + 4 < out_sz; in++) {
        unsigned char c = (unsigned char)*in;
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
            c == '-' || c == '_' || c == '.' || c == '~') {
            out[o++] = (char)c;
        } else {
            out[o++] = '%';
            out[o++] = hex[c >> 4];
            out[o++] = hex[c & 15];
        }
    }
    out[o] = 0;
}

static void gd_json_escape(const char *in, char *out, size_t out_sz) {
    size_t o = 0;
    for (; in && *in && o + 7 < out_sz; in++) {
        unsigned char c = (unsigned char)*in;
        if (c == '"' || c == '\\') { out[o++] = '\\'; out[o++] = (char)c; }
        else if (c < 0x20) o += (size_t)snprintf(out + o, out_sz - o, "\\u%04x", c);
        else out[o++] = (char)c;
    }
    out[o] = 0;
}

/* Short, single-line summary of a Google error body for the UI. */
static void gd_body_summary(const char *body, char *out, size_t out_sz) {
    char msg[256] = {0};
    if (gd_json_str(body, "error_description", msg, sizeof(msg)) != 0 &&
        gd_json_str(body, "message", msg, sizeof(msg)) != 0 &&
        gd_json_str(body, "error", msg, sizeof(msg)) != 0) {
        snprintf(msg, sizeof(msg), "%.200s", body ? body : "");
    }
    size_t o = 0;
    for (const char *p = msg; *p && o + 1 < out_sz; p++) out[o++] = (*p == '\r' || *p == '\n') ? ' ' : *p;
    out[o] = 0;
}

static int gd_get_access_token(const gdrive_direct_creds_t *c, char *tok, size_t tok_sz,
                               char *err, size_t err_sz) {
    int have_refresh = c->client_id && c->client_id[0] && c->client_secret && c->client_secret[0] &&
                       c->refresh_token && c->refresh_token[0];
    if (!have_refresh) {
        if (c->access_token && c->access_token[0]) {
            snprintf(tok, tok_sz, "%s", c->access_token);
            return 0;
        }
        snprintf(err, err_sz, "Google Drive OAuth client id, client secret and refresh token are required");
        return -1;
    }

    size_t bsz = strlen(c->client_id) * 3 + strlen(c->client_secret) * 3 +
                 strlen(c->refresh_token) * 3 + 128;
    char *body = malloc(bsz);
    char *e1 = malloc(bsz), *e2 = malloc(bsz), *e3 = malloc(bsz);
    if (!body || !e1 || !e2 || !e3) {
        free(body); free(e1); free(e2); free(e3);
        snprintf(err, err_sz, "out of memory");
        return -1;
    }
    gd_urlenc(c->client_id, e1, bsz);
    gd_urlenc(c->client_secret, e2, bsz);
    gd_urlenc(c->refresh_token, e3, bsz);
    int bl = snprintf(body, bsz, "grant_type=refresh_token&client_id=%s&client_secret=%s&refresh_token=%s",
                      e1, e2, e3);
    free(e1); free(e2); free(e3);

    gd_resp_t resp;
    int rc = gd_request(GD_OAUTH_HOST, "POST", "/token",
                        "Content-Type: application/x-www-form-urlencoded\r\n",
                        body, (size_t)bl, NULL, 0, NULL, NULL, &resp, -1, err, err_sz);
    /* body holds the client secret and refresh token: wipe before freeing. */
    memset(body, 0, bsz);
    free(body);
    if (rc != 0) return -1;
    if (resp.status != 200 || gd_json_str(resp.body, "access_token", tok, tok_sz) != 0) {
        char sum[200];
        gd_body_summary(resp.body, sum, sizeof(sum));
        snprintf(err, err_sz, "OAuth token refresh failed: HTTP %d %s", resp.status, sum);
        gd_resp_free(&resp);
        return -1;
    }
    gd_resp_free(&resp);
    return 0;
}

static int gd_split_url(const char *url, char *host, size_t host_sz, const char **path) {
    if (strncmp(url, "https://", 8) != 0) return -1;
    const char *h = url + 8;
    const char *slash = strchr(h, '/');
    if (!slash) return -1;
    size_t hl = (size_t)(slash - h);
    if (hl == 0 || hl >= host_sz) return -1;
    memcpy(host, h, hl);
    host[hl] = 0;
    *path = slash;
    return 0;
}

int gdrive_direct_test(const gdrive_direct_creds_t *creds, char *info, size_t info_sz,
                       char *err, size_t err_sz) {
    char tok[2048];
    if (!creds->folder_id || !creds->folder_id[0]) {
        snprintf(err, err_sz, "Google Drive Folder ID is required");
        return -1;
    }
    if (gd_get_access_token(creds, tok, sizeof(tok), err, err_sz) != 0) return -1;

    char fid[512], path[1024], hdrs[2200];
    gd_urlenc(creds->folder_id, fid, sizeof(fid));
    snprintf(path, sizeof(path),
             "/drive/v3/files/%s?fields=id,name,mimeType,capabilities/canAddChildren&supportsAllDrives=true",
             fid);
    snprintf(hdrs, sizeof(hdrs), "Authorization: Bearer %s\r\n", tok);
    memset(tok, 0, sizeof(tok));

    gd_resp_t resp;
    int rc = gd_request(GD_API_HOST, "GET", path, hdrs, NULL, 0, NULL, 0, NULL, NULL,
                        &resp, -1, err, err_sz);
    memset(hdrs, 0, sizeof(hdrs));
    if (rc != 0) return -1;
    if (resp.status != 200) {
        char sum[200];
        gd_body_summary(resp.body, sum, sizeof(sum));
        snprintf(err, err_sz, "Drive folder check failed: HTTP %d %s", resp.status, sum);
        gd_resp_free(&resp);
        return -1;
    }
    char name[256] = {0}, mime[128] = {0};
    gd_json_str(resp.body, "name", name, sizeof(name));
    gd_json_str(resp.body, "mimeType", mime, sizeof(mime));
    int cannot_add = strstr(resp.body, "\"canAddChildren\": false") != NULL ||
                     strstr(resp.body, "\"canAddChildren\":false") != NULL;
    gd_resp_free(&resp);
    if (strcmp(mime, "application/vnd.google-apps.folder") != 0) {
        snprintf(err, err_sz, "Drive ID is not a folder: %s", name[0] ? name : creds->folder_id);
        return -1;
    }
    if (cannot_add) {
        snprintf(err, err_sz, "Drive account can see folder %s but cannot upload to it", name);
        return -1;
    }
    snprintf(info, info_sz, "Direct Drive OK: folder \"%s\" is writable", name);
    return 0;
}

int gdrive_direct_upload(const gdrive_direct_creds_t *creds, const char *local_path,
                         const char *remote_name, gdrive_progress_cb progress, void *user,
                         char *file_id, size_t file_id_sz, char *err, size_t err_sz) {
    if (file_id && file_id_sz) file_id[0] = 0;
    if (!creds->folder_id || !creds->folder_id[0]) {
        snprintf(err, err_sz, "Google Drive Folder ID is required");
        return -1;
    }
    struct stat st;
    if (stat(local_path, &st) != 0) {
        snprintf(err, err_sz, "Cannot stat %s: %s", local_path, strerror(errno));
        return -1;
    }
    uint64_t size = (uint64_t)st.st_size;

    char tok[2048];
    if (gd_get_access_token(creds, tok, sizeof(tok), err, err_sz) != 0) return -1;

    char ename[1024], efolder[512], meta[1700], hdrs[2400];
    gd_json_escape(remote_name, ename, sizeof(ename));
    gd_json_escape(creds->folder_id, efolder, sizeof(efolder));
    int ml = snprintf(meta, sizeof(meta),
                      "{\"name\":\"%s\",\"mimeType\":\"application/zip\",\"parents\":[\"%s\"]}",
                      ename, efolder);
    snprintf(hdrs, sizeof(hdrs),
             "Authorization: Bearer %s\r\n"
             "Content-Type: application/json; charset=UTF-8\r\n"
             "X-Upload-Content-Type: application/zip\r\n"
             "X-Upload-Content-Length: %llu\r\n",
             tok, (unsigned long long)size);

    gd_resp_t resp;
    int rc = gd_request(GD_API_HOST, "POST",
                        "/upload/drive/v3/files?uploadType=resumable&supportsAllDrives=true",
                        hdrs, meta, (size_t)ml, NULL, 0, NULL, NULL, &resp, -1, err, err_sz);
    if (rc != 0) goto out;
    if (resp.status != 200 || !resp.location[0]) {
        char sum[200];
        gd_body_summary(resp.body, sum, sizeof(sum));
        snprintf(err, err_sz, "Drive upload session failed: HTTP %d %s", resp.status, sum);
        gd_resp_free(&resp);
        rc = -1;
        goto out;
    }
    char up_host[256];
    const char *up_path = NULL;
    char location[sizeof(resp.location)];
    snprintf(location, sizeof(location), "%s", resp.location);
    gd_resp_free(&resp);
    if (gd_split_url(location, up_host, sizeof(up_host), &up_path) != 0) {
        snprintf(err, err_sz, "Unexpected Drive upload URL");
        rc = -1;
        goto out;
    }

    FILE *f = fopen(local_path, "rb");
    if (!f) {
        snprintf(err, err_sz, "Cannot open %s: %s", local_path, strerror(errno));
        rc = -1;
        goto out;
    }
    snprintf(hdrs, sizeof(hdrs),
             "Authorization: Bearer %s\r\n"
             "Content-Type: application/zip\r\n",
             tok);
    rc = gd_request(up_host, "PUT", up_path, hdrs, NULL, 0, f, size, progress, user,
                    &resp, -1, err, err_sz);
    fclose(f);
    if (rc != 0) goto out;
    if (resp.status != 200 && resp.status != 201) {
        char sum[200];
        gd_body_summary(resp.body, sum, sizeof(sum));
        snprintf(err, err_sz, "Drive upload failed: HTTP %d %s", resp.status, sum);
        gd_resp_free(&resp);
        rc = -1;
        goto out;
    }
    if (file_id && file_id_sz) gd_json_str(resp.body, "id", file_id, file_id_sz);
    gd_resp_free(&resp);
    rc = 0;
out:
    memset(tok, 0, sizeof(tok));
    memset(hdrs, 0, sizeof(hdrs));
    return rc;
}

/* The signed object-store URL never receives the account credential. */
int gs_https(const char *host, const char *method, const char *path, const char *proof,
             const char *json, FILE *file, uint64_t length, gdrive_progress_cb progress,
             void *ctx, int stream_fd, char **reply, char *err, size_t err_sz) {
    char headers[160] = {0};
    if (reply) *reply = NULL;
    if (!strcmp(host, GS_HOST)) {
        if (proof) snprintf(headers, sizeof(headers), "X-Garlic-Backup: %s\r\n", proof);
        if (json) strcat(headers, "Content-Type: application/json\r\n");
    } else if (strcmp(host, GS_STORE) || proof || json) {
        snprintf(err, err_sz, "Invalid backup destination");
        return -1;
    }
    gd_resp_t resp;
    int rc = gd_request(host, method, path, headers, json, json ? strlen(json) : 0,
                        file, length, progress, ctx, &resp, stream_fd, err, err_sz);
    if (rc < 0) return -1;
    if (reply) *reply = resp.body;
    else gd_resp_free(&resp);
    return resp.status;
}
