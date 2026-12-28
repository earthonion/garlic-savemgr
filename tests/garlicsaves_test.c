/* Compile against src/garlicsaves.c with GS_FOLDER pointing at an empty temp directory. */
#include "garlicsaves.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define UID "12345678"
#define ID "0123456789abcdef0123456789abcdef"
#define PROOF "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq"
#define URL "https://" GS_STORE "/pilot/" ID "?"
#define PART (32u * 1024u * 1024u)

static unsigned parts, deletes, finishes;
static int wrong_url, failed_part;
static uint64_t transferred;

int gs_https(const char *host, const char *method, const char *path, const char *proof,
             const char *json, FILE *file, uint64_t length, gdrive_progress_cb progress,
             void *ctx, int stream_fd, char **reply, char *err, size_t cap) {
    (void)err;
    (void)cap;
    if (!strcmp(host, GS_STORE)) {
        assert(!proof && !json && !reply);
        if (!strcmp(method, "GET")) {
            assert(stream_fd >= 0 && !strcmp(path, "/pilot/" ID "?get"));
            return 200;
        }
        assert(!strcmp(method, "PUT") && file && !strcmp(path, parts ? "/pilot/" ID "?2" : "/pilot/" ID "?1"));
        assert(length == (parts ? 15 : PART) && ftell(file) == (long)parts * PART);
        parts++;
        if (failed_part && parts == 2) return 503;
        assert(fseek(file, (long)length, SEEK_CUR) == 0);
        assert(!progress(length, length, ctx));
        return 200;
    }
    assert(!strcmp(host, GS_HOST));
    if (strstr(path, "/device/")) {
        assert(!proof);
        if (strstr(path, "/code")) {
            *reply = strdup("{\"device_code\":\"" PROOF "\",\"user_code\":\"ABCD-EFGH\"}");
            return 201;
        }
        assert(strstr(json, PROOF));
        *reply = strdup(strstr(path, "/savedb/") ?
            "{\"status\":\"authorized\",\"scope\":\"savedb\"}" :
            "{\"status\":\"authorized\",\"scope\":\"backups\"}");
        return 200;
    }
    assert(proof && !strcmp(proof, PROOF));
    if (strstr(path, "/savedb/") && !strcmp(method, "GET")) {
        assert(!strcmp(path, "/api/v1/savedb/console/download?id=123&title_id=PPSA12345"));
        assert(stream_fd >= 0 && !reply);
        return 200;
    }
    if (strstr(path, "/start")) {
        assert(strstr(json, "PPSA12345") && strstr(json, "33554447"));
        *reply = strdup(wrong_url ?
            "{\"id\":\"" ID "\",\"part_size\":33554432,\"urls\":[\"https://example.invalid/\"]}" :
            "{\"id\":\"" ID "\",\"part_size\":33554432,\"urls\":[\"" URL "1\",\"" URL "2\"]}");
    } else if (strstr(path, "/download")) {
        assert(strstr(json, ID));
        *reply = strdup("{\"url\":\"" URL "get\"}");
    } else {
        if (strstr(path, "/delete")) deletes++;
        if (strstr(path, "/finish")) finishes++;
        *reply = strdup("{\"ok\":true}");
    }
    return 200;
}

static int progress(uint64_t sent, uint64_t total, void *ctx) {
    (void)ctx;
    assert(total == PART + 15 && sent > transferred && sent <= total);
    transferred = sent;
    return 0;
}

static int upload(const char *path) {
    char error[128] = {0};
    transferred = parts = 0;
    return gs_upload(path, "test.zip", "PPSA12345", UID, progress, NULL, error, sizeof(error));
}

int main(void) {
    char *json = NULL, err[256] = {0};
    char path[] = GS_FOLDER "/fixture.zip";
    FILE *file = fopen(path, "wb");
    assert(file && !fseek(file, PART + 14, SEEK_SET) && fputc(1, file) != EOF && !fclose(file));
    assert(!gs_action("connect", UID, "", -1, &json, err, sizeof(err)));
    assert(!strcmp(json, "{\"code\":\"ABCD-EFGH\"}"));
    free(json);
    assert(gs_action("poll", "87654321", "", -1, &json, err, sizeof(err)) < 0);
    assert(!gs_action("poll", UID, "", -1, &json, err, sizeof(err)));
    free(json);
    assert(!gs_action("dbcatalog", UID, "{}", -1, &json, err, sizeof(err)));
    assert(!strcmp(json, "{\"connected\":false}"));
    free(json);
    assert(!gs_action("dbconnect", UID, "", -1, &json, err, sizeof(err)));
    free(json);
    assert(!gs_action("dbpoll", UID, "", -1, &json, err, sizeof(err)));
    free(json);
    assert(gs_action("dbdownload", UID, "123:../escape", 1, &json, err, sizeof(err)) < 0);
    assert(!gs_action("dbdownload", UID, "123:PPSA12345", 1, &json, err, sizeof(err)));
    assert(!gs_action("dbdisconnect", UID, "", -1, &json, err, sizeof(err)));
    free(json);
    assert(!upload(path) && parts == 2 && transferred == PART + 15 && finishes == 1);
    assert(!gs_action("download", UID, ID, 1, &json, err, sizeof(err)));
    wrong_url = 1;
    assert(upload(path) < 0 && !parts && deletes == 1);
    wrong_url = 0;
    failed_part = 1;
    assert(upload(path) < 0 && parts == 2 && deletes == 2 && finishes == 1);
    assert(!gs_action("disconnect", UID, "", -1, &json, err, sizeof(err)));
    free(json);
    assert(upload(path) < 0 && !parts);
    unlink(path);
    puts("GarlicSaves profile isolation, multipart upload, download, cancellation and revocation passed");
    return 0;
}
