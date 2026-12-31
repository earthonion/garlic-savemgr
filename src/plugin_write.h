#ifndef GARLIC_PLUGIN_WRITE_H
#define GARLIC_PLUGIN_WRITE_H

#include "CMP/upload_io.h"
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Compare the original bytes under the mount lock. A stale preview, incomplete
 * request or failed read-back must never truncate the mounted file. */
#define PLUGIN_MAX_BYTES (16u * 1024u * 1024u)
static int plugin_write(const char *path, const struct stat *st, const char *data, size_t new_size,
                        char *scratch, size_t capacity) {
    char temp[1024];
    if (snprintf(temp, sizeof(temp), "%s.garlic-edit", path) >= (int)sizeof(temp)) return -1;
    int fd = open(temp, O_CREAT | O_EXCL | O_WRONLY, st->st_mode & 0777);
    if (fd < 0) return -1;
    garlic_upload_t u = {.expected = new_size, .received = new_size, .crc = UINT32_C(0xffffffff)};
    garlic_upload_write(fd, data, new_size, &u);
    if (garlic_upload_finish(fd, temp, &u, scratch, capacity) < 0 ||
        chown(temp, st->st_uid, st->st_gid) < 0 || rename(temp, path) < 0) {
        unlink(temp);
        return -1;
    }
    return 0;
}

static int plugin_replace(const char *path, const char *body, size_t old_size, size_t new_size,
                          char *scratch, size_t capacity) {
    if (!body || !old_size || !new_size || !capacity || old_size > PLUGIN_MAX_BYTES || new_size > PLUGIN_MAX_BYTES) return -1;
    struct stat st;
    if (lstat(path, &st) < 0 || !S_ISREG(st.st_mode) || st.st_size != (off_t)old_size) return -1;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    size_t offset = 0;
    while (offset < old_size) {
        size_t want = old_size - offset;
        if (want > capacity) want = capacity;
        ssize_t nr = read(fd, scratch, want);
        if (nr <= 0 || memcmp(scratch, body + offset, (size_t)nr)) break;
        offset += (size_t)nr;
    }
    if (close(fd) < 0 || offset != old_size) return -1;

    return plugin_write(path, &st, body + old_size, new_size, scratch, capacity);
}

#endif
