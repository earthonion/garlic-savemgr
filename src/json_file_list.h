#ifndef GARLIC_JSON_FILE_LIST_H
#define GARLIC_JSON_FILE_LIST_H

#include <dirent.h>
#include <stdio.h>
#include <sys/stat.h>
#include "json_escape.h"

/* Callers define MAX_PATH_LEN before including (main.c, tests); fall back so
 * the header also compiles standalone. */
#ifndef MAX_PATH_LEN
#define MAX_PATH_LEN 1024
#endif

/* Use the same traversal for sizing and writing. Only emit a separator
 * when an entry is present, including the first child of a directory. */
static int json_list_dir(char *out, size_t max, const char *base, const char *prefix) {
    char dirpath[MAX_PATH_LEN];
    int n = snprintf(dirpath, sizeof(dirpath), "%s%s%s", base, prefix[0] ? "/" : "", prefix);
    if (n < 0 || (size_t)n >= sizeof(dirpath)) return -1;
    DIR *d = opendir(dirpath);
    if (!d) return 0;
    int pos = 0;
    struct dirent *ent;
    while ((ent = readdir(d))) {
        if (ent->d_name[0] == '.') continue;
        char fullpath[MAX_PATH_LEN], relpath[MAX_PATH_LEN];
        n = snprintf(fullpath, sizeof(fullpath), "%s/%s", dirpath, ent->d_name);
        if (n < 0 || (size_t)n >= sizeof(fullpath)) goto fail;
        struct stat st;
        if (lstat(fullpath, &st) < 0 || S_ISLNK(st.st_mode)) continue;
        n = snprintf(relpath, sizeof(relpath), "%s%s%s", prefix, prefix[0] ? "/" : "", ent->d_name);
        if (n < 0 || (size_t)n >= sizeof(relpath)) goto fail;
        char escaped[MAX_PATH_LEN * 2];
        json_escape(relpath, escaped, sizeof(escaped));
        n = snprintf(out ? out + pos : NULL, out ? max - pos : 0,
            "%s{\"name\":\"%s\",\"dir\":%s,\"size\":%lld}",
            pos || prefix[0] ? "," : "", escaped, S_ISDIR(st.st_mode) ? "true" : "false",
            (long long)st.st_size);
        if (n < 0 || (out && (size_t)n >= max - pos)) goto fail;
        pos += n;
        if (S_ISDIR(st.st_mode)) {
            int children = json_list_dir(out ? out + pos : NULL, out ? max - pos : 0, base, relpath);
            if (children < 0) goto fail;
            pos += children;
        }
    }
    closedir(d);
    return pos;
fail:
    closedir(d);
    return -1;
}
#endif
