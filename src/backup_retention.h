#ifndef GARLIC_BACKUP_RETENTION_H
#define GARLIC_BACKUP_RETENTION_H

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* The timestamp is sortable and the suffix includes the title, profile,
 * slot (if any) and format. Only files in this exact series are candidates. */
static int backup_series_name(const char *name) {
    if (strlen(name) < 21 || name[8] != '-' || name[15] != '_' ||
        strcmp(name + strlen(name) - 4, ".zip") != 0) return 0;
    for (int i = 0; i < 15; i++) {
        if (i != 8 && (name[i] < '0' || name[i] > '9')) return 0;
    }
    return 1;
}

static int newest_backup_first(const void *a, const void *b) {
    return strcmp(*(char *const *)b, *(char *const *)a);
}

/* Called only after a successful local or USB copy. Count that copy even
 * if the console clock went backwards. Leave everything alone on scan errors. */
static void prune_backups(const char *dir, const char *written, int keep_last) {
    if (keep_last < 1 || keep_last > 1000 || !backup_series_name(written)) return;
    DIR *d = opendir(dir);
    if (!d) return;
    char **names = NULL;
    size_t count = 0, capacity = 0;
    int complete = 0, found = 0;
    char path[MAX_PATH_LEN];
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(d);
        if (!entry) { complete = errno == 0; break; }
        const char *name = entry->d_name;
        if (!backup_series_name(name) || strcmp(name + 15, written + 15)) continue;
        int len = snprintf(path, sizeof(path), "%s/%s", dir, name);
        struct stat st;
        if (len < 0 || (size_t)len >= sizeof(path) || lstat(path, &st) < 0) break;
        if (!S_ISREG(st.st_mode)) continue;
        if (!strcmp(name, written)) { found = st.st_size > 0; continue; }
        if (count == capacity) {
            size_t next = capacity ? capacity * 2 : 16;
            char **grown = realloc(names, next * sizeof(*names));
            if (!grown) break;
            names = grown;
            capacity = next;
        }
        names[count] = strdup(name);
        if (!names[count]) break;
        count++;
    }
    closedir(d);
    if (complete && found && count >= (size_t)keep_last) {
        qsort(names, count, sizeof(*names), newest_backup_first);
        for (size_t i = keep_last - 1; i < count; i++) {
            snprintf(path, sizeof(path), "%s/%s", dir, names[i]);
            if (unlink(path) == 0) logprintf("[GarlicMgr] Removed old backup %s\n", path);
            else logprintf("[GarlicMgr] Could not remove old backup %s\n", path);
        }
    }
    for (size_t i = 0; i < count; i++) free(names[i]);
    free(names);
}
#endif
