#ifndef FILE_COPY_H
#define FILE_COPY_H

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define FILE_COPY_BUF_SIZE (512 * 1024)

/* True when both descriptors refer to one file. Inode 0 is ignored because
 * some filesystems do not report a usable inode number. */
static int file_copy_same_file(int a, int b) {
    struct stat sa, sb;
    if (fstat(a, &sa) < 0 || fstat(b, &sb) < 0) return 0;
    return sa.st_ino != 0 && sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino;
}

/* Copies src over dst. Returns 0 or a negative error with errno set.
 * Copying a file onto itself is refused (-6, EINVAL) before anything is
 * truncated; otherwise the only copy of a save would be emptied. */
static int copy_file(const char *src, const char *dst) {
    if (strcmp(src, dst) == 0) { errno = EINVAL; return -6; }
    int sfd = open(src, O_RDONLY);
    if (sfd < 0) return -1;
    /* No O_TRUNC here: dst must stay intact until it is known not to be src. */
    int dfd = open(dst, O_CREAT | O_WRONLY, 0777);
    if (dfd < 0) { int saved_errno = errno; close(sfd); errno = saved_errno; return -2; }
    if (file_copy_same_file(sfd, dfd)) {
        close(sfd); close(dfd); errno = EINVAL; return -6;
    }
    char *buf = malloc(FILE_COPY_BUF_SIZE);
    if (!buf) { close(sfd); close(dfd); errno = ENOMEM; return -3; }
    if (ftruncate(dfd, 0) < 0) {
        int saved_errno = errno;
        free(buf); close(sfd); close(dfd); errno = saved_errno; return -5;
    }
    fchmod(dfd, 0777);
    int result = 0, saved_errno = 0;
    for (;;) {
        ssize_t n = read(sfd, buf, FILE_COPY_BUF_SIZE);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) { result = -4; saved_errno = errno; break; }
        if (n == 0) break;
        ssize_t offset = 0;
        while (offset < n) {
            ssize_t written = write(dfd, buf + offset, (size_t)(n - offset));
            if (written < 0 && errno == EINTR) continue;
            if (written <= 0) {
                result = -5; saved_errno = written < 0 ? errno : EIO;
                break;
            }
            offset += written;
        }
        if (result < 0) break;
    }
    free(buf);
    close(sfd);
    if (close(dfd) < 0 && result == 0) { result = -5; saved_errno = errno; }
    if (result < 0) errno = saved_errno;
    return result;
}

#endif
