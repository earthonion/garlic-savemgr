#include <assert.h>
#include <stdio.h>

#include <errno.h>
#include <sys/stat.h>

static int fail_stat;
static int test_fstat(int fd, struct stat *info) {
    if (!fail_stat) return fstat(fd, info);
    errno = EIO;
    return -1;
}

#define fstat test_fstat
#include "file_copy.h"
#undef fstat

static void put(const char *path, const char *data, size_t n) {
    FILE *f = fopen(path, "wb");
    assert(f && fwrite(data, 1, n, f) == n && fclose(f) == 0);
}

static void expect(const char *path, const char *data, size_t n) {
    char buf[64];
    FILE *f = fopen(path, "rb");
    assert(f);
    assert(fread(buf, 1, sizeof(buf), f) == n && memcmp(buf, data, n) == 0);
    fclose(f);
}

int main(void) {
    char dir[] = "/tmp/file_copy_test.XXXXXX";
    assert(mkdtemp(dir) && chdir(dir) == 0);

    /* A second USB dump used to copy each USB save onto itself and empty it. */
    put("slot", "only copy", 9);
    errno = 0;
    assert(copy_file("slot", "slot") == -6 && errno == EINVAL);
    expect("slot", "only copy", 9);

    /* Same file through a different spelling or a link. */
    assert(copy_file("slot", "./slot") == -6);
    expect("slot", "only copy", 9);
    assert(link("slot", "alias") == 0);
    assert(copy_file("slot", "alias") == -6);
    expect("slot", "only copy", 9);

    /* A failed identity check must never truncate the only copy. */
    fail_stat = 1;
    assert(copy_file("slot", "alias") == -6 && errno == EIO);
    fail_stat = 0;
    expect("slot", "only copy", 9);

    /* Normal copies still create, and still shrink a longer destination. */
    assert(copy_file("slot", "new") == 0);
    expect("new", "only copy", 9);
    put("long", "a much longer old save", 22);
    assert(copy_file("slot", "long") == 0);
    expect("long", "only copy", 9);
    struct stat st;
    assert(stat("long", &st) == 0 && (st.st_mode & 0777) == 0777);

    /* A missing source leaves the destination alone. */
    assert(copy_file("missing", "new") == -1);
    expect("new", "only copy", 9);

    unlink("slot"); unlink("alias"); unlink("new"); unlink("long");
    assert(chdir("/") == 0 && rmdir(dir) == 0);
    puts("file_copy_test: ok");
    return 0;
}
