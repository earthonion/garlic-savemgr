#include <assert.h>
#include <fcntl.h>
#define MAX_PATH_LEN 1024
#define logprintf(...) ((void)0)
#include "backup_retention.h"

static void create(const char *name) {
    int fd = open(name, O_WRONLY | O_CREAT | O_EXCL, 0600);
    assert(fd >= 0 && write(fd, "zip", 3) == 3 && close(fd) == 0);
}

int main(void) {
    char dir[] = "/tmp/garlic-retention.XXXXXX";
    assert(mkdtemp(dir) && !chdir(dir));
    const char *old = "20260101-010000_PPSA12345_12345678_enc.zip";
    const char *new = "20260102-010000_PPSA12345_12345678_enc.zip";
    const char *written = "20251201-010000_PPSA12345_12345678_enc.zip";
    const char *others[] = {
        "20260101-010000_PPSA12345_12345678_dec.zip",
        "20260101-010000_PPSA12345_12345679_enc.zip",
        "20260101-010000_PPSA12345_12345678_slot_enc.zip",
        "20260101-010000_PPSA12345_12345678_enc.zip.tmp",
        "unrelated.zip",
    };
    create(old);
    create(new);
    for (size_t i = 0; i < sizeof(others)/sizeof(*others); i++) create(others[i]);
    prune_backups(".", written, 1);
    assert(!access(old, F_OK) && !access(new, F_OK));
    create(written);
    prune_backups(".", written, 0);
    assert(!access(old, F_OK) && !access(new, F_OK));
    prune_backups(".", written, 2);
    assert(access(old, F_OK) < 0 && !access(written, F_OK) && !access(new, F_OK));
    prune_backups(".", written, 1);
    assert(access(new, F_OK) < 0 && !access(written, F_OK));
    for (size_t i = 0; i < sizeof(others)/sizeof(*others); i++) assert(!unlink(others[i]));
    assert(!unlink(written) && !chdir("/") && !rmdir(dir));
    puts("backup_retention_test: ok");
}
