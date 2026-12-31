#include "plugin_write.h"
#include <assert.h>
#include <stdlib.h>

static void verify(const char *path, const char *expected, size_t length) {
    char bytes[32];
    int fd = open(path, O_RDONLY);
    assert(fd >= 0);
    assert(read(fd, bytes, sizeof(bytes)) == (ssize_t)length);
    assert(!memcmp(bytes, expected, length));
    assert(close(fd) == 0);
}

int main(void) {
    char dir[] = "/tmp/garlic-plugin-XXXXXX";
    assert(mkdtemp(dir));
    char path[128], temp[128], scratch[2];
    snprintf(path, sizeof(path), "%s/save", dir);
    snprintf(temp, sizeof(temp), "%s/save.garlic-edit", dir);
    int fd = open(path, O_CREAT | O_WRONLY, 0600);
    assert(fd >= 0 && write(fd, "old", 3) == 3 && close(fd) == 0);
    assert(plugin_replace(path, "badnew", 3, 3, scratch, sizeof(scratch)) < 0);
    verify(path, "old", 3);
    fd = open(temp, O_CREAT | O_WRONLY, 0600);
    assert(fd >= 0 && close(fd) == 0);
    assert(plugin_replace(path, "oldnew", 3, 3, scratch, sizeof(scratch)) < 0);
    verify(path, "old", 3);
    assert(unlink(temp) == 0);
    assert(plugin_replace(path, "oldlonger", 3, 6, scratch, sizeof(scratch)) == 0);
    verify(path, "longer", 6);
    assert(plugin_replace(path, "longerx", 6, 1, scratch, sizeof(scratch)) == 0);
    verify(path, "x", 1);
    assert(unlink(path) == 0 && rmdir(dir) == 0);
    puts("Plugin replacement checks passed");
}
