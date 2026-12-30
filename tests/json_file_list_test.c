#include <assert.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#define MAX_PATH_LEN 1024
#include "json_file_list.h"

int main(void) {
    char dir[] = "/tmp/garlic-list.XXXXXX";
    assert(mkdtemp(dir) && !chdir(dir));
    assert(!mkdir("empty", 0700) && !mkdir("nested", 0700));
    assert(!mkdir("nested/empty", 0700));
    FILE *f = fopen("nested/quote\"file", "w");
    assert(f && !fclose(f));
    int size = json_list_dir(NULL, 0, ".", "");
    assert(size > 0);
    char *out = malloc(size + 1);
    assert(out);
    assert(json_list_dir(out, size, ".", "") == -1);
    assert(json_list_dir(out, size + 1, ".", "") == size);
    assert(!strstr(out, ",,") && out[size-1] == '}');
    assert(strstr(out, "nested/quote\\\"file"));
    assert(strstr(out, "nested/empty"));
    free(out);
    assert(!unlink("nested/quote\"file") && !rmdir("nested/empty") && !rmdir("nested"));
    assert(!rmdir("empty") && !chdir("/") && !rmdir(dir));
    puts("json_file_list_test: ok");
}
