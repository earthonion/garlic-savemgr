#include <assert.h>
#include <string.h>

#include "url_query.h"

int main(void) {
    char value[64];

    assert(url_query_param("/api/export_title?id=PPSA38500&uid=1d582811", "id",
                           value, sizeof(value)) == 0);
    assert(strcmp(value, "PPSA38500") == 0);
    assert(url_query_param("/api/export_title?id=PPSA38500&uid=1d582811", "uid",
                           value, sizeof(value)) == 0);
    assert(strcmp(value, "1d582811") == 0);

    assert(url_query_param("/api/export_title?uid=1d582811&id=PPSA38500", "id",
                           value, sizeof(value)) == 0);
    assert(strcmp(value, "PPSA38500") == 0);

    assert(url_query_param("/api/x?xid=PPSA00001&id=PPSA38500", "id",
                           value, sizeof(value)) == 0);
    assert(strcmp(value, "PPSA38500") == 0);
    assert(url_query_param("/api/x?xid=PPSA00001", "id", value, sizeof(value)) == -1);
    assert(strcmp(value, "") == 0);

    assert(url_query_param("/api/x?uid=", "uid", value, sizeof(value)) == 0);
    assert(strcmp(value, "") == 0);
    assert(url_query_param("/api/x?name=a+b%20c", "name", value, sizeof(value)) == 0);
    assert(strcmp(value, "a b c") == 0);

    assert(url_query_param("/api/x", "id", value, sizeof(value)) == -1);
    assert(url_query_param(NULL, "id", value, sizeof(value)) == -1);
    return 0;
}
