#ifndef URL_QUERY_H
#define URL_QUERY_H

#include <stdlib.h>
#include <string.h>

static void url_param_decode(const char *src, char *dst, size_t dst_sz) {
    size_t n = 0;
    if (!dst_sz) return;
    while (src && *src && *src != '&' && n + 1 < dst_sz) {
        if (*src == '%' && src[1] && src[2]) {
            char hex[3] = {src[1], src[2], 0};
            dst[n++] = (char)strtol(hex, NULL, 16);
            src += 3;
        } else if (*src == '+') {
            dst[n++] = ' ';
            src++;
        } else {
            dst[n++] = *src++;
        }
    }
    dst[n] = 0;
}

/* Exact query parameter lookup: never match "id" inside "uid". */
static int url_query_param(const char *url, const char *key, char *dst, size_t dst_sz) {
    if (!url || !key || !dst || !dst_sz) return -1;
    dst[0] = 0;
    const char *p = strchr(url, '?');
    if (!p) return -1;
    size_t keylen = strlen(key);
    for (p++; *p; ) {
        const char *end = strchr(p, '&');
        if (!end) end = p + strlen(p);
        const char *eq = memchr(p, '=', (size_t)(end - p));
        const char *name_end = eq ? eq : end;
        if ((size_t)(name_end - p) == keylen && strncmp(p, key, keylen) == 0) {
            if (!eq) { dst[0] = 0; return 0; }
            url_param_decode(eq + 1, dst, dst_sz);
            return 0;
        }
        if (!*end) break;
        p = end + 1;
    }
    return -1;
}

#endif
