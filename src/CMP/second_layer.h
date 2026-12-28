#ifndef GARLIC_SECOND_LAYER_H
#define GARLIC_SECOND_LAYER_H

#include <stddef.h>

int second_layer_handles_title(const char *title_id);
int second_layer_unpack_export(const char *root, const char *title_id,
                               char *err, size_t err_sz);
int second_layer_pack_mount(const char *root, const char *title_id,
                            char *err, size_t err_sz);

#endif
