/* CMP add-in implementation; declarations are in metadata_layout.h.
 * Extracted without algorithm changes from CMP Rebuild4. */
#include "metadata_layout.h"
#include "internal/save_format.h"
#include <string.h>

static int garlic_metadata_text(const uint8_t *value, size_t length, const char *expected,
                                size_t expected_length) {
    return (length == expected_length ||
            (length == expected_length + 1 && value[expected_length] == 0)) &&
           !memcmp(value, expected, expected_length);
}

static int garlic_metadata_blocks(const uint8_t *value, uint16_t format, uint32_t length,
                                  uint64_t *number) {
    /* Accept both native-width encodings used for savedata block counts. */
    if ((format == 0x0004 || format == 0x0404) && (length == 4 || length == 8)) {
        *number = length == 8 ? chives_le64(value) : chives_le32(value);
        return 1;
    }
    return 0;
}

int garlic_legacy_geometry_matches_ex(const chives_geometry_t *geometry, int allow_native_size_mismatch) {
    return geometry && chives_geometry_valid(geometry) && !geometry->is_ps4 &&
           geometry->version == 2 &&
           (geometry->block_size_bytes == 32768 || geometry->block_size_bytes == 65536) &&
           geometry->has_fs_ext == 1 && geometry->fs_ext == 0 &&
           geometry->backup_header_count == 1 && geometry->mode_raw == 0x000d &&
           (allow_native_size_mismatch || geometry->original_image_size_bytes ==
               geometry->block_count * (uint64_t)geometry->block_size_bytes);
}

int garlic_legacy_geometry_matches(const chives_geometry_t *geometry) {
    return garlic_legacy_geometry_matches_ex(geometry, 0);
}

int garlic_legacy_autosize(chives_geometry_t *geometry, uint64_t allocated_bytes) {
    if (!garlic_legacy_geometry_matches(geometry) || !allocated_bytes)
        return -1;
    uint64_t block_size = geometry->block_size_bytes;
    uint64_t reserve = 16 * block_size;
    uint64_t overhead = allocated_bytes / 4;
    if (allocated_bytes > UINT64_MAX - overhead ||
        allocated_bytes + overhead > UINT64_MAX - reserve)
        return -1;
    uint64_t required = allocated_bytes + overhead + reserve;
    uint64_t current = geometry->block_count * block_size;
    if (required <= current)
        return 0;
    uint64_t blocks = required / block_size + (required % block_size != 0);
    if (blocks > UINT64_MAX - 15)
        return -1;
    blocks = (blocks + 15) & ~UINT64_C(15);
    if (blocks <= geometry->block_count || blocks > CHIVES_MAX_IMAGE / block_size)
        return -1;
    geometry->block_count = blocks;
    geometry->original_image_size_bytes = blocks * block_size;
    return 1;
}

static int garlic_legacy_sfo_matches_impl(const chives_geometry_t *geometry, const uint8_t *sfo, size_t size,
                                          int allow_native_size_mismatch) {
    if (!garlic_legacy_geometry_matches_ex(geometry, allow_native_size_mismatch) || !sfo || size < CMP_SFO_HEADER_BYTES ||
        size > CMP_PS5PARAM_MAX_SFO_BYTES || memcmp(sfo, "\0PSF", 4) ||
        chives_le32(sfo + 4) != 0x00000101u)
        return 0;

    uint32_t key_offset = chives_le32(sfo + 8);
    uint32_t data_offset = chives_le32(sfo + 12);
    uint32_t entries = chives_le32(sfo + 16);
    if (!entries || entries > (size - CMP_SFO_HEADER_BYTES) / 16 ||
        key_offset < CMP_SFO_HEADER_BYTES + (size_t)entries * 16u || key_offset >= data_offset ||
        data_offset > size)
        return 0;

    unsigned seen = 0;
    uint64_t data_blocks = 0, system_blocks = 0;
    for (uint32_t i = 0; i < entries; ++i) {
        const uint8_t *entry = sfo + CMP_SFO_HEADER_BYTES + (size_t)i * 16u;
        uint16_t key_relative = chives_le16(entry);
        uint16_t format = chives_le16(entry + 2);
        uint32_t length = chives_le32(entry + 4);
        uint32_t capacity = chives_le32(entry + 8);
        uint32_t value_relative = chives_le32(entry + 12);
        if ((uint64_t)key_relative >= (uint64_t)data_offset - key_offset || length > capacity ||
            value_relative > size - data_offset || capacity > size - data_offset - value_relative)
            return 0;

        const uint8_t *key = sfo + key_offset + key_relative;
        size_t available = data_offset - (size_t)(key - sfo);
        const uint8_t *terminator = memchr(key, 0, available);
        if (!terminator || terminator == key || terminator - key > 127)
            return 0;
        size_t key_length = (size_t)(terminator - key);
        for (size_t j = 0; j < key_length; ++j)
            if (key[j] < 0x20 || key[j] > 0x7e)
                return 0;

        const uint8_t *value = sfo + data_offset + value_relative;
        unsigned field = 0;
        if (key_length == 6 && !memcmp(key, "FORMAT", 6)) {
            field = 1;
            if (format != 0x0204 || !garlic_metadata_text(value, length, "ppr", 3))
                return 0;
        } else if (key_length == 15 && !memcmp(key, "SAVEDATA_BLOCKS", 15)) {
            field = 2;
            if (!garlic_metadata_blocks(value, format, length, &data_blocks))
                return 0;
        } else if (key_length == 13 && !memcmp(key, "SYSTEM_BLOCKS", 13)) {
            field = 4;
            if (!garlic_metadata_blocks(value, format, length, &system_blocks))
                return 0;
        } else if (key_length == 8 && !memcmp(key, "TITLE_ID", 8)) {
            field = 8;
            if (format != 0x0204 || !((length == 9) || (length == 10 && value[9] == 0)) ||
                memcmp(value, "PPSA", 4))
                return 0;
            for (size_t j = 4; j < 9; ++j)
                if (value[j] < '0' || value[j] > '9')
                    return 0;
        }
        if (field && (seen & field))
            return 0;
        seen |= field;
    }
    return seen == 15 && (allow_native_size_mismatch || data_blocks == geometry->block_count) && system_blocks == 0;
}

int garlic_legacy_sfo_matches(const chives_geometry_t *geometry, const uint8_t *sfo, size_t size) {
    return garlic_legacy_sfo_matches_impl(geometry, sfo, size, 0);
}

int garlic_legacy_sfo_matches_fresh(const chives_geometry_t *geometry, const uint8_t *sfo, size_t size) {
    return garlic_legacy_sfo_matches_impl(geometry, sfo, size, 1);
}

int garlic_legacy_sfo_normalize(const chives_geometry_t *geometry, uint8_t *sfo, size_t size) {
    if (!geometry || !sfo || size < CMP_SFO_HEADER_BYTES || size > CMP_PS5PARAM_MAX_SFO_BYTES ||
        memcmp(sfo, "\0PSF", 4) || chives_le32(sfo + 4) != 0x00000101u)
        return 0;
    uint32_t key_offset = chives_le32(sfo + 8);
    uint32_t data_offset = chives_le32(sfo + 12);
    uint32_t entries = chives_le32(sfo + 16);
    if (!entries || entries > (size - CMP_SFO_HEADER_BYTES) / 16 ||
        key_offset < CMP_SFO_HEADER_BYTES + (size_t)entries * 16u || key_offset >= data_offset ||
        data_offset > size)
        return 0;
    unsigned seen = 0;
    for (uint32_t i = 0; i < entries; ++i) {
        const uint8_t *entry = sfo + CMP_SFO_HEADER_BYTES + (size_t)i * 16u;
        uint16_t key_relative = chives_le16(entry);
        uint16_t format = chives_le16(entry + 2);
        uint32_t length = chives_le32(entry + 4);
        uint32_t capacity = chives_le32(entry + 8);
        uint32_t value_relative = chives_le32(entry + 12);
        if ((uint64_t)key_relative >= (uint64_t)data_offset - key_offset || length > capacity ||
            value_relative > size - data_offset || capacity > size - data_offset - value_relative)
            return 0;
        const uint8_t *key = sfo + key_offset + key_relative;
        size_t available = data_offset - (size_t)(key - sfo);
        const uint8_t *terminator = memchr(key, 0, available);
        if (!terminator || terminator == key || terminator - key > 127)
            return 0;
        size_t key_length = (size_t)(terminator - key);
        const uint8_t *value = sfo + data_offset + value_relative;
        if (key_length == 6 && !memcmp(key, "FORMAT", 6)) {
            if (format != 0x0204 || !garlic_metadata_text(value, length, "ppr", 3))
                return 0;
            seen |= 1;
        } else if (key_length == 15 && !memcmp(key, "SAVEDATA_BLOCKS", 15)) {
            if (!garlic_metadata_blocks(value, format, length, &(uint64_t){0}))
                return 0;
            uint64_t blocks = geometry->block_count - geometry->fs_ext;
            if (length == 8) memcpy(sfo + data_offset + value_relative, &blocks, 8);
            else {
                uint32_t narrowed = (uint32_t)blocks;
                memcpy(sfo + data_offset + value_relative, &narrowed, 4);
            }
            seen |= 2;
        } else if (key_length == 13 && !memcmp(key, "SYSTEM_BLOCKS", 13)) {
            if (!garlic_metadata_blocks(value, format, length, &(uint64_t){0}))
                return 0;
            uint64_t blocks = geometry->fs_ext;
            if (length == 8) memcpy(sfo + data_offset + value_relative, &blocks, 8);
            else {
                uint32_t narrowed = (uint32_t)blocks;
                memcpy(sfo + data_offset + value_relative, &narrowed, 4);
            }
            seen |= 4;
        }
        if (seen == 7)
            return 1;
    }
    return 0;
}
