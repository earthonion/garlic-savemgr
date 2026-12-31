#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "CMP/chives.h"
#include "CMP/metadata_layout.h"
#include "CMP/save_usage.h"

static void put16(uint8_t *p, uint16_t value) {
    p[0] = value & 0xff;
    p[1] = value >> 8;
}

static void put32(uint8_t *p, uint32_t value) {
    p[0] = value & 0xff;
    p[1] = (value >> 8) & 0xff;
    p[2] = (value >> 16) & 0xff;
    p[3] = value >> 24;
}

static size_t entry(uint8_t *out, uint16_t method, uint32_t packed,
                    uint32_t plain, const uint8_t *payload) {
    memset(out, 0, 512);
    put32(out, 0x04034b50);
    put16(out + 8, method);
    put32(out + 18, packed);
    put32(out + 22, plain);
    put16(out + 26, 4);
    memcpy(out + 30, "empty", 4);
    if (packed) memcpy(out + 34, payload, packed);
    size_t offset = 34 + packed;
    put32(out + offset, 0x02014b50);
    return offset + 4;
}

static void empty_deflate(void) {
    static const uint8_t compressed[] = {0x03, 0x00};
    uint8_t zip[512];
    char name[32];
    const uint8_t *payload;
    size_t length = entry(zip, 8, 2, 0, compressed), offset = 0, payload_len;
    assert(chives_zip_next(zip, length, &offset, name, sizeof(name), &payload, &payload_len) == 1);
    assert(payload_len == 0 && offset == 36);
    assert(chives_zip_next(zip, length, &offset, name, sizeof(name), &payload, &payload_len) == 0);
}

static void empty_stored(void) {
    uint8_t zip[512];
    char name[32];
    const uint8_t *payload;
    size_t length = entry(zip, 0, 0, 0, NULL), offset = 0, payload_len;
    assert(chives_zip_next(zip, length, &offset, name, sizeof(name), &payload, &payload_len) == 1);
    assert(payload_len == 0 && offset == 34);
}

static void overflowing_deflate(void) {
    static const uint8_t compressed[] = {0x03, 0x00};
    uint8_t zip[512];
    char name[32];
    const uint8_t *payload;
    size_t length = entry(zip, 8, 2, 1, compressed), offset = 0, payload_len;
    assert(chives_zip_next(zip, length, &offset, name, sizeof(name), &payload, &payload_len) < 0);
}

static void oversized_declaration(void) {
    static const uint8_t compressed[] = {0x03, 0x00};
    uint8_t zip[512];
    char name[32];
    const uint8_t *payload;
    size_t length = entry(zip, 8, 2, 0x80000001U, compressed), offset = 0, payload_len;
    assert(chives_zip_next(zip, length, &offset, name, sizeof(name), &payload, &payload_len) < 0);
}

static void encrypted_name_metadata(void) {
    static const char json[] =
        "{\"schema_version\":1,\"platform\":\"PS5\",%s"
        "\"original_image_size_bytes\":67108864,\"pfs\":{\"version\":2,"
        "\"block_size_bytes\":32768,\"block_count\":2048,\"mode_raw\":13,"
        "\"backup_header_count\":1,\"fs_ext\":0}}";
    char document[1024];
    chives_geometry_t geometry;
    int length = snprintf(document, sizeof(document), json,
                          "\"encrypted_name\":\"sdimg_DATA\",");
    assert(chives_parse(document, (size_t)length, &geometry) == 0);
    assert(strcmp(geometry.encrypted_name, "sdimg_DATA") == 0);

    length = snprintf(document, sizeof(document), json, "");
    assert(chives_parse(document, (size_t)length, &geometry) == 0);
    assert(geometry.encrypted_name[0] == 0);

    length = snprintf(document, sizeof(document), json, "\"encrypted_name\":\"\",");
    assert(chives_parse(document, (size_t)length, &geometry) == 0);
    assert(geometry.encrypted_name[0] == 0);

    length = snprintf(document, sizeof(document), json,
                      "\"encrypted_name\":\"../escape\",");
    assert(chives_parse(document, (size_t)length, &geometry) < 0);
}

static void usage_uses_measured_capacity(void) {
    garlic_save_usage_t usage;
    assert(garlic_save_usage(64, 64, 65536, 128, 44, 3791182, 8388608, &usage) == 0);
    assert(usage.blocks == 128);
    assert(usage.free_blocks == 44);
    assert(usage.system_blocks == 64);
    assert(usage.estimated == 0);
}

static chives_geometry_t legacy_geometry(uint64_t blocks) {
    chives_geometry_t geometry = {
        .version = 2, .block_count = blocks,
        .original_image_size_bytes = blocks * 65536,
        .block_size_bytes = 65536, .backup_header_count = 1,
        .has_fs_ext = 1, .mode_raw = 13
    };
    return geometry;
}

static void autosize_preserves_capacity_and_updates_sfo(void) {
    chives_geometry_t geometry = legacy_geometry(64);
    assert(garlic_legacy_autosize(&geometry, 50 * 65536) == 1);
    assert(geometry.block_count == 80);
    assert(geometry.original_image_size_bytes == 80 * 65536);
    assert(garlic_legacy_autosize(&geometry, 50 * 65536) == 0);

    chives_geometry_t small = legacy_geometry(64);
    assert(garlic_legacy_autosize(&small, 65536) == 0);
    assert(small.block_count == 64);

    uint8_t sfo[160] = {0};
    put32(sfo, 0x46535000);
    put32(sfo + 4, 0x101);
    put32(sfo + 8, 68);
    put32(sfo + 12, 128);
    put32(sfo + 16, 3);
    memcpy(sfo + 68, "FORMAT\0SAVEDATA_BLOCKS\0SYSTEM_BLOCKS\0", 37);
    put16(sfo + 20, 0); put16(sfo + 22, 0x0204);
    put32(sfo + 24, 3); put32(sfo + 28, 4); put32(sfo + 32, 0);
    put16(sfo + 36, 7); put16(sfo + 38, 0x0004);
    put32(sfo + 40, 8); put32(sfo + 44, 8); put32(sfo + 48, 8);
    put16(sfo + 52, 23); put16(sfo + 54, 0x0004);
    put32(sfo + 56, 8); put32(sfo + 60, 8); put32(sfo + 64, 16);
    memcpy(sfo + 128, "ppr", 3);
    put32(sfo + 136, 64);
    assert(garlic_legacy_sfo_normalize(&geometry, sfo, sizeof(sfo)) == 1);
    assert(chives_le64(sfo + 136) == 80);
    assert(chives_le64(sfo + 144) == 0);
    assert(!memcmp(sfo + 128, "ppr", 3));
}

int main(void) {
    empty_deflate();
    empty_stored();
    overflowing_deflate();
    oversized_declaration();
    encrypted_name_metadata();
    usage_uses_measured_capacity();
    autosize_preserves_capacity_and_updates_sfo();
    puts("chives ZIP and metadata tests passed");
    return 0;
}
