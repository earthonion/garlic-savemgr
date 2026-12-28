#include "second_layer.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

#define HEADER_SIZE 0x170
#define TRAILER_SIZE 32
#define INNER_ENCRYPTED 0x80
#define INNER_INTEGRITY 0x100
#define MAX_INNER_SIZE (512 * 1024 * 1024)
#define MAX_PATH_LEN 1024

static const uint8_t inner_key[32] = {
    0x76,0xa1,0x50,0x74,0xd1,0xda,0xee,0xa8,0x7a,0x1d,0x19,0xef,0xac,0x61,0xe8,0xba,
    0xb3,0xcc,0xe5,0xa1,0x96,0x58,0xc5,0xf5,0xcb,0x99,0x8d,0x22,0x61,0x91,0x9e,0xb2
};
static const uint8_t inner_counter[16] = {
    0x63,0x70,0xed,0xc3,0xc5,0x8a,0xa5,0x6e,0xaa,0xc4,0x55,0x0b,0x68,0x55,0x6e,0x06
};
static const uint8_t aes_sbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

typedef struct {
    uint8_t *data;
    size_t size;
    size_t capacity;
} buffer_t;

static uint16_t read16(const uint8_t *data) {
    return (uint16_t)(data[0] | data[1] << 8);
}

static uint32_t read32(const uint8_t *data) {
    return (uint32_t)data[0] | (uint32_t)data[1] << 8 |
           (uint32_t)data[2] << 16 | (uint32_t)data[3] << 24;
}

static uint64_t read64(const uint8_t *data) {
    uint64_t value = 0;
    for (unsigned i = 0; i < 8; i++) value |= (uint64_t)data[i] << (i * 8);
    return value;
}

static void write32(uint8_t *data, uint32_t value) {
    for (unsigned i = 0; i < 4; i++) data[i] = (uint8_t)(value >> (i * 8));
}

static void buffer_free(buffer_t *buffer) {
    free(buffer->data);
    memset(buffer, 0, sizeof(*buffer));
}

static int buffer_reserve(buffer_t *buffer, size_t needed) {
    if (needed <= buffer->capacity) return 0;
    size_t capacity = buffer->capacity ? buffer->capacity : 256;
    while (capacity < needed) {
        if (capacity > SIZE_MAX / 2) {
            capacity = needed;
            break;
        }
        capacity *= 2;
    }
    uint8_t *data = realloc(buffer->data, capacity);
    if (!data) return -1;
    buffer->data = data;
    buffer->capacity = capacity;
    return 0;
}

static int buffer_resize(buffer_t *buffer, size_t size, uint8_t value) {
    if (buffer_reserve(buffer, size) < 0) return -1;
    if (size > buffer->size) memset(buffer->data + buffer->size, value, size - buffer->size);
    buffer->size = size;
    return 0;
}

static int buffer_append(buffer_t *buffer, const void *data, size_t size) {
    if (size > SIZE_MAX - buffer->size || buffer_reserve(buffer, buffer->size + size) < 0) return -1;
    if (size) memcpy(buffer->data + buffer->size, data, size);
    buffer->size += size;
    return 0;
}

static uint8_t aes_xtime(uint8_t value) {
    return (uint8_t)((value << 1) ^ ((value & 0x80) ? 0x1b : 0));
}

static void aes_expand_key(const uint8_t key[32], uint8_t round_keys[240]) {
    memcpy(round_keys, key, 32);
    uint8_t rcon = 1;
    size_t generated = 32;
    while (generated < 240) {
        uint8_t temp[4];
        memcpy(temp, round_keys + generated - 4, 4);
        if (generated % 32 == 0) {
            uint8_t first = temp[0];
            temp[0] = aes_sbox[temp[1]];
            temp[1] = aes_sbox[temp[2]];
            temp[2] = aes_sbox[temp[3]];
            temp[3] = aes_sbox[first];
            temp[0] ^= rcon;
            rcon = aes_xtime(rcon);
        } else if (generated % 32 == 16) {
            for (unsigned i = 0; i < 4; i++) temp[i] = aes_sbox[temp[i]];
        }
        for (unsigned i = 0; i < 4; i++, generated++)
            round_keys[generated] = round_keys[generated - 32] ^ temp[i];
    }
}

static void aes_add_round_key(uint8_t state[16], const uint8_t *round_keys, unsigned round) {
    for (unsigned i = 0; i < 16; i++) state[i] ^= round_keys[round * 16 + i];
}

static void aes_sub_bytes(uint8_t state[16]) {
    for (unsigned i = 0; i < 16; i++) state[i] = aes_sbox[state[i]];
}

static void aes_shift_rows(uint8_t state[16]) {
    uint8_t output[16];
    for (unsigned row = 0; row < 4; row++)
        for (unsigned col = 0; col < 4; col++)
            output[row + 4 * col] = state[row + 4 * ((col + row) & 3)];
    memcpy(state, output, 16);
}

static void aes_mix_columns(uint8_t state[16]) {
    for (unsigned col = 0; col < 4; col++) {
        uint8_t *column = state + 4 * col;
        uint8_t a = column[0], b = column[1], c = column[2], d = column[3];
        column[0] = aes_xtime(a) ^ aes_xtime(b) ^ b ^ c ^ d;
        column[1] = a ^ aes_xtime(b) ^ aes_xtime(c) ^ c ^ d;
        column[2] = a ^ b ^ aes_xtime(c) ^ aes_xtime(d) ^ d;
        column[3] = aes_xtime(a) ^ a ^ b ^ c ^ aes_xtime(d);
    }
}

static void aes_encrypt_block(const uint8_t round_keys[240], uint8_t block[16]) {
    aes_add_round_key(block, round_keys, 0);
    for (unsigned round = 1; round < 14; round++) {
        aes_sub_bytes(block);
        aes_shift_rows(block);
        aes_mix_columns(block);
        aes_add_round_key(block, round_keys, round);
    }
    aes_sub_bytes(block);
    aes_shift_rows(block);
    aes_add_round_key(block, round_keys, 14);
}

static void inner_crypt(uint8_t *data, size_t size) {
    uint8_t round_keys[240], counter[16], stream[16];
    aes_expand_key(inner_key, round_keys);
    memcpy(counter, inner_counter, 16);
    for (size_t offset = 0; offset < size; offset += 16) {
        memcpy(stream, counter, 16);
        aes_encrypt_block(round_keys, stream);
        size_t count = size - offset < 16 ? size - offset : 16;
        for (size_t i = 0; i < count; i++) data[offset + i] ^= stream[i];
        for (int i = 15; i >= 0; i--) {
            counter[i]++;
            if (counter[i]) break;
        }
    }
    memset(round_keys, 0, sizeof(round_keys));
    memset(stream, 0, sizeof(stream));
}

static uint32_t header_checksum(const uint8_t *header) {
    uint8_t copy[HEADER_SIZE];
    memcpy(copy, header, HEADER_SIZE);
    memset(copy + 0x160, 0, 4);
    uint32_t hash = 0x4bf672ed;
    for (size_t i = 0; i < HEADER_SIZE; i++) {
        hash += (uint32_t)(int32_t)(int8_t)copy[i];
        hash += hash << 10;
        hash ^= hash >> 6;
    }
    hash += hash << 3;
    hash ^= hash >> 11;
    return hash + (hash << 15);
}

static const uint32_t sha256_k[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};
static const uint32_t inner_state[8] = {
    0x4710eaaa,0x037ccc2c,0x6f0951e4,0xf47e5cab,0x4336b48a,0xd406ccbd,0xffb06142,0x3ab12b69
};
static const uint32_t outer_state[8] = {
    0x249f1d72,0x38af7fb4,0xfb751a8b,0x18cc9974,0x1983ca88,0x9600194a,0x1f423665,0x81b17751
};

static uint32_t rotate_right(uint32_t value, unsigned bits) {
    return value >> bits | value << (32 - bits);
}

static void sha256_compress(uint32_t state[8], const uint8_t *block) {
    uint32_t words[64] = {0};
    for (unsigned i = 0; i < 16; i++)
        words[i] = (uint32_t)block[i * 4] << 24 | (uint32_t)block[i * 4 + 1] << 16 |
                   (uint32_t)block[i * 4 + 2] << 8 | block[i * 4 + 3];
    for (unsigned i = 16; i < 64; i++) {
        uint32_t s0 = rotate_right(words[i - 15], 7) ^ rotate_right(words[i - 15], 18) ^ (words[i - 15] >> 3);
        uint32_t s1 = rotate_right(words[i - 2], 17) ^ rotate_right(words[i - 2], 19) ^ (words[i - 2] >> 10);
        words[i] = words[i - 16] + s0 + words[i - 7] + s1;
    }
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    for (unsigned i = 0; i < 64; i++) {
        uint32_t s1 = rotate_right(e, 6) ^ rotate_right(e, 11) ^ rotate_right(e, 25);
        uint32_t choice = (e & f) ^ (~e & g);
        uint32_t first = h + s1 + choice + sha256_k[i] + words[i];
        uint32_t s0 = rotate_right(a, 2) ^ rotate_right(a, 13) ^ rotate_right(a, 22);
        uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
        uint32_t second = s0 + majority;
        h = g; g = f; f = e; e = d + first; d = c; c = b; b = a; a = first + second;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

static void resume_sha256(const uint32_t initial[8], const uint8_t *data, size_t size,
                          uint8_t digest[32]) {
    uint32_t state[8];
    memcpy(state, initial, sizeof(state));
    size_t offset = 0;
    while (size - offset >= 64) {
        sha256_compress(state, data + offset);
        offset += 64;
    }
    uint8_t tail[128] = {0};
    size_t remaining = size - offset;
    memcpy(tail, data + offset, remaining);
    tail[remaining] = 0x80;
    size_t tail_size = remaining + 1 + 8 <= 64 ? 64 : 128;
    uint64_t bits = (uint64_t)(64 + size) * 8;
    for (unsigned i = 0; i < 8; i++) tail[tail_size - 1 - i] = (uint8_t)(bits >> (i * 8));
    sha256_compress(state, tail);
    if (tail_size == 128) sha256_compress(state, tail + 64);
    for (unsigned i = 0; i < 8; i++) {
        digest[i * 4] = (uint8_t)(state[i] >> 24);
        digest[i * 4 + 1] = (uint8_t)(state[i] >> 16);
        digest[i * 4 + 2] = (uint8_t)(state[i] >> 8);
        digest[i * 4 + 3] = (uint8_t)state[i];
    }
}

static void authentication_tag(const buffer_t *covered, uint8_t tag[32]) {
    uint8_t inner[32];
    resume_sha256(inner_state, covered->data, covered->size, inner);
    resume_sha256(outer_state, inner, sizeof(inner), tag);
    memset(inner, 0, sizeof(inner));
}

typedef struct {
    uint32_t flags;
    size_t stored_size;
    buffer_t plaintext;
} decoded_t;

static int take_length(const buffer_t *compressed, size_t initial, size_t *position, size_t *length) {
    size_t value = initial;
    if (initial == 15) {
        uint8_t extension;
        do {
            if (*position >= compressed->size || value > MAX_INNER_SIZE - 255) return -1;
            extension = compressed->data[(*position)++];
            value += extension;
        } while (extension == 255);
    }
    *length = value;
    return 0;
}

static int decode_inner(const uint8_t *file, size_t file_size, decoded_t *decoded) {
    memset(decoded, 0, sizeof(*decoded));
    if (file_size < HEADER_SIZE + TRAILER_SIZE || memcmp(file, "ASAV", 4) != 0) return -1;
    decoded->flags = read32(file + 0x10);
    decoded->stored_size = read32(file + 0x168);
    if (read32(file + 0x14) != HEADER_SIZE || decoded->stored_size > file_size ||
        decoded->stored_size < HEADER_SIZE + TRAILER_SIZE || !(decoded->flags & INNER_ENCRYPTED)) return -1;
    size_t payload_size = decoded->stored_size - HEADER_SIZE - TRAILER_SIZE;
    if (!payload_size || payload_size % 16) return -1;
    buffer_t payload = {0};
    if (buffer_append(&payload, file + HEADER_SIZE, payload_size) < 0) return -1;
    inner_crypt(payload.data, payload.size);
    uint8_t padding = payload.data[payload.size - 1];
    if (!padding || padding > 16 || padding > payload.size) {
        buffer_free(&payload);
        return -1;
    }
    for (size_t i = 0; i < padding; i++) {
        if (payload.data[payload.size - 1 - i] != padding) {
            buffer_free(&payload);
            return -1;
        }
    }
    payload.size -= padding;

    uint32_t expected = read32(file + 0x1c);
    if (expected < HEADER_SIZE || expected - HEADER_SIZE > MAX_INNER_SIZE) {
        buffer_free(&payload);
        return -1;
    }
    if (buffer_reserve(&decoded->plaintext, expected - HEADER_SIZE) < 0) {
        buffer_free(&payload);
        return -1;
    }
    size_t offset = 0;
    while (offset < payload.size) {
        uint8_t token = payload.data[offset++];
        size_t literals, match_length;
        if (take_length(&payload, token >> 4, &offset, &literals) < 0 ||
            literals > payload.size - offset || literals > MAX_INNER_SIZE - decoded->plaintext.size ||
            buffer_append(&decoded->plaintext, payload.data + offset, literals) < 0) {
            buffer_free(&payload);
            buffer_free(&decoded->plaintext);
            return -1;
        }
        offset += literals;
        if (offset == payload.size) break;
        if (payload.size - offset < 2) {
            buffer_free(&payload);
            buffer_free(&decoded->plaintext);
            return -1;
        }
        uint16_t match_offset = read16(payload.data + offset);
        offset += 2;
        if (!match_offset || match_offset > decoded->plaintext.size ||
            take_length(&payload, token & 0xf, &offset, &match_length) < 0) {
            buffer_free(&payload);
            buffer_free(&decoded->plaintext);
            return -1;
        }
        match_length += 4;
        if (match_length > MAX_INNER_SIZE - decoded->plaintext.size ||
            buffer_reserve(&decoded->plaintext, decoded->plaintext.size + match_length) < 0) {
            buffer_free(&payload);
            buffer_free(&decoded->plaintext);
            return -1;
        }
        for (size_t i = 0; i < match_length; i++) {
            decoded->plaintext.data[decoded->plaintext.size] =
                decoded->plaintext.data[decoded->plaintext.size - match_offset];
            decoded->plaintext.size++;
        }
    }
    buffer_free(&payload);
    if (decoded->plaintext.size != expected - HEADER_SIZE) {
        buffer_free(&decoded->plaintext);
        return -1;
    }
    return 0;
}

static int append_lz4_length(buffer_t *output, size_t length) {
    while (length >= 255) {
        uint8_t byte = 255;
        if (buffer_append(output, &byte, 1) < 0) return -1;
        length -= 255;
    }
    uint8_t byte = (uint8_t)length;
    return buffer_append(output, &byte, 1);
}

static int encode_literals(const uint8_t *plaintext, size_t size, buffer_t *output) {
    if (size > MAX_INNER_SIZE) return -1;
    size_t offset = 0;
    while (offset < size) {
        size_t count = size - offset;
        size_t initial = count < 15 ? count : 15;
        uint8_t token = (uint8_t)(initial << 4);
        if (buffer_append(output, &token, 1) < 0 ||
            (initial == 15 && append_lz4_length(output, count - 15) < 0) ||
            buffer_append(output, plaintext + offset, count) < 0) return -1;
        offset += count;
    }
    if (!size) {
        uint8_t token = 0;
        if (buffer_append(output, &token, 1) < 0) return -1;
    }
    return 0;
}

static int append_lz4_match(buffer_t *output, const uint8_t *plaintext,
                            size_t anchor, size_t position, size_t offset, size_t match_length) {
    size_t literal_length = position - anchor;
    size_t encoded_match = match_length - 4;
    size_t literal_token = literal_length < 15 ? literal_length : 15;
    size_t match_token = encoded_match < 15 ? encoded_match : 15;
    uint8_t token = (uint8_t)((literal_token << 4) | match_token);
    uint8_t offset_bytes[2] = {(uint8_t)offset, (uint8_t)(offset >> 8)};
    return buffer_append(output, &token, 1) < 0 ||
           (literal_length >= 15 && append_lz4_length(output, literal_length - 15) < 0) ||
           buffer_append(output, plaintext + anchor, literal_length) < 0 ||
           buffer_append(output, offset_bytes, 2) < 0 ||
           (encoded_match >= 15 && append_lz4_length(output, encoded_match - 15) < 0) ? -1 : 0;
}

static int encode_lz4(const uint8_t *plaintext, size_t size, buffer_t *output) {
    if (size > MAX_INNER_SIZE) return -1;
    if (size < 12) return encode_literals(plaintext, size, output);
    uint32_t *table = malloc((1 << 16) * sizeof(uint32_t));
    if (!table) return -1;
    memset(table, 0xff, (1 << 16) * sizeof(uint32_t));
    size_t anchor = 0, position = 0;
    int result = 0;
    while (position + 12 <= size) {
        uint32_t sequence = read32(plaintext + position);
        uint32_t hash = (sequence * 2654435761U) >> 16;
        uint32_t candidate = table[hash];
        table[hash] = (uint32_t)position;
        if (candidate == UINT32_MAX || position - candidate > 65535 ||
            read32(plaintext + candidate) != sequence) {
            position++;
            continue;
        }
        size_t match_length = 4;
        while (position + match_length < size - 5 &&
               plaintext[candidate + match_length] == plaintext[position + match_length]) match_length++;
        if (append_lz4_match(output, plaintext, anchor, position, position - candidate, match_length) < 0) {
            result = -1;
            break;
        }
        size_t end = position + match_length;
        for (size_t index = position + 1; index < end; index++) {
            uint32_t nested = read32(plaintext + index);
            table[(nested * 2654435761U) >> 16] = (uint32_t)index;
        }
        position = end;
        anchor = end;
    }
    if (!result) result = encode_literals(plaintext + anchor, size - anchor, output);
    free(table);
    return result;
}

static int rebuild_inner(const uint8_t *original, size_t original_size,
                         const uint8_t *plaintext, size_t plaintext_size,
                         buffer_t *output, int *changed) {
    decoded_t decoded;
    if (decode_inner(original, original_size, &decoded) < 0) return -1;
    *changed = decoded.plaintext.size != plaintext_size ||
               (plaintext_size && memcmp(decoded.plaintext.data, plaintext, plaintext_size) != 0);
    if (!*changed) {
        buffer_free(&decoded.plaintext);
        return 0;
    }
    buffer_t compressed = {0};
    if (encode_lz4(plaintext, plaintext_size, &compressed) < 0) {
        buffer_free(&decoded.plaintext);
        return -1;
    }
    size_t compressed_size = compressed.size;
    uint8_t padding = (uint8_t)(16 - compressed.size % 16);
    if (buffer_resize(&compressed, compressed.size + padding, padding) < 0) {
        buffer_free(&decoded.plaintext);
        buffer_free(&compressed);
        return -1;
    }
    inner_crypt(compressed.data, compressed.size);
    if (buffer_append(output, original, HEADER_SIZE) < 0) goto memory_fail;
    write32(output->data + 0x18, (uint32_t)(HEADER_SIZE + compressed_size));
    write32(output->data + 0x1c, (uint32_t)(HEADER_SIZE + plaintext_size));
    if (buffer_append(output, compressed.data, compressed.size) < 0) goto memory_fail;
    write32(output->data + 0x168,
            (uint32_t)(output->size + ((decoded.flags & (INNER_ENCRYPTED | INNER_INTEGRITY)) ? TRAILER_SIZE : 0)));
    write32(output->data + 0x160, header_checksum(output->data));
    if (decoded.flags & INNER_INTEGRITY) {
        uint8_t tag[32];
        authentication_tag(output, tag);
        if (buffer_append(output, tag, sizeof(tag)) < 0) goto memory_fail;
    } else if (decoded.flags & INNER_ENCRYPTED) {
        if (buffer_resize(output, output->size + TRAILER_SIZE, 0) < 0) goto memory_fail;
    }
    if (output->size < original_size) {
        size_t trailing = original_size - output->size;
        if (trailing > original_size - decoded.stored_size) trailing = original_size - decoded.stored_size;
        if (buffer_append(output, original + decoded.stored_size, trailing) < 0 ||
            buffer_resize(output, original_size, 0) < 0) goto memory_fail;
    }
    buffer_free(&decoded.plaintext);
    buffer_free(&compressed);
    return 0;

memory_fail:
    buffer_free(&decoded.plaintext);
    buffer_free(&compressed);
    buffer_free(output);
    return -1;
}

static int read_file(const char *path, buffer_t *output) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || st.st_size < 0 ||
        (uint64_t)st.st_size > MAX_INNER_SIZE + 16 * 1024 * 1024 ||
        buffer_resize(output, (size_t)st.st_size, 0) < 0) {
        close(fd);
        return -1;
    }
    size_t offset = 0;
    while (offset < output->size) {
        ssize_t count = read(fd, output->data + offset, output->size - offset);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) {
            close(fd);
            return -1;
        }
        offset += (size_t)count;
    }
    return close(fd) < 0 ? -1 : 0;
}

static int write_file(const char *path, const uint8_t *data, size_t size) {
    int fd = open(path, O_WRONLY | O_TRUNC);
    if (fd < 0) return -1;
    size_t offset = 0;
    while (offset < size) {
        ssize_t count = write(fd, data + offset, size - offset);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) {
            close(fd);
            return -1;
        }
        offset += (size_t)count;
    }
    return close(fd) < 0 ? -1 : 0;
}

static int metadata_path_safe(const char *path) {
    if (!path[0] || path[0] == '/' || strchr(path, '\\') || strcmp(path, "chives.dat") == 0) return 0;
    const char *part = path;
    while (*part) {
        const char *slash = strchr(part, '/');
        size_t length = slash ? (size_t)(slash - part) : strlen(part);
        if (!length || (length == 1 && part[0] == '.') ||
            (length == 2 && part[0] == '.' && part[1] == '.')) return 0;
        if (!slash) break;
        part = slash + 1;
    }
    return 1;
}

int second_layer_handles_title(const char *title_id) {
    return !strcmp(title_id, "PPSA01547") || !strcmp(title_id, "PPSA29660") ||
           !strcmp(title_id, "PPSA38500");
}

static int fail(char *err, size_t err_sz, const char *message) {
    if (err && err_sz) snprintf(err, err_sz, "%s", message);
    return -1;
}

int second_layer_pack_mount(const char *root, const char *title_id,
                            char *err, size_t err_sz) {
    if (!second_layer_handles_title(title_id)) return 0;
    char metadata_path[MAX_PATH_LEN];
    if (snprintf(metadata_path, sizeof(metadata_path), "%s/chives.dat", root) >= (int)sizeof(metadata_path))
        return fail(err, err_sz, "GTA6 metadata path is too long");
    buffer_t metadata = {0};
    if (read_file(metadata_path, &metadata) < 0) {
        if (errno == ENOENT) return 0;
        return fail(err, err_sz, "GTA6 chives.dat is present but cannot be read");
    }
    if (metadata.size < 12 || memcmp(metadata.data, "SLAYER1\0", 8) != 0) {
        buffer_free(&metadata);
        return fail(err, err_sz, "GTA6 chives.dat has invalid inner metadata");
    }
    uint32_t count = read32(metadata.data + 8);
    if (!count || count > 4096) {
        buffer_free(&metadata);
        return fail(err, err_sz, "GTA6 chives.dat has an invalid entry count");
    }
    size_t offset = 12;
    int packed = 0;
    for (uint32_t index = 0; index < count; index++) {
        if (metadata.size - offset < 4) goto invalid_metadata;
        uint32_t path_size = read32(metadata.data + offset);
        offset += 4;
        if (!path_size || path_size > 4096 || path_size > metadata.size - offset) goto invalid_metadata;
        char *path = malloc((size_t)path_size + 1);
        if (!path) goto memory_fail;
        memcpy(path, metadata.data + offset, path_size);
        path[path_size] = 0;
        offset += path_size;
        if (metadata.size - offset < 8 || strlen(path) != path_size || !metadata_path_safe(path)) {
            free(path);
            goto invalid_metadata;
        }
        uint64_t original_size = read64(metadata.data + offset);
        offset += 8;
        if (original_size > metadata.size - offset) {
            free(path);
            goto invalid_metadata;
        }
        const uint8_t *original = metadata.data + offset;
        offset += (size_t)original_size;

        char target[MAX_PATH_LEN];
        if (snprintf(target, sizeof(target), "%s/%s", root, path) >= (int)sizeof(target)) {
            free(path);
            goto invalid_metadata;
        }
        buffer_t plaintext = {0}, output = {0};
        if (read_file(target, &plaintext) < 0) {
            snprintf(err, err_sz, "GTA6 inner save file is missing: %s", path);
            free(path);
            buffer_free(&plaintext);
            goto fail;
        }
        /* Older imports may already contain protected files and a stale sidecar.
         * Validate these before consuming the sidecar, without packing twice. */
        if (plaintext.size >= HEADER_SIZE && !memcmp(plaintext.data, "ASAV", 4) &&
            (read32(plaintext.data + 0x10) & INNER_ENCRYPTED)) {
            decoded_t existing;
            if (decode_inner(plaintext.data, plaintext.size, &existing) < 0) {
                snprintf(err, err_sz, "GTA6 protected file is invalid: %s", path);
                free(path);
                buffer_free(&plaintext);
                goto fail;
            }
            buffer_free(&existing.plaintext);
            buffer_free(&plaintext);
            free(path);
            packed++;
            continue;
        }
        int changed = 0;
        if (rebuild_inner(original, (size_t)original_size, plaintext.data, plaintext.size,
                          &output, &changed) < 0) {
            snprintf(err, err_sz, "GTA6 second-layer rebuild failed: %s", path);
            free(path);
            buffer_free(&plaintext);
            buffer_free(&output);
            goto fail;
        }
        /* The staged file contains plaintext even when the user made no edits.
         * In that case the sidecar already holds the exact protected file. */
        const uint8_t *protected_data = changed ? output.data : original;
        size_t protected_size = changed ? output.size : (size_t)original_size;
        if (write_file(target, protected_data, protected_size) < 0) {
            snprintf(err, err_sz, "GTA6 second-layer write failed: %s", path);
            free(path);
            buffer_free(&plaintext);
            buffer_free(&output);
            goto fail;
        }
        packed++;
        free(path);
        buffer_free(&plaintext);
        buffer_free(&output);
    }
    if (offset != metadata.size) goto invalid_metadata;
    if (unlink(metadata_path) < 0) {
        fail(err, err_sz, "Cannot remove GTA6 chives.dat after packing");
        goto fail;
    }
    buffer_free(&metadata);
    return packed;

invalid_metadata:
    fail(err, err_sz, "GTA6 chives.dat has invalid paths or truncated metadata");
    goto fail;
memory_fail:
    fail(err, err_sz, "Out of memory while rebuilding GTA6 second layer");
fail:
    buffer_free(&metadata);
    return -1;
}

/* Work only on a disposable export tree. The mounted image is never decoded
 * in place. Keep the originals together with their paths for the next import. */
static int export_file(const char *path, const char *relative, buffer_t *metadata, uint32_t *count) {
    uint8_t header[20];
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t n = read(fd, header, sizeof(header));
    close(fd);
    if (n < 0) return -1;
    if (n != sizeof(header) || memcmp(header, "ASAV", 4) || !(read32(header + 16) & INNER_ENCRYPTED))
        return 0;
    if (*count >= 4096 || !metadata_path_safe(relative)) return -1;
    buffer_t original = {0};
    decoded_t decoded = {0};
    int result = -1;
    if (read_file(path, &original) < 0 ||
        decode_inner(original.data, original.size, &decoded) < 0) goto done;
    size_t path_size = strlen(relative);
    if (metadata->size + 12 + path_size + original.size > MAX_INNER_SIZE + 16 * 1024 * 1024)
        goto done;
    uint8_t length[4], size[8] = {0};
    write32(length, (uint32_t)path_size);
    write32(size, (uint32_t)original.size);
    if (buffer_append(metadata, length, sizeof(length)) < 0 ||
        buffer_append(metadata, relative, path_size) < 0 ||
        buffer_append(metadata, size, sizeof(size)) < 0 ||
        buffer_append(metadata, original.data, original.size) < 0 ||
        write_file(path, decoded.plaintext.data, decoded.plaintext.size) < 0)
        goto done;
    (*count)++;
    result = 0;
done:
    buffer_free(&decoded.plaintext);
    buffer_free(&original);
    return result;
}

static int export_tree(const char *root, const char *prefix, buffer_t *metadata, uint32_t *count) {
    char path[MAX_PATH_LEN];
    if (snprintf(path, sizeof(path), "%s/%s", root, prefix) >= (int)sizeof(path)) return -1;
    DIR *dir = opendir(path);
    if (!dir) return -1;
    int result = 0;
    struct dirent *entry;
    while ((entry = readdir(dir))) {
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
        char relative[MAX_PATH_LEN];
        struct stat st;
        if (snprintf(relative, sizeof(relative), "%s%s%s", prefix, prefix[0] ? "/" : "", entry->d_name)
                >= (int)sizeof(relative) ||
            snprintf(path, sizeof(path), "%s/%s", root, relative) >= (int)sizeof(path) ||
            lstat(path, &st) < 0) {
            result = -1;
            break;
        }
        if (S_ISDIR(st.st_mode)) result = export_tree(root, relative, metadata, count);
        else if (S_ISREG(st.st_mode)) result = export_file(path, relative, metadata, count);
        else result = -1;
        if (result < 0) break;
    }
    closedir(dir);
    return result;
}

int second_layer_unpack_export(const char *root, const char *title_id, char *err, size_t err_sz) {
    if (!second_layer_handles_title(title_id)) return 0;
    /* A copy of a legacy save may have a stale sidecar or plaintext files. */
    if (second_layer_pack_mount(root, title_id, err, err_sz) < 0) return -1;
    buffer_t metadata = {0};
    uint32_t count = 0;
    char path[MAX_PATH_LEN];
    int result = -1;
    if (buffer_append(&metadata, "SLAYER1\0\0\0\0\0", 12) < 0 ||
        export_tree(root, "", &metadata, &count) < 0) goto done;
    if (count) {
        if (snprintf(path, sizeof(path), "%s/chives.dat", root) >= (int)sizeof(path)) goto done;
        write32(metadata.data + 8, count);
        int fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0600);
        if (fd < 0) goto done;
        if (close(fd) < 0 || write_file(path, metadata.data, metadata.size) < 0) goto done;
    }
    result = (int)count;
done:
    buffer_free(&metadata);
    if (result < 0) return fail(err, err_sz, "Cannot prepare GTA6 decrypted export");
    return result;
}
