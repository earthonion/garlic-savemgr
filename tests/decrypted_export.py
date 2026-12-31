"""Host regression test of the decrypted dump and export endpoints in main.c.

They only read a save, so unmounting must not write the console image back, and
the real param.sfo must replace the zeroed placeholder found inside the image.
"""
import io
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import zipfile

repo = Path(__file__).resolve().parents[1]
main = (repo / 'src/main.c').read_text()
ps5param = (repo / 'src/CMP/ps5param.c').read_text()


def block(source, start, end):
    first = source.index(start)
    return source[first:source.index(end, first) + len(end)]


def function(signature):
    first = main.index(signature)
    return main[first:re.compile(r'\n ?}\n').search(main, first).end()]


def endpoint(name):
    code = block(main, f'     if (strcmp(method, "GET") == 0 && strncmp(url, "/api/{name}",', '\n     }')
    return code.replace('"/mnt/usb%d"', '"usb%d"')


harness = """
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <zlib.h>
#include "CMP/chives.h"
#include "CMP/upload_io.h"
#include "file_copy.h"
#include "sqlite3.h"
#include "url_query.h"
#define MAX_PATH_LEN 1024
#define CMP_SFO_HEADER_BYTES 20
#define calc_crc(bytes, size) ((uint32_t)crc32(0, bytes, size))
#define logprintf(...) ((void)0)
#define kernel_set_ucred_uid(pid, uid) ((void)(pid))
#define kernel_set_ucred_authid(pid, id) ((void)(pid))
#define ps5param_is_sfo_name(path) (!strcmp(path, "sce_sys/param.sfo"))
#define ps5param_cached_for_mount(path) 1
#define ps5param_cache_data() g_sfo
#define ps5param_cache_size() g_sfo_len
#define ps5param_clear_cache() ((void)0)
#define second_layer_unpack_export(...) 0
#define stage_decrypted_export(title, stage) ((stage)[0] = 0, 0)
#define clear_export_stage(stage) ((void)0)
#define cache_params_hmac(path) ((void)0)
#define cache_params_hmac_mem(bytes, size) ((void)0)
#define generate_sfo(...) ((void)0)
/* This image has no geometry to export. */
#define chives_write_export(...) 0
#define chives_export_json(...) 0
/* Socket output goes to stdout: a pipe, so send() itself would fail. */
#define send(sock, data, size, flags) write(sock, data, size)
#define printf(...) ((void)0)
typedef struct { int unused; } UmountOpt;
#define sceFsInitUmountSaveDataOpt(opt) ((void)0)
#define sceFsUmountSaveData(opt, point, a, b) 0

static uint8_t g_sfo[256];
static uint32_t g_sfo_len;
static char g_mounted_path[MAX_PATH_LEN], g_mount_point[MAX_PATH_LEN], g_local_copy[MAX_PATH_LEN];
static int g_mounted, g_mounted_idx, g_mount_discard_changes, g_image_fresh, g_params_hmac_valid;
static uint8_t g_params_hmac[32];

int sqlite3_open_v2(const char *a, sqlite3 **b, int c, const char *d) { return SQLITE_ERROR; }
int sqlite3_close(sqlite3 *a) { return 0; }
int sqlite3_prepare_v2(sqlite3 *a, const char *b, int c, sqlite3_stmt **d, const char **e) { return SQLITE_ERROR; }
int sqlite3_bind_text(sqlite3_stmt *a, int b, const char *c, int d, void (*e)(void *)) { return SQLITE_ERROR; }
int sqlite3_step(sqlite3_stmt *a) { return SQLITE_ERROR; }
int sqlite3_finalize(sqlite3_stmt *a) { return 0; }
const unsigned char *sqlite3_column_text(sqlite3_stmt *a, int b) { return NULL; }
sqlite3_int64 sqlite3_column_int64(sqlite3_stmt *a, int b) { return 0; }

static void http_json(int sock, const char *json) { write(sock, json, strlen(json)); }
static void scan_saves(void) {}
"""
harness += block(main, ' typedef struct {\n     char path[MAX_PATH_LEN];', '} save_entry_t;')
harness += """
static save_entry_t g_saves[2];
static int g_save_count;
/* The console image is mounted from a temporary copy, which mounting changes. */
static int mount_save(int idx) {
    g_mount_discard_changes = 0;
    snprintf(g_mounted_path, sizeof(g_mounted_path), "%s", g_saves[idx].path);
    snprintf(g_local_copy, sizeof(g_local_copy), "local_copy");
    snprintf(g_mount_point, sizeof(g_mount_point), "mount_%s", g_saves[idx].save_name);
    int fd = open(g_local_copy, O_CREAT | O_TRUNC | O_WRONLY, 0777);
    write(fd, "changed by mounting", 19);
    close(fd);
    g_mounted = 1;
    return 0;
}
"""
harness += block(ps5param, 'int sfo_bytes_valid(', '\n}')
harness += block(main, ' typedef struct { char name[512]; uint32_t crc;', ' zip_entry_t;') + '\n'
harness += '#define MAX_ZIP_ENTRIES 4096\n'
for signature in (' static int valid_uid_hex(', ' static int save_matches_profile(', ' static void collect_files(',
                  ' static int copy_dir_recursive_impl(', ' static int copy_dir_recursive(',
                  ' static int install_sfo_file(', ' int unmount_save(void) {'):
    harness += function(signature)
harness += 'static void request(int sock, const char *method, const char *url) {\n'
harness += '\n'.join(endpoint(name) for name in ('dump_usb', 'dump_title_dec_usb', 'export_title_dec'))
harness += """
}
int main(int argc, char **argv) {
    FILE *f = fopen("sfo", "rb");
    g_sfo_len = (uint32_t)fread(g_sfo, 1, sizeof(g_sfo), f);
    fclose(f);
    for (int i = 2; i < argc; i++) {
        save_entry_t *s = &g_saves[g_save_count++];
        snprintf(s->path, sizeof(s->path), "console_%s", argv[i]);
        snprintf(s->save_name, sizeof(s->save_name), "%s", argv[i]);
        snprintf(s->title_id, sizeof(s->title_id), "PPSA00000");
        snprintf(s->user_id, sizeof(s->user_id), "10000000");
    }
    request(1, "GET", argv[1]);
    return g_mounted;
}
"""

SFO = struct.pack('<4sIIII', b'\0PSF', 0x101, 36, 40, 1) + struct.pack('<HHIII', 0, 4, 4, 4, 0) + b'K\0\0\0' + b'real'
TITLE = 'id=PPSA00000&uid=10000000&usb=0'
DUMPS = Path('usb0/PS5/SAVEDATA/GARLIC/10000000/PPSA00000')
failures = []


def check(name, ok):
    print(('ok   ' if ok else 'FAIL ') + name)
    if not ok:
        failures.append(name)


def run(binary, url, *saves):
    """Run one request in a fresh folder. 'nosys' has nowhere to put a param.sfo."""
    root = Path(tempfile.mkdtemp(dir=binary.parent))
    (root / 'usb0').mkdir()
    (root / 'sfo').write_bytes(SFO)
    for save in saves:
        (root / f'console_{save}').write_bytes(b'console image')
        mount = root / f'mount_{save}'
        mount.mkdir()
        (mount / 'data').write_bytes(b'game data')
        if save != 'nosys':
            (mount / 'sce_sys').mkdir()
            (mount / 'sce_sys/param.sfo').write_bytes(bytes(64))
    out = subprocess.run([binary, url, *saves], cwd=root, stdout=subprocess.PIPE, check=True).stdout
    untouched = all((root / f'console_{s}').read_bytes() == b'console image' for s in saves)
    return root, out, untouched


with tempfile.TemporaryDirectory() as tmp:
    binary = Path(tmp) / 'test'
    (Path(tmp) / 'test.c').write_text(harness)
    subprocess.run(['cc', '-std=gnu11', '-w', '-Isrc', Path(tmp) / 'test.c', 'src/CMP/chives.c',
                    'src/CMP/upload_io.c', 'src/miniz_tinfl.c', '-lz', '-o', binary], cwd=repo, check=True)

    root, out, untouched = run(binary, '/api/dump_usb?idx=0&usb=0', 'slot')
    check('dump_usb leaves the console save alone', untouched)
    check('dump_usb writes the real param.sfo',
          'ok' in json.loads(out) and (root / DUMPS / 'slot/sce_sys/param.sfo').read_bytes() == SFO)

    root, out, untouched = run(binary, f'/api/dump_title_dec_usb?{TITLE}', 'slot', 'slot2')
    result = json.loads(out)
    check('dump_title_dec_usb leaves the console saves alone', untouched)
    check('dump_title_dec_usb copies every save', (result['copied'], result['failed']) == (2, 0) and
          all((root / DUMPS / s / 'data').read_bytes() == b'game data' for s in ('slot', 'slot2')))
    check('dump_title_dec_usb writes the real param.sfo',
          all((root / DUMPS / s / 'sce_sys/param.sfo').read_bytes() == SFO for s in ('slot', 'slot2')))

    root, out, untouched = run(binary, f'/api/dump_title_dec_usb?{TITLE}', 'nosys', 'slot')
    result = json.loads(out)
    check('dump_title_dec_usb counts a param.sfo it cannot write as failed',
          (result['copied'], result['failed']) == (1, 1))

    root, out, untouched = run(binary, f'/api/export_title_dec?{TITLE}', 'slot', 'slot2')
    check('export_title_dec leaves the console saves alone', untouched)
    with zipfile.ZipFile(io.BytesIO(out.split(b'\r\n\r\n', 1)[1])) as z:
        check('export_title_dec sends the files and the real param.sfo', z.testzip() is None and
              all(z.read(f'PPSA00000/{s}/data') == b'game data' and
                  z.read(f'PPSA00000/{s}/sce_sys/param.sfo') == SFO for s in ('slot', 'slot2')))

if failures:
    raise SystemExit(f'{len(failures)} check(s) failed')
print('Decrypted dump and export checks passed')
