"""Host regression test of the mounted ZIP writer and Encrypt metadata reader."""
import json
from pathlib import Path
import subprocess
import tempfile
import zipfile

repo = Path(__file__).resolve().parents[1]
source = (repo / 'src/main.c').read_text()


def function(signature):
    start = source.index(signature)
    return source[start:source.index('\n }', start) + 3]


harness = """
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>
#include "CMP/chives.h"
#define MAX_PATH_LEN 1024
#define save_socket_send write
#define calc_crc(bytes, size) crc32(0, bytes, size)
#define ps5param_cached_for_mount(path) 1
#define ps5param_is_sfo_name(path) (!strcmp(path,"sce_sys/param.sfo"))
#define ps5param_cache_data() "SFO"
#define ps5param_cache_size() 3
typedef int sfo_info_t;
#define chives_sfo_geometry(...) (-1)
"""
harness += source[source.index(' typedef struct { char name[512]; uint32_t crc;'):source.index(' /* A closed/aborted browser socket')]
harness += function(' static void zip_send(')
harness += function(' static int chives_zip_geometry(')
harness += """
int main(int argc, char **argv) {
    zip_send(1, "save", argv[1], "sdimg_DATA");
    unsigned char buffer[8192];
    size_t size = fread(buffer,1,sizeof(buffer),stdin);
    chives_geometry_t geometry = {0};
    int has_image = -1;
    int result = chives_zip_geometry(buffer,size,&geometry,&has_image);
    if (argc > 2) { assert(result < 0); return 0; }
    assert(result == 1 && has_image == 0 && geometry.fs_ext == 4);
    assert(!strcmp(geometry.encrypted_name,"sdimg_DATA"));
}
"""
metadata = json.dumps(dict(schema_version=1, platform='PS5', encrypted_name='sdimg_DATA',
    original_image_size_bytes=8388608, pfs=dict(version=2, block_size_bytes=65536,
    block_count=128, mode_raw=13, backup_header_count=1, fs_ext=4)))
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    (root / 'save').mkdir()
    (root / 'save/data').write_bytes(b'example')
    (root / 'save/chives.json').write_text('stale')
    (root / 'test.c').write_text(harness)
    subprocess.run(['cc', '-Isrc', root / 'test.c', 'src/CMP/chives.c',
                    'src/miniz_tinfl.c', '-lz', '-o', root / 'test'], cwd=repo, check=True)
    archive = root / 'test.zip'
    with zipfile.ZipFile(archive, 'w', zipfile.ZIP_DEFLATED) as z:
        z.writestr('chives.json', metadata)
        z.writestr('sdimg_DATA/data', b'example')
    for invalid in (False, False, True):
        args = [root / 'test', metadata]
        if invalid:
            with zipfile.ZipFile(archive, 'a') as z:
                z.writestr('PS5IMAGE', b'bad')
            args.append('invalid')
        archive.write_bytes(subprocess.check_output(args, cwd=root, input=archive.read_bytes()))
        with zipfile.ZipFile(archive) as z:
            assert sorted(z.namelist()) == ['chives.json', 'sdimg_DATA/data', 'sdimg_DATA/sce_sys/param.sfo']
            assert z.read('sdimg_DATA/data') == b'example'
            assert z.read('sdimg_DATA/sce_sys/param.sfo') == b'SFO'
            assert z.read('chives.json').decode() == metadata
print('Mounted ZIP round-trip passed')
