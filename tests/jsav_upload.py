"""Regression checks for automatic mounted-JSAV packing."""
from pathlib import Path
import subprocess
import tempfile

repo = Path(__file__).resolve().parents[1]
source = (repo / 'src/main.c').read_text()
start = source.index(' static int jsav_upload_name(')
end = source.index('\n }', start) + 3
function = source[start:end]
assert 'second_layer_unpack_export(g_mount_point, title, error, sizeof(error))' in source
assert 'if (jsav) jsav_upload_restore(backup, filepath, title);' in source
assert 'if (pack_mounted_layer(sock, title) < 0) {' in source

harness = r'''
#include <assert.h>
#include <string.h>
'''
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    (root / 'test.c').write_text(harness + function + r'''
int main(void) {
    assert(jsav_upload_name("SARC0000") == 1);
    assert(jsav_upload_name("nested/SARC9999") == 1);
    assert(jsav_upload_name("memory.dat") == 1);
    assert(jsav_upload_name("SARC000") == 0);
    assert(jsav_upload_name("SARC00000") == 0);
    assert(jsav_upload_name("SARC00A0") == 0);
    assert(jsav_upload_name("chives.dat") == 0);
    return 0;
}
''')
    subprocess.run(['cc', '-std=gnu11', '-Wall', '-Wextra', '-Werror', root / 'test.c',
                    '-o', root / 'test'], check=True)
    subprocess.run([root / 'test'], check=True)
print('Mounted JSAV upload regression passed')
