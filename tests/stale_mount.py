"""Verify stale native mounts are cleared even when g_mounted is false."""
from pathlib import Path
import subprocess
import tempfile

repo = Path(__file__).resolve().parents[1]
source = (repo / 'src/main.c').read_text()
start = source.index(' static void unmount_stale_mountpoint(')
end = source.index('\n }', start) + 3
function = source[start:end]
assert source.count('if (!g_mounted) unmount_stale_mountpoint("/data/mount_sd");') == 3
assert 'if (track && !g_mounted) unmount_stale_mountpoint(mount_point);' in source

harness = r'''
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef struct { uint64_t unused; } UmountOpt;
static int calls;
static char used[64];
void sceFsInitUmountSaveDataOpt(UmountOpt *opt) { (void)opt; }
int sceFsUmountSaveData(UmountOpt *opt, const char *mount, int handle, int ignore) {
    (void)opt; (void)handle; (void)ignore;
    calls++;
    snprintf(used, sizeof(used), "%s", mount);
    return 0;
}
void logprintf(const char *fmt, ...) { (void)fmt; }
'''
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    (root / 'test.c').write_text(harness + function + r'''
int main(void) {
    unmount_stale_mountpoint("/data/mount_sd");
    if (calls != 1 || strcmp(used, "/data/mount_sd")) return 1;
    return 0;
}
''')
    subprocess.run(['cc', '-std=gnu11', '-Wall', '-Wextra', '-Werror', root / 'test.c',
                    '-o', root / 'test'], check=True)
    subprocess.run([root / 'test'], check=True)
print('Stale mount cleanup regression passed')
