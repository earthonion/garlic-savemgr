"""Ensure the payload has an identifiable process name for payload managers."""
from pathlib import Path

source = (Path(__file__).resolve().parents[1] / 'src/main.c').read_text()
call = 'syscall(SYS_thr_set_name, -1, "garlic-savemgr.elf");'
assert call in source
assert source.index(call) < source.index('struct timespec transfer_seed;')
print('Payload process-name regression passed')
