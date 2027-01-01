"""Compare complete JSAV files against a local Save Garage checkout. No player files are used."""
import json
from pathlib import Path
import subprocess
import sys

root = Path(__file__).resolve().parents[1]
garage = Path(sys.argv[1]).resolve()
sys.path[:0] = [str(garage / 'tests'), str(garage / 'engine')]
import test_money_cash as ref
import test_stash_bank_ammo as stash
import money
import synth
import savedit


def examples():
    single = ref.save_invs([ref.inv_no_wallet(), ref.inv_wallet(15244)], [(ref.CASH, 2, 15244)])
    yield 'Jason only', single, {1: 0}
    yield 'no changes', single, {}
    yield 'autosave', single, {1: 4000}
    for value in (None, 4500):
        yield f'autosave stash {value}', stash.money_save(stash_boxes=[(stash.SAFE, value), (stash.BRIAN, 120)]), {0: 12345}
    yield 'autosave empty', ref.save_invs([ref.inv_no_wallet(), ref.inv_no_wallet()]), {}
    yield 'autosave excess padding', single.ljust(savedit.AUTOSAVE_MAX + 16, b'\0'), {1: 5}
    # The remaining inventories can contain cash, unrelated items or empty columns.
    entries = [ref.inv_wallet(5000), ref.inv_wallet(6500), ref.inv_wallet(900)]
    entries.extend(ref.inv_no_wallet() for _ in range(19))
    extended = ref.save_invs(entries, [(ref.CASH, 1, 5000), (ref.CASH, 2, 6500),
                                      (ref.BOTH, 1, 10000), (ref.BOTH, 2, 7500)])
    sections, texts, *_ = money._load(extended)
    stats = json.loads(texts[1])['$0x7a47cb05']['$0x0635cbd9']
    stats = {'other': {'$0x450ce2f0': ref.col('int64_array', [80, 90, 100])}, **stats}
    texts[1] = synth.code_section(money.SEC_STAT, stats)
    yield '22 inventories and repeated stat column', synth.container(
        [(entry[0], text) for entry, text in zip(sections, texts)]), {0: 12345, 1: 0}
    yield 'stale stat', ref.save((17250, 0), stats=[(ref.CASH, 1, 7250), (ref.BOTH, 1, 56385)]), {0: 20000}
    yield 'named stats', ref.save((5000, 5000), names=ref.ByName().names(),
                                   stats=[(13, 1, 5000), (12, 1, 9000), (265, 1, 5000)]), {0: 12345}
    yield 'no named money', ref.save((20, 100), names=ref.ByName().names(money=False),
                                       stats=[(ref.CASH, 1, 20), (ref.BOTH, 1, 100)]), {0: 3}
    yield 'large stat table', ref.save((5000, 5000), rows=4967,
        stats=[(3273, ref.CASH, 1, 5000), (11, ref.BOTH, 1, 15000),
               (552, ref.CASH, 2, 5000), (21, ref.BOTH, 2, 25000)]), {0: 12345, 1: 0}
    for length in range(16):
        base = ref.save((0, 9999), banks=(10000, 12000),
                        stats=[(ref.CASH, 1, 0), (ref.BOTH, 1, 10000),
                               (ref.CASH, 2, 9999), (ref.BOTH, 2, 21999)])
        entries, sections, *_ = money._load(base)
        extra = json.dumps({'extra': 'é' * length, 'guid': 9223372036854775807}, ensure_ascii=False).encode()
        data = synth.container([(entries[0][0], sections[0]), (123, extra), (entries[1][0], sections[1])])
        yield f'growth {length}', data, {0: 20000, 1: 10000}
        yield f'shrink {length}', data, {1: 0}


script = """
const fs = require('fs');
(async () => {
  const source = fs.readFileSync('./examples/gta_money.js', 'utf8');
  const {cashEditor} = await import('data:text/javascript;base64,' + Buffer.from(source).toString('base64'));
  const save = new Uint8Array(fs.readFileSync(0));
  const editor = cashEditor(save, process.argv[2] === 'memory.dat');
  const changes = JSON.parse(process.argv[1]);
  const output = editor.edit(editor.fields.map(f => changes[f.inv] ?? f.value));
  process.stdout.write(output);
})().catch(error => { console.error(error); process.exit(1); });
"""
count = 0
for case, data, changes in examples():
    kind = 'stash' if case.startswith('autosave stash') else 'cash'
    expected = money.patch(data, [ref.change(data, i, kind, v) for i, v in changes.items()])[0] if changes else data
    name = 'memory.dat' if case.startswith('autosave') else 'SARC0001'
    if name == 'memory.dat' and len(expected) > savedit.AUTOSAVE_MAX:
        expected = savedit.autosave_trim(expected)
    actual = subprocess.run(['node', '-e', script, json.dumps(changes), name], input=data, stdout=subprocess.PIPE,
                            cwd=root, check=True).stdout
    if actual != expected:
        offset = next((i for i, (a, b) in enumerate(zip(actual, expected)) if a != b), min(len(actual), len(expected)))
        raise AssertionError(f'{case}: first difference at {offset}, sizes {len(actual)} and {len(expected)}')
    count += 1
print(f'{count} byte-for-byte comparisons passed')

# A genuinely oversized autosave is refused, even after discarding excess padding.
base = ref.save((5000, 5000))
entries, sections, *_ = money._load(base)
large = synth.container([(entries[0][0], sections[0]), (123, b'"' + b'x' * savedit.AUTOSAVE_MAX + b'"'),
                         (entries[1][0], sections[1])])
assert savedit.autosave_size(large) > savedit.AUTOSAVE_MAX
check = subprocess.run(['node', '-e', script, '{"0": 12345}', 'memory.dat'], cwd=root, input=large,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
assert check.returncode and b'autosave_too_big' in check.stderr and not check.stdout
print('Oversized autosave correctly refused')
