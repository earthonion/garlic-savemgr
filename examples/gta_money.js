/* GPL-3.0. JSAV layout and cash rules follow NotHGM/save-garage engine/money.py.
 * Reference: https://github.com/NotHGM/save-garage */

export const name = 'GTA VI · Pocket cash';

const maxBytes = 16 * 1024 * 1024;
const limit = 20000;
const autosaveLimit = 2080000;
const decoder = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true});
const encoder = new TextEncoder();
const fail = () => { throw new Error('Unsupported or invalid save layout'); };
const check = condition => { if (!condition) fail(); };
const uint = n => Number.isSafeInteger(n) && n >= 0;
const data = column => Array.isArray(column) ? column : column?.$data;

function parse(bytes) {
  check(bytes instanceof Uint8Array && bytes.length >= 36 && bytes.length <= maxBytes);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
  const read = offset => view.getUint32(offset, true);
  check(read(0) === 0x5641534a);
  const count = read(8) + read(12);
  check(count > 0 && count <= 4096 && 16 + 20 * count <= bytes.length);
  const sections = [];
  let end = 16 + 20 * count;
  for (let i = 0; i < count; i++) {
    const entry = 16 + 20 * i;
    const start = read(entry + 12), length = read(entry + 16);
    check(start >= end && length > 0 && start + length <= bytes.length);
    sections.push({id: read(entry), entry, start, end: start + length});
    end = start + length;
  }
  check(bytes.subarray(end + 4).every(n => n === 0));
  const section = id => {
    const matches = sections.filter(s => s.id === id);
    check(matches.length === 1);
    const s = matches[0];
    s.text = decoder.decode(bytes.subarray(s.start, s.end));
    s.json = JSON.parse(s.text);
    return s;
  };
  return {bytes, sections, inventory: section(0xd3f59a5e), stats: section(0x0635cbd9)};
}

function rebuild({bytes, sections}, edits, autosave) {
  const chunks = [];
  let cursor = 0, length = 0;
  for (const s of sections) {
    const gap = bytes.subarray(cursor, s.start);
    const body = edits.has(s) ? encoder.encode(edits.get(s)) : bytes.subarray(s.start, s.end);
    chunks.push(gap, body);
    s.offset = length + gap.length;
    s.length = body.length;
    length = s.offset + s.length;
    cursor = s.end;
  }
  const tail = bytes.subarray(cursor, cursor + 4);
  chunks.push(tail);
  length += tail.length;
  const padded = Math.ceil((length + 2) / 16) * 16;
  let size = Math.max(bytes.length, padded);
  if (autosave && size > autosaveLimit) {
    if (padded > autosaveLimit) throw new RangeError('autosave_too_big');
    size = padded;
  }
  const result = new Uint8Array(size);
  check(result.length <= maxBytes);
  let at = 0;
  for (const chunk of chunks) { result.set(chunk, at); at += chunk.length; }
  const view = new DataView(result.buffer);
  for (const s of sections) {
    view.setUint32(s.entry + 12, s.offset, true);
    view.setUint32(s.entry + 16, s.length, true);
  }
  return result;
}

function mirrors(ids, owners, values, base, total, inv, old) {
  const rows = [];
  if (base < 0) return rows;
  for (const [i, id] of ids.entries())
    if (owners[i] === inv + 1 && id === base && values[i] === old) rows.push(i);
  if (rows.length) {
    for (const [i, id] of ids.entries())
      if (owners[i] === inv + 1 && id === total && values[i] >= old) rows.push(i);
  }
  return rows;
}

function inventoryStart(text, inv) {
  let offset = text.indexOf('"$0x789bdd41":');
  check(offset >= 0);
  for (let i = 0; i <= inv; i++) {
    offset = text.indexOf('"$0xfc8f2620":', offset + 1);
    check(offset >= 0);
  }
  return offset;
}

function columnSpan(text, key, inv) {
  const offset = key === '$0x450ce2f0' ? text.indexOf('"$0x97232209":') : inventoryStart(text, inv);
  check(offset >= 0);
  const start = text.indexOf('"' + key + '":', offset);
  check(start >= offset);
  const left = text.indexOf('[', start), right = text.indexOf(']', left);
  check(left > start && right > left);
  return {left, right, tokens: text.slice(left + 1, right).split(',')};
}

function updateColumn(text, key, inv, index, old, value) {
  const {left, right, tokens} = columnSpan(text, key, inv);
  check(tokens[index] === String(old));
  tokens[index] = String(value);
  return text.slice(0, left + 1) + tokens.join(',') + text.slice(right);
}

function findStash(text, entry, inv, items, slots, amounts, protectedRows) {
  const root = items.indexOf(3134384386);
  if (root < 0) return null;
  const guids = columnSpan(text, '$0xb4bfeab1', inv).tokens;
  const parents = columnSpan(text, '$0xd558e4da', inv).tokens;
  const links = data(entry.$0xfc8f2620.$0xc5730137);
  check(guids.length === items.length && links.length === items.length);
  const belongsTo = (child, parent) => parents[links[child]] === guids[parent];
  const boxes = items.flatMap((id, i) => slots[i] === 1490883802 && belongsTo(i, root) ? [i] : []);
  for (const [i, id] of items.entries()) {
    if (id === 2084597891 && boxes.some(box => belongsTo(i, box))) protectedRows.add(i);
  }
  const box = boxes.find(i => items[i] === 4030395321);
  if (box === undefined) return null;
  const rows = items.flatMap((id, i) => id === 2084597891 && belongsTo(i, box) ? [i] : []);
  const value = rows.reduce((sum, row) => sum + amounts[row], 0);
  check(uint(value));
  return {label: 'Safehouse stash', kind: 'stash', inv, rows, value, max: Math.max(limit, amounts[rows[0]] || 0),
    box, guids, parents, entry};
}

function addStashRow(text, field, amount) {
  const {inv, box, guids, parents, entry} = field;
  check(data(entry.$0xabb1e011).length < 5792);
  const used = new Set([...guids, ...parents]);
  for (const k of ['$0x6ebbccb1', '$0xc500ddf4', '$0x9098d12e', '$0x1085013f']) {
    for (const id of data(entry[k]?.$0xb4bfeab1) || []) {
      if (Number.isSafeInteger(id)) used.add(String(id));
    }
  }
  let next = guids.reduce((max, token) => BigInt(token) > max ? BigInt(token) : max, 0n) + 1n;
  while (used.has(String(next))) next++;
  check(next < 2n ** 63n);
  const append = (key, value) => {
    const {left, right} = columnSpan(text, key, inv);
    check(right > left + 1);
    text = text.slice(0, right) + ',' + value + text.slice(right);
  };
  let parent = parents.indexOf(guids[box]);
  if (parent < 0) {
    parent = parents.length;
    append('$0xd558e4da', guids[box]);
  }
  append('$0xb4bfeab1', next);
  append('$0xc5730137', parent);
  append('$0xbe8e255c', 2084597891);
  append('$0x12ae4287', 4163145158);
  append('$0xe3fead7a', amount);
  append('$0x63b44f39', false);
  append('$0xabb1e011', guids.length * 16 + 1);
  return text;
}

function wallet(save) {
  const inventories = save.inventory.json.$0x7a47cb05.$0xd3f59a5e.$0x789bdd41;
  const stats = save.stats.json.$0x7a47cb05.$0x0635cbd9;
  const group = stats.$0x97232209;
  const ids = data(group.$0x92f37a48), owners = data(group.$0x46be9d78), values = data(group.$0x450ce2f0);
  check(Array.isArray(ids) && Array.isArray(owners) && Array.isArray(values) &&
    ids.length === owners.length && ids.length === values.length);
  const names = data(stats.$0x50983a95) || [];
  const indexOf = (hash, fallback) => {
    const position = names.findIndex(key => Number.isInteger(key) && (key >>> 0) === hash);
    return position >= 0 ? position : fallback >= names.length ? fallback : -1;
  };
  const cash = indexOf(1826220530, 265), total = indexOf(4207245712, 274);
  const fields = [];
  let stash = null;
  check(Array.isArray(inventories));
  for (const [inv, entry] of inventories.slice(0, 2).entries()) {
    const main = entry.$0xfc8f2620;
    if (!data(main?.$0xe3fead7a)?.length) continue;
    const items = data(main.$0xbe8e255c), slots = data(main.$0x12ae4287), amounts = data(main.$0xe3fead7a);
    check(Array.isArray(items) && Array.isArray(slots) && Array.isArray(amounts) &&
      items.length === slots.length && items.length === amounts.length);
    const protectedRows = new Set();
    const safehouse = findStash(save.inventory.text, entry, inv, items, slots, amounts, protectedRows);
    if (!stash) stash = safehouse;
    const rows = items.flatMap((item, i) => item === 2084597891 && slots[i] === 4163145158 &&
      !protectedRows.has(i) ? [i] : []);
    if (!rows.length) continue;
    check(rows.length === 1 && uint(amounts[rows[0]]));
    const row = rows[0], old = amounts[row];
    const selected = mirrors(ids, owners, values, cash, total, inv, old);
    fields.push({label: inv ? 'Jason' : 'Lucia', value: old, min: 0, max: limit, row, inv, selected});
  }
  if (!fields.length && stash) {
    const base = indexOf(2997912467, 266);
    const selected = [0, 1].flatMap(inv => mirrors(ids, owners, values, base, total, inv, stash.value));
    fields.push({...stash, min: 0, selected});
  }
  return {fields, values};
}

export function cashEditor(bytes, autosave) {
  const save = parse(bytes);
  const {fields, values} = wallet(save);
  return {fields, noWallet: !fields.length || fields[0].kind === 'stash', edit(changes) {
    const edits = new Map();
    let invText = save.inventory.text, statText = save.stats.text;
    for (const [i, field] of fields.entries()) {
      const next = changes[i];
      if (next === field.value) continue;
      check(uint(next) && next <= field.max);
      if (field.kind === 'stash' && !field.rows.length) {
        invText = addStashRow(invText, field, next);
      } else if (field.kind === 'stash') {
        const amounts = data(field.entry.$0xfc8f2620.$0xe3fead7a);
        for (const [index, row] of field.rows.entries())
          invText = updateColumn(invText, '$0xe3fead7a', field.inv, row, amounts[row], index ? 0 : next);
      } else {
        invText = updateColumn(invText, '$0xe3fead7a', field.inv, field.row, field.value, next);
      }
      for (const row of field.selected) {
        const updated = values[row] - field.value + next;
        check(uint(updated));
        statText = updateColumn(statText, '$0x450ce2f0', 0, row, values[row], updated);
      }
    }
    if (invText === save.inventory.text) return bytes.slice();
    edits.set(save.inventory, invText);
    if (statText !== save.stats.text) edits.set(save.stats, statText);
    const output = rebuild(save, edits, autosave);
    const verified = wallet(parse(output));
    check(verified.fields.length === changes.length && verified.fields.every((f, i) => f.value === changes[i]));
    return output;
  }};
}

export async function run(api) {
  const titles = new Set(['PPSA01547', 'PPSA29660', 'PPSA38500']);
  const slots = (await api.listSaves()).filter(save => titles.has(save.title_id)).map(save => {
    if (save.save_name === 'sdimg_sce_sdmemory') return {save, file: 'memory.dat', label: 'Autosave'};
    const match = /^sdimg_SAVEDATA(SARC\d{4})$/.exec(save.save_name);
    return match ? {save, file: match[1], label: save.save_name.replace(/^sdimg_/i, '')} : null;
  }).filter(Boolean).sort((a, b) => (b.save.mtime || 0) - (a.save.mtime || 0));
  if (!slots.length) throw new Error('No compatible GTA VI saves for this profile');

  let selected = slots[0];
  if (slots.length > 1) {
    await api.ui.render([
      {type: 'label', text: 'Choose a GTA VI save'},
      {type: 'radio', id: 'slot', label: 'Save slot', value: '0',
        options: slots.map((slot, index) => ({value: String(index), label: slot.label}))},
    ]);
    const choice = await api.ui.submit('Continue');
    const index = Number(choice.slot);
    if (!Number.isInteger(index) || !slots[index]) throw new Error('Invalid save selection');
    selected = slots[index];
    await api.ui.clear();
  }

  await api.mount(selected.save);
  const bytes = await api.read(selected.file);
  const editor = cashEditor(bytes, selected.file === 'memory.dat');
  if (!editor.fields.length) throw new Error('No editable cash or stash was found');
  const form = [{type: 'label', text: selected.label + ' · ' + selected.file}];
  for (const [index, field] of editor.fields.entries()) {
    form.push({type: 'number', id: 'field-' + index, label: field.label,
      value: field.value, min: 0, max: field.max, step: 1});
  }
  form.push({type: 'checkbox', id: 'backup', label: 'Download a full-save backup', checked: true});
  form.push({type: 'checkbox', id: 'download', label: 'Download the modified file', checked: true});
  await api.ui.render(form);
  const values = await api.ui.submit('Review and apply');
  const changes = editor.fields.map((field, index) => {
    const value = values['field-' + index];
    if (!Number.isSafeInteger(value) || value < 0 || value > field.max) throw new Error('Invalid amount');
    return value;
  });
  const output = editor.edit(changes);
  if (values.backup) await api.backup();
  if (values.download) await api.download(selected.file + '.modified', output);
  await api.ui.clear();
  await api.write(selected.file, output);
  await api.unmount();
  await api.log('GTA VI cash updated for ' + selected.label);
}
