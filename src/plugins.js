/* GPL-3.0. JSAV layout and cash rules follow NotHGM/save-garage engine/money.py.
 * The reference implementation and its notices are at https://github.com/NotHGM/save-garage. */
const GarlicPlugins = (() => {
  const maxBytes = 16 * 1024 * 1024;
  const limit = 20000;
  const autosaveLimit = 2080000;
  const decoder = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true});
  const encoder = new TextEncoder();
  const fail = () => { throw new Error('Unsupported or invalid save layout'); };
  const check = condition => { if (!condition) fail(); };
  const uint = n => Number.isSafeInteger(n) && n >= 0;
  const data = column => Array.isArray(column) ? column : column?.$data;

  // Preserve all opaque bytes between sections, and the four bytes after the last section.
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
    // The game keeps at least two trailing zeroes and rounds up to a 16-byte boundary.
    const padded = Math.ceil((length + 2) / 16) * 16;
    let size = Math.max(bytes.length, padded);
    // Save Garage counts only the game padding when a fixed-size autosave would overflow.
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

  // Match Save Garage's two passes through the stats. A stale cash mirror
  // stays untouched. A shared stash can affect both characters.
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
    const root = items.indexOf(3134384386); // property_storage
    if (root < 0) return null;
    // GUIDs can exceed JS's safe integer range. Use their original decimal tokens.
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
    // Story saves have additional inventories for other entities. Only the
    // first two map to Lucia and Jason and to owners 1 and 2 in the stats.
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

  function cashEditor(bytes, autosave) {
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

  // Version 1 community files describe data only, never executable code or HTML.
  const types = {u8: 1, u16le: 2, u16be: 2, u32le: 4, u32be: 4};
  function validate(raw) {
    const label = s => typeof s === 'string' && s.trim() && s.length <= 80 && !/[\x00-\x1f]/.test(s);
    check(raw?.version === 1 && label(raw.name) && typeof raw.titleId === 'string' && /^(PPSA|CUSA)\d{5}$/.test(raw.titleId));
    check(label(raw.file) && !/[\\/:]/.test(raw.file) && !/^\.|^chives\.|\.sfo$|^keystone$/i.test(raw.file));
    check(typeof raw.magic === 'string' && /^(?:[0-9a-fA-F]{2}){2,32}$/.test(raw.magic));
    check(Array.isArray(raw.fields) && raw.fields.length > 0 && raw.fields.length <= 64);
    const occupied = new Set();
    const fields = raw.fields.map(f => {
      check(label(f?.label) && typeof f.type === 'string' && Object.hasOwn(types, f.type));
      const width = types[f.type], max = f.max ?? 2 ** (width * 8) - 1, min = f.min ?? 0;
      check(uint(f.offset) && f.offset >= raw.magic.length / 2 && f.offset + width <= maxBytes);
      check(uint(min) && uint(max) && min <= max && max < 2 ** (8 * width));
      for (let i = f.offset; i < f.offset + width; i++) {
        check(!occupied.has(i));
        occupied.add(i);
      }
      return {label: f.label, offset: f.offset, type: f.type, min, max};
    });
    return {version: 1, name: raw.name, file: raw.file, titleId: raw.titleId, magic: raw.magic.toLowerCase(), fields};
  }

  function binaryEditor(bytes, plugin, name, titleId) {
    const {file, magic, fields} = validate(plugin);
    check(file === name.split('/').pop() && (titleId === undefined || titleId === plugin.titleId));
    check(magic.match(/../g).every((v, i) => bytes[i] === parseInt(v, 16)));
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
    const values = fields.map(f => {
      const bits = 8 * types[f.type];
      check(f.offset + types[f.type] <= bytes.length);
      const value = view['getUint' + bits](f.offset, f.type.endsWith('le'));
      check(value >= f.min && value <= f.max);
      return {...f, value};
    });
    return {fields: values, edit(changes) {
      const result = bytes.slice();
      const view = new DataView(result.buffer, result.byteOffset, result.length);
      for (const [i, f] of fields.entries()) {
        check(uint(changes[i]) && changes[i] >= f.min && changes[i] <= f.max);
        view['setUint' + (8 * types[f.type])](f.offset, changes[i], f.type.endsWith('le'));
      }
      return result;
    }};
  }

  function validateExecutable(raw) {
    const label = s => typeof s === 'string' && s.trim() && s.length <= 80 && !/[\x00-\x1f]/.test(s);
    check(raw?.version === 2 && label(raw.name) && typeof raw.titleId === 'string' && /^(PPSA|CUSA)\d{5}$/.test(raw.titleId));
    check(label(raw.file) && !/[\\/:]/.test(raw.file) && !/^\.|^chives\.|\.sfo$|^keystone$/i.test(raw.file));
    check(typeof raw.code === 'string' && raw.code.trim() && raw.code.length <= 65536);
    return {version: 2, name: raw.name, titleId: raw.titleId, file: raw.file, code: raw.code};
  }

  function validateAny(raw) {
    return raw?.version === 2 ? validateExecutable(raw) : validate(raw);
  }

  function execute(plugin, original, host) {
    const definition = validateExecutable(plugin);
    check(original instanceof Uint8Array && original.length > 0 && original.length <= maxBytes);
    const source = `
      'use strict';
      const pending = new Map();
      let sequence = 0;
      const call = (type, payload = {}) => new Promise((resolve, reject) => {
        const id = ++sequence;
        pending.set(id, {resolve, reject});
        postMessage({kind: 'request', id, type, payload});
      });
      onmessage = event => {
        const message = event.data;
        if (message.kind !== 'response' || !pending.has(message.id)) return;
        const entry = pending.get(message.id);
        pending.delete(message.id);
        if (message.ok) entry.resolve(message.value);
        else entry.reject(new Error(message.error));
      };
      const unavailable = name => () => { throw new Error(name + ' is unavailable in plugins'); };
      self.fetch = unavailable('fetch');
      self.XMLHttpRequest = unavailable('XMLHttpRequest');
      self.WebSocket = unavailable('WebSocket');
      self.importScripts = unavailable('importScripts');
      self.close = unavailable('close');
      const context = {
        decrypt: () => call('decrypt'),
        download: (name, bytes) => call('download', {name, bytes}),
        encrypt: bytes => call('encrypt', {bytes}),
        apply: bytes => call('encrypt', {bytes}),
        confirm: message => call('confirm', {message}),
        log: message => call('log', {message}),
      };
      (async () => {
        const url = URL.createObjectURL(new Blob([${JSON.stringify(plugin.code)}], {type: 'text/javascript'}));
        let pluginModule;
        try {
          pluginModule = await import(url);
        } finally {
          URL.revokeObjectURL(url);
        }
        const run = pluginModule.run || pluginModule.default;
        if (typeof run !== 'function') throw new Error('Plugin must export async function run(ctx)');
        await run(context);
        postMessage({kind: 'done'});
      })().catch(error => postMessage({kind: 'error', error: String(error && error.message || error)}));
    `;
    const blob = new Blob([source], {type: 'text/javascript'});
    const url = URL.createObjectURL(blob);
    let worker;
    let applied = false;
    const asBytes = value => {
      if (value instanceof Uint8Array) return value;
      if (value instanceof ArrayBuffer) return new Uint8Array(value);
      if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
      fail();
    };
    return new Promise((resolve, reject) => {
      let settled = false;
      const finish = (error) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        worker?.terminate();
        URL.revokeObjectURL(url);
        if (error) reject(error);
        else resolve({applied});
      };
      const timer = setTimeout(() => finish(new Error('Plugin execution timed out')), 30000);
      const respond = async (id, type, payload) => {
        try {
          let value = null;
          if (type === 'decrypt') value = original.slice();
          else if (type === 'download') {
            const name = payload.name;
            check(typeof name === 'string' && name.length > 0 && name.length <= 255 && !/[\\/:]/.test(name));
            const bytes = asBytes(payload.bytes);
            check(bytes.length > 0 && bytes.length <= maxBytes);
            await host.download(name, bytes);
          } else if (type === 'encrypt') {
            check(!applied, 'Plugin output was already applied');
            const bytes = asBytes(payload.bytes);
            check(bytes.length > 0 && bytes.length <= maxBytes);
            await host.apply(bytes);
            applied = true;
          } else if (type === 'confirm') {
            check(typeof payload.message === 'string' && payload.message.length <= 2000);
            value = await host.confirm(payload.message);
          } else if (type === 'log') {
            check(typeof payload.message === 'string' && payload.message.length <= 2000);
            await host.log(payload.message);
          } else fail();
          worker.postMessage({kind: 'response', id, ok: true, value});
        } catch (error) {
          worker.postMessage({kind: 'response', id, ok: false, error: String(error && error.message || error)});
        }
      };
      try {
        worker = new Worker(url, {type: 'module'});
      } catch (error) {
        finish(error);
        return;
      }
      worker.onmessage = event => {
        const message = event.data;
        if (message.kind === 'request') respond(message.id, message.type, message.payload || {});
        else if (message.kind === 'done') finish();
        else if (message.kind === 'error') finish(new Error(message.error));
      };
      worker.onerror = event => finish(new Error(event.message || 'Plugin worker failed'));
    });
  }

  const gtaTitles = new Set(['PPSA01547', 'PPSA29660', 'PPSA38500']);
  function target(plugin, save, uid) {
    if (!uid || save.uid !== uid || save.usb || save.backup) return null;
    if (plugin) return plugin.titleId === save.title_id ? plugin.file : null;
    if (!gtaTitles.has(save.title_id)) return null;
    if (save.save_name === 'sdimg_sce_sdmemory') return 'memory.dat';
    const match = /^sdimg_SAVEDATA(SARC\d{4})$/.exec(save.save_name);
    return match ? match[1] : null;
  }

  return {maxBytes, validate, validateAny, validateExecutable, execute, target, open(bytes, plugin, name, titleId) {
    check(bytes instanceof Uint8Array && bytes.length <= maxBytes);
    return plugin ? binaryEditor(bytes, plugin, name, titleId) : cashEditor(bytes, name?.toLowerCase() === 'memory.dat');
  }};
})();
if (typeof module !== 'undefined') module.exports = GarlicPlugins;
