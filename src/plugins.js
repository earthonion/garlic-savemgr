const GarlicPlugins = (() => {
  const maxBytes = 16 * 1024 * 1024;
  const maxSourceBytes = 128 * 1024;
  const fail = message => { throw new Error(message || 'Unsupported or invalid plugin'); };
  const check = (condition, message) => { if (!condition) fail(message); };
  const uint = n => Number.isSafeInteger(n) && n >= 0;
  const label = value => typeof value === 'string' && value.trim() && value.length <= 80 && !/[\x00-\x1f]/.test(value);
  const types = {u8: 1, u16le: 2, u16be: 2, u32le: 4, u32be: 4};

  function validate(raw) {
    check(raw?.version === 1 && label(raw.name) && typeof raw.titleId === 'string' && /^(PPSA|CUSA)\d{5}$/.test(raw.titleId));
    check(label(raw.file) && !/[\\/:]/.test(raw.file) && !/^\.|^chives\.|\.sfo$|^keystone$/i.test(raw.file));
    check(typeof raw.magic === 'string' && /^(?:[0-9a-fA-F]{2}){2,32}$/.test(raw.magic));
    check(Array.isArray(raw.fields) && raw.fields.length > 0 && raw.fields.length <= 64);
    const occupied = new Set();
    const fields = raw.fields.map(field => {
      check(label(field?.label) && typeof field.type === 'string' && Object.hasOwn(types, field.type));
      const width = types[field.type], max = field.max ?? 2 ** (width * 8) - 1, min = field.min ?? 0;
      check(uint(field.offset) && field.offset >= raw.magic.length / 2 && field.offset + width <= maxBytes);
      check(uint(min) && uint(max) && min <= max && max < 2 ** (8 * width));
      for (let i = field.offset; i < field.offset + width; i++) {
        check(!occupied.has(i));
        occupied.add(i);
      }
      return {label: field.label, offset: field.offset, type: field.type, min, max};
    });
    return {version: 1, name: raw.name, file: raw.file, titleId: raw.titleId, magic: raw.magic.toLowerCase(), fields};
  }

  function validateScript(raw) {
    check(raw?.version === 3 && label(raw.name));
    check(typeof raw.code === 'string' && raw.code.trim() && raw.code.length <= maxSourceBytes);
    return {version: 3, name: raw.name, code: raw.code};
  }

  function validateAny(raw) {
    return raw?.version === 3 ? validateScript(raw) : validate(raw);
  }

  function binaryEditor(bytes, plugin, name, titleId) {
    const {file, magic, fields} = validate(plugin);
    check(file === name.split('/').pop() && (titleId === undefined || titleId === plugin.titleId));
    check(magic.match(/../g).every((value, i) => bytes[i] === parseInt(value, 16)));
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
    const values = fields.map(field => {
      const bits = 8 * types[field.type];
      check(field.offset + types[field.type] <= bytes.length);
      const value = view['getUint' + bits](field.offset, field.type.endsWith('le'));
      check(value >= field.min && value <= field.max);
      return {...field, value};
    });
    return {fields: values, edit(changes) {
      const result = bytes.slice();
      const view = new DataView(result.buffer, result.byteOffset, result.length);
      for (const [i, field] of fields.entries()) {
        check(uint(changes[i]) && changes[i] >= field.min && changes[i] <= field.max);
        view['setUint' + (8 * types[field.type])](field.offset, changes[i], field.type.endsWith('le'));
      }
      return result;
    }};
  }

  function target(plugin, save, uid) {
    if (!plugin || !uid || save.uid !== uid || save.usb || save.backup) return null;
    return plugin.titleId === save.title_id ? plugin.file : null;
  }

  function executeScript(plugin, host) {
    const definition = validateScript(plugin);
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
      const api = {
        listSaves: () => call('listSaves'),
        mount: save => call('mount', {save}),
        mounted: () => call('mounted'),
        files: () => call('files'),
        read: name => call('read', {name}),
        write: (name, bytes) => call('write', {name, bytes}),
        backup: () => call('backup'),
        unmount: () => call('unmount'),
        download: (name, bytes) => call('download', {name, bytes}),
        confirm: message => call('confirm', {message}),
        prompt: (message, value = '') => call('prompt', {message, value}),
        log: message => call('log', {message}),
      };
      api.edit = async (name, editor) => {
        const input = await api.read(name);
        const output = await editor(input);
        await api.write(name, output === undefined ? input : output);
      };
      api.ui = {
        render: fields => call('ui.render', {fields}),
        values: () => call('ui.values'),
        setValues: values => call('ui.setValues', {values}),
        submit: label => call('ui.submit', {label}),
        clear: () => call('ui.clear'),
      };
      (async () => {
        const url = URL.createObjectURL(new Blob([${JSON.stringify(definition.code)}], {type: 'text/javascript'}));
        let pluginModule;
        try {
          pluginModule = await import(url);
        } finally {
          URL.revokeObjectURL(url);
        }
        const run = pluginModule.run || pluginModule.default;
        if (typeof run !== 'function') throw new Error('Plugin must export async function run(api)');
        await run(api);
        postMessage({kind: 'done'});
      })().catch(error => postMessage({kind: 'error', error: String(error && error.message || error)}));
    `;
    const blob = new Blob([source], {type: 'text/javascript'});
    const url = URL.createObjectURL(blob);
    let worker;
    let writes = 0;
    const asBytes = value => {
      if (value instanceof Uint8Array) return value;
      if (value instanceof ArrayBuffer) return new Uint8Array(value);
      if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
      fail('Expected binary data');
    };
    return new Promise((resolve, reject) => {
      let settled = false;
      const finish = error => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        worker?.terminate();
        URL.revokeObjectURL(url);
        if (error) reject(error);
        else resolve({applied: writes > 0, writes});
      };
      const timer = setTimeout(() => finish(new Error('Plugin execution timed out')), 120000);
      const respond = async (id, type, payload) => {
        try {
          let value = null;
          if (type === 'listSaves') value = await host.listSaves();
          else if (type === 'mount') value = await host.mount(payload.save);
          else if (type === 'mounted') value = await host.mounted();
          else if (type === 'files') value = await host.files();
          else if (type === 'read') value = await host.read(payload.name);
          else if (type === 'write') {
            const bytes = asBytes(payload.bytes);
            check(bytes.length > 0 && bytes.length <= maxBytes, 'Invalid output size');
            value = await host.write(payload.name, bytes);
            writes++;
          } else if (type === 'backup') value = await host.backup();
          else if (type === 'unmount') value = await host.unmount();
          else if (type === 'download') {
            check(typeof payload.name === 'string' && payload.name.length > 0 && payload.name.length <= 255 && !/[\\/:]/.test(payload.name), 'Invalid download name');
            const bytes = asBytes(payload.bytes);
            check(bytes.length > 0 && bytes.length <= maxBytes, 'Invalid download size');
            value = await host.download(payload.name, bytes);
          } else if (type === 'confirm') {
            check(typeof payload.message === 'string' && payload.message.length <= 2000, 'Invalid confirmation');
            value = await host.confirm(payload.message);
          } else if (type === 'prompt') {
            check(typeof payload.message === 'string' && payload.message.length <= 2000 && typeof payload.value === 'string' && payload.value.length <= 1024, 'Invalid prompt');
            value = await host.prompt(payload.message, payload.value);
          } else if (type === 'log') {
            check(typeof payload.message === 'string' && payload.message.length <= 2000, 'Invalid log message');
            value = await host.log(payload.message);
          } else if (type === 'ui.render') value = await host.ui.render(payload.fields);
          else if (type === 'ui.values') value = await host.ui.values();
          else if (type === 'ui.setValues') value = await host.ui.setValues(payload.values);
          else if (type === 'ui.submit') value = await host.ui.submit(payload.label);
          else if (type === 'ui.clear') value = await host.ui.clear();
          else fail('Unknown host operation');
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

  return {maxBytes, maxSourceBytes, validate, validateAny, validateScript, executeScript, target,
    open(bytes, plugin, name, titleId) {
      check(bytes instanceof Uint8Array && bytes.length <= maxBytes);
      return binaryEditor(bytes, plugin, name, titleId);
    }};
})();
if (typeof module !== 'undefined') module.exports = GarlicPlugins;
