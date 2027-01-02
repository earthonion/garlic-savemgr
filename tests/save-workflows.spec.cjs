const { test, expect } = require('@playwright/test');
const fs = require('fs');
const path = require('path');

const bundle = path.join(__dirname, '..', 'src', 'i18n');
const scripts = fs.readdirSync(bundle).filter(name => name.endsWith('.js'))
    .map(name => fs.readFileSync(path.join(bundle, name), 'utf8')).join('\n');
const ui = fs.readFileSync(path.join(__dirname, '..', 'src', 'ui.html'), 'utf8')
  .replace('"__PLUGINS__";', () => fs.readFileSync(path.join(__dirname, '..', 'src', 'plugins.js'), 'utf8'))
  .replace('"__GTA_MONEY_PLUGIN__";', () => `const GarlicGtaMoneyPlugin = ${JSON.stringify({version: 3,
    name: 'GTA VI · Pocket cash', code: fs.readFileSync(path.join(__dirname, '..', 'examples', 'gta_money.js'), 'utf8')})};`)
  .replace('"__MARKDOWN_IT__";', () => fs.readFileSync(path.join(__dirname, '..', 'third_party',
    'markdown-it', 'markdown-it-15.2.1.min.js'), 'utf8'))
  .replace('"__I18N_DICTIONARIES__";', () => scripts);

function makeSfo(format, width, slot) {
  const entries = [
    { key: 'TITLE_ID', format: 0x0204, value: Buffer.from('PPSA25642\0') },
    { key: 'SAVEDATA_BLOCKS', format, value: Buffer.alloc(width) },
    { key: 'SYSTEM_BLOCKS', format, value: Buffer.alloc(width) },
  ];
  if (slot) entries.push({key: 'SAVEDATA_DIRECTORY', format: 0x0204, value: Buffer.from(slot + '\0')});
  if (width === 8) {
    entries[1].value.writeBigUInt64LE(165n);
    entries[2].value.writeBigUInt64LE(165n);
  } else {
    entries[1].value.writeUInt32LE(165);
    entries[2].value.writeUInt32LE(165);
  }
  const keyOffset = 20 + entries.length * 16;
  const keys = [];
  let keyBytes = 0;
  for (const entry of entries) {
    entry.keyOffset = keyBytes;
    const encoded = Buffer.from(entry.key + '\0');
    keys.push(encoded);
    keyBytes += encoded.length;
  }
  const dataOffset = keyOffset + keyBytes;
  let valueBytes = 0;
  for (const entry of entries) {
    entry.valueOffset = valueBytes;
    valueBytes += entry.value.length;
  }
  const sfo = Buffer.alloc(dataOffset + valueBytes);
  sfo.writeUInt32LE(0x46535000, 0);
  sfo.writeUInt32LE(0x101, 4);
  sfo.writeUInt32LE(keyOffset, 8);
  sfo.writeUInt32LE(dataOffset, 12);
  sfo.writeUInt32LE(entries.length, 16);
  entries.forEach((entry, index) => {
    const offset = 20 + index * 16;
    sfo.writeUInt16LE(entry.keyOffset, offset);
    sfo.writeUInt16LE(entry.format, offset + 2);
    sfo.writeUInt32LE(entry.value.length, offset + 4);
    sfo.writeUInt32LE(entry.value.length, offset + 8);
    sfo.writeUInt32LE(entry.valueOffset, offset + 12);
    entry.value.copy(sfo, dataOffset + entry.valueOffset);
  });
  Buffer.concat(keys).copy(sfo, keyOffset);
  return sfo;
}

function crc32(bytes) {
  let crc = 0xffffffff;
  for (const byte of bytes) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit++) crc = (crc >>> 1) ^ ((crc & 1) ? 0xedb88320 : 0);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function storedZip(entries) {
  const parts = [], directory = [];
  let offset = 0;
  for (const [name, value] of entries) {
    const path = Buffer.from(name), data = Buffer.from(value), crc = crc32(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(data.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(path.length, 26);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(data.length, 20);
    central.writeUInt32LE(data.length, 24);
    central.writeUInt16LE(path.length, 28);
    central.writeUInt32LE(offset, 42);
    parts.push(local, path, data);
    directory.push(central, path);
    offset += local.length + path.length + data.length;
  }
  const cd = Buffer.concat(directory);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(cd.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...parts, cd, end]);
}

function zipNames(zip) {
  const end = zip.length - 22;
  const count = zip.readUInt16LE(end + 10);
  let offset = zip.readUInt32LE(end + 16), pos = 0;
  const names = [];
  for (let i = 0; i < count; i++) {
    expect(zip.readUInt32LE(offset + pos)).toBe(0x02014b50);
    const length = zip.readUInt16LE(offset + pos + 28);
    names.push(zip.subarray(offset + pos + 46, offset + pos + 46 + length).toString());
    pos += 46 + length + zip.readUInt16LE(offset + pos + 30) + zip.readUInt16LE(offset + pos + 32);
  }
  return names;
}

function json(route, body) {
  return route.fulfill({ contentType: 'application/json', body: JSON.stringify(body) });
}

async function openApp(page, handlers = {}) {
  await page.route('http://savemgr.local/**', async route => {
    const url = new URL(route.request().url());
    if (url.pathname === '/' || url.pathname === '/index.html')
      return route.fulfill({ contentType: 'text/html', body: ui });
    if (url.pathname === '/api/users' && !handlers[url.pathname])
      return json(route, { users: [{ id: '18c60ea3', name: 'test-user' }] });
    if (url.pathname === '/api/saves' && !handlers[url.pathname]) return json(route, { saves: [] });
    if (url.pathname === '/api/transfer_begin')
      return json(route, { ok: true, id: '0123456789abcdef' });
    const handler = handlers[url.pathname];
    if (handler) return handler(route, url);
    return json(route, { ok: true });
  });
  await page.goto('/');
  await page.waitForFunction(() => typeof encDrop === 'function' && curUid === '18c60ea3');
}

async function openEncrypt(page) {
  await page.locator('nav .tab[data-tab="encrypt"]').click();
  await expect(page.getByRole('button', { name: 'Browse ZIP', exact: true })).toBeVisible();
}

test('batch decrypt preserves HTOS folders without duplicate root sidecars', async ({ page }) => {
  await openApp(page);
  const first = storedZip([
    ['sdimg_DATA/sce_sys/param.sfo', 'sfo'],
    ['sdimg_DATA/chives.dat', 'first'],
    ['chives.json', '{"schema_version":1}'],
  ]);
  const second = storedZip([
    ['sdimg_DATA/sce_sys/param.sfo', 'sfo2'],
    ['sdimg_DATA/chives.dat', 'second'],
    ['chives.json', '{"schema_version":1,"other":2}'],
  ]);
  const output = await page.evaluate(async ({ first, second }) => {
    const archive = createDecryptArchive();
    await archive.add(new Blob([new Uint8Array(first)]), 'sdimg_DATA');
    await archive.add(new Blob([new Uint8Array(second)]), 'sdimg_DATA');
    return Array.from(new Uint8Array(await archive.build().arrayBuffer()));
  }, { first: Array.from(first), second: Array.from(second) });
  expect(zipNames(Buffer.from(output)).sort()).toEqual([
    'sdimg_DATA/chives.dat', 'sdimg_DATA/chives.json', 'sdimg_DATA/sce_sys/param.sfo',
    'sdimg_DATA_2/chives.dat', 'sdimg_DATA_2/chives.json', 'sdimg_DATA_2/sce_sys/param.sfo',
  ]);
});

const oldChives = {
  schema_version: 1,
  platform: 'PS5',
  title_id: 'PPSA25642',
  encrypted_name: 'sdimg_AchievementsSaveData',
  original_image_size_bytes: 33554432,
  pfs: {
    version: 2,
    block_size_bytes: 32768,
    block_count: 1024,
    mode_raw: 13,
    backup_header_count: 1,
    fs_ext: 0,
  },
};

for (const withImage of [false, true]) {
  test(`local region change updates the sidecar in a ${withImage ? 'ZIP' : 'folder'} copy`, async ({ page }) => {
    await openApp(page);
    const original = { ...oldChives, title_id: 'PPSA12345', extra: { label: 'keep' } };
    const sfo = makeSfo(0x0004, 8);
    const zip = storedZip([['PS5IMAGE', 'image'], ['sce_sys/param.sfo', sfo],
      ['chives.json', JSON.stringify(original)]]);
    const result = page.evaluate(async ({ withImage, zip, sfo, original }) => {
      const decode = bytes => Uint8Array.from(atob(bytes), c => c.charCodeAt(0));
      if (withImage) {
        const [save] = await prepareEncryptZips([new File([decode(zip)], 'save.zip')]);
        const files = await extractOnlineZip(save.imgFile);
        return JSON.parse(await files.find(f => f.name === 'chives.json').text());
      }
      const files = [
        new File([decode(sfo)], 'sce_sys/param.sfo'),
        new File([JSON.stringify(original)], 'chives.json'),
      ];
      files[0]._path = 'save/sce_sys/param.sfo';
      const platform = await detectEncryptPlatform(files);
      const prepared = await preparePfsFiles(files, platform.titleId, false, platform, true);
      if ((await files[1].text()) !== JSON.stringify(original)) throw new Error('Original sidecar changed');
      return JSON.parse(prepared.metadata);
    }, { withImage, zip: zip.toString('base64'), sfo: sfo.toString('base64'), original });
    await expect(page.locator('#cmYes').locator('../..')).toContainText('PPSA12345');
    await expect(page.locator('#cmYes').locator('../..')).toContainText('PPSA25642');
    const download = page.waitForEvent('download');
    await page.getByRole('button', { name: 'Download corrected chives.json' }).click();
    const file = await download;
    expect(file.suggestedFilename()).toBe('chives.json');
    expect(JSON.parse(fs.readFileSync(await file.path(), 'utf8'))).toEqual({ ...original, title_id: 'PPSA25642' });
    await page.locator('#cmYes').click();
    const actual = await result;
    expect(actual.title_id).toBe('PPSA25642');
    expect(actual.encrypted_name).toBe(original.encrypted_name);
    if (withImage) expect(actual).toEqual({ ...original, title_id: 'PPSA25642' });
  });
}

test('unconfirmed region changes and mismatched online metadata are rejected', async ({ page }) => {
  await openApp(page);
  const result = page.evaluate(async metadata => {
    const files = [new File([JSON.stringify(metadata)], 'chives.json')];
    const check = local => readChives(files, 'PPSA25642', false, local).then(() => '', e => e.message);
    return [await check(false), await check(true)];
  }, { ...oldChives, title_id: 'PPSA12345' });
  await page.locator('#cmNo').click();
  expect(await result).toEqual(Array(2).fill('chives.json title_id does not match param.sfo'));
});

test('matching title IDs skip the region prompt', async ({ page }) => {
  await openApp(page);
  const actual = await page.evaluate(async metadata => {
    const original = JSON.stringify(metadata);
    const file = new File([original], 'chives.json');
    const result = await readChives([file], metadata.title_id, false, true);
    return { corrected: result.corrected ? await result.corrected.text() : null,
      originalUnchanged: (await file.text()) === original };
  }, oldChives);
  expect(actual).toEqual({ corrected: null, originalUnchanged: true });
  await expect(page.locator('#confirmModal')).toHaveCount(0);
});

test('multi-slot region repairs keep independent sidecar metadata', async ({ page }) => {
  await openApp(page);
  const slots = [
    { old: 'PPSA12345', current: 'PPSA25642', name: 'sdimg_FIRST', marker: 'first' },
    { old: 'PPSA54321', current: 'PPSA38500', name: 'sdimg_SECOND', marker: 'second' },
  ];
  const result = page.evaluate(async ({ slots, base }) => {
    window.regionSlotResults = [];
    window.regionSlotRun = (async () => {
      for (const slot of slots) {
        const metadata = { ...base, title_id: slot.old, encrypted_name: slot.name,
          pfs: { ...base.pfs, block_count: slot.marker === 'first' ? 1024 : 2048 },
          extra: { marker: slot.marker } };
        const original = JSON.stringify(metadata);
        const file = new File([original], 'chives.json');
        const corrected = await readChives([file], slot.current, false, true);
        window.regionSlotResults.push({ info: corrected.info,
          corrected: JSON.parse(await corrected.corrected.text()),
          originalUnchanged: (await file.text()) === original });
      }
      return window.regionSlotResults;
    })();
    return window.regionSlotRun;
  }, { slots, base: oldChives });
  for (let i = 0; i < slots.length; i++) {
    await expect(page.locator('#confirmModal')).toContainText(slots[i].old);
    await expect(page.locator('#confirmModal')).toContainText(slots[i].current);
    await page.locator('#cmYes').click();
  }
  const actual = await result;
  for (let i = 0; i < slots.length; i++) {
    const expected = { ...oldChives, title_id: slots[i].current, encrypted_name: slots[i].name,
      pfs: { ...oldChives.pfs, block_count: slots[i].marker === 'first' ? 1024 : 2048 },
      extra: { marker: slots[i].marker } };
    expect(actual[i].info).toEqual(expected);
    expect(actual[i].corrected).toEqual(expected);
    expect(actual[i].originalUnchanged).toBe(true);
  }
});

for (const legacy of [false, true]) {
  test(`Encrypt accepts a ZIP and ${legacy ? 'keeps the fallback name without' : 'preserves'} encrypted_name`, async ({ page }) => {
    let uploaded = false;
    await openApp(page, {
      '/api/encrypt_upload': async route => {
        uploaded = true;
        expect(route.request().headers()['x-garlic-transfer']).toBe('0123456789abcdef');
        await json(route, { ok: true, size: 21626880, warning: '',
          ...(legacy ? {} : { encrypted_name: 'sdimg_DATA' }) });
      },
      '/api/encrypt_download': route => route.fulfill({
        contentType: 'application/zip', body: Buffer.from([2, 0]),
      }),
    });
    await openEncrypt(page);
    const chooser = page.waitForEvent('filechooser');
    await page.getByRole('button', { name: 'Browse ZIP', exact: true }).click();
    await (await chooser).setFiles({ name: 'ff.zip', mimeType: 'application/zip', buffer: storedZip([
      ['PS5IMAGE', 'image'], ['sce_sys/param.sfo', makeSfo(0x0004, 8)],
    ]) });
    await expect(page.locator('#encryptSelection')).toContainText('1 ZIP archive(s): ff.zip');
    const downloaded = page.waitForEvent('download');
    await page.locator('#encryptSelection').getByRole('button', { name: 'Encrypt', exact: true }).click();
    expect((await downloaded).suggestedFilename()).toBe(legacy ? 'ff_enc.zip' : 'sdimg_DATA.zip');
    await expect(page.locator('#log')).toContainText('Encrypted save download started');
    expect(uploaded).toBe(true);
  });
}

for (const [label, format, width] of [
  ['0x0004 eight-byte', 0x0004, 8],
  ['0x0404 four-byte', 0x0404, 4],
]) {
  test(`folder encryption recovers legacy geometry from ${label} SFO fields`, async ({ page }) => {
    let geometry = null, allocated = null;
    const uploads = [];
    await openApp(page, {
      '/api/create_pfs': async (route, url) => {
        geometry = route.request().postDataJSON();
        allocated = Number(url.searchParams.get('allocated'));
        await json(route, { ok: true, key_recovered: true, native_allocation: true });
      },
      '/api/upload_file': async (route, url) => {
        uploads.push(url.searchParams.get('name'));
        await json(route, { ok: true });
      },
      '/api/download_new': route => route.fulfill({
        contentType: 'application/octet-stream', body: Buffer.from([2, 0]),
      }),
    });
    await openEncrypt(page);
    await page.evaluate(async ({ sfo, chives, keystone, payload }) => {
      const decode = value => Uint8Array.from(atob(value), char => char.charCodeAt(0));
      const file = (name, data) => {
        const result = new File([decode(data)], name.split('/').pop());
        result._path = name;
        return result;
      };
      await encDrop([
        file('ff/chives.json', chives),
        file('ff/sce_sys/param.sfo', sfo),
        file('ff/sce_sys/keystone', keystone),
        file('ff/ue4savegame.dpx.sav', payload),
      ], 'ff', null);
    }, {
      sfo: makeSfo(format, width).toString('base64'),
      chives: Buffer.from(JSON.stringify(oldChives)).toString('base64'),
      keystone: Buffer.alloc(96).toString('base64'),
      payload: Buffer.alloc(2233).toString('base64'),
    });
    const downloaded = page.waitForEvent('download');
    await page.locator('#encryptSelection').getByRole('button', { name: 'Encrypt', exact: true }).click();
    expect((await downloaded).suggestedFilename()).toBe('sdimg_AchievementsSaveData.zip');
    expect(geometry.encrypted_name).toBe('sdimg_AchievementsSaveData');
    expect(geometry.pfs).toEqual({
      version: 2,
      block_size_bytes: 65536,
      block_count: 330,
      mode_raw: 13,
      backup_header_count: 1,
      fs_ext: 165,
    });
    expect(geometry.original_image_size_bytes).toBe(21626880);
    expect(allocated).toBe(3 * 65536);
    expect(uploads).toEqual(['sce_sys/param.sfo', 'sce_sys/keystone', 'ue4savegame.dpx.sav']);
    await expect(page.locator('#log')).toContainText('Recovered PFS geometry from param.sfo');
  });
}

test('folder encryption without encrypted_name keeps the legacy fallback', async ({ page }) => {
  let geometry = null;
  await openApp(page, {
    '/api/create_pfs': async route => {
      geometry = route.request().postDataJSON();
      await json(route, { ok: true, key_recovered: true, native_allocation: true });
    },
    '/api/download_new': route => route.fulfill({
      contentType: 'application/zip', body: Buffer.from([2, 0]),
    }),
  });
  await openEncrypt(page);
  await page.evaluate(async ({ sfo, chives, keystone }) => {
    const decode = value => Uint8Array.from(atob(value), char => char.charCodeAt(0));
    const file = (name, data) => {
      const result = new File([decode(data)], name.split('/').pop());
      result._path = name;
      return result;
    };
    await encDrop([
      file('legacy_save/chives.json', chives),
      file('legacy_save/sce_sys/param.sfo', sfo),
      file('legacy_save/sce_sys/keystone', keystone),
    ], 'legacy_save', null);
  }, {
    sfo: makeSfo(0x0004, 8).toString('base64'),
    chives: Buffer.from(JSON.stringify({ ...oldChives, encrypted_name: undefined })).toString('base64'),
    keystone: Buffer.alloc(96).toString('base64'),
  });
  const downloaded = page.waitForEvent('download');
  await page.locator('#encryptSelection').getByRole('button', { name: 'Encrypt', exact: true }).click();
  expect((await downloaded).suggestedFilename()).toBe('legacy_save_enc.zip');
  expect(geometry.encrypted_name).toBeUndefined();
});

for (const outcome of ['failure', 'success']) {
  test(`import reports native ${outcome} without claiming a false success`, async ({ page }) => {
    const failure = 'Zero fs_ext does not match the source-bound physical-SFO profile; output withheld; output was not published or installed';
    await openApp(page, {
      '/api/import_encrypted': route => json(route, {
        ok: true, title_id: 'PPSA25642', dir_name: 'AchievementsSaveData',
        match: true, exists: false,
      }),
      '/api/import_finish': route => json(route, outcome === 'failure'
        ? { error: failure }
        : { ok: true, title_id: 'PPSA25642', dir_name: 'AchievementsSaveData', exists: false, warning: '' }),
    });
    await page.locator('nav .tab[data-tab="import"]').click();
    const chooser = page.waitForEvent('filechooser');
    await page.getByRole('button', { name: 'Browse File', exact: true }).click();
    await (await chooser).setFiles({
      name: 'sdimg_AchievementsSaveData_dec_enc', mimeType: 'application/octet-stream',
      buffer: Buffer.from([2, 0]),
    });
    if (outcome === 'failure') {
      await expect(page.locator('#log')).toContainText(failure);
      await expect(page.locator('#log')).toContainText('Import: 0 succeeded, 1 failed, 0 skipped');
      await expect(page.locator('#log')).not.toContainText('Import complete:');
    } else {
      await expect(page.locator('#log')).toContainText('Import complete: PPSA25642/AchievementsSaveData (new)');
    }
  });
}

test('zeroed param.sfo imports through database regeneration instead of a corruption error', async ({ page }) => {
  let finishCalls = 0, regenerated = false;
  await openApp(page, {
    '/api/import_encrypted': route => json(route, {
      ok: true, sfo_zeroed: true, title_id: '', dir_name: '', main_title: '', match: true, exists: false,
    }),
    '/api/import_finish': route => {
      finishCalls++;
      return json(route, finishCalls === 1 ? {sfo_zeroed: true, db_found: true}
        : {ok: true, title_id: 'PPSA12345', dir_name: 'DATA', main_title: 'Test Game', exists: false});
    },
    '/api/db_titles': route => json(route, {titles: [{tid: 'PPSA12345', dir: 'DATA', title: 'Test Game'}]}),
    '/api/regen_sfo': (route, url) => {
      expect(url.searchParams.get('title_id')).toBe('PPSA12345');
      expect(url.searchParams.get('dir_name')).toBe('DATA');
      regenerated = true;
      return json(route, {ok: true});
    },
  });
  await page.locator('nav .tab[data-tab="import"]').click();
  const chooser = page.waitForEvent('filechooser');
  await page.getByRole('button', { name: 'Browse File', exact: true }).click();
  await (await chooser).setFiles({
    name: 'sdimg_DATA', mimeType: 'application/octet-stream', buffer: Buffer.from([2, 0]),
  });
  await page.locator('.sfo-row').first().click();
  await expect(page.locator('#log')).toContainText('Import complete: PPSA12345/DATA (new)');
  expect(regenerated).toBe(true);
  expect(finishCalls).toBe(2);
});

test('decrypted folder import passes SFO geometry into PFS creation', async ({ page }) => {
  let geometry = null;
  const uploads = [];
  await openApp(page, {
    '/api/create_pfs': async route => {
      geometry = route.request().postDataJSON();
      await json(route, { ok: true, key_recovered: true, native_allocation: true });
    },
    '/api/upload_file': async (route, url) => {
      uploads.push(url.searchParams.get('name'));
      await json(route, { ok: true });
    },
    '/api/import_check': route => json(route, { exists: false }),
    '/api/import_finish': route => json(route, {
      ok: true, title_id: 'PPSA25642', dir_name: 'AchievementsSaveData', exists: false, warning: '',
    }),
  });
  await page.locator('nav .tab[data-tab="import"]').click();
  await page.evaluate(async ({ sfo, chives, keystone, payload }) => {
    const decode = value => Uint8Array.from(atob(value), char => char.charCodeAt(0));
    const file = (name, data) => {
      const result = new File([decode(data)], name.split('/').pop());
      result._path = name;
      return result;
    };
    await importEncrypted([
      file('ff/chives.json', chives),
      file('ff/sce_sys/param.sfo', sfo),
      file('ff/sce_sys/keystone', keystone),
      file('ff/ue4savegame.dpx.sav', payload),
    ]);
  }, {
    sfo: makeSfo(0x0004, 8).toString('base64'),
    chives: Buffer.from(JSON.stringify(oldChives)).toString('base64'),
    keystone: Buffer.alloc(96).toString('base64'),
    payload: Buffer.alloc(2233).toString('base64'),
  });
  expect(geometry.pfs).toEqual({
    version: 2,
    block_size_bytes: 65536,
    block_count: 330,
    mode_raw: 13,
    backup_header_count: 1,
    fs_ext: 165,
  });
  expect(geometry.original_image_size_bytes).toBe(21626880);
  expect(uploads).toEqual(['sce_sys/param.sfo', 'sce_sys/keystone', 'ue4savegame.dpx.sav']);
  await expect(page.locator('#log')).toContainText('Import complete: PPSA25642/AchievementsSaveData (new)');
});

for (const count of [1, 2]) {
  test(`decrypted ZIP import processes ${count} save folder${count === 1 ? '' : 's'}`, async ({ page }) => {
    const geometries = [];
    const finished = [];
    const uploads = [];
    let encryptedUploads = 0;
    await openApp(page, {
      '/api/transfer_begin': route => json(route, { ok: true, id: '0123456789abcdef' }),
      '/api/transfer_end': route => json(route, { ok: true }),
      '/api/create_pfs': async route => {
        geometries.push(route.request().postDataJSON());
        await json(route, { ok: true, key_recovered: true, native_allocation: true });
      },
      '/api/upload_file': (route, url) => {
        uploads.push(url.searchParams.get('name'));
        return json(route, { ok: true });
      },
      '/api/import_check': route => json(route, { exists: false }),
      '/api/import_finish': async route => {
        finished.push(route.request().url());
        await json(route, { ok: true, title_id: 'PPSA25642', dir_name: 'AchievementsSaveData', exists: false, warning: '' });
      },
      '/api/import_encrypted': async route => {
        encryptedUploads++;
        await json(route, { error: 'decrypted ZIP must not use the encrypted-image endpoint' });
      },
    });
    const entries = [];
    for (let i = 0; i < count; i++) {
      entries.push(
        [`sdimg_SAVE${i}/chives.json`, JSON.stringify(oldChives)],
        [`sdimg_SAVE${i}/chives.dat`, Buffer.from(`inner metadata ${i}`)],
        [`sdimg_SAVE${i}/sce_sys/param.sfo`, makeSfo(0x0004, 8)],
        [`sdimg_SAVE${i}/sce_sys/keystone`, Buffer.alloc(96)],
        [`sdimg_SAVE${i}/SARC0000`, Buffer.alloc(2233, i + 1)],
      );
    }
    await page.evaluate(async ({ zip, name }) => {
      await importEncrypted([new File([new Uint8Array(zip)], name, {type: 'application/zip'})]);
    }, {zip: Array.from(storedZip(entries)), name: 'V2.1 PPSA38500.zip'});
    expect(geometries).toHaveLength(count);
    expect(finished).toHaveLength(count);
    expect(uploads.filter(name => name === 'chives.dat')).toHaveLength(count);
    expect(encryptedUploads).toBe(0);
    if (count === 1) await expect(page.locator('#log')).toContainText('Import complete: PPSA25642/AchievementsSaveData (new)');
    else await expect(page.locator('#log')).toContainText(`Import: ${count} succeeded, 0 failed, 0 skipped`);
  });
}

test('encrypted multi-save ZIP imports each raw PS5 image separately', async ({ page }) => {
  const imported = [];
  let decryptedCreateCalls = 0;
  await openApp(page, {
    '/api/transfer_begin': route => json(route, { ok: true, id: '0123456789abcdef' }),
    '/api/transfer_end': route => json(route, { ok: true }),
    '/api/import_encrypted': async route => {
      imported.push(route.request().url());
      await json(route, { ok: true, title_id: 'PPSA38500', dir_name: 'SARC0000', match: true, exists: false });
    },
    '/api/import_finish': route => json(route, {
      ok: true, title_id: 'PPSA38500', dir_name: 'SARC0000', exists: false, warning: '',
    }),
    '/api/create_pfs': async route => {
      decryptedCreateCalls++;
      await json(route, { ok: true });
    },
  });
  await page.evaluate(async zip => {
    await importEncrypted([new File([new Uint8Array(zip)], 'Grand_Theft_Auto_VI_PPSA38500_enc.zip', {type: 'application/zip'})]);
  }, Array.from(storedZip([
    ['sdimg_SAVEDATASARC0000', Buffer.alloc(128, 2)],
    ['sdimg_SAVEDATASARC0001', Buffer.alloc(256, 2)],
    ['sdimg_sce_sdmemory', Buffer.alloc(512, 2)],
  ])));
  expect(imported).toHaveLength(3);
  expect(decryptedCreateCalls).toBe(0);
  await expect(page.locator('#log')).toContainText('Import: 3 succeeded, 0 failed, 0 skipped');
});

test('import skips a matching backup only inside the same archive', async ({ page }) => {
  const imported = [];
  await openApp(page, {
    '/api/import_encrypted': async route => {
      imported.push(route.request().postDataBuffer()[1]);
      await json(route, { ok: true, title_id: 'PPSA38500', dir_name: 'DATA', match: true, exists: false });
    },
    '/api/import_finish': route => json(route, { ok: true, title_id: 'PPSA38500', dir_name: 'DATA' }),
  });
  const slot = marker => Buffer.from([2, marker]);
  const archives = [
    storedZip([['sdimg_DATA', slot(1)], ['sdimg_sce_bu_DATA', slot(2)]]),
    storedZip([['sdimg_sce_bu_DATA', slot(3)]]),
  ];
  await page.evaluate(async zips => {
    await importEncrypted(zips.map((zip, i) => new File([new Uint8Array(zip)], i + '.zip')));
  }, archives.map(zip => Array.from(zip)));
  expect(imported).toEqual([1, 3]);
});

test('Browse uploads folders with relative paths and leaves nested ZIP files intact', async ({page}) => {
  const uploaded = [];
  await openApp(page, {
    '/api/file_exists': route => json(route, {exists: false}),
    '/api/upload_file': (route, url) => {
      uploaded.push(url.searchParams.get('name'));
      return json(route, {ok: true});
    },
    '/api/files': route => json(route, {files: []}),
  });
  await page.evaluate(async () => {
    mt = true;
    tab = 'browse';
    const files = ['folder/nested/data.bin', 'folder/archive.zip'].map(path =>
      Object.assign(new File(['data'], path.split('/').pop()), {_path: path}));
    await handleBrw(files);
  });
  expect(uploaded).toEqual(['folder/nested/data.bin', 'folder/archive.zip']);
});

test('an account ID of zero stops encrypted import before installation', async ({page}) => {
  let finished = false;
  await openApp(page, {
    '/api/import_encrypted': route => json(route, {
      ok: true, title_id: 'PPSA12345', dir_name: 'DATA', match: true, account_zero: true,
    }),
    '/api/import_finish': route => {
      finished = true;
      return json(route, {ok: true});
    },
  });
  await page.evaluate(() => importEncrypted([new File([new Uint8Array([2, 0])], 'sdimg_DATA')]));
  await expect(page.locator('#log')).toContainText('Account ID 0');
  expect(finished).toBe(false);
});

test('account mismatch offers the matching profile and retries after switching', async ({page}) => {
  let finished = 0;
  await openApp(page, {
    '/api/users': route => json(route, {users: [
      {id: '18c60ea3', name: 'current-user', account_id: '00000000000000AA'},
      {id: 'aabbccdd', name: 'matching-user', account_id: '00000000000000BB'},
    ]}),
    '/api/import_encrypted': (route, url) => {
      const matching = url.searchParams.get('uid') === 'aabbccdd';
      return json(route, {
        ok: true, title_id: 'PPSA12345', dir_name: 'DATA', match: matching,
        save_aid: '00000000000000BB', user_aid: matching ? '00000000000000BB' : '00000000000000AA',
        exists: false, account_zero: false,
      });
    },
    '/api/import_finish': route => {
      finished++;
      return json(route, {ok: true, title_id: 'PPSA12345', dir_name: 'DATA', main_title: 'Test Game', exists: false});
    },
  });
  const importPromise = page.evaluate(() => importEncrypted([new File([new Uint8Array([2, 0])], 'sdimg_DATA')]));
  await expect(page.locator('#confirmModal')).toContainText('Matching local profile: matching-user');
  await page.locator('#cmProfile').click();
  await importPromise;
  await expect(page.locator('#log')).toContainText('Import complete: PPSA12345/DATA');
  expect(finished).toBe(1);
  expect(await page.evaluate(() => curUid)).toBe('aabbccdd');
});

test('cancelling account mismatch includes the reason in the batch summary', async ({page}) => {
  await openApp(page, {
    '/api/users': route => json(route, {users: [
      {id: '18c60ea3', name: 'current-user', account_id: '00000000000000AA'},
      {id: 'aabbccdd', name: 'matching-user', account_id: '00000000000000BB'},
    ]}),
    '/api/import_encrypted': route => json(route, {
      ok: true, title_id: 'PPSA12345', dir_name: 'DATA', match: false,
      save_aid: '00000000000000BB', user_aid: '00000000000000AA', exists: false, account_zero: false,
    }),
  });
  const importPromise = page.evaluate(() => importEncrypted([new File([new Uint8Array([2, 0])], 'sdimg_DATA')]));
  await page.locator('#cmNo').click();
  await importPromise;
  await expect(page.locator('#ct')).toContainText('1 skipped');
  await expect(page.locator('#ct')).toContainText('this save belongs to matching-user');
});

test('a malformed mount response releases the temporary mount', async ({page}) => {
  let unmounted = false;
  await openApp(page, {
    '/api/mount': route => route.fulfill({contentType: 'application/json', body: '{"files":[{},,{}]}'}),
    '/api/unmount': route => {
      unmounted = true;
      return json(route, {ok: true});
    },
  });
  await page.evaluate(async () => {
    S = [{title_id: 'PPSA12345', save_name: 'sdimg_DATA'}];
    await mountBrw(0);
  });
  expect(unmounted).toBe(true);
});

test('browser Drive access uses saved OAuth values after the form is masked', async ({page}) => {
  const drive = {mode: 'browser', auth_mode: 'oauth_refresh', folder_id: 'test-folder', client_id: 'test-id'};
  const masked = {client_secret: '********', refresh_token: '********', access_token: '********'};
  const cfg = {provider: 'google_drive', google_drive: {...drive, ...masked}, backup_targets: {google_drive: {enabled: true}}};
  await openApp(page, {
    '/api/settings/cloud': route => json(route, {config: cfg}),
    '/api/settings/cloud/oauth': route => json(route, {client_secret: 'test-secret', refresh_token: 'test-refresh'}),
  });
  await page.route('https://oauth2.googleapis.com/**', route => json(route, {access_token: 'test-access'}));
  await page.route('https://www.googleapis.com/**', route => json(route, {
    name: 'Test folder', mimeType: 'application/vnd.google-apps.folder', capabilities: {canAddChildren: true},
  }));
  await page.locator('nav .tab[data-tab="settings"]').click();
  await expect(page.locator('#setDriveClientSecret')).toHaveValue('********');
  await page.evaluate(() => testDriveAccess());
  await expect(page.locator('#log')).toContainText('Drive auth can access folder: Test folder');
});

test('homescreen shortcut installs only after the settings button is clicked', async ({page}) => {
  const requests = [];
  await openApp(page, {
    '/api/settings/cloud': route => json(route, {config: {ftp: {}, google_drive: {}}}),
    '/api/homescreen/install': route => {
      requests.push({
        method: route.request().method(),
        local: route.request().headers()['x-garlic-local'],
        mode: new URL(route.request().url()).searchParams.get('mode'),
      });
      return json(route, {ok: true, message: 'Homescreen shortcut installed'});
    },
  });
  await page.locator('nav .tab[data-tab="settings"]').click();
  const button = page.locator('#installHomescreen');
  await expect(button).toBeVisible();
  await expect(page.locator('#homescreenMode')).toHaveValue('webkit');
  await expect(page.locator('#homescreenMode option[value="fullscreen"]')).toBeDisabled();
  expect(requests).toEqual([]);
  await button.click();
  await expect(page.locator('#homescreenStatus')).toHaveText('Homescreen shortcut installed');
  expect(requests).toEqual([
    {method: 'POST', local: '1', mode: 'webkit'},
  ]);
});

test('automatic-backup format defaults to encrypted and survives save', async ({ page }) => {
  const config = {
    enabled: false,
    provider: 'ftp',
    ftp: {},
    auto_backup: { enabled: true, poll_seconds: 5, settle_seconds: 15, decrypted: false },
    backup_targets: { local: { enabled: true, path: '/data/garlic/backups' } },
    google_drive: {},
  };
  let saved = null, reads = 0;
  await openApp(page, {
    '/api/settings/cloud': async route => {
      if (route.request().method() === 'POST') {
        saved = route.request().postDataJSON();
        config.auto_backup = saved.auto_backup;
        return json(route, { ok: true });
      }
      reads++;
      return json(route, { config });
    },
  });
  await page.locator('nav .tab[data-tab="settings"]').click();
  const format = page.locator('#setAutoFormat');
  await expect(format).toHaveValue('encrypted');
  for (const [value, decrypted, both] of [['decrypted', true, false], ['both', false, true], ['encrypted', false, false]]) {
    saved = null;
    const completedReads = reads;
    await format.selectOption(value);
    const reloaded = page.waitForResponse(r => r.url().endsWith('/api/settings/cloud') && r.request().method() === 'GET');
    await page.getByRole('button', { name: 'Save Settings', exact: true }).click();
    await expect.poll(() => saved && [saved.auto_backup.decrypted, saved.auto_backup.both]).toEqual([decrypted, both]);
    await expect.poll(() => reads).toBeGreaterThan(completedReads);
    await reloaded;
    await expect(format).toHaveValue(value);
  }
});
for (const usb of [true, false]) {
  test(`Delete All Saves on a ${usb ? 'USB' : 'console'} title only targets ${usb ? 'USB' : 'console'} saves`, async ({ page }) => {
    const requests = [];
    await openApp(page, {
      '/api/delete_title': (route, url) => {
        requests.push(url.search);
        return json(route, { ok: true, deleted: 1 });
      },
    });
    await page.evaluate(isUsb => {
      showTitleMenu({ preventDefault() {}, clientX: 10, clientY: 10 }, 'PPSA25642', isUsb);
    }, usb);
    await page.locator('#ctxmenu .ctx-del').click();
    await expect(page.locator('#confirmModal')).toContainText(usb ? 'from the USB drive' : 'from the console');
    await page.locator('#cmYes').click();
    await expect(page.locator('#log')).toContainText('Deleted 1 ' + (usb ? 'USB' : 'console') + ' save(s) for PPSA25642');
    expect(requests).toEqual([usb ? '?id=PPSA25642&uid=18c60ea3&usb=1' : '?id=PPSA25642&uid=18c60ea3']);
  });
}

test('title backup, export, dump and delete actions use the selected console user', async ({ page }) => {
  const calls = [];
  const capture = (route, url, body) => {
    calls.push({
      path: url.pathname, id: url.searchParams.get('id'),
      uid: url.searchParams.get('uid'), usb: url.searchParams.get('usb'),
    });
    return json(route, body);
  };
  const zipCall = (route, url) => {
    calls.push({ path: url.pathname, id: url.searchParams.get('id'), uid: url.searchParams.get('uid') });
    return route.fulfill({
      contentType: 'application/zip', body: storedZip([['x.txt', 'x']]),
    });
  };
  await openApp(page, {
    '/api/settings/cloud': (route, url) => capture(route, url, { config: { provider: 'ftp' } }),
    '/api/dump_title_usb': (route, url) => capture(route, url, { ok: true, copied: 1, path: '/mnt/usb0' }),
    '/api/dump_title_dec_usb': (route, url) => capture(route, url, { ok: true, copied: 1, path: '/mnt/usb0' }),
    '/api/export_title': zipCall,
    '/api/export_title_dec': zipCall,
    '/api/delete_title': (route, url) => capture(route, url, { ok: true, deleted: 1 }),
    '/api/cloud/upload_title': (route, url) => {
      expect(route.request().method()).toBe('POST');
      expect(route.request().headers()['x-garlic-local']).toBe('1');
      return capture(route, url, { ok: true });
    },
  });
  await page.evaluate(() => {
    users = [{ id: '18c60ea3', name: 'user1' }, { id: 'aabbccdd', name: 'user2' }];
    selectUser('aabbccdd');
    S = [
      { title_id: 'PPSA00001', save_name: 'sdimg_X', uid: '18c60ea3', type: 'ps5', usb: false },
      { title_id: 'PPSA00001', save_name: 'sdimg_X', uid: 'aabbccdd', type: 'ps5', usb: false },
    ];
    window.__titleUrls = [];
    window.__driveNames = [];
    window.__dlNames = [];
    globalThis.dl = (_blob, name) => { window.__dlNames.push(name); };
    globalThis.googleDriveBackup = async (url, name) => {
      window.__titleUrls.push(url);
      window.__driveNames.push(name);
      return false;
    };
    globalThis.startCloudPoll = () => {};
    globalThis.waitCloudUploadDone = async () => ({ last_ok: true });
    globalThis.showConfirmModal = async () => true;
  });
  await page.evaluate(async () => {
    await dumpTitleUsb('PPSA00001', 0, false);
    await dumpTitleUsb('PPSA00001', 0, true);
    S = [
      { title_id: 'PPSA00001', save_name: 'sdimg_X', uid: '18c60ea3', type: 'ps5', usb: false },
      { title_id: 'PPSA00001', save_name: 'sdimg_X', uid: 'aabbccdd', type: 'ps5', usb: false },
    ];
    await dumpAllUsb(0);
    await bulkExportTitle('PPSA00001', false);
    await bulkExportTitle('PPSA00001', true);
    await deleteTitle('PPSA00001');
    await cloudBackupTitle('PPSA00001');
    cloudBusy = false;
    await bulkCloudBackupTitle('PPSA00001');
  });
  const driveUrls = await page.evaluate(() => window.__titleUrls.map(raw => {
    const u = new URL(raw, location.origin);
    return { path: u.pathname, id: u.searchParams.get('id'), uid: u.searchParams.get('uid') };
  }));
  expect(await page.evaluate(() => window.__driveNames)).toEqual([
    'PPSA00001_aabbccdd_enc.zip', 'PPSA00001_aabbccdd_enc.zip',
  ]);
  expect(await page.evaluate(() => window.__dlNames)).toEqual([
    'PPSA00001_aabbccdd_saves.zip', 'PPSA00001_aabbccdd_saves_dec.zip',
  ]);
  const all = calls.concat(driveUrls).filter(x => x.path !== '/api/settings/cloud');
  expect(all.map(x => x.path).sort()).toEqual([
    '/api/cloud/package_title', '/api/cloud/package_title',
    '/api/cloud/upload_title', '/api/cloud/upload_title',
    '/api/delete_title',
    '/api/dump_title_dec_usb', '/api/dump_title_usb', '/api/dump_title_usb',
    '/api/export_title', '/api/export_title_dec',
  ].sort());
  for (const call of all) {
    expect(call.id).toBe('PPSA00001');
    expect(call.uid).toBe('aabbccdd');
  }
});

test('TV USB import opens a dedicated window with every USB title and save', async ({page}) => {
  const usbSaves = [
    {title_id: 'PPSA00001', title_name: 'First Game', save_name: 'sdimg_A', uid: '18c60ea3', type: 'ps5', usb: true, path: '/mnt/usb0/first/A'},
    {title_id: 'PPSA00001', title_name: 'First Game', save_name: 'sdimg_B', uid: '18c60ea3', type: 'ps5', usb: true, path: '/mnt/usb0/first/B'},
    {title_id: 'PPSA00002', title_name: 'Second Game', save_name: 'sdimg_C', uid: 'aabbccdd', type: 'ps4', usb: true, path: '/mnt/usb0/second/C'},
  ];
  await page.addInitScript(() => Object.defineProperty(navigator, 'userAgent', {
    value: 'Mozilla/5.0 (PlayStation 5) AppleWebKit/605.1.15', configurable: true,
  }));
  await openApp(page, {
    '/api/saves': route => json(route, {saves: usbSaves}),
  });
  await page.locator('nav .tab[data-tab="import"]').click();
  await page.locator('.tv-shortcuts button').filter({hasText: 'Import from USB'}).click();
  await expect(page.locator('.usb-import-page')).toBeVisible();
  await expect(page.locator('nav .tab[data-tab="import"]')).toHaveClass(/active/);
  await expect(page.locator('#usbImportList .usb-import-row')).toHaveCount(3);
  await expect(page.locator('#usbImportList')).toContainText('First Game');
  await expect(page.locator('#usbImportList')).toContainText('Second Game');
  await expect(page.locator('#usbImportList')).toContainText('sdimg_A');
  await expect(page.locator('#usbImportList')).toContainText('sdimg_B');
  await expect(page.locator('#usbImportList')).toContainText('sdimg_C');
});

test('desktop USB import opens the dedicated window instead of Browse', async ({page}) => {
  const usbSaves = [
    {title_id: 'PPSA00001', title_name: 'Desktop Game', save_name: 'sdimg_A', uid: '18c60ea3', type: 'ps5', usb: true, path: '/mnt/usb0/first/A'},
    {title_id: 'PPSA00002', title_name: 'Other Game', save_name: 'sdimg_C', uid: 'aabbccdd', type: 'ps4', usb: true, path: '/mnt/usb0/second/C'},
  ];
  await openApp(page, {
    '/api/saves': route => json(route, {saves: usbSaves}),
  });
  await page.locator('nav .tab[data-tab="import"]').click();
  await page.locator('.import-sources button').filter({hasText: 'Import from USB'}).click();
  await expect(page.locator('.usb-import-page')).toBeVisible();
  await expect(page.locator('nav .tab[data-tab="import"]')).toHaveClass(/active/);
  await expect(page.locator('#usbImportList .usb-import-row')).toHaveCount(2);
  await expect(page.locator('#usbImportList')).toContainText('Desktop Game');
  await expect(page.locator('#usbImportList')).toContainText('Other Game');
});

test('USB saves show source profile labels and import all stays within one profile', async ({ page }) => {
  const imports = [];
  const usbSaves = [
    { title_id: 'PPSA00001', save_name: 'sdimg_X', uid: '', type: 'ps5', usb: true, backup: false,
      path: '/mnt/usb0/PS5/SAVEDATA/GARLIC/PPSA00001/sdimg_X' },
    { title_id: 'PPSA00001', save_name: 'sdimg_X', uid: '18c60ea3', type: 'ps5', usb: true, backup: false,
      path: '/mnt/usb0/PS5/SAVEDATA/GARLIC/18c60ea3/PPSA00001/sdimg_X' },
    { title_id: 'PPSA00001', save_name: 'sdimg_X', uid: 'aabbccdd', type: 'ps5', usb: true, backup: false,
      path: '/mnt/usb0/PS5/SAVEDATA/GARLIC/aabbccdd/PPSA00001/sdimg_X' },
  ];
  await openApp(page, {
    '/api/saves': route => json(route, { saves: usbSaves }),
    '/api/import_usb_save': (route, url) => {
      imports.push({ idx: url.searchParams.get('idx'), uid: url.searchParams.get('uid') });
      return json(route, { ok: true, title_id: 'PPSA00001', dir_name: 'X' });
    },
  });
  await page.evaluate(usbSaves => {
    users = [{ id: '18c60ea3', name: 'user1' }, { id: 'aabbccdd', name: 'user2' }];
    curUid = 'aabbccdd';
    $('curuser').removeAttribute('data-i18n');
    $('curuser').textContent = 'user2';
    window.__usbSaves = usbSaves;
    S = window.__usbSaves;
    usbDrawerOpen = true;
    exG.add('usb:PPSA00001');
    renderL();
  }, usbSaves);
  const list = page.locator('#svs');
  await expect(list).toContainText('profile unknown');
  await expect(list).toContainText('user1 (18c60ea3)');
  await expect(list).toContainText('user2 (aabbccdd)');

  await page.evaluate(() => {
    showTitleMenu({ preventDefault() {}, clientX: 10, clientY: 10 }, 'PPSA00001', true);
  });
  const menuText = await page.locator('#ctxmenu').innerText();
  expect(menuText).toContain('Import All from user1 (18c60ea3)');
  expect(menuText).toContain('Import All from user2 (aabbccdd)');
  expect(menuText).toContain('Import All from profile unknown');

  await page.evaluate(() => {
    S = [window.__usbSaves[1]];
    showTitleMenu({ preventDefault() {}, clientX: 10, clientY: 10 }, 'PPSA00001', true);
  });
  expect(await page.locator('#ctxmenu').innerText()).toContain('Import All from user1 (18c60ea3)');

  await page.evaluate(async () => {
    S = window.__usbSaves;
    globalThis.showConfirmModal = async () => true;
    await importAllUsb('PPSA00001', 'aabbccdd');
    S = window.__usbSaves;
    await importAllUsb('PPSA00001', '');
  });
  expect(imports).toEqual([
    { idx: '2', uid: 'aabbccdd' },
    { idx: '0', uid: 'aabbccdd' },
  ]);
});

test('cloud backup keeps the selected save identity when list indexes change', async ({page}) => {
  const selectedPath = '/user/home/18c60ea3/savedata_prospero/PPSA32785/sdimg_SAVEDATA00';
  const requests = [];
  await openApp(page, {
    '/api/settings/cloud': route => json(route, {config: {provider: 'ftp'}}),
    '/api/cloud/upload': (route, url) => {
      requests.push({idx: url.searchParams.get('idx'), path: url.searchParams.get('path')});
      return json(route, {ok: true});
    },
  });
  const packageUrl = await page.evaluate(async selectedPath => {
    S = [
      {title_id: 'PPSA32785', save_name: 'sdimg_SAVEDATA00', uid: '18c60ea3', type: 'ps5', usb: false, path: selectedPath},
      {title_id: 'PPSA24191', save_name: 'sdimg_SAVESERVICE-LINE-0-1Slot', uid: '18c60ea3', type: 'ps5', usb: false, path: '/user/home/18c60ea3/savedata_prospero/PPSA24191/sdimg_SAVESERVICE-LINE-0-1Slot'},
    ];
    let packageUrl = '';
    googleDriveBackup = async url => { packageUrl = url; return false; };
    await cloudBackupSave(0);
    return packageUrl;
  }, selectedPath);
  const packaged = new URL(packageUrl, 'http://savemgr.local');
  expect(packaged.searchParams.get('path')).toBe(selectedPath);
  expect(requests).toEqual([{idx: '0', path: selectedPath}]);
});

test('encrypted download keeps the selected path when the index changes during unmount', async ({page}) => {
  const selectedPath = '/user/home/18c60ea3/savedata_prospero/PPSA32785/sdimg_SAVEDATA00';
  let request;
  await openApp(page, {
    '/api/unmount': route => {
      return page.evaluate(() => { si = 1; }).then(() => json(route, {ok: true}));
    },
    '/api/download_raw': (route, url) => {
      request = {idx: url.searchParams.get('idx'), path: url.searchParams.get('path')};
      return route.fulfill({contentType: 'application/octet-stream', body: 'raw-save'});
    },
  });
  await page.evaluate(selectedPath => {
    S = [
      {title_id: 'PPSA32785', save_name: 'sdimg_SAVEDATA00', type: 'ps5', usb: false, path: selectedPath},
      {title_id: 'PPSA24191', save_name: 'sdimg_SAVESERVICE-LINE-0-1Slot', type: 'ps5', usb: false, path: '/user/home/18c60ea3/savedata_prospero/PPSA24191/sdimg_SAVESERVICE-LINE-0-1Slot'},
    ];
    si = 0;
    dl = () => {};
    return dlBin();
  }, selectedPath);
  expect(request).toEqual({idx: '0', path: selectedPath});
});

test('mount and USB dump requests include the selected stable path', async ({page}) => {
  const selectedPath = '/user/home/18c60ea3/savedata_prospero/PPSA32785/sdimg_SAVEDATA00';
  const requests = [];
  await openApp(page, {
    '/api/mount': (route, url) => {
      requests.push({endpoint: 'mount', idx: url.searchParams.get('idx'), path: url.searchParams.get('path')});
      return json(route, {title_id: 'PPSA32785', files: []});
    },
    '/api/dump_usb': (route, url) => {
      requests.push({endpoint: 'dump', idx: url.searchParams.get('idx'), path: url.searchParams.get('path')});
      return json(route, {ok: true, path: '/mnt/usb0/PS5/SAVEDATA/GARLIC'});
    },
  });
  await page.evaluate(async selectedPath => {
    S = [{title_id: 'PPSA32785', save_name: 'sdimg_SAVEDATA00', type: 'ps5', usb: false, path: selectedPath}];
    await mountBrw(0);
    si = 0;
    await dumpUsbTo(0);
  }, selectedPath);
  expect(requests).toEqual([
    {endpoint: 'mount', idx: '0', path: selectedPath},
    {endpoint: 'dump', idx: '0', path: selectedPath},
  ]);
});

test('GarlicSaves connects with a public code and saves the destination for PS5 backups', async ({ page }) => {
  let linked = false;
  let saved;
  const device = '/api/cloud/garlicsaves/';
  await openApp(page, {
    '/api/settings/cloud': route => {
      if (route.request().method() === 'POST') {
        saved = route.request().postDataJSON();
        return json(route, {ok: true});
      }
      return json(route, {config: {backup_targets: {ftp: {enabled: false}}, ftp: {}, google_drive: {}}});
    },
    [device + 'list']: (route, url) => {
      expect(route.request().method()).toBe('POST');
      expect(route.request().headers()['x-garlic-local']).toBe('1');
      expect(url.searchParams.get('uid')).toBe('18c60ea3');
      return json(route, linked ? {write: true, quota: 25000000000, used: 0, backups: []} : {connected: false});
    },
    [device + 'connect']: route => json(route, {code: 'ABCD-EFGH'}),
    [device + 'poll']: route => {
      linked = true;
      return json(route, {connected: true});
    },
  });
  await page.locator('nav .tab[data-tab="settings"]').click();
  await page.locator('#setTargetGarlicSaves').check();
  await expect(page.locator('#garlicStatus')).toContainText('Connect this PS5 user');
  await page.locator('#garlicConnect').click();
  await expect(page.locator('#garlicStatus a')).toHaveAttribute('href', 'https://garlicsaves.com/device?code=ABCD-EFGH');
  await expect(page.locator('#garlicStatus')).toContainText('Connected');
  await expect(page.locator('#setEnabled')).toBeChecked();
  await page.getByRole('button', {name: 'Save Settings', exact: true}).click();
  await expect.poll(() => saved?.backup_targets.garlicsaves.enabled).toBe(true);
  expect(await page.evaluate(cfg => hasPs5BackupTargets(cfg), saved)).toBe(true);
});

test('GarlicSaves restores only the selected slot after confirmation', async ({ page }) => {
  const imported = [];
  const archive = storedZip([
    ['PPSA38500/sdimg_first', Buffer.alloc(128, 2)],
    ['PPSA38500/sdimg_other', Buffer.alloc(256, 2)],
  ]);
  await openApp(page, {
    '/api/cloud/garlicsaves/list': route => json(route, {backups: [{
      id: 'a'.repeat(32), title_id: 'PPSA38500', state: 'ready', name: 'test.zip',
      created_at: '2026-12-25', size_bytes: archive.length,
    }]}),
    '/api/cloud/garlicsaves/download': route => route.fulfill({contentType: 'application/zip', body: archive}),
    '/api/import_encrypted': route => {
      imported.push(route.request().postDataBuffer().length);
      return json(route, {ok: true, title_id: 'PPSA38500', dir_name: 'other', match: true, exists: false});
    },
    '/api/import_finish': route => json(route, {ok: true, title_id: 'PPSA38500', dir_name: 'other'}),
  });
  await page.locator('nav .tab[data-tab="import"]').click();
  await page.getByText('Restore from GarlicSaves').click();
  await page.getByText('Choose slots').click();
  await expect(page.getByText('Restore selected')).toBeDisabled();
  await page.getByLabel('sdimg_other').check();
  await page.getByText('Restore selected').click();
  await expect(page.locator('#confirmModal')).toContainText('test-user');
  expect(imported).toHaveLength(0);
  await page.locator('#cmYes').click();
  await expect.poll(() => imported).toEqual([256]);
});

test('GarlicSaves validates PS4 pairs and rejects unmatched or mixed-title backups', async ({ page }) => {
  await openApp(page);
  const image = ['CUSA12345/sdimg_slot', Buffer.alloc(128, 1)];
  const key = ['CUSA12345/slot.bin', Buffer.alloc(96)];
  const check = entries => page.evaluate(async zip => {
    try {
      const slots = await garlicSlots(new Blob([new Uint8Array(zip)]), 'CUSA12345');
      return slots.map(s => [s.imgFile.name, s.binFile.name]);
    } catch { return false; }
  }, Array.from(storedZip(entries)));
  expect(await check([image, key])).toEqual([['sdimg_slot', 'slot.bin']]);
  expect(await check([image])).toBe(false);
  expect(await check([image, key, ['CUSA12345/extra.bin', Buffer.alloc(96)]])).toBe(false);
  expect(await check([image, key, ['PPSA38500/sdimg_other', Buffer.alloc(128, 2)]])).toBe(false);
});
test('Save DB searches by description and imports only the selected slot for the current profile', async ({page}) => {
  const uploads = [], requests = [];
  const archive = storedZip(['first', 'second'].flatMap(slot => [
    [slot + '/sce_sys/param.sfo', makeSfo(0x0004, 8, slot)],
    [slot + '/sce_sys/keystone', Buffer.alloc(96)],
    [slot + '/data', Buffer.from(slot)],
  ]));
  await openApp(page, {
    '/api/cloud/garlicsaves/dbcatalog': (route, url) => {
      requests.push(JSON.parse(url.searchParams.get('id')));
      return json(route, {entries: [{id: 12, title: 'Example', title_id: 'PPSA25642', description: '<b>progress</b>', score: 2}], has_next: true});
    },
    '/api/cloud/garlicsaves/dbdownload': (route, url) => {
      expect(url.searchParams.get('id')).toBe('12:PPSA25642');
      return route.fulfill({contentType: 'application/zip', body: archive});
    },
    '/api/create_pfs': route => json(route, {ok: true, key_recovered: true, native_allocation: true}),
    '/api/upload_file': (route, url) => {
      if (url.searchParams.get('name') === 'data') uploads.push(route.request().postData());
      return json(route, {ok: true});
    },
    '/api/import_check': route => json(route, {exists: false, title_id: 'PPSA25642', dir_name: 'second'}),
    '/api/import_finish': (route, url) => {
      expect(url.searchParams.get('uid')).toBe('18c60ea3');
      return json(route, {ok: true, title_id: 'PPSA25642', dir_name: 'second'});
    },
  });
  await page.locator('nav .tab[data-tab="online"]').click();
  await page.locator('#dbQuery').fill('progress');
  await page.locator('#dbPlatform').selectOption('PS5');
  await page.locator('#dbSearch button').click();
  await page.getByText('Next', {exact: true}).click();
  await expect.poll(() => requests.at(-1)).toEqual({q: 'progress', platform: 'PS5', page: 2});
  await expect(page.locator('.online-descriptions')).toHaveText('<b>progress</b>');
  await page.locator('.online-actions button').click();
  await expect(page.locator('#dbInstall')).toBeDisabled();
  await page.getByLabel('second').check();
  expect(uploads).toEqual([]);
  await page.locator('#dbInstall').click();
  await expect.poll(() => uploads).toEqual(['second']);
  await expect(page.locator('#ct')).toContainText('second');
});

test('Save DB rejects wrong titles and duplicate slots before installation', async ({page}) => {
  await openApp(page);
  const sfo = makeSfo(0x0004, 8, 'slot');
  const verify = (title, entries) => page.evaluate(async ({title, zip}) => {
    try {
      await savedbSlots(new Blob([new Uint8Array(zip)]), title);
      return true;
    } catch { return false; }
  }, {title, zip: Array.from(storedZip(entries))});
  expect(await verify('PPSA25642', [['sce_sys/param.sfo', sfo]])).toBe(true);
  expect(await verify('PPSA00000', [['sce_sys/param.sfo', sfo]])).toBe(false);
  expect(await verify('PPSA25642', [['one/sce_sys/param.sfo', sfo], ['two/sce_sys/param.sfo', sfo]])).toBe(false);
  expect(await verify('PPSA25642', [['one/sce_sys/param.sfo', sfo], ['extra/file', 'bad']])).toBe(false);
});

test('Save DB connection is separate from Apollo browsing', async ({page}) => {
  await openApp(page, {
    '/api/cloud/garlicsaves/dbcatalog': route => json(route, {connected: false}),
    '/api/cloud/garlicsaves/dbconnect': route => json(route, {code: 'ABCD-EFGH'}),
  });
  await page.route('https://raw.githubusercontent.com/**', route => route.fulfill({body: 'CUSA12345=Example Game'}));
  await page.locator('nav .tab[data-tab="online"]').click();
  await page.locator('#dbConnect').click();
  await expect(page.locator('#dbStatus a')).toHaveText('ABCD-EFGH');
  await page.getByText('Apollo · PS4').click();
  await expect(page.locator('#online-list')).toContainText('Example Game');
});

test('Import shows the destination and opens each GarlicSaves source on mobile', async ({ page }) => {
  await page.setViewportSize({width: 360, height: 760});
  await openApp(page, {
    '/api/cloud/garlicsaves/list': route => json(route, {connected: false}),
    '/api/cloud/garlicsaves/dbcatalog': route => json(route, {connected: false}),
  });
  await page.locator('.hamburger').click();
  await page.locator('#mobmenu [data-tab="import"]').click();
  await expect(page.locator('.import-hub header')).toContainText('test-user');
  await page.getByText('Restore from GarlicSaves').click();
  await expect(page.locator('#garlicRestore')).toContainText('private backups');
  await expect(page.locator('#garlicRestore button')).toBeVisible();
  await page.getByText('Browse Save DB').click();
  await expect(page.locator('#dbConnect')).toBeVisible();
});

test('new GarlicSaves screens, device errors and import controls are localized', async ({page}) => {
  await openApp(page, {
    '/api/cloud/garlicsaves/dbcatalog': route => json(route, {entries: [], has_next: false}),
    '/api/cloud/garlicsaves/list': route => json(route, {connected: false}),
  });

  for (const width of [390, 1141, 1221, 1361, 1440]) {
    await page.setViewportSize({width, height: 850});
    const results = await page.evaluate(() => {
      const problems = [];
      const params = value => (value?.match(/\{\w+\}/g) || []).sort().join();
      const keys = Object.keys(GARLIC_I18N.es);
      for (const locale of SUPPORTED_LANGS) {
        if (locale === 'en') continue;
        const dict = GARLIC_I18N[locale];
        for (const key of keys) {
          if (!dict?.[key] || params(dict[key]) !== params(GARLIC_I18N.es[key])) problems.push([locale, key]);
        }
        setLanguage(locale);
        for (const key of ['auto_format', 'format_encrypted', 'format_decrypted', 'format_both']) {
          if (!dict['settings.' + key]) problems.push([locale, key]);
        }
        switchTab('import');
        if (!document.querySelector('.import-hub').textContent.includes(dict['import.restore_garlic']))
          problems.push([locale, 'import']);
        if (document.documentElement.dir !== (locale === 'ar' ? 'rtl' : 'ltr')) problems.push([locale, 'direction']);
        if (document.querySelector('.import-hub').scrollWidth > innerWidth) problems.push([locale, 'width']);
        switchTab('online');
        if (document.querySelector('nav').scrollWidth > innerWidth) problems.push([locale, 'navigation']);
        if ($('dbQuery').placeholder !== dict['db.query']) problems.push([locale, 'search']);
        if (!garlicError('Storage upload failed (HTTP 503)').includes('503')) problems.push([locale, 'HTTP']);
        if (!garlicError('GTA6 inner save file is missing: SARC0001').includes('SARC0001')) problems.push([locale, 'path']);
        if (garlicError('Device revoked. Disconnect and reconnect GarlicSaves.') !== dict['garlic.revoked']) problems.push([locale, 'revoked']);
      }
      setLanguage('en');
      return problems;
    });
    expect(results).toEqual([]);
  }
});

test('system language picks the browser region and respects manual selection', async ({page}) => {
  await openApp(page);
  const results = await page.evaluate(() => {
    const locales = ['es-MX', 'pt-PT', 'zh-Hant-HK', 'zh-Hans', 'ar-SA', 'ja-JP', 'xx-YY'];
    const selected = locales.map(locale => {
      Object.defineProperty(navigator, 'languages', {value: [locale], configurable: true});
      return systemLanguage();
    });
    setLanguage('fr');
    const saved = localStorage.getItem('garlic_lang');
    setLanguage('system');
    return {selected, saved, reset: localStorage.getItem('garlic_lang')};
  });
  expect(results).toEqual({selected: ['es', 'pt-BR', 'zh-TW', 'zh-CN', 'ar', 'ja', 'en'], saved: 'fr', reset: null});
});

test('Browse filters saves by game, ID and slot without changing console indexes', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.clock.setFixedTime(new Date('2026-12-30T12:00:00Z'));
  await openApp(page);
  await page.evaluate(() => {
    const save = { type: 'ps5', uid: curUid, title_id: 'PPSA00001', title_name: 'Gran Turismo' };
    S = [
      { ...save, save_name: 'Slot A', mtime: 1700000000 },
      { ...save, save_name: 'Slot B', mtime: 1760000000 },
      { ...save, title_name: 'Other game', title_id: 'PPSA00002', save_name: 'Old save' },
      { ...save, uid: 'different', save_name: 'Other user' },
      { ...save, type: 'ps4', save_name: 'PS4 only' },
      { ...save, title_name: 'USB game', title_id: 'PPSA00003', usb: true, save_name: 'USB copy' },
    ];
    drawerOpen = true;
    renderL();
    updateDrawer();
  });
  const search = page.locator('#saveSearch');
  await expect(page.locator('#svs .sv').first()).toContainText('Gran Turismo');
  await expect(page.locator('#svs time').first()).toHaveAttribute('datetime', new Date(1760000000000).toISOString());
  const group = page.locator('[data-branch="PPSA00001"]');
  await expect(group).toHaveAttribute('aria-expanded', 'false');
  await group.press('Enter');
  await expect(group).toHaveAttribute('aria-expanded', 'true');
  await expect(group).toBeFocused();
  await expect(page.locator('.save-branch .save-node')).toHaveCount(2);
  await group.press('Space');
  await expect(group).toHaveAttribute('aria-expanded', 'false');
  await search.fill('GRAN');
  await expect(page.locator('#svs .sn')).toHaveText(['2 saves', 'Slot B', 'Slot A']);
  await expect(page.locator('#svs')).not.toContainText('Other user');
  await group.click();
  await expect(page.locator('.save-slot')).toHaveCount(0);
  await group.click();
  await expect(page.locator('.save-slot')).toHaveCount(2);
  await page.locator('.save-slot .title-dots').first().click();
  await expect(page.locator('#ctxmenu')).toBeVisible();
  await page.locator('#saveSearch').click();
  await search.fill('slot b');
  await expect(page.locator('#svs .sv')).toHaveCount(1);
  await expect(page.locator('#svs .save-node')).toHaveAttribute('data-save', '1');
  await page.locator('#bulkSelectAll').check();
  expect(await page.evaluate(() => [...bulkSel])).toEqual(['PPSA00001']);
  await search.fill('ppsa00003');
  await expect(page.locator('#svs')).toContainText('USB copy');
  expect(await page.evaluate(() => [...bulkSel])).toEqual([]);
  await search.fill('missing');
  await expect(page.locator('#svs')).toContainText('No saves found');
  await page.locator('#saveClear').click();
  await expect(search).toHaveValue('');
  await expect(page.locator('#svs')).toContainText('Other game');
  await expect(page.locator('#svs time')).toHaveCount(2);
});

test('Browse shows recent saves and a compact terminal with expandable history', async ({ page }) => {
  await openApp(page);
  await page.evaluate(() => {
    S = ['Old', 'Newest', 'Other', 'New'].map((title_name, i) => ({
      type: 'ps5', uid: curUid, title_name, title_id: 'PPSA0000' + i, save_name: 'Slot ' + i,
      mtime: [1600000000, 1760000000, 1650000000, 1700000000][i],
    }));
    renderL();
    renderCt();
    log('Latest message', 'ok');
  });
  await expect(page.locator('.recent-save strong')).toHaveText(['Newest', 'New', 'Other']);
  await page.locator('#saveSearch').fill('old');
  await expect(page.locator('.recent-save strong')).toHaveText(['Old']);
  await expect(page.locator('#lastLog')).toHaveText('Latest message');
  await expect(page.locator('#log')).toBeHidden();
  await page.locator('.log-head').click();
  await expect(page.locator('#log')).toBeVisible();
  await expect(page.locator('.log-head')).toHaveAttribute('aria-expanded', 'true');
  await page.locator('.log-head').click();
  await expect(page.locator('#log')).toBeHidden();
});

for (const width of [390, 1366]) {
  test(`Shutdown dialog at ${width}px confirms once and handles disconnection`, async ({ page }) => {
    await page.setViewportSize({ width, height: 760 });
    let stops = 0;
    await openApp(page, {
      '/api/shutdown/status': route => stops ? route.abort() : json(route, { state: 'running', pid: 11 }),
      '/api/shutdown': route => {
        stops++;
        return json(route, { ok: true, shutdown: 'pending' });
      },
    });
    const dialog = page.locator('#shutdownDialog');
    const open = async () => {
      if (width < 1440) await page.locator('.hamburger').click();
      await page.locator('.shut:visible').click();
      await expect(dialog).toBeVisible();
      await expect(page.locator('#shutdownDismiss')).toBeFocused();
    };
    await open();
    await page.keyboard.press('Escape');
    await expect(dialog).toBeHidden();
    await open();
    await page.locator('#shutdownDismiss').click();
    expect(stops).toBe(0);
    await open();
    await page.locator('#shutdownAction').click();
    await expect(page.locator('#shutdownProgress')).toBeVisible();
    await expect(page.locator('#shutdownAction')).toBeHidden();
    await expect(dialog).toHaveAttribute('data-state', 'result');
    await expect(dialog).toContainText('GarlicMgr disconnected');
    await expect(page.locator('#shutdownAction')).toHaveText('Refresh');
    expect(stops).toBe(1);
    await page.locator('#shutdownDismiss').click();
    await expect(dialog).toBeHidden();
  });
}

test('Shutdown shows cleanup failure and retries without sending a second request while draining', async ({ page }) => {
  let stops = 0;
  let checks = 0;
  await openApp(page, {
    '/api/shutdown/status': route => {
      checks++;
      if (checks === 1) return json(route, { state: 'running', pid: 11 });
      if (checks === 2) return json(route, { state: 'failed', pid: 11, error: 'Native save unmount failed' });
      if (checks === 3) return json(route, { state: 'draining', pid: 11 });
      return json(route, { state: 'running', pid: 12 });
    },
    '/api/shutdown': route => {
      stops++;
      return json(route, { ok: true, shutdown: 'pending' });
    },
  });
  await page.locator('nav .shut').click();
  await page.locator('#shutdownAction').click();
  await expect(page.locator('#shutdownMessage')).toHaveText('Native save unmount failed');
  await page.locator('#shutdownAction').click();
  await expect(page.locator('#shutdownTitle')).toHaveText('GarlicMgr restarted');
  expect(stops).toBe(1);
});

test('Save DB renders Markdown and keeps user HTML, unsafe links and remote media inert', async ({ page }) => {
  await page.setViewportSize({width: 390, height: 844});
  const description = [
    '## Game progress',
    '**Level 100** and *all quests*',
    '',
    '- First slot',
    '- ~~Old slot~~',
    '',
    '[Guide](https://example.org/guide)',
    '[Unsafe](javascript:alert(1))',
    '![Cover](https://example.org/image.png)',
    '<img src=x onerror="window.bad=true">',
    '<script>window.bad=true</script>',
  ].join('\n');
  await openApp(page, {
    '/api/cloud/garlicsaves/dbcatalog': route => json(route, {entries: [
      {id: 1, title: 'Example', title_id: 'PPSA25642', description},
      {id: 2, title: 'Other', title_id: 'CUSA12345', description: 'Line one\nLine two'},
    ]}),
  });
  await page.evaluate(() => switchTab('online'));
  const card = page.locator('.savedb-description').first();
  await expect(card.locator('h2')).toHaveText('Game progress');
  await expect(card.locator('strong')).toHaveText('Level 100');
  await expect(card.locator('em')).toHaveText('all quests');
  await expect(card.locator('li')).toHaveCount(2);
  await expect(card.locator('s')).toHaveText('Old slot');
  await expect(card.locator('a')).toHaveCount(1);
  await expect(card.locator('a')).toHaveAttribute('rel', /noopener noreferrer/);
  await expect(card.locator('img, script, iframe')).toHaveCount(0);
  await expect(card).toContainText('Cover');
  await expect(card).toContainText('<script>window.bad=true</script>');
  expect(await page.evaluate(() => window.bad)).toBeUndefined();
  await expect(page.locator('.savedb-description').last().locator('br')).toHaveCount(1);
  expect(await card.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
});

const pluginExample = {
  version: 1, name: 'Example editor', titleId: 'PPSA25642', file: 'data.bin', magic: 'ABCD',
  fields: [{label: 'Coins', offset: 2, type: 'u16le', min: 0, max: 1000}],
};

const pluginSave = {
  title_id: pluginExample.titleId, uid: '18c60ea3', type: 'ps5', save_name: 'sdimg_Coins',
  title_name: 'Example', usb: false, backup: false, mtime: 1700000000,
};

test('plugin page presents the GTA money editor as an example JavaScript plugin', async ({ page }) => {
  let mounts = 0;
  await openApp(page, {
    '/api/saves': route => json(route, {saves: [pluginSave]}),
    '/api/mount': route => { mounts++; return json(route, {error: 'Unexpected mount'}); },
  });
  await page.setViewportSize({width: 400, height: 850});
  await page.waitForFunction(() => S.length === 1 && drawerOpen);
  await page.locator('.hamburger').click();
  await page.locator('#mobmenu [data-tab="plugins"]').click();
  await expect(page.locator('#pluginAdd')).toContainText('Install JavaScript plugin');
  await expect(page.locator('#pluginList button').first()).toContainText('GTA VI');
  await expect(page.locator('#pluginList .plugin-count').first()).toHaveText('JS');
  await page.locator('#pluginList button').first().click();
  await expect(page.locator('#pluginRun')).toBeVisible();
  await expect(page.locator('#pluginSaves')).toHaveCount(0);
  await expect(page.locator('#pluginRemove')).toHaveCount(0);
  await page.locator('#pluginBrowse').click();
  await expect(page.locator('#pluginList')).toBeVisible();
  expect(mounts).toBe(0);
});

test('community plugins persist and edit only the declared bytes', async ({ page }) => {
  let bytes = [0, 0, 12, 0, 55];
  await openApp(page, {
    '/api/saves': route => json(route, {saves: [{...pluginSave, title_id: 'PPSA11111'}, pluginSave]}),
    '/api/mount': (route, url) => {
      expect(url.searchParams.get('idx')).toBe('1');
      return json(route, {title_id: pluginSave.title_id, files: [{name: 'data.bin', size: 5}]});
    },
    '/api/plugins/read': route => route.fulfill({contentType: 'application/octet-stream', body: Buffer.from(bytes)}),
  });
  const tab = page.locator('nav [data-tab="plugins"]');
  await tab.click();
  const install = plugin => page.locator('#pluginFile').setInputFiles({
    name: 'example.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(plugin)),
  });
  await install({...pluginExample, fields: [...pluginExample.fields, {...pluginExample.fields[0], offset: 3}]});
  await expect(page.locator('#pluginInstallStatus')).toContainText('Invalid');
  await install(pluginExample);
  await expect(page.locator('#pluginList button')).toHaveCount(2);
  await page.reload();
  await tab.click();
  await page.locator('#pluginList button').last().click();
  await expect(page.locator('#pluginList button').last()).toHaveAttribute('aria-pressed', 'true');
  await expect(page.locator('#pluginList')).toBeVisible();
  const slot = page.locator('#pluginSaves button');
  await expect(slot).toHaveCount(1);
  await slot.click();
  await expect(page.locator('#pluginStatus')).toContainText('cannot read');
  bytes = [0xab, 0xcd, 12, 0, 55];
  await slot.click();
  const field = page.locator('#pluginFields input');
  await expect(field).toHaveValue('12');
  await expect(page.locator('.plugin-current')).toHaveText('12');
  await expect(page.locator('#pluginList')).toBeVisible();
  const download = page.locator('#pluginFields button').first();
  await field.fill('1001');
  await expect(download).toBeDisabled();
  await field.fill('999');
  const result = page.waitForEvent('download');
  await download.click();
  expect(fs.readFileSync(await (await result).path())).toEqual(Buffer.from([0xab, 0xcd, 231, 3, 55]));
  await page.locator('#pluginBack').click();
  await page.locator('#pluginRemove').click();
  await expect(page.locator('#pluginList button')).toHaveCount(1);
});

test('plugin reopens the selected mounted slot after a page reload without remounting', async ({ page }) => {
  const save = {...pluginSave, path: '/saves/selected'};
  let mounts = 0;
  await openApp(page, {
    '/api/saves': route => json(route, {saves: [save]}),
    '/api/status': route => json(route, {mounted: true, save_path: save.path}),
    '/api/files': route => json(route, {files: [{name: 'data.bin', size: 5}]}),
    '/api/mount': route => { mounts++; return json(route, {error: 'Unexpected mount'}); },
    '/api/plugins/read': route => route.fulfill({
      contentType: 'application/octet-stream', body: Buffer.from([0xab, 0xcd, 12, 0, 55]),
    }),
  });
  await page.evaluate(plugin => localStorage.setItem('garlic_editors_v1', JSON.stringify([plugin])), pluginExample);
  await page.locator('nav [data-tab="plugins"]').click();
  await page.locator('#pluginList button').last().click();
  await page.locator('#pluginSaves button').click();
  await expect(page.locator('#pluginFields input')).toHaveValue('12');
  expect(mounts).toBe(0);
});

test('mounted plugin edits require confirmation and include the original bytes', async ({ page }) => {
  const original = Buffer.from([0xab, 0xcd, 12, 0, 55]);
  let body, unmounted = false;
  await openApp(page, {
    '/api/saves': route => json(route, {saves: [pluginSave]}),
    '/api/mount': route => json(route, {title_id: pluginSave.title_id, files: [{name: 'data.bin', size: 5}]}),
    '/api/plugins/read': route => route.fulfill({contentType: 'application/octet-stream', body: original}),
    '/api/plugins/apply': route => {
      body = route.request().postDataBuffer();
      return json(route, {ok: true});
    },
    '/api/unmount': route => { unmounted = true; return json(route, {ok: true}); },
  });
  await page.evaluate(plugin => localStorage.setItem('garlic_editors_v1', JSON.stringify([plugin])), pluginExample);
  await page.locator('nav [data-tab="plugins"]').click();
  await page.locator('#pluginList button').last().click();
  await page.locator('#pluginSaves button').click();
  await page.locator('#pluginFields input').fill('12');
  const apply = page.locator('#pluginFields button').last();
  await expect(apply).toBeDisabled();
  await page.locator('#pluginFields input').fill('42');
  await apply.click();
  await page.locator('#cmNo').click();
  expect(body).toBeUndefined();
  await apply.click();
  const backup = page.waitForEvent('download');
  await page.locator('#cmYes').click();
  expect(fs.readFileSync(await (await backup).path())).toEqual(original);
  await expect.poll(() => body).toEqual(Buffer.concat([original, Buffer.from([0xab, 0xcd, 42, 0, 55])]));
  await expect.poll(() => unmounted).toBe(true);
  await expect(page.locator('#pluginSaves button')).toHaveCount(1);
});

const executablePlugin = {
  version: 3,
  name: 'Executable editor',
  code: `export async function run(api) {
    const [save] = await api.listSaves();
    await api.mount(save);
    const bytes = await api.read('data.bin');
    bytes[2] = 42;
    await api.download('modified.bin', bytes);
    await api.write('data.bin', bytes);
    await api.unmount();
  }`,
};

test('JavaScript plugins edit, download and apply through the host API', async ({ page }) => {
  const original = Buffer.from([0xab, 0xcd, 12, 0, 55]);
  let body, unmounted = false;
  await openApp(page, {
    '/api/saves': route => json(route, {saves: [pluginSave]}),
    '/api/mount': route => json(route, {title_id: pluginSave.title_id, files: [{name: 'data.bin', size: 5}]}),
    '/api/plugins/read': route => route.fulfill({contentType: 'application/octet-stream', body: original}),
    '/api/plugins/apply': route => {
      body = route.request().postDataBuffer();
      return json(route, {ok: true});
    },
    '/api/unmount': route => { unmounted = true; return json(route, {ok: true}); },
  });
  await page.locator('nav [data-tab="plugins"]').click();
  await page.locator('#pluginFile').setInputFiles({
    name: 'editor.js', mimeType: 'text/javascript', buffer: Buffer.from(executablePlugin.code),
  });
  await page.locator('#pluginList button').last().click();
  const modifiedEvent = page.waitForEvent('download');
  await page.locator('#pluginRun').click();
  const modified = await modifiedEvent;
  expect(modified.suggestedFilename()).toBe('modified.bin');
  expect(fs.readFileSync(await modified.path())).toEqual(Buffer.from([0xab, 0xcd, 42, 0, 55]));
  const backupEvent = page.waitForEvent('download');
  await page.locator('#cmYes').click();
  const backup = await backupEvent;
  expect(backup.suggestedFilename()).toBe('data.bin.bak');
  expect(fs.readFileSync(await backup.path())).toEqual(original);
  await expect.poll(() => body).toEqual(Buffer.concat([original, Buffer.from([0xab, 0xcd, 42, 0, 55])]));
  await expect.poll(() => unmounted).toBe(true);
  await expect(page.locator('#pluginStatus')).toContainText('Plugin applied 1 file change');
});

test('JavaScript plugin cancellation prevents writes and still unmounts', async ({ page }) => {
  let body, unmounted = false;
  await openApp(page, {
    '/api/saves': route => json(route, {saves: [pluginSave]}),
    '/api/mount': route => json(route, {title_id: pluginSave.title_id, files: [{name: 'data.bin', size: 5}]}),
    '/api/plugins/read': route => route.fulfill({contentType: 'application/octet-stream', body: Buffer.from([0xab, 0xcd, 12, 0, 55])}),
    '/api/plugins/apply': route => {
      body = route.request().postDataBuffer();
      return json(route, {ok: true});
    },
    '/api/unmount': route => { unmounted = true; return json(route, {ok: true}); },
  });
  const plugin = {...executablePlugin, code: `export async function run(api) {
    const [save] = await api.listSaves();
    await api.mount(save);
    await api.write('data.bin', new Uint8Array([1, 2, 3]));
  }`};
  await page.evaluate(value => localStorage.setItem('garlic_editors_v1', JSON.stringify([value])), plugin);
  await page.locator('nav [data-tab="plugins"]').click();
  await page.locator('#pluginList button').last().click();
  await page.locator('#pluginRun').click();
  await page.locator('#cmNo').click();
  await expect.poll(() => unmounted).toBe(true);
  expect(body).toBeUndefined();
});


test('JavaScript plugin API reads nested files and downloads a full backup without writes', async ({ page }) => {
  let unmounted = false;
  await openApp(page, {
    '/api/saves': route => json(route, {saves: [pluginSave]}),
    '/api/mount': route => json(route, {title_id: pluginSave.title_id, files: [{name: 'nested/data.bin', size: 3}]}),
    '/api/files': route => json(route, {files: [{name: 'nested/data.bin', size: 3}]}),
    '/api/plugins/read': (route, url) => {
      expect(url.searchParams.get('name')).toBe('nested/data.bin');
      return route.fulfill({contentType: 'application/octet-stream', body: Buffer.from([1, 2, 3])});
    },
    '/api/download': route => route.fulfill({contentType: 'application/zip', body: Buffer.from([80, 75, 3, 4])}),
    '/api/unmount': route => { unmounted = true; return json(route, {ok: true}); },
  });
  const plugin = {...executablePlugin, code: `export async function run(api) {
    const [save] = await api.listSaves();
    await api.mount(save);
    const files = await api.files();
    if (files[0].name !== 'nested/data.bin') throw new Error('File listing failed');
    const bytes = await api.read('nested/data.bin');
    await api.download('copy.bin', bytes);
    await api.backup();
    await api.unmount();
  }`};
  await page.evaluate(value => localStorage.setItem('garlic_editors_v1', JSON.stringify([value])), plugin);
  await page.locator('nav [data-tab="plugins"]').click();
  await page.locator('#pluginList button').last().click();
  const backupEvent = page.waitForEvent('download', download => download.suggestedFilename() === 'sdimg_Coins.zip');
  await page.locator('#pluginRun').click();
  await backupEvent;
  await expect.poll(() => unmounted).toBe(true);
});


test('JavaScript plugins build and read custom forms through the UI API', async ({ page }) => {
  await openApp(page);
  const plugin = {...executablePlugin, code: `export async function run(api) {
    await api.ui.render([
      {type: 'label', text: 'Player settings'},
      {type: 'text', id: 'name', label: 'Name', value: 'Lucia'},
      {type: 'number', id: 'cash', label: 'Cash', value: 100, min: 0, max: 1000},
      {type: 'slider', id: 'level', label: 'Level', value: 1, min: 1, max: 10},
      {type: 'checkbox', id: 'backup', label: 'Create backup', checked: true},
      {type: 'radio', id: 'character', label: 'Character', options: ['Lucia', 'Jason'], value: 'Lucia'},
      {type: 'select', id: 'mode', label: 'Mode', options: ['normal', 'advanced'], value: 'normal'},
    ]);
    const values = await api.ui.submit('Apply settings');
    if (values.name !== 'Jason' || values.cash !== 250 || values.level !== 7 ||
        values.backup !== false || values.character !== 'Jason' || values.mode !== 'advanced')
      throw new Error('UI values were not collected');
    await api.ui.setValues({name: 'Lucia'});
    const updated = await api.ui.values();
    if (updated.name !== 'Lucia') throw new Error('UI update failed');
  }`};
  await page.evaluate(value => localStorage.setItem('garlic_editors_v1', JSON.stringify([value])), plugin);
  await page.locator('nav [data-tab="plugins"]').click();
  await page.locator('#pluginList button').last().click();
  await page.locator('#pluginRun').click();
  await expect(page.locator('#pluginFields')).toContainText('Player settings');
  await page.locator('#pluginFields input[type="text"]').fill('Jason');
  await page.locator('#pluginFields input[type="number"]').fill('250');
  await page.locator('#pluginFields input[type="range"]').evaluate(input => {
    input.value = '7';
    input.dispatchEvent(new Event('input', {bubbles: true}));
  });
  await page.locator('#pluginFields input[type="checkbox"]').uncheck();
  await page.locator('#pluginFields input[type="radio"][value="Jason"]').check();
  await page.locator('#pluginFields select').selectOption('advanced');
  await page.locator('#pluginSubmit').click();
  await expect(page.locator('#pluginStatus')).toContainText('no changes applied');
});

test('SFTP settings save, test fingerprint display, and host-key reset', async ({ page }) => {
  let saved = null;
  let resetHeaders = null;
  let cfg = {
    enabled: true,
    provider: 'ftp',
    sftp: { host: 'nas.local', port: 2222, user: 'ps5', pass: '********', remote_path: '/saves' },
    backup_targets: { sftp: { enabled: true }, ftp: { enabled: false }, local: { enabled: false }, usb: { enabled: false } },
  };
  await openApp(page, {
    '/api/settings/cloud': async route => {
      if (route.request().method() === 'POST') {
        saved = route.request().postDataJSON();
        cfg = saved;
        return json(route, { ok: true });
      }
      return json(route, { config: cfg });
    },
    '/api/cloud/test_sftp': route => json(route, {
      ok: true,
      host: 'nas.local',
      port: 2222,
      fingerprint: 'SHA256:abc123def456',
      trusted: false,
      message: 'SFTP login and host-key check OK',
    }),
    '/api/cloud/sftp/reset_hostkey': route => {
      resetHeaders = route.request().headers();
      return json(route, { ok: true, message: 'SFTP host key reset' });
    },
    '/api/cloud/auto_status': route => json(route, { running: false }),
    '/api/cloud/queue': route => json(route, { items: [] }),
  });
  await page.evaluate(() => switchTab('settings'));
  await expect(page.locator('#setSftpHost')).toHaveValue('nas.local');
  await expect(page.locator('#setSftpPort')).toHaveValue('2222');
  await expect(page.locator('#setSftpPass')).toHaveValue('********');

  await page.locator('#setSftpPath').fill('/backups/ps5');
  await page.getByRole('button', { name: 'Save Settings' }).click();
  await expect.poll(() => saved).not.toBeNull();
  expect(saved.backup_targets.sftp.enabled).toBe(true);
  expect(saved.sftp.host).toBe('nas.local');
  expect(saved.sftp.port).toBe(2222);
  expect(saved.sftp.pass).toBe('********');
  expect(saved.sftp.remote_path).toBe('/backups/ps5');

  await page.getByRole('button', { name: 'Test SFTP' }).click();
  await expect(page.locator('#sftpFingerprint')).toContainText('SHA256:abc123def456');
  await expect(page.locator('#sftpFingerprint')).toContainText('trusted on first use');

  await page.getByRole('button', { name: 'Reset Host Key' }).click();
  await expect.poll(() => resetHeaders).not.toBeNull();
  expect(resetHeaders['x-garlic-local']).toBe('1');
  await expect(page.locator('#sftpFingerprint')).toHaveText('');
});

test('merged FTP/SFTP card switches protocol and saves one enabled target', async ({ page }) => {
  let saved = null;
  const cfg = {
    enabled: true,
    provider: 'ftp',
    ftp: { host: 'ps5.local', port: 21, user: 'ps5', pass: '', remote_path: '/' },
    sftp: { host: '', port: 22, user: '', pass: '', remote_path: '/' },
    backup_targets: { ftp: { enabled: true }, sftp: { enabled: false }, local: { enabled: false }, usb: { enabled: false } },
  };
  await openApp(page, {
    '/api/settings/cloud': async route => {
      if (route.request().method() === 'POST') {
        saved = route.request().postDataJSON();
        return json(route, { ok: true });
      }
      return json(route, { config: cfg });
    },
  });
  await page.evaluate(() => switchTab('settings'));
  /* Legacy ftp-provider config opens the card on FTP; only the FTP body shows. */
  await expect(page.locator('#setFtpSftpProto')).toHaveValue('ftp');
  await expect(page.locator('#ftpProtoBody')).toBeVisible();
  await expect(page.locator('#sftpProtoBody')).toBeHidden();

  await page.selectOption('#setFtpSftpProto', 'sftp');
  await expect(page.locator('#sftpProtoBody')).toBeVisible();
  await expect(page.locator('#ftpProtoBody')).toBeHidden();

  await page.getByRole('button', { name: 'Save Settings' }).click();
  await expect.poll(() => saved).not.toBeNull();
  expect(saved.backup_targets.sftp.enabled).toBe(true);
  expect(saved.backup_targets.ftp.enabled).toBe(false);

  /* Unchecking the card hides both protocol bodies and disables both targets. */
  await page.locator('#setTargetFtpSftp').uncheck();
  await expect(page.locator('#ftpProtoBody')).toBeHidden();
  await expect(page.locator('#sftpProtoBody')).toBeHidden();
  await page.getByRole('button', { name: 'Save Settings' }).click();
  await expect.poll(() => saved).not.toBeNull();
  expect(saved.backup_targets.ftp.enabled).toBe(false);
  expect(saved.backup_targets.sftp.enabled).toBe(false);
});

test('SFTP progress labels and config errors are mapped', async ({ page }) => {
  await openApp(page, {
    '/api/cloud/test_sftp': route => json(route, {
      ok: false,
      stage: 'config',
      error: 'SFTP host/user/pass are required',
    }),
  });
  const res = await page.evaluate(() => ({
    activity: cloudBackupActivity('SFTP backup done (1/2)'),
    failed: cloudBackupActivity('SFTP backup failed (2/2)'),
    err1: cloudConfigError('SFTP host/user/pass are required'),
    err2: cloudConfigError('Invalid SFTP port'),
    err3: cloudConfigError('SFTP backup target is not enabled'),
  }));
  expect(res.activity).toBe('SFTP backup done (1/2)');
  expect(res.failed).toBe('SFTP backup failed (2/2)');
  expect(res.err1).toBe('SFTP host/user/pass are required');
  expect(res.err2).toBe('Invalid SFTP port');
  expect(res.err3).toBe('SFTP backup target is not enabled');
});
