# JavaScript plugin authoring guide for agents

This is the implementation contract for AI agents and developers creating JavaScript plugins for Garlic SaveMgr 2.0.18 and later. The authoritative generic loader is `src/plugins.js`, the host bindings are in `src/ui.html`, and the complete example is `examples/gta_money.js`. Update this document when any of those APIs changes.

JavaScript plugins are executable code. Install and distribute only plugins whose source you have reviewed and trust. Plugins can mount saves, download backups, modify files through SaveMgr, and unmount. They cannot access the network or native services directly.

## Deliverable

Create one standalone `.js` file. No JSON wrapper, manifest, package, or SaveMgr core change is required. Install it through **Plugins → Install JavaScript plugin**.

The uploaded filename becomes the installed plugin's catalog name. Up to 32 community plugins can be stored in the browser, each containing at most 128 KiB of source. Legacy version-1 fixed-offset JSON editors remain supported, but new JavaScript plugins must use the API in this document.

A plugin is an ES module that exports `async function run(api)`:

```js
export async function run(api) {
  const saves = await api.listSaves();
  const save = saves.find(candidate => candidate.title_id === 'PPSA12345');
  if (!save) throw new Error('No compatible save for this profile');

  await api.mount(save);
  try {
    await api.backup();
    const bytes = await api.read('data.bin');
    if (bytes.length < 8) throw new Error('Save is truncated');

    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    if (view.getUint32(0, true) !== 0x44434241)
      throw new Error('Unexpected save signature');

    const oldValue = view.getUint32(4, true);
    const newValue = Math.min(oldValue + 1000, 999999);
    view.setUint32(4, newValue, true);
    if (view.getUint32(4, true) !== newValue)
      throw new Error('Could not verify edited value');

    await api.download('data.modified.bin', bytes);
    await api.write('data.bin', bytes);
    await api.log('Coins updated from ' + oldValue + ' to ' + newValue);
  } finally {
    await api.unmount();
  }
}
```

A default-exported async function is also accepted, but prefer the named `run` export. Additional exported helpers are allowed for testing; `examples/gta_money.js` exports `cashEditor` for its byte-for-byte parity test.

If the title ID, filename, or format is unknown, ask for a decrypted sample and reliable documentation. Never guess offsets, layouts, checksums, compression, encryption, or authentication algorithms. Keep save contents, account IDs, keys, and private metadata out of public fixtures, logs, and reports.

## Save lifecycle

The normal sequence is:

1. `api.listSaves()` and select a save.
2. `api.mount(save)`.
3. `api.files()` and `api.read(name)` to inspect content.
4. `api.backup()` before the first intended modification.
5. Validate and edit bytes, then use `api.download()` for optional generated artifacts.
6. `api.write(name, bytes)` for each file replacement.
7. `api.unmount()` in `finally`.

SaveMgr also unmounts automatically after success, failure, cancellation, timeout, or a download-only run. An explicit `finally` is still recommended because it makes plugin intent clear and supports code that continues after unmounting.

## API reference

### `await api.listSaves()`

Returns installed console saves for the active browser-selected profile. USB saves and backups are excluded. Each returned object contains:

```js
{
  index,       // Current SaveMgr index; can be passed to mount
  path,        // Stable console path; preferred selection key
  title_id,    // For example PPSA12345
  save_name,   // For example sdimg_DATA
  uid,
  type,
  usb,
  backup,
  mtime
}
```

Use `title_id`, `save_name`, `path`, and `mtime` to select a slot. The returned list is a snapshot; call `listSaves()` again if a later operation may have changed it.

### `await api.mount(save)`

Mounts a save from `listSaves()`. The argument may also be `{index}` or `{path}`. Mounting another save first unmounts the current one. Only saves from the active profile are accepted; a stale index, USB save, backup, or save from another profile is rejected.

Returns the mounted save object. A failed mount throws and leaves no active plugin mount.

### `await api.mounted()`

Returns the current mounted save object or `null`. Use this before operations that require a mount when control flow is uncertain.

### `await api.files()`

Returns SaveMgr's file listing for the mounted save, including nested paths. It throws if no save is mounted.

### `await api.read(name)`

Reads a file from the mounted save and returns a new `Uint8Array`. Files must be nonempty and no larger than 16 MiB.

Nested names such as `records/player.bin` are supported. Names must be relative and cannot contain `/` at the start, a drive colon, backslashes, NUL, `.` or `..` path segments, hidden root names, `chives.*`, `keystone`, or `.sfo` files. These restrictions protect SaveMgr metadata and prevent path traversal.

### `await api.write(name, output)`

Atomically replaces a file through SaveMgr's guarded plugin-write endpoint.

- `output` may be a `Uint8Array`, `ArrayBuffer`, or ArrayBuffer view.
- Output must be nonempty and no larger than 16 MiB.
- Every write requests confirmation.
- The first write to each filename downloads the pre-plugin original as `name + '.bak'`.
- SaveMgr compares the current file with the latest bytes read or written by this plugin. If another actor changed the file, replacement fails instead of overwriting it.
- Multiple writes are allowed, including multiple writes to one file. The original-byte baseline advances only after a successful write.
- Second-layer titles are unpacked and repacked by SaveMgr; plugins do not implement that container logic.

Returns `true` after a verified replacement. Cancellation or failure throws. Always generate and validate complete output before calling `write`.

### `await api.edit(name, editor)`

Convenience helper for read/modify/write:

```js
await api.edit('data.bin', bytes => {
  bytes[0] = 42;
  return bytes;
});
```

`editor` may be synchronous or asynchronous. Return the output bytes, or return `undefined` to write the input array after mutating it. This helper uses the same guarded `read` and `write` operations; it does not bypass validation or confirmation.

### `await api.backup()`

Downloads the mounted save as a complete decrypted ZIP named `<save_name>.zip`. Call this before the first write if the plugin should produce a full-save backup. For a file-level backup, `write` also downloads the original target file as `.bak` on its first modification.

### `await api.download(filename, bytes)`

Downloads generated output without modifying the save. Filenames must contain 1–255 characters and no `/`, `\`, or `:`. Output must be nonempty and no larger than 16 MiB. Do not describe a download as an applied save edit.

### `await api.unmount()`

Finalizes and unmounts the current save. Later mount-dependent operations fail until another save is mounted. Automatic cleanup still runs if the plugin forgets this call or exits with an error.

### `await api.confirm(message)`

Shows a SaveMgr confirmation dialog and returns a boolean. Messages are limited to 2,000 characters. Use this for meaningful game-specific choices; `write` already has its own confirmation.

### `await api.prompt(message, defaultValue = '')`

Requests text input and returns a string, or `null` when the user cancels. Messages are limited to 2,000 characters and defaults to at most 1,024 characters. Validate all returned values before using them.

### `await api.log(message)`

Writes a message of at most 2,000 characters to the SaveMgr log. Do not log keys, account IDs, raw records, or private save content.

## Custom editor UI with `api.ui`

Scripts can build an interactive editor without raw HTML or direct DOM access. SaveMgr creates and owns the controls; the plugin supplies declarative field descriptors and receives their values.

```js
await api.ui.render([
  {type: 'label', text: 'Player settings'},
  {type: 'text', id: 'name', label: 'Name', value: 'Lucia'},
  {type: 'number', id: 'cash', label: 'Cash', value: 1000, min: 0, max: 999999, step: 1},
  {type: 'slider', id: 'level', label: 'Level', value: 1, min: 1, max: 100, step: 1},
  {type: 'checkbox', id: 'backup', label: 'Create a full-save backup', checked: true},
  {type: 'radio', id: 'character', label: 'Character', options: ['Lucia', 'Jason'], value: 'Lucia'},
  {type: 'select', id: 'mode', label: 'Mode', options: ['normal', 'advanced'], value: 'normal'},
]);
const values = await api.ui.submit('Review and apply');
```

Supported field types:

- `label`: displays `text` (or `label`) and needs no ID.
- `text`: a text input; returned as a string.
- `number`: a numeric input supporting `min`, `max`, and `step`; returned as a number.
- `slider`: a range input supporting `min`, `max`, and `step`; returned as a number.
- `checkbox`: a checkbox; set `checked` and receive a boolean.
- `radio`: a radio group; receive the selected option's string value.
- `select`: a drop-down list; receive the selected option's string value.

Every input field needs a unique `id` matching `[A-Za-z_][A-Za-z0-9_-]{0,63}`. A form can contain at most 32 fields. Radio groups and selects require 1–16 options. Options may be strings or `{value, label}` objects. Text is inserted with `textContent`, not interpreted as HTML.

Use these methods to manage the form:

- `await api.ui.render(fields)`: replaces the current form and hides the initial Run button.
- `await api.ui.values()`: returns the current values as an object keyed by field ID.
- `await api.ui.setValues(values)`: updates selected fields and validates their values.
- `await api.ui.submit(label = 'Apply')`: displays a submit button and waits for the user. Resolves with the same value object as `values()`. A later submit call can be used for another review cycle.
- `await api.ui.clear()`: removes the form and restores the initial Run button.

Validate submitted values before using them. Do not use the UI API to conceal writes: `api.write()` still performs its own confirmation, backup, original-byte check, and native replacement.

## Runtime restrictions

- Execution stops after 120 seconds.
- Source is limited to 128 KiB per plugin.
- Input and output files are limited to 16 MiB.
- Plugins run in a Web Worker without DOM access.
- `fetch`, `XMLHttpRequest`, `WebSocket`, `importScripts`, and worker shutdown are unavailable.
- Plugins cannot call SaveMgr HTTP endpoints directly or access native services outside this API.
- External modules, remote resources, native binaries, Node-only `Buffer`, `require`, `process`, and filesystem modules are not supported.

Use standard browser JavaScript: `Uint8Array`, `ArrayBuffer`, `DataView`, `TextEncoder`, `TextDecoder`, `BigInt`, and other built-ins.

## Implementation requirements

### Validate before editing

Reject unsupported input with a clear `Error` before writing:

- Wrong magic or format version.
- Truncated headers, sections, records, or strings.
- Impossible counts, lengths, offsets, or arithmetic overflow.
- Duplicate or missing required structures.
- Output over 16 MiB or beyond a fixed save/container limit.

Use explicit endianness. Use fatal UTF-8 decoding when text validity matters. Keep GUIDs and integers above JavaScript's safe-integer range as decimal strings or `BigInt` values.

### Preserve unrelated data

Preserve every byte the plugin does not intentionally change. Retain opaque gaps, unknown record types, and platform metadata. Do not reserialize an entire document unless byte-level equivalence is known. Do not change file length unless the format and save container support it.

### Update dependent structures

Update all required lengths, offsets, counts, mirrors, checksums, and record links. Never invent a checksum or authentication algorithm. If a required algorithm is unknown, limit the plugin to read/download operations and report the blocker.

### Verify output

Reparse generated output and verify every intended change and invariant before `write`. If generation or verification fails, throw before writing anything. Do not return partial output as a successful edit.

## Example plugin

`examples/gta_money.js` is a complete standalone plugin using this same public API. It demonstrates:

- Filtering installed saves by title and slot.
- Choosing a save with a custom radio-group form.
- Rendering numeric money fields and backup/download checkboxes with `api.ui`.
- Mounting and reading a JSAV file.
- Editing cash and dependent mirror values while preserving opaque sections.
- Rebuilding offsets and enforcing the autosave size limit.
- Creating a full-save backup and a modified-file download.
- Guarded writing, explicit unmounting, and logging.

The generic loader in `src/plugins.js` contains no GTA cash rules. The example and the loader must remain independent.

## Testing requirements

Use synthetic fixtures or disposable decrypted copies, never the only copy of a real save.

Cover at least:

1. A valid read/write round trip.
2. Wrong magic and unsupported versions.
3. Truncated structures and invalid offsets or counts.
4. Arithmetic overflow and output over 16 MiB.
5. Preservation of unedited bytes.
6. Dependent offset, count, mirror, checksum, and record updates.
7. Cancellation without a write.
8. Validation failure before `write`.
9. Original-byte mismatch rejection.
10. Multiple writes and an advancing original-byte baseline.
11. Full-save and file-level backup downloads.
12. Explicit and automatic unmount paths.

Package validation in Node alone is not an execution test. The API uses browser Workers, so test execution with SaveMgr's Playwright harness or the real UI. Pure format helpers may be imported into Node with a data URL, as `tests/plugin_parity.py` does for the GTA example.

For live testing, first download and compare the modified copy. Install to a real console save only with the owner's permission and a recoverable backup. After writing, decrypt the result again and compare it with the expected output. Keep the `.bak` until that round trip succeeds.

## Agent completion report

Return or document:

- The complete standalone `.js` plugin.
- Title IDs, target slots, and filenames used.
- Format assumptions, offsets, and validation rules.
- Dependent structures updated by the plugin.
- Unknowns or unsupported variants.
- Tests performed, separating local results from console verification.
- Installation instructions: **Plugins → Install JavaScript plugin**, select the `.js` file, open it, and select **Run JavaScript plugin**.

Never claim a plugin works on a PS5 unless a live encrypt/decrypt round trip was performed and the resulting files were compared.
