# Garlic SaveMgr local REST API

This document describes the HTTP API exposed by Garlic SaveMgr 2.0.24 on the PS5. It is generated from the handlers in `src/main.c` and `src/CMP/lifecycle.c`. Update it when those handlers change.

For the JavaScript plugin authoring API, see [PLUGINS.md](PLUGINS.md). For the standalone GTA example, see `examples/gta_money.js`.

## Overview

The server listens on port **8082**:

```text
http://<ps5-ip>:8082/api/<endpoint>
```

The API is intended for tools on the same trusted network as the PS5. It is not a public internet API and has no general per-user authentication. Restrict network access appropriately.

Responses may be JSON, binary files, ZIP archives, images, or plain text. `OPTIONS` returns HTTP 204. Unknown paths return HTTP 404.

**Important:** many handler errors are returned as HTTP 200 with a JSON object such as:

```json
{"error": "Description of the failure"}
```

Clients must check for an `error` member even when the HTTP status is 200. Other handlers return an appropriate 4xx status. Do not treat a completed HTTP request alone as proof that mounting, encryption, import, or deletion succeeded.

### Local-only headers

Some privileged operations require:

```http
X-Garlic-Local: 1
```

This applies to `/api/plugins/read`, `/api/plugins/apply`, and `/api/cloud/garlicsaves/*`. The local UI uses this header to distinguish its own requests from arbitrary network clients. It is not a replacement for network access control.

### Transfer lifecycle

Long-running browser operations use a 16-hex-digit transfer ID:

```http
X-Garlic-Transfer: 0123456789abcdef
```

Use this sequence:

1. `POST /api/transfer_begin` without a transfer header and read `id`.
2. Send that ID in `X-Garlic-Transfer` for every transfer request, including uploads, downloads, and unmounts.
3. Complete with `POST /api/transfer_end`, or discard temporary state with `POST /api/transfer_cancel`.

Responses:

```json
{"ok": true, "id": "0123456789abcdef"}
```

```json
{"ok": true}
```

Cancellation performs native unmount and temporary-file cleanup before returning `{"ok":true,"cancelled":true}`. If cleanup fails, the error must be shown and cleanup retried rather than assumed complete.

## Users and save discovery

| Endpoint | Method | Description |
| --- | --- | --- |
| `/api/users` | GET | List console profiles as `{users:[{id,name,account_id}]}`. The account ID is empty when it cannot be resolved. |
| `/api/account_current` | GET | Return the foreground profile as `{ok,user_id,user_name,account_id}`. |
| `/api/saves` | GET | List installed and USB saves. Entries include `title_id`, `save_name`, `path`, `dir`, `title_name`, `type`, `backup`, `usb`, `uid`, and `mtime`. |
| `/api/usb_list` | GET | List detected USB devices and mount points. |
| `/api/db_titles?uid=<hex>` | GET | List title/slot combinations from the save database, for zeroed-SFO recovery. |

`uid` is normally the console user’s hexadecimal ID. Profile selection matters: installed saves and backup operations are scoped by profile where applicable.

## Mount and status

| Endpoint | Method | Description |
| --- | --- | --- |
| `/api/mount?idx=N&path=<save-path>` | GET | Mount the save identified by its stable path after the native refresh. Returns title, account, mount path, zeroed-SFO indicators, and a `files` array. |
| `/api/status` | GET | Return `{mounted,mount_point,save_path}`. |
| `/api/unmount` | GET | Finalize and unmount. Returns `ok` or an error; `already_unmounted` may be true. |
| `/api/mount_copy?idx=N` | GET | Mount a cleared working copy for creating a save without modifying the original. |
| `/api/download_raw?idx=N&path=<save-path>` | GET | Download the raw encrypted image identified by its stable path after the native refresh. PS4 output is a ZIP containing the image and key. Index-only requests remain supported for legacy clients. |
| `/api/download` | GET | Download the mounted save as a decrypted ZIP with geometry metadata where available. |

Mounting by index uses the current `/api/saves` ordering. Re-fetch the list before an operation rather than storing an index indefinitely. A path is a more stable identifier for tools.

## Mounted files

| Endpoint | Method | Description |
| --- | --- | --- |
| `/api/files` | GET | List files and directories in the mounted save. |
| `/api/file_exists?name=<path>` | GET | Check whether a file exists. |
| `/api/read_file?name=<path>&offset=N&length=N` | GET | Read bytes as base64 JSON. Responses contain `total`, `offset`, `length`, and `data`. Maximum 256 KiB per request; `length=0` reads the remainder. |
| `/api/download_file?name=<path>` | GET | Download one file as `application/octet-stream`. |
| `/api/write_file?name=<path>` | POST | Replace a file with a base64-encoded body. |
| `/api/patch_file?name=<path>&offset=N` | POST | Replace bytes at an offset with a base64-encoded body. |
| `/api/delete_file?name=<path>` | GET | Delete a file and synchronize the mounted image. |
| `/api/upload_file?name=<path>` | POST | Upload raw bytes into the mounted image. |
| `/api/upload` | POST | Extract a ZIP into the mounted image. |
| `/api/icon` | GET | Return `sce_sys/icon0.png` or 404. |

Paths must be relative and cannot contain traversal, drive prefixes, or backslashes. Protected metadata is rejected where appropriate.

### Automatic JSAV packing

On supported GTA title IDs (`PPSA01547`, `PPSA29660`, and `PPSA38500`), uploading `SARC####` or `memory.dat` automatically recovers protected metadata and packs the new plaintext into encrypted ASAV form. The original is restored if upload or packing fails. No `chives.dat` should remain after success.

## Low-level hex editor

These endpoints provide the older in-memory hex editor. They should not be confused with the guarded plugin-write endpoint.

| Endpoint | Method | Description |
| --- | --- | --- |
| `/api/editor/open?name=<path>` | GET | Load a mounted file into the server-side editor buffer. |
| `/api/editor/read?offset=N&length=N` | GET | Read raw bytes from the editor buffer. |
| `/api/editor/patch?offset=N` | POST | Write raw bytes at an offset in the editor buffer. |
| `/api/editor/save` | GET | Write the editor buffer back to the mounted file. |
| `/api/editor/close` | GET | Discard the editor buffer. |
| `/api/editor/status` | GET | Return `{open,name,size,dirty}`. |

## Plugin file API

The native plugin file endpoints require `X-Garlic-Local: 1` and a writable, tracked mounted save. Each file is limited to 16 MiB.

### `POST /api/plugins/read`

Query parameters: `title`, `uid`, `slot`, `name`.

Returns the file as `application/octet-stream`, including second-layer decoding where supported.

### `POST /api/plugins/apply`

Query parameters: `title`, `uid`, `slot`, `name`, `size`.

The body is the **current original bytes followed by the complete replacement bytes**. `size` is the original byte count. SaveMgr verifies the current file matches those original bytes before atomically replacing it. On mismatch or another failure it returns an error instead of overwriting.

Example body layout:

```text
[ original file bytes: size bytes ][ replacement file bytes ]
```

Successful response: `{"ok":true}`.

JavaScript plugins do not call these endpoints directly from their worker. SaveMgr exposes them through the safer `api.read`, `api.write`, and `api.edit` operations documented in `PLUGINS.md`.

## Decrypt, encrypt, resign, and import

### Decrypt

`POST /api/decrypt_upload?name=<image-name>&ps4=1`

Uploads an encrypted image and mounts it decrypted. `ps4=1` selects the PS4 path; omit it for PS5. Upload a PS4 key first with `POST /api/upload_key`.

The normal follow-up is `GET /api/download` and then `GET /api/unmount`.

### Encrypt a decrypted ZIP

`POST /api/encrypt_upload?aid=<optional-account-id>`

Uploads a decrypted ZIP and builds an encrypted save. Optional `aid` changes the account ID. Legacy physical-SFO geometry is preserved when valid; undersized legacy images may automatically grow with SFO and sidecar block counts updated consistently.

Successful response:

```json
{"ok": true, "size": 5242880, "warning": "", "encrypted_name": "sdimg_DATA"}
```

Download with `GET /api/encrypt_download?name=<optional-name>`.

### Create a new PFS image

`GET` or `POST /api/create_pfs`

- `GET` with `size=<payload-bytes>` creates an estimated image.
- `POST` with a `chives.json` body restores validated geometry.
- `size=<raw-payload-bytes>` supplies the normal size estimate.
- `allocated=<allocated-bytes>` supplies 64 KiB-aware payload allocation for automatic legacy growth.
- `ps4=1` selects PS4 creation.

The response identifies recovered keys, native allocation, block size/count, `fs_ext`, and image size.

Follow with file uploads, then `GET /api/download_new?aid=<optional>&name=<name>`.

### Resign

`POST /api/resign?aid=<account-id>&uid=<optional-user-id>&ps4=1`

Uploads an encrypted image, patches ownership metadata, and finalizes it. Download with `GET /api/resign_download?name=<name>&ps4=1`.

### Import an encrypted image

`POST /api/import_encrypted?uid=<optional-user-id>&ps4=1`

Mounts an encrypted image for review. Responses include title, slot, account match, existence, and zeroed-SFO state when applicable. A zeroed SFO can be regenerated through the UI/database flow instead of being rejected as corrupt.

Finish with `GET /api/import_finish?uid=<user-id>`.

### Import a decrypted save

For a decrypted folder or ZIP, use `/api/create_pfs`, upload files, check with `GET /api/import_check?uid=<user-id>`, and finish with `GET /api/import_finish?uid=<user-id>`.

`import_check` returns `exists`, `title_id`, `dir_name`, and `main_title`. It may also indicate an existing slot or account mismatch.

### Import from USB

`GET /api/import_usb_save?idx=N&uid=<user-id>`

Imports an encrypted USB image or decrypted USB folder, then finalizes it into the selected profile.

### SFO recovery

`GET /api/regen_sfo?title_id=<title>&dir_name=<slot>`

Regenerates metadata using a save-database entry.

`GET /api/import_finish?uid=<user-id>&force=1&title_id=<title>&dir_name=<slot>`

Force mode is a fallback for malformed SFO metadata. It should not replace normal validation or recovery.

## Title export and deletion

| Endpoint | Method | Description |
| --- | --- | --- |
| `/api/dump_usb?idx=N&path=<save-path>&usb=N` | GET | Dump one save decrypted to the selected USB device, resolving its stable path after the native refresh. |
| `/api/dump_title_usb?id=<title>&uid=<user-id>&usb=N` | GET | Dump a title’s encrypted images and PS4 keys to USB. |
| `/api/dump_title_dec_usb?id=<title>&uid=<user-id>&usb=N` | GET | Dump decrypted title folders with valid SFO metadata to USB. |
| `/api/export_title?id=<title>&uid=<user-id>` | GET | Download an encrypted title ZIP. |
| `/api/export_title_dec?id=<title>&uid=<user-id>` | GET | Download a decrypted title ZIP. |
| `/api/delete_save?idx=N` | GET | Delete one save. Refresh `/api/saves` and resolve by path first. |
| `/api/delete_title?id=<title>&uid=<user-id>&usb=N` | GET | Delete all saves for a title, restricted to the selected profile/source. |

Read-only decrypted dump/export operations discard temporary images rather than copying them back over console saves.

## Cloud configuration and jobs

### Configuration

| Endpoint | Method | Description |
| --- | --- | --- |
| `/api/settings/cloud` | GET | Return cloud configuration with secrets masked. |
| `/api/settings/cloud` | POST | Replace cloud configuration with a JSON body. |
| `/api/settings/cloud/oauth` | GET | Return OAuth configuration with secrets masked. |
| `/api/cloud/status` | GET | Return redacted configuration and active/completed job state. |
| `/api/cloud/auto_status` | GET | Return automatic-backup watcher state. |
| `/api/cloud/auto_scan` | POST | Rescan saves and evaluate automatic-backup triggers. |

Configuration is stored in `/data/garlic/cloud.json`. Do not include credentials in logs or issue reports.

### Packaging and upload

| Endpoint | Method | Description |
| --- | --- | --- |
| `/api/cloud/package_title?id=<title>&uid=<user-id>` | GET | Build an encrypted title ZIP for browser upload. |
| `/api/cloud/package?idx=N&path=<save-path>` | GET | Build an encrypted single-save ZIP for browser upload. |
| `/api/cloud/upload_title?id=<title>&uid=<user-id>&mode=enc` | GET/POST | Start a title backup job to configured destinations. |
| `/api/cloud/upload?idx=N&path=<save-path>&mode=enc` | GET/POST | Start a single-save backup job. |
| `/api/cloud/test_ftp` | GET | Test FTP control login and passive data connection. |
| `/api/cloud/google/test` | GET | Test OAuth refresh and Drive folder access from the PS5. |

`mode=enc` is required. Single-save requests should include the full `path` returned by `/api/saves`; it is resolved again after the native save-list refresh so an index change cannot select another title. Index-only requests remain supported for legacy clients. POST requests from browser tools must use the local interface. Job completion is reported through `/api/cloud/status`, not just the initial `{"ok":true}` response.

### Browser Drive queue

| Endpoint | Method | Description |
| --- | --- | --- |
| `/api/cloud/queue` | GET | List queued backups as `{queue:[{id,filename,size,mtime}]}`. |
| `/api/cloud/queue_download?id=<id>` | GET | Download a queued ZIP. |
| `/api/cloud/queue_done?id=<id>` | POST | Delete a successfully uploaded queue item. |

Queue IDs are validated. Delete only after the remote upload is confirmed.

### GarlicSaves device actions

`POST /api/cloud/garlicsaves/<action>` requires `X-Garlic-Local: 1`.

Supported actions:

- `connect`: begin device authorization; returns a public device code for approval.
- `poll`: complete authorization after approval.
- `disconnect`: revoke and remove local authorization.
- `list`: list backups for the linked account.
- `catalog`: list Save DB catalogue entries.
- `download?id=<backup-id>`: download a backup.

Prefix an action with `db` to use the Save DB variant where supported. `uid` selects the console profile. Device proofs are stored locally and are not returned by the API.

## Homescreen shortcut

| Endpoint | Method | Description |
| --- | --- | --- |
| `/api/homescreen/install?mode=webkit` | POST | Install the Garlic SaveMgr WebKit shortcut with title ID `GRLC10001` and destination `http://localhost:8082/`. Requires the local-only headers. |
| `/api/homescreen/install?mode=fullscreen` | POST | Rejected because SaveMgr uses HTTP on localhost and fullscreen web apps require HTTPS. Use WebKit mode instead. |

Installation runs only on an explicit request from the SaveMgr Settings page. It replaces an existing shortcut with the same Garlic title ID and returns `{"ok":true}` after native app registration succeeds. The default mode is `webkit`; fullscreen and other unsupported mode values are rejected.

## Instance and shutdown

| Endpoint | Method | Description |
| --- | --- | --- |
| `/api/instance` | GET | Return instance identity only on loopback. Includes protocol version, PID, cookie, phase, and error. Other clients receive an error. |
| `/api/shutdown/status` | GET | Return `{state,pid,error}` where state is `running`, `draining`, or `failed`. |
| `/api/shutdown` | GET | Request graceful shutdown and native cleanup. Returns `{ok:true,shutdown:"pending"}`. |

Shutdown drains uploads, automatic backup activity, request workers, and mounted saves. If cleanup fails, the old instance remains available for a retry. Instance-takeover requests require both a loopback peer and the current instance cookie.

## Diagnostics

`GET /api/log` returns the current SaveMgr text log. It is useful for distinguishing upload, mount, PFS allocation, second-layer, metadata, and cleanup failures. Logs may contain save paths; sanitize them before sharing publicly.

## Client checklist

1. Treat JSON `error` members as failures even on HTTP 200.
2. Use a transfer ID for multi-stage operations and clean up with `transfer_end` or `transfer_cancel`.
3. Refresh `/api/saves` before using an index; prefer paths for stable references.
4. Preserve `X-Garlic-Local` and `X-Garlic-Transfer` headers where required.
5. Check `/api/status` and `/api/shutdown/status` rather than assuming native cleanup succeeded.
6. Never publish OAuth values, device proofs, account IDs, keys, or private save contents.
