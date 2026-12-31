# Garlic SaveMgr for PS5

PS5 save decrypt/encrypt/browse with embedded web UI.

## Usage

1. Send `garlic-savemgr.elf` to elfldr
2. Open `http://<ps5-ip>:8082` in your browser on your PC
3. Mount a save in Browse, then drag in files or a folder. You can also select **Browse Folder** in the save menu. Nested paths are preserved, and existing files require confirmation.

The interface follows your browser's language preferences. Choose a language under **Settings → Interface Language** to override the default for this browser. The GarlicSaves backup, restore and Save DB screens support English, Simplified and Traditional Chinese, Spanish, Brazilian Portuguese, French, German, Italian, Russian, Japanese, Korean, Arabic, Turkish, Polish, Indonesian and Hindi. Some older screens fall back to English.

## Android app

[GarlicSaveMgr for Android](android/README.md) connects to a running SaveMgr
instance on your PS5. Use the [Android release](https://github.com/earthonion/garlic-savemgr/releases/tag/android-v2.0.2)
to install the app on Android 10 or newer.

## Save editor plugins

Open **Plugins** in the SaveMgr web interface. The built-in GTA VI editor changes pocket cash for Lucia and Jason when their wallet rows exist. If both wallets are empty, it can edit the safehouse stash when that storage box is present. It uses the JSAV layout and cash rules from [Save Garage](https://github.com/NotHGM/save-garage) by NotHGM and contributors. See its [NOTICE](https://github.com/NotHGM/save-garage/blob/main/NOTICE) and GPLv3 license.

Select an editor to see the compatible slots for the current console profile. For GTA VI, **Autosave · memory.dat** opens in the same editor as a manual story slot. The editor checks the 2,080,000-byte autosave limit after trimming excess padding. Select a slot to mount it and load the editor. Review the value changes before applying them. SaveMgr downloads a backup, checks the original bytes before replacing the file, and unmounts the save to finalize the change.

### Creating a community editor

Use **Install JSON plugin** to load a file like this example for a fictional game. Version 1 definitions describe unsigned integer fields and contain no executable code. The browser stores definitions locally.

```json
{
  "version": 1,
  "name": "Example coins",
  "titleId": "PPSA12345",
  "file": "data.bin",
  "magic": "41424344",
  "fields": [
    {"label": "Coins", "type": "u16le", "offset": 4, "min": 0, "max": 999}
  ]
}
```

The example matches a file beginning with ASCII `ABCD`. The title ID must match the library entry and the exact filename must exist at the root of the mounted save. Offsets are zero-based bytes. Choose `u8`, `u16le`, `u16be`, `u32le` or `u32be`. The suffix specifies little or big endian. Fields must fit the file, avoid the 2–32 byte signature, and never overlap. Bounds default to the type's full range.

A version 1 plugin can describe up to 64 fields. Definitions are limited to 32 KiB and saves to 16 MiB. Use version 1 for a simple format with fixed offsets and no checksum or dependent fields.

### JavaScript plugins

Version 2 plugins execute JavaScript in a Web Worker. Use them for structured formats, checksums, dependent fields, variable-length data and record creation. **JavaScript plugins are executable code: install only plugins you trust.** Direct DOM, `fetch`, `XMLHttpRequest`, `WebSocket`, `importScripts` and worker shutdown are unavailable. All file writes and native operations go through SaveMgr.

```json
{
  "version": 2,
  "name": "Example JavaScript editor",
  "titleId": "PPSA12345",
  "file": "data.bin",
  "code": "export async function run(ctx) {\n  const bytes = await ctx.decrypt();\n  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);\n  view.setUint32(4, 99999, true);\n  await ctx.download('modified.bin', bytes);\n  await ctx.encrypt(bytes);\n}"
}
```

The exported `run(ctx)` function receives these operations:

- `await ctx.decrypt()` returns a `Uint8Array` containing the mounted, decrypted target file.
- `await ctx.download(filename, bytes)` downloads generated output without changing the save.
- `await ctx.encrypt(bytes)` applies output through SaveMgr, which requests confirmation, downloads the original as a `.bak`, checks the original bytes, replaces the file atomically and finalizes encryption during unmount. `ctx.apply(bytes)` is an alias.
- `await ctx.confirm(message)` shows a confirmation dialog and returns the user's choice.
- `await ctx.log(message)` writes a message to the SaveMgr log.

Execution stops after 30 seconds. Output is limited to 16 MiB, and a plugin can apply output only once. SaveMgr always unmounts after execution, including errors and runs that only download output. Plugin code defines game-specific edits; SaveMgr retains control of mounting, native decryption/encryption, second-layer handling, backups, original-byte verification and finalization.

To run the cash comparison with a local checkout of Save Garage and Node.js installed, use `python3 tests/plugin_parity.py /path/to/save-garage`. The test generates synthetic saves and compares the complete files.

## Local UI tests

The Playwright suite mocks the native API and checks ZIP encryption, SFO geometry recovery, and import success/error reporting. Run it locally with Node.js 18 or newer:

```sh
npm install
npx playwright install chromium
npm run test:ui
```

Native PFS creation and save installation still require validation on a PS5.

## GTA6 decrypted imports

For GTA6 (`PPSA01547`, `PPSA29660`, and `PPSA38500`), decrypted exports include editable files and a separate `chives.dat` for each save. Keep this file beside the decrypted contents. Encrypt and Import restore the protected files and remove the sidecar before finalizing the image. Mounting a system save also cleans up sidecars left by earlier imports. Download Decrypted ZIP uses a temporary copy, so exporting does not replace the mounted files with plaintext.

## Online Saves

Choose **Online Saves → GarlicSaves Save DB** and connect the selected PS5 profile. Approve the Save DB code on GarlicSaves. This read-only connection works with a free account and is separate from My Backups. Search by game, title ID or description and filter by platform. Use **Import** to preview the slots, then select the ones to install. The console checks the title and slot before installation and prompts before overwriting an existing save. Back up your own saves first.

Community ZIPs must contain decrypted save folders with valid `sce_sys/param.sfo` metadata for each slot. The 512 MiB browser limit applies to the ZIP and the extracted contents. **Apollo · PS4** remains available in the same tab.

## Cloud Backups

Open the Settings tab in the web UI to edit `/data/garlic/cloud.json`.
You can also create the file manually:

```json
{
  "enabled": true,
  "provider": "ftp",
  "watch_titles": ["PPSA01234", "CUSA12345"],
  "ftp": {
    "host": "ftp.example.com",
    "port": 21,
    "user": "username",
    "pass": "password",
    "remote_path": "/ps5-saves/",
    "use_tls": false
  },
  "auto_backup": {
    "enabled": true,
    "poll_seconds": 5,
    "settle_seconds": 15,
    "decrypted": false,
    "both": false,
    "queue_for_browser_drive": true
  },
  "backup_targets": {
    "keep_last": 0,
    "garlicsaves": {
      "enabled": false
    },
    "local": {
      "enabled": false,
      "path": "/data/garlic/backups"
    },
    "usb": {
      "enabled": true,
      "path": "/mnt/usb0/garlic-backups"
    },
    "ftp": {
      "enabled": true
    },
    "google_drive": {
      "enabled": false
    }
  },
  "google_drive": {
    "mode": "browser",
    "folder_id": "drive_folder_id_shared_with_service_account",
    "service_account": {
      "type": "service_account",
      "project_id": "...",
      "private_key_id": "...",
      "private_key": "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----\n",
      "client_email": "...",
      "client_id": "...",
      "auth_uri": "https://accounts.google.com/o/oauth2/auth",
      "token_uri": "https://oauth2.googleapis.com/token",
      "auth_provider_x509_cert_url": "...",
      "client_x509_cert_url": "...",
      "universe_domain": "googleapis.com"
    }
  }
}
```

The Browse tab exposes Cloud Backup actions for a selected save and for all saves under a title. Backups are encrypted/restorable ZIP archives. PS5 archives contain the raw save image; PS4 archives include the `sdimg_...` image and its `.bin` key companion when present.

Supported destinations:

- `garlicsaves`: sends backups directly to GarlicSaves over HTTPS using a backup-only device authorization.
- `local`: writes encrypted/restorable ZIP archives on the PS5, defaulting to `/data/garlic/backups`.
- `usb`: writes encrypted/restorable ZIP archives to a connected USB drive, defaulting to `/mnt/usb0/garlic-backups`.
- `ftp`: uploads from the PS5 to a passive plain FTP server.
- `google_drive` with `"mode": "browser"`: the browser fetches the backup ZIP from the PS5 and uploads it to Google Drive. Use service-account auth for Shared Drives, or Browser OAuth Token auth for normal personal My Drive folders.
- `google_drive` with `"mode": "direct"`: the PS5 uploads the ZIP to Google Drive itself over HTTPS (TLS via the bundled [BearSSL](https://bearssl.org/), certificates checked against the embedded Google Trust Services / GlobalSign roots). Works for manual and auto backups without a browser. Needs OAuth2 `client_id`, `client_secret` and `refresh_token` (service accounts are not supported in direct mode).

The legacy top-level `provider` field still works, but `backup_targets` can enable multiple destinations at once. Manual and auto title backups package one encrypted/restorable ZIP under `/data/garlic/tmp`, then distribute that same ZIP to every enabled PS5-side destination (`local`, `usb`, `ftp`, `garlicsaves`, and `google_drive` in direct mode), so for example FTP and Google Drive can both receive every backup. Google Drive browser mode remains a browser/queue destination.

### Backup retention (`keep_last`)

Every backup writes a new timestamped, profile-tagged ZIP (`<target>/<TitleID>/<uid>/<YYYYMMDD-HHMMSS>_<TitleID>_<uid>_<rest>.zip`), so old backups pile up. Set `backup_targets.keep_last` (Settings -> Backup Destinations -> "Keep last N backups per title") to limit this:

- `0` (default): keep everything, same as before.
- `N` (1-1000): after a ZIP is written successfully to the `local` or `usb` target, only the N newest ZIPs of the same series stay in that folder; older ones are deleted and each deletion is logged.

A series is every file in the same folder named `<YYYYMMDD-HHMMSS>_<rest>` with the same `<rest>` as the new file (same title, same user/`all`, same save). Files with other names, `.tmp` files and folders are never touched. The ZIP that was just written is always kept, even if a file with a newer timestamp exists (for example after a clock change); it counts as one of the N. The local retention setting applies only to USB and local folders. If a POST to `/api/settings/cloud` leaves out `keep_last`, the stored value is kept.

### GarlicSaves

1. Open the PS5 web interface by its LAN IP and select the console profile. Use a trusted network since anyone with access to the local interface can operate that profile's backups.
2. In **Settings → Backup Destinations**, check **GarlicSaves** and select **Connect GarlicSaves**. Open the displayed code link, sign in and approve the backup-only device. Each PS5 profile needs its own authorization. The console keeps the device credential in a private file under `/data/garlic` and the browser receives only the approval code.
3. Check **Enable Cloud Backup** and choose **Save Settings**. Use the existing backup action for a save or title, or enable automatic backups. The PS5 sends the ZIP in 32 MiB parts, even after the browser closes. The clock must be correct for HTTPS.
4. Choose **Import → Restore from GarlicSaves** to review completed ZIPs, select individual slots and confirm the destination profile. The browser checks ZIP integrity and matches PS4 images to their keys. The normal overwrite and account checks apply.

The account's My Backups quota and eligibility apply. The console creates standard ZIPs under 4 GiB. Browser restores support archives and expanded contents up to 512 MiB each. Larger backups can be downloaded from My Backups. Choose **Disconnect** in Settings or revoke the device under **Account → Devices** on GarlicSaves. Manage stored backups on the website.

### Google Drive

For Google Drive browser mode, the Drive folder ID is required. Folder names like `ps5_saves` are not accepted as IDs. Service accounts do not have storage quota in normal My Drive folders, so they can only upload to Shared Drives or Workspace delegated drives. For a personal My Drive folder, select Browser OAuth Token in Settings and paste a Drive-scoped access token. Settings -> Test Drive Access verifies the selected auth can see and upload to the folder.

When `auto_backup.enabled` is true, Garlic SaveMgr starts a watcher thread. It probes the PS5 LNC symbols for the running Big App title, snapshots watched save mtimes/sizes when a title starts, then waits `settle_seconds` after the title closes before backing up changed saves. If the LNC probe is unavailable, it falls back to mtime polling for watched titles.

Set `auto_backup.decrypted` to true to mount each save and store its files in a decrypted `_dec.zip` instead of the default encrypted/restorable `_enc.zip`. Decrypted archives include the recovered `param.sfo` and `chives.json` metadata. This option applies only to automatic backups; manual cloud backups remain encrypted/restorable.

Set `auto_backup.both` to true to get both ZIPs, `_enc.zip` and `_dec.zip`, with the same timestamp. It wins over `decrypted`. The encrypted backup is stored first, so a problem while decrypting never costs it. If the game is started again before the decrypted backup begins, that part is skipped and reported.

Auto upload behavior:

- GarlicSaves uploads directly from the PS5 for the profile that owns the save.
- FTP uploads immediately from the PS5 using the title ZIP selected by the automatic-backup format setting.
- Local and USB targets write immediately from the PS5 using that same title ZIP. Files are written as `.tmp` first, then renamed to `.zip` when complete.
- Google Drive browser mode writes pending ZIPs to `/data/garlic/cloud_queue/`. The Settings page polls the queue and uploads pending backups when the browser is open with valid Drive auth.
- Google Drive direct mode uploads immediately from the PS5: it refreshes the OAuth2 access token, opens a resumable upload session in the configured folder and streams the ZIP. Settings -> Test Drive Access (with Direct mode selected and settings saved) runs the same token refresh and folder check on the PS5 via `GET /api/cloud/google/test`. The PS5 clock must be roughly correct for certificate validation.

The manual API endpoints are:

- `GET /api/settings/cloud`
- `POST /api/settings/cloud`
- `GET /api/cloud/status`
- `POST /api/cloud/upload?idx=N&mode=enc`
- `POST /api/cloud/upload_title?id=<title_id>&uid=<uid>&mode=enc`
- `GET /api/cloud/package?idx=N`
- `GET /api/cloud/package_title?id=<title_id>&uid=<uid>`
- `GET /api/cloud/auto_status`
- `POST /api/cloud/auto_scan`
- `GET /api/cloud/queue`
- `GET /api/cloud/queue_download?id=<queue_id>`
- `POST /api/cloud/queue_done?id=<queue_id>`
- `GET /api/cloud/google/test` (direct Drive mode)

The backup UI sends same-origin POST requests with `X-Garlic-Local: 1`. Legacy GET requests remain available for other destinations when GarlicSaves is disabled.

Title-scoped endpoints (`export_title`, `export_title_dec`, `dump_title_usb`, `dump_title_dec_usb`, `delete_title`, `cloud/package_title`, `cloud/upload_title`) require `uid=<console-user-id>`; requests without it are rejected.

If `watch_titles` is non-empty, manual cloud uploads are limited to those title IDs. FTP `use_tls` still fails with a clear error instead of silently downgrading.

## Quick Setup: Local FTP Server (Windows & Docker)

If you want to test cloud backups locally without routing through a cloud service, you can spin up a temporary, isolated FTP server on your Windows PC using Docker.

This setup automatically bridges a local folder on your PC to the FTP server, so any files sent from your PS5 will instantly appear on your desktop.

### Prerequisites

1. Install [Docker Desktop for Windows](https://www.docker.com/products/docker-desktop/).
2. Ensure Docker Desktop is open and the Engine is running.
3. Open a **PowerShell** window.

### Step 1: Prepare your Workspace

First, create a folder where you want your saves to land, and navigate inside it using PowerShell:

```powershell
# Create the folder on your desktop and navigate to it
mkdir ~\Desktop\PS5_SAVES
cd ~\Desktop\PS5_SAVES
```

### Step 2: Spin up the FTP Server

Run the following command.

*Note: Replace `192.168.1.X` with your computer's actual local network IP address (you can find this by running `ipconfig` and looking for your IPv4 Address).*

```powershell
docker run -d -p 21:21 -p 21000-21010:21000-21010 `
  -e USERS="ps5_saves|password|/ftp/ps5_saves" `
  -e ADDRESS="192.168.1.X" `
  -v "${PWD}:/ftp/ps5_saves" `
  delfer/alpine-ftp-server
```

**What this does:**

* Creates an FTP user named `ps5_saves` with the password `password`.
* Locks the user into the `/ftp/ps5_saves` directory.
* Maps your current Windows folder (`${PWD}`) directly to that internal directory so files sync instantly.
* Broadcasts your real local IP (`ADDRESS`) so passive FTP connections don't time out.

### Step 3: Windows Firewall (Crucial)

By default, Windows aggressively blocks external devices from talking to Docker. To let your PS5 connect:

1. Ensure your Windows Network Profile is set to **Private**, not Public.
2. In your Windows Defender Firewall settings, allow the **Docker Desktop Backend** executable through the firewall on Private networks.

### Step 4: Configure Garlic SaveMgr

Open the web UI at `http://<ps5-ip>:8082`, go to **Settings**, and set the FTP provider (or edit `/data/garlic/cloud.json` directly):

```json
"ftp": {
  "host": "192.168.1.X",
  "port": 21,
  "user": "ps5_saves",
  "pass": "password",
  "remote_path": "/",
  "use_tls": false
}
```

Use **Test FTP** in Settings to verify connectivity, then run **Cloud Backup** (or **Cloud Backup All** on a title) from the save list. Files will drop into your Windows `PS5_SAVES` folder.

**Tear Down:**

When you are done testing, kill the background server by grabbing the container ID and forcing it to stop:

```powershell
docker ps
docker rm -f <CONTAINER_ID>
```

## Building

Requires the [PS5 Payload SDK](https://github.com/ps5-payload-dev/sdk). BearSSL is a git submodule:

```sh
git submodule update --init
make PS5_PAYLOAD_SDK=/path/to/ps5-payload-sdk
```

