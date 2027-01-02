# Changelog

## GarlicSaveMgr 2.0.24 — Profile Matching & Save Identity

### New
- Encrypted imports identify a matching local profile from the save’s account ID and offer **Switch & Retry** in addition to resigning or cancelling.
- `/api/users` includes each profile’s account ID when available.

### Fixed
- Account-mismatch cancellations and Account ID 0 skips now show an explicit reason in the batch summary instead of only a skipped count.
- Encrypted downloads capture the selected index and full path before unmounting, then resolve that path after the native refresh.
- Normal mounts, SFO-remounts and single-save USB dumps use stable save paths, preventing selection changes from operating on another title.
- Plugin-specific mount queries retain their existing behavior.

### Status
All 59 browser tests passed. Live PS5 checks verified matching-profile discovery, byte-identical encrypted downloads with stale indexes, and correct mounting with a stale index followed by clean unmounting.

## GarlicSaveMgr 2.0.23 — USB Import & Cloud Backup Integrity

### New
- Dedicated USB import window in desktop and TV modes, listing every title and save slot with search, platform filters, refresh and per-save import actions.

### Fixed
- Cloud backups resolve the selected save by its full path after the native save-list refresh, preventing a stale numeric index from uploading a different title.
- Browser Drive packaging uses the same stable save identity.
- HTML responses use `Cache-Control: no-store` so updated interfaces are not replaced by stale browser-cached pages.
- Added desktop, TV and cloud title-identity regression coverage.

### Status
All 55 browser tests passed. A live PS5 test confirmed that a deliberately stale index still packages the save identified by the supplied path, with valid ZIP output.

## GarlicSaveMgr 2.0.22 — TV Mode, USB Export & Homescreen Shortcut

### New
- Automatic TV mode when opened in a PS5 browser.
- TV layout with sidebar navigation, readable text and clear selection highlights.
- D-pad navigation between controls.
- PS5 X-button mouse clicks activate the highlighted control.
- Moving the pointer restores normal point-and-click navigation.
- New Export tab for backing up all or selected titles to USB.
- PS4/PS5 selection, USB destination picker, progress and failure reporting.
- Each selected title exports all its save slots while keeping console saves intact.
- Settings-only homescreen shortcut installer with a Garlic icon and background, opening SaveMgr at `http://localhost:8082/`.
- Local-UI authorization checks for shortcut installation, with WebKit as the default launch mode.

### Improved
- TV mode prioritizes Save DB, USB import, USB backup and cloud restore.
- Replaced the TV Import screen’s file-upload controls with USB and cloud options.
- Reduced oversized controls and simplified the save list.
- Improved timestamp readability and layouts at 1080p and 720p.
- Added controller instructions and automatic scrolling to focused controls.

### Fixed
- Save DB’s origin check now accepts localhost on loopback connections, alongside the console’s IP address.
- Prevented duplicate X-button activation.
- Partial USB export failures are reported instead of appearing fully successful.
- Prevented the new Export tab and localized labels from overflowing desktop navigation.
- Fullscreen web apps require HTTPS, so the unavailable fullscreen option is disabled and rejected with guidance instead of installing a broken HTTP shortcut.

### Status
Source changes are complete. Browser and mocked USB tests passed. The release build was loaded successfully on a physical PS5, and WebKit shortcut installation and API validation were verified.
