# Test Results Log

---

## 2027-01-01 — Phase 1 SFTP Implementation & Verification

### C Unit & Integration Tests (All Passed)
| Test | Status |
|------|--------|
| `tests/backup_retention_test.c` | passed |
| `tests/file_copy_test.c` | passed |
| `tests/json_escape_test.c` | passed |
| `tests/json_file_list_test.c` | passed |
| `tests/url_query_test.c` | passed |
| `tests/chives_zip_test.c` | passed |
| `tests/second_layer_test.c` | passed |
| `tests/garlicsaves_test.c` | passed |
| `tests/sftp_test.c` (`-Wall -Wextra`, BearSSL, RFC 4253 `ssh-rsa` + `rsa-sha2-256` + `rsa-sha2-512` + `ecdsa-sha2-nistp256`) | passed |
| `tests/sftp_test.c` (ASan/UBSan) | passed |
| End-to-end SFTP v3 loopback test (`sftp_open`, `sftp_fingerprint`, `sftp_mkdirs`, `sftp_put` 0B/100B, `sftp_put_fd` 5 MiB + `WINDOW_ADJUST`, `sftp_list` JSON escaping, ASan/UBSan) | passed |

### Python Tests (All Passed)
| Test | Status |
|------|--------|
| `tests/mounted_zip.py` | passed |
| `tests/sftp_integration.py` (OpenSSH 10.6p2 `sshd`: ECDSA+EtM, RSA-SHA2-256+HMAC, RSA-SHA2-512+EtM, bad fingerprint rejection) | passed |

### i18n Syntax Check
- `node --check src/i18n/*.js`: all 15 locale files valid (`+12` SFTP keys each, minimal diffs).

### UI Tests (Playwright)
- **39/39 passed (15.0s)**
- Includes new SFTP settings/save/fingerprint/host-key-reset and error/progress-label tests.
- Fixed the pre-existing race condition in `automatic-backup format defaults to encrypted and survives save` (waited for the settings reload GET response after Save before selecting the next format).

### PS5 Payload ELF Build
- **Not run in sandbox**: `/opt/ps5-payload-sdk` is outside the sandbox mount, and `build/libbearssl.a` on disk is currently a host Linux x86-64 archive. Run `make clean` (or remove `build/bearssl` and `build/libbearssl.a`) before `make PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk` so BearSSL is rebuilt with `prospero-clang`.

### Summary
- All host C, Python, ASan/UBSan, OpenSSH `sshd`, SFTP v3 loopback, i18n, and Playwright tests passed (39/39 UI tests, 0 failures).
- Pending: PS5 ELF cross-compile and real PS5 hardware validation.

### Android Tests
- **Not run** — out of scope for Phase 1.

---

## 2027-01-02 — Full Re-run After SFTP Rekey Support (feat/sftp-backup-target)

All host tests re-run from a clean state after the rekey commit (`fedd402 Add rekey support to sftp.c`).

### C Unit Tests (All Passed)
| Test | Status |
|------|--------|
| `tests/backup_retention_test.c` | passed |
| `tests/file_copy_test.c` | passed |
| `tests/json_escape_test.c` | passed |
| `tests/json_file_list_test.c` | passed |
| `tests/url_query_test.c` | passed |
| `tests/chives_zip_test.c` (+ `src/CMP/metadata_layout.c`) | passed |
| `tests/second_layer_test.c` | passed |
| `tests/garlicsaves_test.c` (`-DGS_FOLDER=/tmp/gs_test`) | passed |
| `tests/sftp_test.c` (`-Wall -Wextra`, BearSSL) | passed |
| `tests/sftp_test.c` (ASan/UBSan) | passed |

Notes:
- `tests/chives_zip_test.c` now also links `src/CMP/metadata_layout.c` (the AGENTS.md
  command line is stale — it omits that file and fails to link with
  `undefined reference to garlic_legacy_autosize`).
- `tests/garlicsaves_test.c` requires `GS_FOLDER` to exist (`mkdir -p /tmp/gs_test`);
  without it the fixture `fopen` fails and the test aborts.

### Python Tests (All Passed)
| Test | Status |
|------|--------|
| `tests/mounted_zip.py` | passed |
| `tests/stale_mount.py` | passed |
| `tests/decrypted_export.py` | passed |
| `tests/sftp_integration.py` (OpenSSH 10.6p2 `sshd`: ECDSA+EtM, RSA-SHA2-256+HMAC, RSA-SHA2-512+EtM, RFC 4253 §7.1 client preference order, bad-fingerprint rejection) | passed |

`tests/plugin_parity.py` not run — requires an external Save Garage checkout path argument.

### i18n Syntax Check
- `node --check src/i18n/*.js`: all 15 locale files valid.

### UI Tests (Playwright)
- **53/53 passed (19.4s)** — includes the SFTP settings/fingerprint/host-key-reset,
  merged FTP/SFTP card, and progress-label tests.

### Not Run
- PS5 payload ELF cross-compile (`prospero-clang`) — SDK not available on this host.
- Android Gradle build/tests — out of scope.

### Gap: rekey has no dedicated test
- PLAN items 5 and 7 call for a rekey unit test and a forced-rekey integration check,
  but `tests/sftp_test.c` and `tests/sftp_integration.py` contain **no rekey/KEXINIT
  test** (verified by grep). The `ssh_rekey()` path is therefore exercised only
  incidentally, if at all — a real `sshd` rekey fires only after ~1 GiB or a time
  limit, neither of which the loopback tests trigger.
- The rekey implementation compiles clean (`-Wall -Wextra`) and all existing SFTP
  tests pass with it in place, but rekey correctness is **not yet verified by tests**.

---

## 2027-01-02 (later) — Rekey Unit Test Added; Two ssh_rekey() Bugs Found & Fixed

### New test: `tests/sftp_rekey_test.c` (PLAN item 5)
- Includes `sftp.c` directly to reach the static `ssh_rekey()`, and drives it
  **twice** against an in-process mock SSH server over a socketpair (fixed
  ecdsa-sha2-nistp256 host key, real ECDSA signatures over each exchange hash,
  fresh ephemeral X25519 keys per round).
- Verifies: both rounds complete without error; fresh A–F vectors derived each
  round and all differ between rounds; the client applies exactly the vectors
  the server derived (round-2 traffic is MAC-verified under the new keys);
  `session_id` from the initial KEX is preserved (reused, not replaced).
- Result: **passed** (plain, ASan/UBSan, and 5 consecutive runs — keys are
  randomised per run).
- Run with:
  `cc -D_DEFAULT_SOURCE -std=gnu11 -Wall -Wextra -Isrc -Isrc/CMP -Ithird_party/bearssl/inc tests/sftp_rekey_test.c build/libbearssl.a -lpthread -o /tmp/sftp_rekey && /tmp/sftp_rekey`

### Bugs found by the new test (both in `ssh_rekey()`, both fixed)
1. **I_C length wrong**: the exchange hash used `w.len` after `w` had been
   re-initialised for the ECDH_INIT packet, hashing the client KEXINIT as 37
   bytes instead of its real length. Fixed by capturing `ic_len` before reuse.
2. **I_S length wrong**: `plen` was overwritten by the ECDH_REPLY read before
   the exchange hash, hashing the server KEXINIT with the reply's length.
   Fixed by capturing `is_len` after the copy into `is_buf`.
- Both mirror the correct `ic_len`/`is_len` captures already present in
  `ssh_kex()`. Before the fix the test failed with
  "ECDSA host-key signature verification failed"; after, it passes.
- Implication: the rekey path shipped in `fedd402` would have failed against
  any real server — it had never been exercised end-to-end.

### Regression run after the sftp.c fix
| Test | Status |
|------|--------|
| `tests/sftp_test.c` (plain + ASan/UBSan) | passed |
| `tests/sftp_rekey_test.c` (plain + ASan/UBSan + 5x repeat) | passed |
| `tests/sftp_integration.py` (OpenSSH 10.6p2 sshd, 5 checks) | passed |

### Still open (PLAN items 3 and 7 wording)
- Item 3: `ssh_kex()` does not literally call `ssh_rekey()`; it performs the
  initial exchange and derives A–F inline (sets `session_id = H`). Functionally
  equivalent; refactoring was not done.
- Item 7: the sshd loopback still does **not** force a mid-session rekey
  (`RekeyLimit`); rekey coverage is the C unit test above.

---

## 2027-01-02 (later) — Forced-Rekey Integration Test Added; Two More Rekey Bugs Found & Fixed

### New test: forced mid-session rekey against real OpenSSH `sshd` (PLAN item 7)
- `tests/sftp_integration.py` now logs in to the long-running `sshd` on
  `127.0.0.1:2222` (`rekey` / `rekey-test-only`, `RekeyLimit 16K`), uploads a
  deterministic 1 MiB payload to `/share/rekey.bin`, and compares the file
  byte-for-byte via its host-side mirror `/tmp/rekey-share/rekey.bin`
  (stale mirror removed before upload). The 16 KiB rekey limit forces the
  server to initiate ~64 rekeys during the transfer.
- The test is skipped if nothing is listening on port 2222; no download
  function was added to `sftp.c`.
- Result: **passed** —
  `ok  forced_rekey: 1 MiB uploaded via SHA256:1iKfrK+adnzLH7Y+W7Nrhkz4mE5LYmTAQopiqwNIPY0 (RekeyLimit 16K), byte-identical read-back`
- Full `python3 tests/sftp_integration.py` run (ASan/UBSan harness): **all 6
  checks passed** — `ecdsa_etm`, `rsa256_std`, `rsa512_etm`,
  `multi_client_order`, `bad_fp`, `forced_rekey`.

### Bugs found by the new test (both fixed)
1. **Server KEXINIT length hardcoded to 4096 on mid-session rekey**: the
   provided-KEXINIT branch in `ssh_rekey()` set `plen = 4096` instead of the
   actual payload length, corrupting the exchange hash and failing with
   `ECDSA host-key signature verification failed`. Fixed by passing the real
   payload length from `ssh_recv_app_pkt()` into `ssh_rekey()`.
2. **Key derivation used `H` instead of `session_id`**: `sftp_derive_hash()`
   hashed `K || H || letter || H`, which is only correct on the initial KEX
   (`H == session_id`). RFC 4253 §7.2 requires the original session identifier,
   so post-NEWKEYS traffic failed MAC verification (`SSH MAC verification
   failed`). `sftp_derive_hash()` now takes both `H` and `session_id`; the
   initial `ssh_kex()`, rekey path, `tests/sftp_test.c` vectors, and the
   `tests/sftp_rekey_test.c` mock server were updated accordingly.

### Regression run after the fixes
| Test | Status |
|------|--------|
| `tests/sftp_test.c` (`-Wall -Wextra`, plain) | passed |
| `tests/sftp_rekey_test.c` (`-Wall -Wextra`, plain) | passed |
| `tests/sftp_integration.py` (OpenSSH 10.6p2 sshd, ASan/UBSan, 6 checks incl. `forced_rekey`) | passed |

### PLAN status
- Item 7 is now **complete**: real `sshd` forced-rekey interop verified
  end-to-end in addition to the unit test.
- Item 3 deviation remains as noted above (`ssh_kex()` derives inline rather
  than calling `ssh_rekey()`; functionally equivalent).

---

## 2027-01-02 (final) — PS5 ELF Cross-compiled; Full Host Test Re-run

All work on the SFTP backup target is complete; this run produces the payload
ELF for real PS5 hardware testing.

### PS5 Payload ELF Build
- `make clean && make PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk` → `garlic-savemgr.elf`
  (v2.0.20, prospero-clang, **exit=0**).
- `make clean` run first so BearSSL is rebuilt with `prospero-clang` (the on-disk
  `build/libbearssl.a` was a host x86-64 archive — the known ABI-mismatch gotcha).
- One pre-existing benign warning: `variable 'g_lnc_saw_title' set but not used`
  (`src/main.c:4055`). No new warnings.

### C Unit Tests (All Passed, re-run from clean state)
| Test | Status |
|------|--------|
| `tests/backup_retention_test.c` | passed |
| `tests/file_copy_test.c` | passed |
| `tests/json_escape_test.c` | passed |
| `tests/json_file_list_test.c` | passed |
| `tests/url_query_test.c` | passed |
| `tests/chives_zip_test.c` (+ `src/CMP/metadata_layout.c`) | passed |
| `tests/second_layer_test.c` | passed |
| `tests/garlicsaves_test.c` (`-DGS_FOLDER=/tmp/gs_test`) | passed |
| `tests/sftp_test.c` (`-Wall -Wextra`, host-built BearSSL) | passed |
| `tests/sftp_rekey_test.c` (`-Wall -Wextra`) | passed |

Note: `build/libbearssl.a` is now a **PS5** archive after the cross-build; host
SFTP tests were linked against a separately built host BearSSL
(`/tmp/libbearssl-host.a`).

### Python Tests (All Passed)
| Test | Status |
|------|--------|
| `tests/mounted_zip.py` | passed |
| `tests/stale_mount.py` | passed |
| `tests/decrypted_export.py` | passed |
| `tests/sftp_integration.py` (OpenSSH sshd loopback, all 6 checks incl. `forced_rekey` @ RekeyLimit 16K) | passed |

### i18n Syntax Check
- `node --check src/i18n/*.js`: all 15 locale files valid.

### UI Tests (Playwright)
- **53/53 passed (19.1s)** — includes SFTP settings/fingerprint/host-key-reset,
  merged FTP/SFTP card, and progress-label tests.

### PS5 Hardware Validation
- **Passed** — the v2.0.20 ELF built above was loaded on a real PS5 and the
  SFTP backup target worked end-to-end (connect/test, backup round-trip,
  host-key TOFU).

### Summary
- PS5 ELF cross-compiled successfully; all host C, Python, sshd-loopback, i18n,
  and Playwright tests pass.
- Real PS5 hardware validation **passed** — the SFTP backup target is complete
  and verified on console hardware.
