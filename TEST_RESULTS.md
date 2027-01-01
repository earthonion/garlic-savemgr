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
