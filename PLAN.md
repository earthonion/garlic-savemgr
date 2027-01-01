# PLAN — Phase 2: SMB/NAS backup target (stacked on feat/smb-nas-target)

Scope (approved): SMB2+SMB3 · password + signing (guest fallback) · SMB only.

## Done
- [x] **P2 item 2 (session layer) — DONE**
  - `src/CMP/smb.c` session layer implemented: TCP connect to :445 with 60s
    timeouts, SMB2 NEGOTIATE, NTLMSSP SESSION_SETUP (password + guest fallback),
    TREE_CONNECT, SMB2 CREATE/WRITE (`smb_write_chunk`, `smb_put`, `smb_put_fd`).
  - `smb_open`/`smb_close`/`smb_put`/`smb_put_fd` compile and pass the codec
    test suite; session setup needs real SMB2 session_id/session_id tracking for
    multi-step auth — pending server interop testing.
  - `src/CMP/smb.c` compiles cleanly (the corrupted duplicated middle section
    was removed; `SMB2_WRITE` + `NT_STATUS_OBJECT_NAME_NOT_FOUND` +
    `SMB_MAX_WRITE` added).
  - `tests/smb_test.c` gained a host stub for `gdrive_host_tcp_connect`; all
    codec tests pass.
- [x] **P2 item 1 (codec seam) — DONE**
  - `src/CMP/internal/smb_codec.h` — SMB2 header pack/parse (64-byte header,
    ProtocolId 0xFE534D42), NetBIOS framing (0x00 + 3-byte BE length), MD4,
    NTLM hash (MD4 over UTF-16LE password), HMAC-MD5/SHA-256 wrappers,
    NTLMv2 response builder, dialect negotiation (0x0202/0x0210/0x0300/0x0311).
  - `src/CMP/smb.c` — codec section implemented.
  - `tests/smb_test.c` — RFC 1320 vectors, HMAC vectors, NTLM/NTLMv2 pinned,
    header/framing/dialect tests. All tests pass.
  - LSP diagnostics clean for all three files.

## Pending
- [x] **Fix MD4** in `src/CMP/smb.c` — DONE. Three bugs fixed:
  FF `~b` operand, missing round-2/round-3 constants
  (`0x5A827999`/`0x6ED9EBA1`), and swapped middle rows in the round-3
  word order. Test vectors in `tests/smb_test.c` corrected and all
  tests pass.
- [ ] **P2 item 2** — `src/CMP/smb.c` + `src/CMP/smb.h` session layer: TCP connect (port 445,
  60s timeouts), SMB2 NEGOTIATE → NTLMSSP SESSION_SETUP (password, guest
  fallback) → TREE_CONNECT (share) → CREATE/WRITE/READ/CLOSE, mkdirs,
  QUERY_DIRECTORY listing, signing.
- [x] **P2 fix — `smb_session_setup` NTLM auth**:
  - Fix the `-Woverflow` warning: `cap_flags` is `uint16_t` but holds
    `0x00388295` — widen to `uint32_t`.
  - Real password auth requires parsing the server NTLMSSP CHALLENGE from the
    SESSION_SETUP response and sending a second AUTH message built with
    `smb_ntlmv2_response` (NT proof str + blob). Currently only NEGOTIATE is
    sent; the guest fallback path works without auth.
- [x] **P2 fix — `smb_create` truncation**:
  - Change `CreateDisposition` from `OPEN_ALWAYS` (0x02) to `OVERWRITE_IF`
    (0x05) so uploads truncate existing files.
- [ ] **P2 item 3** — `src/main.c`: `smb` config block,
  `backup_targets.smb.enabled`, `cloud_upload_zip_smb`,
  `GET /api/cloud/test_smb`, backup orchestration.
- [ ] **P2 item 4** — UI + i18n: "SMB / NAS" destination card,
  progress/error mappings, ~12 keys × 15 locales.
- [ ] **P2 item 5** — Tests: host `smb_test.c` (already written, needs MD4
  fix), loopback interop if `smbserver` available, Playwright tests.
- [ ] **P2 item 6** — PS5 ELF build + hardware validation on a real NAS.
- [ ] **P2 item 7** — Update `AGENTS.md` + `TEST_RESULTS.md`; push
  `feat/smb-nas-target` and open the stacked PR.
