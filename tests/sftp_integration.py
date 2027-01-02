#!/usr/bin/env python3
"""Real loopback interop test for src/CMP/sftp.c.

Tests against real OpenSSH sshd (when available):
  1. ecdsa-sha2-nistp256 + hmac-sha2-256-etm@openssh.com + aes256-ctr
  2. rsa-sha2-256 + hmac-sha2-256 (non-EtM) + aes128-ctr
  3. rsa-sha2-512 + hmac-sha2-256-etm@openssh.com + aes192-ctr
  4. Exact ssh-keygen -lf fingerprint match and mismatch rejection

When run as non-root, OpenSSH sshd cannot read /etc/shadow, so auth stops
at USERAUTH_FAILURE ("SFTP authentication failed (allowed: ...)") after
completing the entire encrypted transport, KEX, host-key verification, and
password USERAUTH_REQUEST.
"""
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

HARNESS_C = r"""
#include "sftp.h"
#include "gdrive_direct.h"
#include <arpa/inet.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int gdrive_host_tcp_connect(const char *host, int port, char *err, size_t err_sz) {
    struct addrinfo hints = {0}, *res = NULL;
    char pbuf[16];
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    snprintf(pbuf, sizeof(pbuf), "%d", port);
    if (getaddrinfo(host, pbuf, &hints, &res) != 0) {
        snprintf(err, err_sz, "resolve failed");
        return -1;
    }
    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0 || connect(fd, res->ai_addr, res->ai_addrlen) < 0) {
        if (fd >= 0) close(fd);
        freeaddrinfo(res);
        snprintf(err, err_sz, "connect failed");
        return -1;
    }
    freeaddrinfo(res);
    return fd;
}

int main(int argc, char **argv) {
    if (argc < 5) {
        fprintf(stderr, "usage: %s host port user expect_fp [pass [upload_path]]\n", argv[0]);
        return 2;
    }
    sftp_config_t cfg = {0};
    snprintf(cfg.host, sizeof(cfg.host), "%s", argv[1]);
    cfg.port = atoi(argv[2]);
    snprintf(cfg.user, sizeof(cfg.user), "%s", argv[3]);
    snprintf(cfg.pass, sizeof(cfg.pass), "%s", argc > 5 ? argv[5] : "wrong-test-password");
    char err[512] = {0};
    sftp_session_t *s = sftp_open(&cfg, argv[4], err, sizeof(err));
    if (!s) {
        printf("OPEN_ERR %s\n", err);
        return 1;
    }
    char fp[128] = {0};
    sftp_fingerprint(s, fp, sizeof(fp));
    if (argc > 6) {
        /* Upload mode: deterministic 1 MiB payload, verified host-side. */
        size_t n = 1u << 20;
        unsigned char *buf = malloc(n);
        if (!buf) {
            printf("PUT_ERR alloc failed\n");
            sftp_close(s);
            return 1;
        }
        for (size_t i = 0; i < n; i++)
            buf[i] = (unsigned char)((i * 31u + (i >> 8)) & 0xffu);
        int rc = sftp_put(s, argv[6], (const char *)buf, n, err, sizeof(err));
        if (rc == 0) printf("PUT_OK %s %zu\n", fp, n);
        else printf("PUT_ERR %s\n", err);
        free(buf);
        sftp_close(s);
        return rc;
    }
    printf("OPEN_OK %s\n", fp);
    sftp_close(s);
    return 0;
}
"""


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def key_fingerprint(pub_path):
    out = subprocess.check_output(["ssh-keygen", "-lf", pub_path, "-E", "sha256"]).decode()
    for tok in out.split():
        if tok.startswith("SHA256:"):
            return tok
    raise RuntimeError(f"no SHA256 fingerprint in: {out!r}")


def run_case(harness, tmpdir, name, key_type, key_bits, hk_alg, cipher, mac, expect_fp=None):
    port = free_port()
    key_path = os.path.join(tmpdir, f"hk_{name}")
    cfg_path = os.path.join(tmpdir, f"sshd_{name}.conf")
    cmd = ["ssh-keygen", "-q", "-t", key_type, "-N", "", "-f", key_path]
    if key_bits:
        cmd += ["-b", str(key_bits)]
    subprocess.check_call(cmd)
    actual_fp = key_fingerprint(key_path + ".pub")

    cfg = "\n".join([
        f"Port {port}",
        "ListenAddress 127.0.0.1",
        f"HostKey {key_path}",
        f"HostKeyAlgorithms {hk_alg}",
        "KexAlgorithms curve25519-sha256",
        f"Ciphers {cipher}",
        f"MACs {mac}",
        "PasswordAuthentication yes",
        "KbdInteractiveAuthentication no",
        "PubkeyAuthentication no",
        "UsePAM no",
        "PidFile none",
        "StrictModes no",
        "LogLevel ERROR",
        f"AuthorizedKeysFile {tmpdir}/no_auth_keys",
        "",
    ])
    with open(cfg_path, "w") as f:
        f.write(cfg)

    sshd_bin = shutil.which("sshd")
    assert sshd_bin, "sshd not available"
    sshd = subprocess.Popen(
        [sshd_bin, "-D", "-e", "-f", cfg_path],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        if not wait_port(port):
            _, err = sshd.communicate(timeout=2)
            raise RuntimeError(f"sshd ({name}) did not start: {err.decode(errors='replace')}")
        fp_arg = expect_fp if expect_fp is not None else actual_fp
        res = subprocess.run(
            [harness, "127.0.0.1", str(port), os.environ.get("USER", "nobody"), fp_arg],
            capture_output=True,
            text=True,
            timeout=10,
        )
        out = res.stdout.strip()
        if expect_fp is not None and expect_fp != actual_fp:
            assert "Host-key fingerprint mismatch" in out, f"{name}: expected mismatch, got {out!r}"
            assert actual_fp in out, f"{name}: expected actual fp {actual_fp} in {out!r}"
            print(f"ok  {name}: mismatch properly rejected ({actual_fp})")
        else:
            # Reaching USERAUTH_FAILURE proves banner, KEX, host-key verify,
            # NEWKEYS, encryption, MAC, SERVICE_REQUEST, and USERAUTH_REQUEST all succeeded!
            assert "SFTP authentication failed (allowed:" in out, f"{name}: unexpected output: {out!r} / {res.stderr!r}"
            print(f"ok  {name}: sshd interop verified ({hk_alg}, {cipher}, {mac}, {actual_fp})")
    finally:
        sshd.terminate()
        try:
            sshd.wait(timeout=3)
        except subprocess.TimeoutExpired:
            sshd.kill()


def run_multi_hostkey_case(harness, tmpdir):
    """Regression test for RFC 4253 §7.1 client-preference negotiation:
    server advertises rsa-sha2-512 first and aes128-ctr/non-EtM first, while
    client prefers ecdsa-sha2-nistp256, aes256-ctr, and EtM."""
    port = free_port()
    ec_key = os.path.join(tmpdir, "hk_multi_ec")
    rsa_key = os.path.join(tmpdir, "hk_multi_rsa")
    cfg_path = os.path.join(tmpdir, "sshd_multi.conf")
    subprocess.check_call(["ssh-keygen", "-q", "-t", "ecdsa", "-b", "256", "-N", "", "-f", ec_key])
    subprocess.check_call(["ssh-keygen", "-q", "-t", "rsa", "-b", "2048", "-N", "", "-f", rsa_key])
    ec_fp = key_fingerprint(ec_key + ".pub")

    cfg = "\n".join([
        f"Port {port}",
        "ListenAddress 127.0.0.1",
        f"HostKey {rsa_key}",
        f"HostKey {ec_key}",
        "HostKeyAlgorithms rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256",
        "KexAlgorithms curve25519-sha256",
        "Ciphers aes128-ctr,aes256-ctr",
        "MACs hmac-sha2-256,hmac-sha2-256-etm@openssh.com",
        "PasswordAuthentication yes",
        "KbdInteractiveAuthentication no",
        "PubkeyAuthentication no",
        "UsePAM no",
        "PidFile none",
        "StrictModes no",
        "LogLevel ERROR",
        f"AuthorizedKeysFile {tmpdir}/no_auth_keys",
        "",
    ])
    with open(cfg_path, "w") as f:
        f.write(cfg)

    sshd_bin = shutil.which("sshd")
    assert sshd_bin, "sshd not available"
    sshd = subprocess.Popen(
        [sshd_bin, "-D", "-e", "-f", cfg_path],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        if not wait_port(port):
            _, err = sshd.communicate(timeout=2)
            raise RuntimeError(f"sshd (multi) did not start: {err.decode(errors='replace')}")
        res = subprocess.run(
            [harness, "127.0.0.1", str(port), os.environ.get("USER", "nobody"), ec_fp],
            capture_output=True,
            text=True,
            timeout=10,
        )
        out = res.stdout.strip()
        assert "SFTP authentication failed (allowed:" in out, f"multi: unexpected output: {out!r} / {res.stderr!r}"
        print(f"ok  multi_client_order: RFC 4253 §7.1 client preference verified ({ec_fp})")
    finally:
        sshd.terminate()
        try:
            sshd.wait(timeout=3)
        except subprocess.TimeoutExpired:
            sshd.kill()


def run_rekey_case(harness):
    """Forced-rekey interop against the long-running rekey sshd
    (127.0.0.1:2222, RekeyLimit 16K): upload a deterministic 1 MiB file to
    /share/rekey.bin and verify it byte-for-byte through its host-side
    mirror /tmp/rekey-share/rekey.bin. The 16 KiB rekey limit means the
    server initiates ~64 rekeys during the transfer; the client must handle
    every server KEXINIT mid-stream. Skipped when the sshd is not running."""
    port = 2222
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=2):
            pass
    except OSError:
        print("skip forced_rekey: no sshd on 127.0.0.1:2222")
        return
    remote = "/share/rekey.bin"
    local = os.path.join(tempfile.gettempdir(), "rekey-share", "rekey.bin")
    # Remove any stale mirror from a previous run so a failed upload cannot
    # be mistaken for a successful read-back.
    try:
        os.unlink(local)
    except FileNotFoundError:
        pass
    res = subprocess.run(
        [harness, "127.0.0.1", str(port), "rekey", "", "rekey-test-only", remote],
        capture_output=True, text=True, timeout=120,
    )
    out = res.stdout.strip()
    if not out.startswith("PUT_OK "):
        raise AssertionError(f"forced_rekey: upload failed: {out!r} / {res.stderr!r}")
    fp = out.split()[1]
    payload = bytes(((i * 31 + (i >> 8)) & 0xFF) for i in range(1 << 20))
    data = None
    end = time.time() + 10
    while time.time() < end:
        try:
            with open(local, "rb") as f:
                data = f.read()
            break
        except OSError:
            time.sleep(0.1)
    if data is None:
        raise AssertionError(f"forced_rekey: {local} never appeared")
    if len(data) != len(payload):
        raise AssertionError(f"forced_rekey: size {len(data)} != {len(payload)}")
    if data != payload:
        raise AssertionError("forced_rekey: uploaded file differs from payload")
    print(f"ok  forced_rekey: 1 MiB uploaded via {fp} "
          f"(RekeyLimit 16K), byte-identical read-back")


def main():
    if not shutil.which("sshd") or not shutil.which("ssh-keygen"):
        print("skip: sshd or ssh-keygen not available")
        return 0
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with tempfile.TemporaryDirectory() as tmpdir:
        cpath = os.path.join(tmpdir, "harness.c")
        harness = os.path.join(tmpdir, "harness")
        with open(cpath, "w") as f:
            f.write(HARNESS_C)
        subprocess.check_call([
            "cc", "-D_DEFAULT_SOURCE", "-std=gnu11",
            "-fsanitize=address,undefined", "-g",
            "-I" + os.path.join(root, "src"),
            "-I" + os.path.join(root, "src", "CMP"),
            "-I" + os.path.join(root, "third_party", "bearssl", "inc"),
            cpath,
            os.path.join(root, "src", "CMP", "sftp.c"),
            os.path.join(root, "build", "libbearssl.a"),
            "-o", harness,
        ])
        run_case(harness, tmpdir, "ecdsa_etm", "ecdsa", 256,
                 "ecdsa-sha2-nistp256", "aes256-ctr", "hmac-sha2-256-etm@openssh.com")
        run_case(harness, tmpdir, "rsa256_std", "rsa", 2048,
                 "rsa-sha2-256", "aes128-ctr", "hmac-sha2-256")
        run_case(harness, tmpdir, "rsa512_etm", "rsa", 2048,
                 "rsa-sha2-512", "aes192-ctr", "hmac-sha2-256-etm@openssh.com")
        run_multi_hostkey_case(harness, tmpdir)
        run_case(harness, tmpdir, "bad_fp", "ecdsa", 256,
                 "ecdsa-sha2-nistp256", "aes256-ctr", "hmac-sha2-256-etm@openssh.com",
                 expect_fp="SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
        run_rekey_case(harness)
    print("sftp_integration (sshd): all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
