#!/usr/bin/env python3
"""Static + mock-API server for `make ui-preview`.

Serves the generated preview directory and answers the /api/* routes the UI
fetches, so the settings card (and friends) render without a PS5 backend.
Run as:  python3 tests/preview_server.py <port> <doc-root>
"""
import http.server
import json
import socketserver
import sys

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8082
DOC = sys.argv[2] if len(sys.argv) > 2 else '.'

SAMPLE_CONFIG = {
    "enabled": True,
    "provider": "ftp",
    "watch_titles": [],
    "ftp": {
        "host": "192.168.1.50", "port": 21, "user": "ftpuser",
        "pass": "********", "remote_path": "/garlic-backups", "use_tls": False
    },
    "sftp": {
        "host": "192.168.1.50", "port": 22, "user": "sftpuser",
        "pass": "********", "remote_path": "/garlic-backups"
    },
    "google_drive": {
        "mode": "browser", "auth_mode": "oauth_refresh", "folder_id": "",
        "client_id": "", "client_secret": "********", "refresh_token": "********",
        "access_token": "********"
    },
    "backup_targets": {
        "local": {"enabled": False, "path": "/data/garlic/backups"},
        "usb": {"enabled": False, "path": "/mnt/usb0/garlic-backups"},
        "ftp": {"enabled": True},
        "sftp": {"enabled": True},
        "garlicsaves": {"enabled": False},
        "google_drive": {"enabled": False},
        "keep_last": 0
    },
    "auto_backup": {
        "auto_enabled": True, "poll_seconds": 5, "settle_seconds": 15,
        "decrypted": False, "both": False, "queue_for_browser_drive": True
    }
}

AUTO_STATUS = {
    "lnc_saw_title": False, "auto_enabled": True, "cloud_enabled": True,
    "config_error": "", "watcher_running": True, "current_title": "",
    "last_result": "", "pending_count": 0
}


def api_response(path):
    if path == '/api/settings/cloud':
        return {"config": SAMPLE_CONFIG}
    if path == '/api/settings/cloud/oauth':
        return {}
    if path == '/api/users':
        return {"users": [{"id": "18c60ea3", "name": "test-user"}]}
    if path == '/api/saves':
        return {"saves": []}
    if path == '/api/cloud/auto_status':
        return AUTO_STATUS
    if path == '/api/cloud/queue':
        return {"queue": []}
    if path == '/api/cloud/status':
        return {"drive_mode": "browser", "host": "192.168.1.50", "port": 21}
    if path == '/api/cloud/test_ftp':
        return {"ok": True, "host": "192.168.1.50", "port": 21,
                "message": "FTP control login and passive data port OK"}
    if path == '/api/cloud/test_sftp':
        return {"ok": True, "host": "192.168.1.50", "port": 22,
                "fingerprint": "SHA256:u3/9mZ7a2sQ9vQ1nG6x0kR3jT8wL5cD1eF4gH7iJ8kL9",
                "message": "SFTP login and host-key check OK"}
    if path.startswith('/api/cloud/garlicsaves/'):
        return {"ok": True}
    return {"ok": True}


class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=DOC, **kwargs)

    def _send_json(self, obj):
        body = json.dumps(obj).encode('utf-8')
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split('?')[0]
        if path.startswith('/api/'):
            self._send_json(api_response(path))
            return
        super().do_GET()

    def do_POST(self):
        length = int(self.headers.get('Content-Length') or 0)
        if length:
            self.rfile.read(length)
        self._send_json({"ok": True})

    def log_message(self, format, *args):
        pass


if __name__ == '__main__':
    with socketserver.TCPServer(("", PORT), Handler) as httpd:
        print(f"UI preview (mock API): http://127.0.0.1:{PORT}/")
        httpd.serve_forever()
