#!/usr/bin/env python3
"""Zero-dependency Wi-Fi LAN file & clipboard transfer server for LocalShare."""

from __future__ import annotations

import argparse
import datetime as dt
import functools
import hashlib
import hmac
import http.cookies
import http.server
import io
import json
import mimetypes
import os
import re
import secrets
import socket
import socketserver
import sys
import tempfile
import threading
import urllib.parse
import webbrowser
import zipfile
from pathlib import Path
from typing import Any

VERSION = "1.0.0"
ROOT_DIR = Path(__file__).resolve().parent
WEB_DIR = ROOT_DIR / "web"
DEFAULT_SHARED_DIR = ROOT_DIR / "shared_files"
DIST_DIR = ROOT_DIR / "dist"

MAX_UPLOAD_BYTES = 500 * 1024 * 1024  # 500 MB safety cap per file
MAX_CLIP_BYTES = 256 * 1024
CHUNK_SIZE = 64 * 1024

IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg"}

RELEASE_FILES = (
    "README.md",
    "LICENSE",
    "server.py",
    ".gitignore",
    "web/index.html",
    "web/styles.css",
    "web/qr.js",
    "web/app.js",
    "tests/test_localshare.py",
)


def detect_lan_ip() -> str:
    """Return the active local network IPv4 address without sending packets."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            ip = sock.getsockname()[0]
            if ip and not ip.startswith("127."):
                return str(ip)
    except OSError:
        pass
    return "127.0.0.1"


def sanitize_filename(raw_name: str) -> str:
    """Sanitize a client-supplied filename into a safe single-segment filename."""
    decoded = urllib.parse.unquote(raw_name or "").strip()
    # Replace backslashes too so Windows client paths cannot escape
    base = Path(decoded.replace("\\", "/")).name
    base = re.sub(r"[\x00-\x1f\x7f]+", "", base).strip()
    base = base.lstrip(".")
    if not base or base in (".", ".."):
        return f"upload-{secrets.token_hex(4)}.bin"
    return base[:180]


def unique_target_path(shared_dir: Path, filename: str) -> Path:
    """Return a non-colliding file path strictly inside shared_dir."""
    clean = sanitize_filename(filename)
    candidate = shared_dir / clean
    if not candidate.exists():
        return candidate

    stem = Path(clean).stem or "file"
    suffix = Path(clean).suffix
    for idx in range(1, 1000):
        numbered = shared_dir / f"{stem} ({idx}){suffix}"
        if not numbered.exists():
            return numbered
    return shared_dir / f"{stem}-{secrets.token_hex(4)}{suffix}"


def resolve_shared_file(shared_dir: Path, requested_name: str) -> Path | None:
    """Resolve an existing file strictly inside shared_dir, returning None if unsafe or missing."""
    decoded = urllib.parse.unquote(requested_name or "")
    if not decoded or "/" in decoded or "\\" in decoded or decoded.startswith("."):
        return None
    root_resolved = shared_dir.resolve()
    target = (shared_dir / decoded).resolve()
    if target.parent != root_resolved or not target.is_file():
        return None
    return target


class ShareContext:
    """Shared state across request threads (shared folder, clips, optional PIN)."""

    def __init__(
        self,
        shared_dir: Path,
        lan_url: str,
        pin: str | None = None,
    ) -> None:
        self.shared_dir = shared_dir
        self.shared_dir.mkdir(parents=True, exist_ok=True)
        self.lan_url = lan_url
        self.pin = pin.strip() if pin else None
        self._auth_secret = secrets.token_bytes(32)
        self._lock = threading.Lock()
        self.clips: list[dict[str, Any]] = [
            {
                "id": "welcome",
                "text": f"LocalShare ready at {lan_url}",
                "createdAt": dt.datetime.now().strftime("%H:%M:%S"),
            }
        ]

    def expected_cookie_token(self) -> str:
        if not self.pin:
            return ""
        return hmac.new(
            self._auth_secret, self.pin.encode("utf-8"), hashlib.sha256
        ).hexdigest()

    def verify_pin(self, candidate: str) -> bool:
        if not self.pin:
            return True
        return hmac.compare_digest(candidate.strip(), self.pin)

    def is_authenticated(self, cookie_header: str | None, pin_header: str | None) -> bool:
        if not self.pin:
            return True
        if pin_header and self.verify_pin(pin_header):
            return True
        if cookie_header:
            jar = http.cookies.SimpleCookie()
            try:
                jar.load(cookie_header)
            except http.cookies.CookieError:
                return False
            morsel = jar.get("localshare_auth")
            if morsel and hmac.compare_digest(morsel.value, self.expected_cookie_token()):
                return True
        return False

    def list_files(self) -> list[dict[str, Any]]:
        entries: list[dict[str, Any]] = []
        with self._lock:
            for item in sorted(
                self.shared_dir.iterdir(),
                key=lambda p: p.stat().st_mtime if p.exists() else 0,
                reverse=True,
            ):
                if not item.is_file() or item.name.startswith("."):
                    continue
                stat = item.stat()
                entries.append(
                    {
                        "name": item.name,
                        "size": stat.st_size,
                        "modifiedAt": dt.datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M"),
                        "isImage": item.suffix.lower() in IMAGE_EXTENSIONS,
                    }
                )
        return entries

    def add_clip(self, text: str) -> dict[str, Any]:
        cleaned = text.strip()
        if not cleaned:
            raise ValueError("Clip text cannot be empty")
        clip = {
            "id": secrets.token_hex(6),
            "text": cleaned,
            "createdAt": dt.datetime.now().strftime("%H:%M:%S"),
        }
        with self._lock:
            self.clips.insert(0, clip)
            self.clips = self.clips[:30]
        return clip

    def list_clips(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self.clips)

    def delete_clip(self, clip_id: str) -> bool:
        with self._lock:
            before = len(self.clips)
            self.clips = [c for c in self.clips if c["id"] != clip_id]
            return len(self.clips) != before


class LocalShareHandler(http.server.SimpleHTTPRequestHandler):
    """Serve the LocalShare web UI and LAN file/clipboard transfer APIs."""

    context: ShareContext

    def __init__(self, *args: Any, context: ShareContext, **kwargs: Any) -> None:
        self.context = context
        super().__init__(*args, **kwargs)

    def _require_auth(self) -> bool:
        ok = self.context.is_authenticated(
            self.headers.get("Cookie"),
            self.headers.get("X-LocalShare-Pin"),
        )
        if not ok:
            self._send_json(401, {"error": "PIN authentication required"})
        return ok

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/api/health":
            self._send_json(200, {"status": "ok", "app": "LocalShare", "version": VERSION})
            return

        if path == "/api/info":
            authed = self.context.is_authenticated(
                self.headers.get("Cookie"),
                self.headers.get("X-LocalShare-Pin"),
            )
            self._send_json(
                200,
                {
                    "app": "LocalShare",
                    "version": VERSION,
                    "lanUrl": self.context.lan_url,
                    "pinRequired": bool(self.context.pin),
                    "authenticated": authed,
                    "sharedDir": str(self.context.shared_dir),
                },
            )
            return

        if path == "/api/files":
            if not self._require_auth():
                return
            self._send_json(200, {"files": self.context.list_files()})
            return

        if path == "/api/files-zip":
            if not self._require_auth():
                return
            self._send_all_files_zip()
            return

        if path.startswith("/api/files/"):
            if not self._require_auth():
                return
            requested_name = path[len("/api/files/") :]
            target = resolve_shared_file(self.context.shared_dir, requested_name)
            if not target:
                self._send_json(404, {"error": "File not found"})
                return
            qs = urllib.parse.parse_qs(parsed.query)
            inline = qs.get("inline", ["0"])[0] == "1"
            self._stream_file_download(target, inline=inline)
            return

        if path == "/api/clipboard":
            if not self._require_auth():
                return
            self._send_json(200, {"clips": self.context.list_clips()})
            return

        super().do_GET()

    def do_POST(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/api/auth":
            body = self._read_json_body(MAX_CLIP_BYTES)
            if body is None:
                return
            pin_val = str(body.get("pin", ""))
            if not self.context.verify_pin(pin_val):
                self._send_json(403, {"error": "Incorrect PIN"})
                return
            token = self.context.expected_cookie_token()
            payload = json.dumps({"authenticated": True}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            if token:
                self.send_header(
                    "Set-Cookie",
                    f"localshare_auth={token}; Path=/; HttpOnly; SameSite=Lax",
                )
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return

        if parsed.path == "/api/clipboard":
            if not self._require_auth():
                return
            body = self._read_json_body(MAX_CLIP_BYTES)
            if body is None:
                return
            try:
                clip = self.context.add_clip(str(body.get("text", "")))
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
                return
            self._send_json(201, {"clip": clip})
            return

        self._send_json(404, {"error": "Endpoint not found"})

    def do_PUT(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path != "/api/files":
            self._send_json(404, {"error": "Endpoint not found"})
            return
        if not self._require_auth():
            return

        try:
            content_length = int(self.headers.get("Content-Length", "-1"))
        except ValueError:
            self._send_json(400, {"error": "Invalid Content-Length"})
            return

        if content_length < 0 or content_length > MAX_UPLOAD_BYTES:
            self._send_json(413, {"error": "File size exceeds 500 MB limit or missing length"})
            return

        raw_name = self.headers.get("X-Filename", "upload.bin")
        with self.context._lock:
            target = unique_target_path(self.context.shared_dir, raw_name)
            fd, tmp_path = tempfile.mkstemp(
                dir=str(self.context.shared_dir), prefix=".part-"
            )
            try:
                remaining = content_length
                with os.fdopen(fd, "wb") as out_f:
                    while remaining > 0:
                        chunk = self.rfile.read(min(CHUNK_SIZE, remaining))
                        if not chunk:
                            raise IOError("Unexpected EOF during file upload")
                        out_f.write(chunk)
                        remaining -= len(chunk)
                os.replace(tmp_path, target)
            except Exception as exc:
                if os.path.exists(tmp_path):
                    os.unlink(tmp_path)
                self._send_json(400, {"error": str(exc)})
                return

        stat = target.stat()
        self._send_json(
            201,
            {
                "file": {
                    "name": target.name,
                    "size": stat.st_size,
                    "isImage": target.suffix.lower() in IMAGE_EXTENSIONS,
                }
            },
        )

    def do_DELETE(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        if not self._require_auth():
            return

        if parsed.path.startswith("/api/files/"):
            name = parsed.path[len("/api/files/") :]
            target = resolve_shared_file(self.context.shared_dir, name)
            if not target:
                self._send_json(404, {"error": "File not found"})
                return
            target.unlink()
            self._send_json(200, {"deleted": target.name})
            return

        if parsed.path.startswith("/api/clipboard/"):
            clip_id = parsed.path[len("/api/clipboard/") :]
            if self.context.delete_clip(clip_id):
                self._send_json(200, {"deleted": clip_id})
            else:
                self._send_json(404, {"error": "Clip not found"})
            return

        self._send_json(404, {"error": "Endpoint not found"})

    def _read_json_body(self, max_bytes: int) -> dict[str, Any] | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"error": "Invalid Content-Length"})
            return None
        if length <= 0 or length > max_bytes:
            self._send_json(400, {"error": "Request body size out of bounds"})
            return None
        try:
            raw = self.rfile.read(length)
            parsed = json.loads(raw.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("JSON body must be an object")
            return parsed
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            self._send_json(400, {"error": str(exc)})
            return None

    def _stream_file_download(self, target: Path, inline: bool = False) -> None:
        mime, _ = mimetypes.guess_type(str(target))
        content_type = mime or "application/octet-stream"
        disp = "inline" if inline else "attachment"
        encoded_name = urllib.parse.quote(target.name)
        size = target.stat().st_size

        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header(
            "Content-Disposition",
            f"{disp}; filename*=UTF-8''{encoded_name}",
        )
        self.send_header("Content-Length", str(size))
        self.end_headers()

        with target.open("rb") as f:
            while True:
                chunk = f.read(CHUNK_SIZE)
                if not chunk:
                    break
                self.wfile.write(chunk)

    def _send_all_files_zip(self) -> None:
        files = self.context.list_files()
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for meta in files:
                fpath = self.context.shared_dir / meta["name"]
                if fpath.is_file():
                    zf.write(fpath, arcname=meta["name"])
        data = buf.getvalue()
        self.send_response(200)
        self.send_header("Content-Type", "application/zip")
        self.send_header("Content-Disposition", 'attachment; filename="localshare-bundle.zip"')
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _send_json(self, status: int, data: Any) -> None:
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def end_headers(self) -> None:
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def log_message(self, format: str, *args: object) -> None:
        return


class ReusableHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def create_server(
    host: str = "0.0.0.0",
    port: int = 8790,
    shared_dir: Path = DEFAULT_SHARED_DIR,
    pin: str | None = None,
) -> tuple[ReusableHTTPServer, ShareContext]:
    """Create and bind the LocalShare HTTP server."""
    if not WEB_DIR.is_dir():
        raise FileNotFoundError(f"Web directory missing: {WEB_DIR}")

    lan_ip = "127.0.0.1" if host in ("127.0.0.1", "localhost") else detect_lan_ip()
    placeholder_url = f"http://{lan_ip}:{port}/"
    context = ShareContext(shared_dir=shared_dir, lan_url=placeholder_url, pin=pin)
    handler = functools.partial(LocalShareHandler, directory=str(WEB_DIR), context=context)
    httpd = ReusableHTTPServer((host, port), handler)
    actual_port = int(httpd.server_address[1])
    context.lan_url = f"http://{lan_ip}:{actual_port}/"
    context.clips[0]["text"] = f"LocalShare ready at {context.lan_url}"
    return httpd, context


def build_release_zip(output_path: Path | None = None) -> Path:
    """Package LocalShare source and tests into a downloadable ZIP archive."""
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    archive_path = output_path or (DIST_DIR / f"localshare-v{VERSION}.zip")
    prefix = Path(f"localshare-v{VERSION}")

    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel_path in RELEASE_FILES:
            src = ROOT_DIR / rel_path
            if not src.is_file():
                raise FileNotFoundError(f"Expected release file missing: {src}")
            zf.write(src, arcname=str(prefix / rel_path))

    return archive_path


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run LocalShare LAN file & clipboard transfer server."
    )
    parser.add_argument("--host", default="0.0.0.0", help="Bind host (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=8790, help="Port to listen on (default: 8790)")
    parser.add_argument(
        "--dir",
        type=Path,
        default=DEFAULT_SHARED_DIR,
        help="Directory for shared files (default: ./shared_files)",
    )
    parser.add_argument("--pin", default=None, help="Optional access PIN (e.g. 4821)")
    parser.add_argument(
        "--random-pin",
        action="store_true",
        help="Generate a random 4-digit access PIN at startup",
    )
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Do not open the web dashboard automatically",
    )
    parser.add_argument(
        "--build-zip",
        action="store_true",
        help="Build dist/localshare-v<version>.zip and exit",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.build_zip:
        archive = build_release_zip()
        print(f"Built release archive: {archive}")
        return 0

    pin = args.pin
    if args.random_pin and not pin:
        pin = f"{secrets.randbelow(9000) + 1000}"

    httpd, context = create_server(
        host=args.host,
        port=args.port,
        shared_dir=args.dir.resolve(),
        pin=pin,
    )
    local_url = f"http://127.0.0.1:{httpd.server_address[1]}/"
    print(f"LocalShare v{VERSION} running!")
    print(f"  Desktop URL: {local_url}")
    print(f"  Phone / LAN: {context.lan_url}")
    print(f"  Shared dir:  {context.shared_dir}")
    if pin:
        print(f"  Access PIN:  {pin}")

    if not args.no_browser:
        webbrowser.open(local_url)

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down LocalShare.")
    finally:
        httpd.server_close()

    return 0


if __name__ == "__main__":
    sys.exit(main())
