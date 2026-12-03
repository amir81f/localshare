"""Automated tests for LocalShare server, security, packaging, and QR encoder."""

from __future__ import annotations

import http.cookiejar
import json
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

import server  # noqa: E402

JSC_PATH = Path("/System/Library/Frameworks/JavaScriptCore.framework/Versions/Current/Helpers/jsc")


class TestLocalShareServer(unittest.TestCase):
    """Verify file sanitization, streaming upload/download, clipboard, PIN auth, and ZIP."""

    def test_required_assets_and_offline_ready(self) -> None:
        html = (ROOT_DIR / "web" / "index.html").read_text(encoding="utf-8")
        self.assertIn("LocalShare", html)
        self.assertNotIn('href="http', html)
        self.assertNotIn('src="http', html)
        for rel in server.RELEASE_FILES:
            self.assertTrue((ROOT_DIR / rel).is_file(), f"Missing release file: {rel}")

    def test_filename_sanitization_and_traversal_defense(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            shared = Path(tmpdir)
            self.assertEqual(server.sanitize_filename("../../etc/passwd"), "passwd")
            self.assertEqual(server.sanitize_filename("..\\..\\secret.txt"), "secret.txt")
            self.assertEqual(server.sanitize_filename("گزارش پروژه.pdf"), "گزارش پروژه.pdf")

            first = server.unique_target_path(shared, "note.txt")
            first.write_text("one", encoding="utf-8")
            second = server.unique_target_path(shared, "note.txt")
            self.assertEqual(second.name, "note (1).txt")

            outside = shared.parent / "outside.txt"
            outside.write_text("nope", encoding="utf-8")
            self.assertIsNone(server.resolve_shared_file(shared, "../outside.txt"))
            self.assertIsNone(server.resolve_shared_file(shared, ".hidden"))
            self.assertEqual(server.resolve_shared_file(shared, "note.txt"), first.resolve())

    def test_streaming_upload_download_zip_and_clipboard(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            shared = Path(tmpdir) / "shared"
            httpd, ctx = server.create_server(host="127.0.0.1", port=0, shared_dir=shared)
            port = httpd.server_address[1]
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()

            try:
                base = f"http://127.0.0.1:{port}"
                with urllib.request.urlopen(f"{base}/api/health", timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertEqual(json.loads(resp.read())["app"], "LocalShare")

                # Upload UTF-8 filename via PUT streaming
                fname = "فایل تست.txt"
                payload = "سلام LocalShare!".encode("utf-8")
                put_req = urllib.request.Request(
                    f"{base}/api/files",
                    data=payload,
                    headers={"X-Filename": urllib.parse.quote(fname)},
                    method="PUT",
                )
                with urllib.request.urlopen(put_req, timeout=5) as resp:
                    self.assertEqual(resp.status, 201)
                    uploaded = json.loads(resp.read())["file"]
                    self.assertEqual(uploaded["name"], fname)

                # List files
                with urllib.request.urlopen(f"{base}/api/files", timeout=5) as resp:
                    files = json.loads(resp.read())["files"]
                    self.assertEqual([f["name"] for f in files], [fname])

                # Download single file
                encoded_name = urllib.parse.quote(fname)
                with urllib.request.urlopen(f"{base}/api/files/{encoded_name}", timeout=5) as resp:
                    self.assertEqual(resp.read(), payload)

                # Download all as ZIP
                with urllib.request.urlopen(f"{base}/api/files-zip", timeout=5) as resp:
                    zip_bytes = resp.read()
                tmp_zip = Path(tmpdir) / "bundle.zip"
                tmp_zip.write_bytes(zip_bytes)
                with zipfile.ZipFile(tmp_zip, "r") as zf:
                    self.assertEqual(zf.namelist(), [fname])
                    self.assertEqual(zf.read(fname), payload)

                # Clipboard add + list + delete
                clip_req = urllib.request.Request(
                    f"{base}/api/clipboard",
                    data=json.dumps({"text": "https://example.com/demo"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(clip_req, timeout=5) as resp:
                    self.assertEqual(resp.status, 201)
                    clip = json.loads(resp.read())["clip"]

                with urllib.request.urlopen(f"{base}/api/clipboard", timeout=5) as resp:
                    clips = json.loads(resp.read())["clips"]
                    self.assertEqual(clips[0]["text"], "https://example.com/demo")

                del_clip = urllib.request.Request(
                    f"{base}/api/clipboard/{clip['id']}", method="DELETE"
                )
                with urllib.request.urlopen(del_clip, timeout=5) as resp:
                    self.assertEqual(resp.status, 200)

                # Delete file
                del_file = urllib.request.Request(
                    f"{base}/api/files/{encoded_name}", method="DELETE"
                )
                with urllib.request.urlopen(del_file, timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                self.assertEqual(ctx.list_files(), [])
            finally:
                httpd.shutdown()
                httpd.server_close()

    def test_pin_authentication_flow(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            httpd, _ = server.create_server(
                host="127.0.0.1", port=0, shared_dir=Path(tmpdir), pin="4821"
            )
            port = httpd.server_address[1]
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()

            try:
                base = f"http://127.0.0.1:{port}"
                with self.assertRaises(urllib.error.HTTPError) as unauth:
                    urllib.request.urlopen(f"{base}/api/files", timeout=5)
                self.assertEqual(unauth.exception.code, 401)

                # Wrong PIN
                bad_auth = urllib.request.Request(
                    f"{base}/api/auth",
                    data=json.dumps({"pin": "0000"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as forbidden:
                    urllib.request.urlopen(bad_auth, timeout=5)
                self.assertEqual(forbidden.exception.code, 403)

                # Correct PIN with cookie jar
                jar = http.cookiejar.CookieJar()
                opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
                good_auth = urllib.request.Request(
                    f"{base}/api/auth",
                    data=json.dumps({"pin": "4821"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with opener.open(good_auth, timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                with opener.open(f"{base}/api/files", timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
            finally:
                httpd.shutdown()
                httpd.server_close()

    def test_build_release_zip(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out_zip = Path(tmpdir) / "localshare-test.zip"
            built = server.build_release_zip(output_path=out_zip)
            self.assertEqual(built, out_zip)
            with zipfile.ZipFile(out_zip, "r") as zf:
                self.assertIsNone(zf.testzip())
                names = set(zf.namelist())
                prefix = f"localshare-v{server.VERSION}"
                for rel in server.RELEASE_FILES:
                    self.assertIn(f"{prefix}/{rel}", names)


@unittest.skipUnless(JSC_PATH.exists(), "JavaScriptCore (jsc) not available on this OS")
class TestLocalShareQRAndJS(unittest.TestCase):
    """Verify QR code ISO-18004 matrix generation and clean JS boot."""

    def _run_jsc(self, script: str) -> str:
        proc = subprocess.run(
            [str(JSC_PATH), "-e", script],
            capture_output=True,
            text=True,
            check=True,
        )
        return proc.stdout.strip()

    def test_qr_encoder_matrix_and_format_bits(self) -> None:
        qr_path = str(ROOT_DIR / "web" / "qr.js")
        js = f"""
        var window = {{}};
        load({qr_path!r});
        var QR = window.LocalQR;
        if (QR.computeFormatBits(0) !== 0x77c4) {{
            throw new Error("Expected BCH format 0x77c4, got " + QR.computeFormatBits(0).toString(16));
        }}

        var m1 = QR.encodeMatrix("HELLO");
        if (m1.length !== 21 || m1[0].length !== 21) throw new Error("Expected 21x21 V1 matrix");

        var m2 = QR.encodeMatrix("http://192.168.1.42:8790/");
        if (m2.length !== 25 || m2[0].length !== 25) throw new Error("Expected 25x25 V2 matrix");
        // Verify top-left finder center & border + dark module (4*2+9, 8) = (17, 8)
        if (m2[0][0] !== 1 || m2[1][1] !== 0 || m2[3][3] !== 1) throw new Error("Finder pattern invalid");
        if (m2[17][8] !== 1) throw new Error("Dark module missing");

        var svg = QR.renderSVG("http://192.168.1.42:8790/");
        if (svg.indexOf("<svg") !== 0 || svg.indexOf("</svg>") === -1) throw new Error("Invalid SVG");
        print("QR_OK");
        """
        self.assertEqual(self._run_jsc(js), "QR_OK")

    def test_app_boots_cleanly_in_mock_dom(self) -> None:
        web_dir = ROOT_DIR / "web"
        js = f"""
        function makeEl() {{
            return {{
                style: {{}},
                classList: {{ add: function(){{}}, remove: function(){{}}, toggle: function(){{}} }},
                value: "",
                textContent: "",
                innerHTML: "",
                width: 210,
                height: 210,
                addEventListener: function(){{}},
                setAttribute: function(){{}},
                appendChild: function(){{}},
                getContext: function(){{ return {{ fillStyle: "", fillRect: function(){{}} }}; }},
            }};
        }}
        var window = {{ location: {{ origin: "http://127.0.0.1:8790" }} }};
        var document = {{
            getElementById: function(){{ return makeEl(); }},
            createElement: function(){{ return makeEl(); }},
        }};
        function fetch(){{
            return {{ then: function(){{ return this; }}, catch: function(){{ return this; }} }};
        }}
        function setInterval(){{ return 1; }}
        function setTimeout(){{ return 1; }}
        function clearTimeout(){{}}

        load({str(web_dir / "qr.js")!r});
        load({str(web_dir / "app.js")!r});
        print("LS_APP_OK");
        """
        self.assertEqual(self._run_jsc(js), "LS_APP_OK")


if __name__ == "__main__":
    unittest.main()
