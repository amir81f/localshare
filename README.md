# LocalShare — Instant Wi-Fi File & Clipboard Transfer (Zero Dependencies)

Share files, photos, links, and clipboard snippets between your **Mac/PC and Phone** over local Wi-Fi — no cables, no cloud, no third-party dependencies. Includes a built-in pure-JavaScript **ISO-18004 QR Code generator** so any phone on the same network can scan and connect in seconds.

> **فارسی:** لوکال‌شیر یک ابزار سریع و بدون نیاز به اینترنت برای ارسال و دریافت فایل و متن (کلیپ‌بورد مشترک) بین کامپیوتر و گوشی روی شبکهٔ وای‌فای است؛ با تولید خودکار کد QR برای اتصال فوری گوشی و قابلیت دانلود دسته‌جمعی ZIP و رمز عبور اختیاری (PIN).

## Features

- **Instant QR Connect:** Automatically detects your local Wi-Fi IPv4 address and renders a crisp scannable QR code (plus downloadable QR SVG).
- **Two-Way Streaming File Transfer:**
  - Drag & drop files from desktop or upload directly from your phone with real-time progress bars
  - Download individual files or grab everything at once via **Download All (.zip)**
  - Path-traversal protection and automatic duplicate filename numbering
- **Shared Live Clipboard History:**
  - Send links, code snippets, or Persian/English text (`dir="auto"`) across devices with 1-tap Copy
- **Optional Session PIN Protection:**
  - Launch with `--pin 4821` (or `--random-pin`) to lock file access and downloads behind a session cookie
- **Zero Dependencies:** Pure Python 3.9–3.13+ standard library + vanilla HTML/CSS/JS.

## Quick Start

```bash
python3 server.py
```

Scan the QR code in your browser (or open the LAN URL printed in your terminal) on your phone or another computer on the same Wi-Fi network.

### Useful Flags

```bash
python3 server.py --pin 4821           # Protect access with a 4-digit PIN
python3 server.py --random-pin         # Generate a fresh random 4-digit PIN
python3 server.py --port 9090          # Choose custom port (default: 8790)
python3 server.py --dir ~/Downloads    # Share a specific directory
python3 server.py --build-zip          # Build dist/localshare-v1.0.0.zip
```

## Security Notes

- Designed for **trusted local Wi-Fi networks**. By default binds to `0.0.0.0` so devices on your LAN can connect; use `--pin` or `--random-pin` when on shared networks, or `--host 127.0.0.1` for local-only testing.
- Incoming filenames are sanitized (`Path.name` + safe character checks) and strictly confined inside the configured shared directory.

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE).
