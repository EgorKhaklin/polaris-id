# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Local preview of site/ with its security policy, clean URLs and media seeking."""
import argparse
import mimetypes
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit

SITE = Path(os.getenv("POLARIS_SITE", ".")).resolve()
STUDIO = Path(__file__).resolve().parent / "review"
HEADERS = dict(
    line.strip().split(": ", 1)
    for line in (SITE / "_headers").read_text().split("/*\n", 1)[1].split("\n\n", 1)[0].splitlines()
    if line.startswith("  ")
)
RELOAD = b"""
const rev=document.currentScript.dataset.rev;
let pending;
async function check(){
  try {
    const response=await fetch('/__revision',{cache:'no-store'});
    const next=await response.text();
    if(response.ok && next!==rev && next===pending) {location.reload(); return;}
    pending=next;
  } catch {}
  setTimeout(check,1200);
}
check();
"""


def revision():
    return str(max(p.stat().st_mtime_ns for p in SITE.rglob("*") if p.is_file()))


def interval(value, size):
    """Return [start, end) for the browser's single range or None for a full response."""
    match = re.fullmatch(r"bytes=(\d*)-(\d*)", value)
    if not match or not any(match.groups()):
        return None
    left, right = match.groups()
    if not left:
        return max(0, size - int(right)), size
    return int(left), min(int(right) + 1, size) if right else size


class Preview(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def headers_for(self, code, mime, length, region=None):
        self.send_response(code)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(length))
        self.send_header("Accept-Ranges", "bytes")
        if region:
            self.send_header("Content-Range", region)
        for key, value in HEADERS.items():
            # Only the optional loopback review server can frame its own
            # pages. Both the normal preview and site/_headers keep DENY.
            if self.server.review:
                if key == "Content-Security-Policy":
                    value = value.replace("frame-ancestors 'none'", "frame-ancestors 'self'") + "; frame-src 'self'"
                elif key == "X-Frame-Options":
                    value = "SAMEORIGIN"
            self.send_header(key, value)
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()

    def send(self, data, mime, code=200):
        self.headers_for(code, mime, len(data))
        if self.command == "GET":
            self.wfile.write(data)

    def serve(self):
        name = unquote(urlsplit(self.path).path).lstrip("/") or "index.html"
        # The optional screening room lives outside the deployable tree.
        # Expose only finished prints, never source plates or working files.
        if self.server.screening and name.startswith("__cut/"):
            filename = name[6:]
            if filename in {
                "wide.mp4", "tall.mp4", "square.mp4", "scope.mp4", "premiere.mp4", "phone.mp4",
                "Vigil.flac", "Vigil.mp3", "Polaris-Previews.zip", "studio.html",
            }:
                file = (self.server.screening / filename).resolve()
                if file.parent == self.server.screening and file.is_file():
                    return self.stream(file, 200)
            return self.send(b"Preview unavailable.", "text/plain", 404)
        if self.server.review and name in ("__phone", "__review.css", "__review.js"):
            filename = {"__phone": "phone.html", "__review.css": "review.css", "__review.js": "review.js"}[name]
            return self.send((STUDIO / filename).read_bytes(), mimetypes.guess_type(filename)[0])
        if self.server.reload:
            if name == "__revision":
                return self.send(revision().encode(), "text/plain")
            if name == "__reload.js":
                return self.send(RELOAD, "text/javascript")
        if name in ("privacy", "contact"):
            name += ".html"
        file = (SITE / name).resolve()
        code = 200
        if SITE not in file.parents or not file.is_file():
            file, code = SITE / "404.html", 404
        if file.suffix == ".html":
            data = file.read_bytes()
            if self.server.reload:
                tag = f'<script src="/__reload.js" data-rev="{revision()}" defer></script>'
                data = data.replace(b"</head>", tag.encode() + b"</head>")
            return self.send(data, "text/html; charset=utf-8", code)
        return self.stream(file, code)

    def stream(self, file, code):
        mime = mimetypes.guess_type(str(file))[0] or "application/octet-stream"
        size = file.stat().st_size
        region = interval(self.headers.get("Range", ""), size)
        first, end = region or (0, size)
        if region and first >= end:
            return self.headers_for(416, mime, 0, f"bytes */{size}")
        self.headers_for(206 if region else 200, mime, end - first,
                         f"bytes {first}-{end - 1}/{size}" if region else None)
        if self.command == "GET":
            with file.open("rb") as data:
                data.seek(first)
                while data.tell() < end:
                    chunk = data.read(min(256 * 1024, end - data.tell()))
                    if not chunk:
                        break
                    self.wfile.write(chunk)

    def do_GET(self):
        try:
            self.serve()
        except (ConnectionError, TimeoutError):
            # Browsers cancel a transfer when seeking or closing the film.
            self.close_connection = True

    do_HEAD = do_GET


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=4733)
    parser.add_argument("--reload", action="store_true", help="refresh on changes in site/")
    parser.add_argument("--review", action="store_true", help="serve the local device viewer at /__phone")
    parser.add_argument("--screening", type=Path, help="optional local directory for /__cut/ previews")
    args = parser.parse_args()
    ThreadingHTTPServer.request_queue_size = 128
    with ThreadingHTTPServer(("127.0.0.1", args.port), Preview) as server:
        server.reload = args.reload
        server.review = args.review
        server.screening = args.screening.resolve() if args.screening else None
        print(f"http://127.0.0.1:{args.port}/" + ("__phone" if args.review else "?doors"), flush=True)
        server.serve_forever()
