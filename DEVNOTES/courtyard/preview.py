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


CUTS = (
    "wide.mp4", "tall.mp4", "square.mp4", "scope.mp4", "premiere.mp4", "phone.mp4",
    "Vigil.flac", "Vigil.mp3", "Polaris-Previews.zip", "studio.html",
)
VIEWER = {
    "__phone": STUDIO / "phone.html",
    "__review.css": STUDIO / "review.css",
    "__review.js": STUDIO / "review.js",
}


def headers_for_site(site):
    return dict(
        line.strip().split(": ", 1)
        for line in (site / "_headers").read_text().split("/*\n", 1)[1].split("\n\n", 1)[0].splitlines()
        if line.startswith("  ")
    )


def catalog(site):
    """Choose every servable path from the local tree before handling URLs."""
    assets = {}
    newest = 0
    for path in site.rglob("*"):
        if path.is_symlink() or not path.is_file():
            continue
        try:
            modified = path.stat().st_mtime_ns
        except FileNotFoundError:
            continue  # an editor replaced the file while we were scanning
        newest = max(newest, modified)
        assets[path.relative_to(site).as_posix()] = path
    for name in ("privacy", "contact", "rights", "eu-wallet-python",
                 "over-18-without-name", "post-quantum-signature"):
        if name + ".html" in assets:
            assets[name] = assets[name + ".html"]
    return assets, f"{newest}-{len(assets)}"


def lookup(assets, name):
    """The request is only a lookup key. The catalog supplies the file."""
    page = assets.get(name or "index.html")
    if page is None or page.is_symlink() or not page.is_file():
        return assets["404.html"], 404
    return page, 200


def interval(value, size):
    """Return [start, end) for the browser's single range or None for a full response."""
    match = re.fullmatch(r"bytes=([0-9]{0,19})-([0-9]{0,19})", value)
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
        if not re.fullmatch(r"[A-Za-z0-9.+_-]+/[A-Za-z0-9.+_-]+(?:; charset=utf-8)?", mime):
            mime = "application/octet-stream"
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(length))
        self.send_header("Accept-Ranges", "bytes")
        if region:
            self.send_header("Content-Range", region)
        for key, value in self.server.policy.items():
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
        name = unquote(urlsplit(self.path).path).lstrip("/")
        # Resolve names only against known files. The screening directory
        # can also contain sources and unfinished renders.
        if self.server.cuts and name.startswith("__cut/"):
            film = self.server.cuts.get(name)
            if film and not film.is_symlink() and film.is_file():
                return self.stream(film, 200)
            return self.send(b"Preview unavailable.", "text/plain", 404)
        if self.server.review and name in VIEWER:
            page = VIEWER[name]
            mime = "text/html" if page.suffix == ".html" else (
                "text/css" if page.suffix == ".css" else "text/javascript"
            )
            return self.send(page.read_bytes(), mime)
        if self.server.reload:
            if name == "__revision":
                self.server.catalog = catalog(SITE)
                return self.send(self.server.catalog[1].encode(), "text/plain")
            if name == "__reload.js":
                return self.send(RELOAD, "text/javascript")
        files, revision = self.server.catalog
        if name and name not in files:
            # A file made since the start is found on its first request.
            files, revision = self.server.catalog = catalog(SITE)
        file, code = lookup(files, name)
        if file.suffix == ".html":
            data = file.read_bytes()
            if self.server.reload:
                tag = f'<script src="/__reload.js" data-rev="{revision}" defer></script>'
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
        server.policy = headers_for_site(SITE)
        server.catalog = catalog(SITE)
        server.cuts = {}
        if args.screening:
            screen = args.screening.resolve()
            server.cuts = {"__cut/" + title: screen / title for title in CUTS}
        print(f"http://127.0.0.1:{args.port}/" + ("__phone" if args.review else "?doors"), flush=True)
        server.serve_forever()
