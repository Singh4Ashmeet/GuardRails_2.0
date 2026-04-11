"""
Serve the built frontend bundle and proxy GuardAxis API routes to the backend.

This is a lightweight fallback for local integration smoke tests when Vite's
preview/dev server cannot spawn correctly in a constrained Windows environment.
"""
from __future__ import annotations

import argparse
import os
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urljoin

import httpx

PROXY_PREFIXES = (
    "/api",
    "/analyze",
    "/alerts",
    "/analyst",
    "/admin",
    "/auth",
    "/metrics",
    "/internal",
)


def build_handler(*, dist_dir: Path, backend_base_url: str):
    class FrontendProxyHandler(SimpleHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=str(dist_dir), **kwargs)

        def do_OPTIONS(self):
            if self.path.startswith(PROXY_PREFIXES):
                self.send_response(204)
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Headers", "*")
                self.send_header("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,DELETE,OPTIONS")
                self.end_headers()
                return
            super().do_OPTIONS()

        def do_GET(self):
            if self.path.startswith(PROXY_PREFIXES):
                self._proxy_request()
                return
            if self.path == "/" or self.path.startswith("/assets/") or "." in os.path.basename(self.path):
                super().do_GET()
                return
            self.path = "/index.html"
            super().do_GET()

        def do_POST(self):
            self._proxy_request()

        def do_PUT(self):
            self._proxy_request()

        def do_PATCH(self):
            self._proxy_request()

        def do_DELETE(self):
            self._proxy_request()

        def log_message(self, format: str, *args) -> None:
            return

        def _proxy_request(self):
            upstream_url = urljoin(backend_base_url.rstrip("/") + "/", self.path.lstrip("/"))
            headers = {
                key: value
                for key, value in self.headers.items()
                if key.lower() not in {"host", "content-length", "connection"}
            }
            body = None
            if self.command in {"POST", "PUT", "PATCH"}:
                length = int(self.headers.get("Content-Length", "0") or "0")
                body = self.rfile.read(length) if length else None

            with httpx.Client(timeout=30.0) as client:
                if self.path.startswith("/api/alerts/stream"):
                    with client.stream(self.command, upstream_url, headers=headers, content=body) as response:
                        self.send_response(response.status_code)
                        for key, value in response.headers.items():
                            if key.lower() in {"content-length", "transfer-encoding", "connection"}:
                                continue
                            self.send_header(key, value)
                        self.end_headers()
                        for chunk in response.iter_raw():
                            if chunk:
                                self.wfile.write(chunk)
                                self.wfile.flush()
                    return

                response = client.request(self.command, upstream_url, headers=headers, content=body)
                self.send_response(response.status_code)
                for key, value in response.headers.items():
                    if key.lower() in {"content-length", "transfer-encoding", "connection"}:
                        continue
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(response.content)))
                self.end_headers()
                if response.content:
                    self.wfile.write(response.content)

    return FrontendProxyHandler


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dist-dir", default="frontend/dist")
    parser.add_argument("--backend-url", default="http://127.0.0.1:8000")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=4174)
    args = parser.parse_args()

    dist_dir = Path(args.dist_dir).resolve()
    if not dist_dir.exists():
        raise SystemExit(f"Dist directory not found: {dist_dir}")

    handler = build_handler(dist_dir=dist_dir, backend_base_url=args.backend_url)
    server = ThreadingHTTPServer((args.host, args.port), handler)
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
