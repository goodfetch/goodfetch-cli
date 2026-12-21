from __future__ import annotations

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from main import run_fetch


class _TestSite:
    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        site = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:
                path = self.path.split("?", 1)[0]
                user_agent = self.headers.get("User-Agent", "")
                with site._lock:
                    site.requests.append({"path": path, "user_agent": user_agent})

                if path == "/robots.txt":
                    body = b"User-agent: *\nAllow: /\nDisallow: /private/\n"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                html = (
                    "<!doctype html><html><head><title>Proving Page</title></head>"
                    '<body><h1>Welcome</h1><a href="/pages/01">Item 1</a></body></html>'
                )
                body = html.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = self._server.server_address[1]
        self.origin = f"http://127.0.0.1:{port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)


def test_checks_robots_fetches_one_page_and_writes_output(tmp_path: Path) -> None:
    site = _TestSite()
    try:
        run_fetch(url=f"{site.origin}/", output_dir=str(tmp_path))

        assert [req["path"] for req in site.requests] == ["/robots.txt", "/"]
        ua = site.requests[1]["user_agent"]
        assert "python-requests" in ua
        assert not re.search(r"Mozilla/5\.0|Chrome/|Firefox/|Goodfetch", ua, re.I)

        result = json.loads((tmp_path / "result.json").read_text(encoding="utf-8"))
        assert result == {
            "url": f"{site.origin}/",
            "title": "Proving Page",
            "heading": "Welcome",
            "link_count": 1,
        }
    finally:
        site.close()


def test_refuses_disallowed_url_without_requesting_it(tmp_path: Path) -> None:
    site = _TestSite()
    try:
        with pytest.raises(PermissionError, match=r"Disallowed by robots\.txt"):
            run_fetch(url=f"{site.origin}/private/secret", output_dir=str(tmp_path))
        assert [req["path"] for req in site.requests] == ["/robots.txt"]
    finally:
        site.close()


def test_rejects_invalid_url_input(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match='Invalid input "url"'):
        run_fetch(url="not-a-url", output_dir=str(tmp_path))
