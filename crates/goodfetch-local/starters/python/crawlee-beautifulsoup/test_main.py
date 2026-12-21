from __future__ import annotations

import asyncio
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from main import run_crawl


class _TestSite:
    def __init__(self, on_page_response: Callable[[int], None] | None = None) -> None:
        self.requests: list[dict[str, Any]] = []
        self._page_count = 0
        self._lock = threading.Lock()
        self._on_page_response = on_page_response

        site = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:
                path = self.path.split("?", 1)[0]
                user_agent = self.headers.get("User-Agent", "")
                timestamp = time.monotonic()
                with site._lock:
                    site.requests.append(
                        {"path": path, "user_agent": user_agent, "timestamp": timestamp}
                    )

                if path == "/robots.txt":
                    body = b"User-agent: *\nAllow: /\nDisallow: /private/\n"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if path == "/":
                    html = (
                        "<!doctype html><html><head><title>Index</title></head><body>"
                        "<h1>Home</h1>"
                        '<a href="/page-1">Page 1</a>'
                        '<a href="/page-2">Page 2</a>'
                        '<a href="/page-3">Page 3</a>'
                        '<a href="/page-4">Page 4</a>'
                        '<a href="/private/blocked">Blocked</a>'
                        "</body></html>"
                    )
                elif (match := re.fullmatch(r"/page-(\d+)", path)) is not None:
                    page_id = match.group(1)
                    html = (
                        f"<!doctype html><html><head><title>Page {page_id}</title></head>"
                        f"<body><h1>Heading {page_id}</h1></body></html>"
                    )
                else:
                    html = (
                        "<!doctype html><html><head><title>Blocked</title></head>"
                        "<body><h1>Blocked</h1></body></html>"
                    )

                body = html.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

                with site._lock:
                    site._page_count += 1
                    count = site._page_count
                if site._on_page_response is not None:
                    site._on_page_response(count)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = self._server.server_address[1]
        self.origin = f"http://127.0.0.1:{port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)


def _read_default_dataset(output_dir: Path) -> list[dict[str, Any]]:
    dataset_dir = output_dir / "datasets" / "default"
    files = sorted(
        p for p in dataset_dir.iterdir() if p.suffix == ".json" and "__metadata__" not in p.name
    )
    return [json.loads(p.read_text(encoding="utf-8")) for p in files]


def test_crawls_politely_obeys_robots_and_writes_output_dataset(tmp_path: Path) -> None:
    site = _TestSite()
    try:
        asyncio.run(run_crawl(start_url=f"{site.origin}/", max_pages=3, output_dir=str(tmp_path)))

        assert any(req["path"] == "/robots.txt" for req in site.requests)
        page_hits = [req for req in site.requests if req["path"] != "/robots.txt"]
        assert len(page_hits) == 3
        assert not any(req["path"].startswith("/private/") for req in page_hits)

        for prev, curr in zip(page_hits, page_hits[1:], strict=False):
            gap_ms = (curr["timestamp"] - prev["timestamp"]) * 1000
            assert gap_ms >= 900, f"Expected >= 900ms gap between requests, got {gap_ms:.1f}ms"

        for hit in page_hits:
            assert "Crawlee" in hit["user_agent"]
            assert not re.search(r"Mozilla/5\.0|Chrome/|Firefox/|Goodfetch", hit["user_agent"], re.I)

        records = _read_default_dataset(tmp_path)
        assert records == [
            {"url": f"{site.origin}/", "title": "Index", "heading": "Home"},
            {"url": f"{site.origin}/page-1", "title": "Page 1", "heading": "Heading 1"},
            {"url": f"{site.origin}/page-2", "title": "Page 2", "heading": "Heading 2"},
        ]
    finally:
        site.close()


def test_rejects_invalid_inputs_instead_of_silently_falling_back(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match='Invalid input "start_url"'):
        asyncio.run(run_crawl(start_url="not-a-url", max_pages=3, output_dir=str(tmp_path)))

    with pytest.raises(ValueError, match='Invalid input "max_pages"'):
        asyncio.run(run_crawl(start_url="http://127.0.0.1/", max_pages=0, output_dir=str(tmp_path)))


def test_preserves_queue_across_restart_without_refetching_completed_pages(tmp_path: Path) -> None:
    output_dir = tmp_path / "output"
    output_dir.mkdir()
    input_file = tmp_path / "input.json"
    main_script = Path(__file__).resolve().with_name("main.py")

    proc_holder: list[subprocess.Popen[str]] = []
    stop_sent = threading.Event()

    def on_page_response(count: int) -> None:
        if count == 2 and not stop_sent.is_set() and proc_holder:
            stop_sent.set()
            target = proc_holder[0]

            def send_stop() -> None:
                time.sleep(0.25)
                if target.poll() is None:
                    target.send_signal(signal.SIGINT)

            threading.Thread(target=send_stop, daemon=True).start()

    site = _TestSite(on_page_response=on_page_response)
    try:
        input_file.write_text(
            json.dumps({"start_url": f"{site.origin}/", "max_pages": 4}),
            encoding="utf-8",
        )
        env = dict(os.environ)
        env["GOODFETCH_INPUT_FILE"] = str(input_file)
        env["GOODFETCH_OUTPUT_DIR"] = str(output_dir)
        env["CRAWLEE_STORAGE_DIR"] = str(output_dir)
        env.pop("CRAWLEE_PURGE_ON_START", None)

        first = subprocess.Popen(
            [sys.executable, str(main_script)],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        proc_holder.append(first)
        first.communicate(timeout=30)

        hits_before = [req["path"] for req in site.requests if req["path"] != "/robots.txt"]
        assert 2 <= len(hits_before) < 4

        second = subprocess.run(
            [sys.executable, str(main_script)],
            env={**env, "GOODFETCH_RESTART": "1"},
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        assert second.returncode == 0, second.stderr

        all_hits = [req["path"] for req in site.requests if req["path"] != "/robots.txt"]
        assert all_hits == ["/", "/page-1", "/page-2", "/page-3"]

        records = _read_default_dataset(output_dir)
        assert records == [
            {"url": f"{site.origin}/", "title": "Index", "heading": "Home"},
            {"url": f"{site.origin}/page-1", "title": "Page 1", "heading": "Heading 1"},
            {"url": f"{site.origin}/page-2", "title": "Page 2", "heading": "Heading 2"},
            {"url": f"{site.origin}/page-3", "title": "Page 3", "heading": "Heading 3"},
        ]
    finally:
        site.close()
