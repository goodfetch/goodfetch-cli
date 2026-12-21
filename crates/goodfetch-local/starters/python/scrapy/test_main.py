from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable

import pytest

from main import run_crawl


def _start_test_site(
    on_page_response: Callable[[int], None] | None = None,
) -> tuple[ThreadingHTTPServer, str, list[dict[str, object]]]:
    requests_log: list[dict[str, object]] = []
    lock = threading.Lock()
    in_flight = 0
    page_count = 0

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            nonlocal in_flight, page_count
            path = self.path.split("?", 1)[0]
            user_agent = self.headers.get("User-Agent", "")
            started_ms = time.monotonic() * 1000.0
            is_robots = path == "/robots.txt"

            with lock:
                if not is_robots:
                    in_flight += 1
                    current_in_flight = in_flight
                else:
                    current_in_flight = 0

            try:
                if is_robots:
                    body = "User-agent: *\nAllow: /\nDisallow: /private/\n"
                    content_type = "text/plain; charset=utf-8"
                else:
                    time.sleep(0.03)
                    content_type = "text/html; charset=utf-8"
                    if path == "/":
                        body = (
                            "<!doctype html><html><head><title>Index</title></head><body>"
                            "<h1>Home</h1>"
                            '<a href="/page-1">Page 1</a>'
                            '<a href="/page-2">Page 2</a>'
                            '<a href="/page-3">Page 3</a>'
                            '<a href="/page-4">Page 4</a>'
                            '<a href="/private/blocked">Blocked</a>'
                            "</body></html>"
                        )
                    elif path.startswith("/page-"):
                        page_id = path.removeprefix("/page-")
                        body = (
                            f"<!doctype html><html><head><title>Page {page_id}</title></head>"
                            f"<body><h1>Heading {page_id}</h1></body></html>"
                        )
                    else:
                        body = (
                            "<!doctype html><html><head><title>Blocked</title></head>"
                            "<body><h1>Blocked</h1></body></html>"
                        )

                encoded = body.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)
                self.wfile.flush()
            finally:
                with lock:
                    if not is_robots:
                        in_flight = max(0, in_flight - 1)
                        page_count += 1
                        completed = page_count
                    else:
                        completed = 0
                    requests_log.append(
                        {
                            "path": path,
                            "user_agent": user_agent,
                            "started_ms": started_ms,
                            "in_flight": current_in_flight,
                        }
                    )
                if not is_robots and on_page_response is not None:
                    on_page_response(completed)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}", requests_log


def _read_default_dataset(output_dir: Path) -> list[dict[str, object]]:
    dataset_dir = output_dir / "datasets" / "default"
    files = sorted(
        path
        for path in dataset_dir.iterdir()
        if path.is_file() and path.suffix == ".json" and "__metadata__" not in path.name
    )
    records: list[dict[str, object]] = []
    for path in files:
        parsed = json.loads(path.read_text(encoding="utf-8"))
        assert isinstance(parsed, dict)
        records.append(parsed)
    return records


def test_crawls_allowed_pages_politely_and_writes_output_records(tmp_path: Path) -> None:
    server, origin, requests_log = _start_test_site()
    output_dir = tmp_path / "output"
    try:
        run_crawl(start_url=f"{origin}/", max_pages=3, output_dir=output_dir)

        assert any(entry["path"] == "/robots.txt" for entry in requests_log)
        page_hits = [entry for entry in requests_log if entry["path"] != "/robots.txt"]
        assert len(page_hits) == 3
        assert not any(str(entry["path"]).startswith("/private/") for entry in page_hits)
        assert max(int(entry["in_flight"]) for entry in page_hits) == 1

        for prev, curr in zip(page_hits, page_hits[1:]):
            gap_ms = float(curr["started_ms"]) - float(prev["started_ms"])
            assert gap_ms >= 900.0, f"Expected >= 900ms gap between requests, got {gap_ms:.1f}ms"

        for hit in page_hits:
            ua = str(hit["user_agent"])
            assert "Scrapy" in ua
            for forbidden in ("Mozilla/5.0", "Chrome/", "Goodfetch", "goodfetch"):
                assert forbidden not in ua

        records = _read_default_dataset(output_dir)
        assert records == [
            {"url": f"{origin}/", "title": "Index", "heading": "Home"},
            {"url": f"{origin}/page-1", "title": "Page 1", "heading": "Heading 1"},
            {"url": f"{origin}/page-2", "title": "Page 2", "heading": "Heading 2"},
        ]
    finally:
        server.shutdown()
        server.server_close()


def test_rejects_invalid_inputs_instead_of_silently_falling_back(tmp_path: Path) -> None:
    output_dir = tmp_path / "output"
    with pytest.raises(ValueError, match='Invalid input "start_url"'):
        run_crawl(start_url="not-a-url", max_pages=3, output_dir=output_dir)

    with pytest.raises(ValueError, match='Invalid input "start_url"'):
        run_crawl(start_url="ftp://127.0.0.1/", max_pages=3, output_dir=output_dir)

    with pytest.raises(ValueError, match='Invalid input "max_pages"'):
        run_crawl(start_url="http://127.0.0.1/", max_pages=0, output_dir=output_dir)

    with pytest.raises(ValueError, match='Invalid input "max_pages"'):
        run_crawl(start_url="http://127.0.0.1/", max_pages=True, output_dir=output_dir)  # type: ignore[arg-type]


def test_preserves_queue_across_restart_without_refetching_pages(tmp_path: Path) -> None:
    main_path = Path(__file__).with_name("main.py")
    output_dir = tmp_path / "output"
    input_file = tmp_path / "input.json"

    first_proc: subprocess.Popen[str] | None = None
    stop_sent = False

    def on_page(count: int) -> None:
        nonlocal stop_sent
        if count == 2 and not stop_sent and first_proc is not None:
            stop_sent = True

            def send_stop() -> None:
                time.sleep(0.25)
                if first_proc is not None and first_proc.poll() is None:
                    first_proc.send_signal(signal.SIGINT)

            threading.Thread(target=send_stop, daemon=True).start()

    server, origin, requests_log = _start_test_site(on_page_response=on_page)
    env = {
        **os.environ,
        "GOODFETCH_INPUT_FILE": str(input_file),
        "GOODFETCH_OUTPUT_DIR": str(output_dir),
    }

    try:
        input_file.write_text(
            json.dumps({"start_url": f"{origin}/", "max_pages": 4}),
            encoding="utf-8",
        )

        first_proc = subprocess.Popen(
            [sys.executable, str(main_path)],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        first_proc.communicate(timeout=20)

        hits_before = [entry["path"] for entry in requests_log if entry["path"] != "/robots.txt"]
        assert 2 <= len(hits_before) < 4, f"Expected mid-crawl stop at 2-3 pages, got {hits_before}"

        queue_dir = output_dir / "request_queues"
        queue_files = [p for p in queue_dir.rglob("*") if p.is_file()] if queue_dir.exists() else []
        assert len(queue_files) > 0, "Expected persisted JOBDIR queue state under request_queues/"

        second = subprocess.run(
            [sys.executable, str(main_path)],
            env={**env, "GOODFETCH_RESTART": "1"},
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        assert second.returncode == 0, second.stderr

        all_hits = [entry["path"] for entry in requests_log if entry["path"] != "/robots.txt"]
        assert all_hits == ["/", "/page-1", "/page-2", "/page-3"]

        records = _read_default_dataset(output_dir)
        assert records == [
            {"url": f"{origin}/", "title": "Index", "heading": "Home"},
            {"url": f"{origin}/page-1", "title": "Page 1", "heading": "Heading 1"},
            {"url": f"{origin}/page-2", "title": "Page 2", "heading": "Heading 2"},
            {"url": f"{origin}/page-3", "title": "Page 3", "heading": "Heading 3"},
        ]
    finally:
        if first_proc is not None and first_proc.poll() is None:
            first_proc.kill()
            first_proc.wait()
        server.shutdown()
        server.server_close()


