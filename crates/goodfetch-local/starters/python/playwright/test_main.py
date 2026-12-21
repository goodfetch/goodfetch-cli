import http.server
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from main import run_crawl


class _RecordingServer:
    def __init__(self, on_page_response=None) -> None:
        self.requests: list[dict[str, object]] = []
        self._page_count = 0
        self._on_page_response = on_page_response
        self._lock = threading.Lock()
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                pathname = self.path.split("?", 1)[0]
                if pathname == "/favicon.ico":
                    self.send_response(204)
                    self.end_headers()
                    return

                ua = self.headers.get("User-Agent", "")
                now_ms = time.monotonic() * 1000.0
                with parent._lock:
                    parent.requests.append(
                        {"path": pathname, "user_agent": ua, "timestamp_ms": now_ms}
                    )

                if pathname == "/robots.txt":
                    body = b"User-agent: *\nAllow: /\nDisallow: /private/\n"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if pathname == "/":
                    html = (
                        "<!doctype html><html><head><title>Index</title></head><body>"
                        "<h1>Home</h1>"
                        '<a href="/page-1">Page 1</a>'
                        '<a href="/page-2">Page 2</a>'
                        '<a href="/page-3">Page 3</a>'
                        '<a href="/private/blocked">Blocked</a>'
                        "</body></html>"
                    )
                else:
                    match = re.match(r"^/page-(\d+)$", pathname)
                    if match:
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

                encoded = html.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

                with parent._lock:
                    parent._page_count += 1
                    count = parent._page_count
                if parent._on_page_response is not None:
                    parent._on_page_response(count)

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = self._server.server_address[1]
        self.origin = f"http://127.0.0.1:{port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> "_RecordingServer":
        self._thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)


def test_crawls_politely_obeys_robots_and_writes_output_directory(tmp_path: Path) -> None:
    with _RecordingServer() as site:
        run_crawl(start_url=f"{site.origin}/", max_pages=3, output_dir=tmp_path)

        assert any(req["path"] == "/robots.txt" for req in site.requests)
        page_hits = [req for req in site.requests if req["path"] != "/robots.txt"]
        assert len(page_hits) == 3
        assert not any(str(req["path"]).startswith("/private/") for req in page_hits)

        for index in range(1, len(page_hits)):
            gap_ms = float(page_hits[index]["timestamp_ms"]) - float(
                page_hits[index - 1]["timestamp_ms"]
            )
            assert gap_ms >= 900.0, f"Expected >= 900ms gap, got {gap_ms:.1f}ms"

        for hit in page_hits:
            ua = str(hit["user_agent"])
            assert "Playwright" in ua
            assert not re.search(r"Mozilla/5\.0|Chrome/|Firefox/|Safari/|Edg/|Goodfetch", ua, re.I)

        results_path = tmp_path / "results.jsonl"
        assert results_path.is_file()
        records = [
            json.loads(line)
            for line in results_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        assert records == [
            {"url": f"{site.origin}/", "title": "Index", "heading": "Home"},
            {"url": f"{site.origin}/page-1", "title": "Page 1", "heading": "Heading 1"},
            {"url": f"{site.origin}/page-2", "title": "Page 2", "heading": "Heading 2"},
        ]


def test_rejects_invalid_inputs(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="start_url"):
        run_crawl(start_url="not-a-url", max_pages=3, output_dir=tmp_path)

    with pytest.raises(ValueError, match="max_pages"):
        run_crawl(start_url="http://127.0.0.1/", max_pages=0, output_dir=tmp_path)

    with pytest.raises(ValueError, match="max_pages"):
        run_crawl(start_url="http://127.0.0.1/", max_pages=True, output_dir=tmp_path)


def test_exits_cleanly_on_sigint_and_keeps_flushed_records(tmp_path: Path) -> None:
    proc_holder: list[subprocess.Popen[str]] = []
    stop_sent = False

    def on_page(count: int) -> None:
        nonlocal stop_sent
        if count == 2 and not stop_sent and proc_holder:
            stop_sent = True

            def send_stop() -> None:
                time.sleep(0.35)
                proc = proc_holder[0]
                if proc.poll() is None:
                    proc.send_signal(signal.SIGINT)

            threading.Thread(target=send_stop, daemon=True).start()

    with _RecordingServer(on_page_response=on_page) as site:
        input_file = tmp_path / "input.json"
        output_dir = tmp_path / "output"
        input_file.write_text(
            json.dumps({"start_url": f"{site.origin}/", "max_pages": 4}),
            encoding="utf-8",
        )
        env = {
            **os.environ,
            "GOODFETCH_INPUT_FILE": str(input_file),
            "GOODFETCH_OUTPUT_DIR": str(output_dir),
        }
        proc = subprocess.Popen(
            [sys.executable, str(Path(__file__).with_name("main.py"))],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        proc_holder.append(proc)
        try:
            exit_code = proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            proc.kill()
            pytest.fail("Playwright Starter did not exit cleanly on SIGINT.")

        assert exit_code == 0
        results_path = output_dir / "results.jsonl"
        assert results_path.is_file()
        records = [
            json.loads(line)
            for line in results_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        assert 2 <= len(records) < 4
