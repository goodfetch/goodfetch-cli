from __future__ import annotations

import asyncio
import json
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pydantic_ai
import pytest
from pydantic_ai import Agent

from main import LOCAL_STUB_MODEL, run_agent


@pytest.fixture(autouse=True)
def _restore_telemetry_globals(monkeypatch: pytest.MonkeyPatch) -> Any:
    prev_banner = pydantic_ai.BANNER_ENABLED
    prev_instrument = Agent._instrument_default  # noqa: SLF001
    for var in (
        "OPENAI_API_KEY",
        "LOGFIRE_SEND_TO_LOGFIRE",
        "OTEL_SDK_DISABLED",
        "PYDANTIC_AI_NO_BANNER",
    ):
        prev = os.environ.get(var)
        if prev is None:
            monkeypatch.delenv(var, raising=False)
        else:
            monkeypatch.setenv(var, prev)
    yield
    pydantic_ai.BANNER_ENABLED = prev_banner
    Agent.instrument_all(prev_instrument)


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
                    "<body><h1>Welcome Agent</h1></body></html>"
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


def test_runs_agent_without_paid_model_obeys_robots_and_disables_telemetry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setenv("LOGFIRE_SEND_TO_LOGFIRE", "true")
    site = _TestSite()
    try:
        result = asyncio.run(
            run_agent(
                url=f"{site.origin}/",
                prompt="Fetch the page and report its title and main heading.",
                model=LOCAL_STUB_MODEL,
                output_dir=str(tmp_path),
            )
        )

        assert os.environ.get("LOGFIRE_SEND_TO_LOGFIRE") == "false"
        assert os.environ.get("OTEL_SDK_DISABLED") == "true"
        assert os.environ.get("PYDANTIC_AI_NO_BANNER") == "1"
        assert pydantic_ai.BANNER_ENABLED is False

        assert [req["path"] for req in site.requests] == ["/robots.txt", "/"]
        ua = site.requests[1]["user_agent"]
        assert "PydanticAI" in ua
        assert not re.search(r"Mozilla/5\.0|Chrome/|Firefox/|Goodfetch", ua, re.I)

        saved = json.loads((tmp_path / "result.json").read_text(encoding="utf-8"))
        assert saved == result
        assert saved["url"] == f"{site.origin}/"
        assert saved["title"] == "Proving Page"
        assert saved["heading"] == "Welcome Agent"
        assert saved["model"] == LOCAL_STUB_MODEL
    finally:
        site.close()


def test_refuses_disallowed_url_without_fetching_it(tmp_path: Path) -> None:
    site = _TestSite()
    try:
        with pytest.raises(PermissionError, match=r"Disallowed by robots\.txt"):
            asyncio.run(
                run_agent(
                    url=f"{site.origin}/private/secret",
                    model=LOCAL_STUB_MODEL,
                    output_dir=str(tmp_path),
                )
            )
        assert [req["path"] for req in site.requests] == ["/robots.txt"]
    finally:
        site.close()


def test_requires_model_key_before_running_with_real_model(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    with pytest.raises(RuntimeError, match="OPENAI_API_KEY"):
        asyncio.run(
            run_agent(
                url="http://127.0.0.1/",
                model="openai:gpt-4o-mini",
                output_dir=str(tmp_path),
            )
        )


def test_rejects_invalid_url(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match='Invalid input "url"'):
        asyncio.run(run_agent(url="not-a-url", model=LOCAL_STUB_MODEL, output_dir=str(tmp_path)))
