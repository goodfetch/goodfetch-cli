"""Polite Playwright (Python) Starter for Goodfetch."""

from __future__ import annotations

import json
import os
import signal
import threading
import time
import urllib.error
import urllib.request
import urllib.robotparser
from collections import deque
from pathlib import Path
from typing import Any
from urllib.parse import urldefrag, urlparse

from playwright.sync_api import sync_playwright

# Polite defaults — change these lines if you want a different crawl policy;
# you alone answer for what your program sends.
DEFAULT_START_URL = "https://proving-ground.goodfetch.dev/"
DEFAULT_MAX_PAGES = 20
OBEY_ROBOTS_TXT = True
SAME_DOMAIN_DELAY_SECONDS = 1.0
USER_AGENT = "Playwright/1.66.0 (+https://playwright.dev)"


def _parse_start_url(value: Any) -> str:
    if value is None:
        return DEFAULT_START_URL
    if not isinstance(value, str):
        raise ValueError('Invalid input "start_url": expected an http or https URL string.')
    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f'Invalid input "start_url": "{value}" must use http or https.')
    return value


def _parse_max_pages(value: Any) -> int:
    if value is None:
        return DEFAULT_MAX_PAGES
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError('Invalid input "max_pages": expected a positive integer.')
    return value


def _read_run_input() -> dict[str, Any]:
    input_file = os.environ.get("GOODFETCH_INPUT_FILE")
    if not input_file:
        return {}
    raw = Path(input_file).read_text(encoding="utf-8")
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise ValueError(f'Run input file "{input_file}" must contain a JSON object.')
    return parsed


def _load_robots(start_url: str) -> urllib.robotparser.RobotFileParser | None:
    if not OBEY_ROBOTS_TXT:
        return None
    parsed = urlparse(start_url)
    robots_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt"
    parser = urllib.robotparser.RobotFileParser()
    parser.set_url(robots_url)
    request = urllib.request.Request(robots_url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            body = response.read().decode("utf-8", errors="replace")
            parser.parse(body.splitlines())
    except urllib.error.HTTPError as err:
        if err.code in (401, 403):
            parser.disallow_all = True
        else:
            parser.allow_all = True
    except urllib.error.URLError:
        parser.allow_all = True
    return parser


def _wait_politely(until: float, stop_event: threading.Event) -> bool:
    """Sleep until monotonic deadline `until`; returns True if interrupted by stop_event."""
    while not stop_event.is_set():
        remaining = until - time.monotonic()
        if remaining <= 0:
            return False
        stop_event.wait(min(remaining, 0.05))
    return True


def run_crawl(
    *,
    start_url: str | None = None,
    max_pages: int | None = None,
    output_dir: Path | str | None = None,
) -> list[dict[str, str]]:
    raw_input = {} if (start_url is not None and max_pages is not None) else _read_run_input()
    resolved_start_url = _parse_start_url(
        start_url if start_url is not None else raw_input.get("start_url")
    )
    resolved_max_pages = _parse_max_pages(
        max_pages if max_pages is not None else raw_input.get("max_pages")
    )
    resolved_output_dir = Path(
        output_dir if output_dir is not None else os.environ.get("GOODFETCH_OUTPUT_DIR", "./output")
    )
    resolved_output_dir.mkdir(parents=True, exist_ok=True)

    start_host = urlparse(resolved_start_url).hostname
    robots = _load_robots(resolved_start_url)
    stop_event = threading.Event()

    previous_handlers: dict[int, Any] = {}
    if threading.current_thread() is threading.main_thread():
        for sig in (signal.SIGINT, signal.SIGTERM):
            previous_handlers[sig] = signal.getsignal(sig)
            signal.signal(sig, lambda _signum, _frame: stop_event.set())

    queue: deque[str] = deque()
    seen: set[str] = set()
    initial_url, _ = urldefrag(resolved_start_url)
    if robots is None or robots.can_fetch("Playwright", initial_url):
        queue.append(initial_url)
        seen.add(initial_url)

    records: list[dict[str, str]] = []
    results_path = resolved_output_dir / "results.jsonl"
    next_allowed_at = 0.0

    try:
        with sync_playwright() as playwright:
            # Keep Chromium's sandbox enabled and handle SIGINT/SIGTERM cleanly in Python.
            browser = playwright.chromium.launch(
                headless=True,
                handle_sigint=False,
                handle_sigterm=False,
            )
            try:
                context = browser.new_context(user_agent=USER_AGENT)
                try:
                    page = context.new_page()
                    with results_path.open("w", encoding="utf-8") as output_file:
                        while queue and len(records) < resolved_max_pages and not stop_event.is_set():
                            url = queue.popleft()
                            if next_allowed_at > 0 and _wait_politely(next_allowed_at, stop_event):
                                break

                            page.goto(url, wait_until="domcontentloaded")
                            next_allowed_at = time.monotonic() + SAME_DOMAIN_DELAY_SECONDS

                            title = page.title().strip()
                            h1 = page.locator("h1")
                            heading = (
                                (h1.first.text_content() or "").strip() if h1.count() > 0 else ""
                            )

                            record = {
                                "url": page.url,
                                "title": title,
                                "heading": heading,
                            }
                            records.append(record)
                            output_file.write(json.dumps(record, ensure_ascii=False) + "\n")
                            output_file.flush()

                            if len(records) >= resolved_max_pages or stop_event.is_set():
                                break

                            hrefs: list[str] = page.eval_on_selector_all(
                                "a[href]",
                                "elements => elements.map(el => el.href)",
                            )
                            for raw_href in hrefs:
                                candidate, _ = urldefrag(raw_href)
                                parsed = urlparse(candidate)
                                if parsed.scheme not in ("http", "https"):
                                    continue
                                if parsed.hostname != start_host:
                                    continue
                                if candidate in seen:
                                    continue
                                if robots is not None and not robots.can_fetch(
                                    "Playwright", candidate
                                ):
                                    continue
                                seen.add(candidate)
                                queue.append(candidate)
                finally:
                    context.close()
            finally:
                browser.close()
    finally:
        for sig, handler in previous_handlers.items():
            signal.signal(sig, handler)

    return records


if __name__ == "__main__":
    run_crawl()
