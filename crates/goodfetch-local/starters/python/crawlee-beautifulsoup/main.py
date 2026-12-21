from __future__ import annotations

import asyncio
import json
import os
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from crawlee import ConcurrencySettings, HttpHeaders
from crawlee.configuration import Configuration
from crawlee.crawlers import BeautifulSoupCrawler, BeautifulSoupCrawlingContext
from crawlee.events import LocalEventManager
from crawlee.http_clients import ImpitHttpClient
from crawlee.storage_clients import FileSystemStorageClient
from crawlee.storages import KeyValueStore

# Polite defaults — change these lines if you want a different crawl policy;
# you alone answer for what your program sends.
DEFAULT_START_URL = "https://proving-ground.goodfetch.dev/"
DEFAULT_MAX_PAGES = 20
OBEY_ROBOTS_TXT = True
MAX_CONCURRENCY = 1
SAME_DOMAIN_DELAY_SECONDS = 1.0
DEFAULT_MEMORY_MIB = 256
USER_AGENT = "Crawlee/1.11.5 (+https://crawlee.dev/python)"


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


def _parse_env_positive_int(raw: str | None, fallback: int) -> int:
    if raw is None or not raw.strip().isdigit():
        return fallback
    parsed = int(raw.strip())
    return parsed if parsed >= 1 else fallback


def _default_output_dir() -> str:
    return (
        os.environ.get("CRAWLEE_STORAGE_DIR")
        or os.environ.get("GOODFETCH_OUTPUT_DIR")
        or "./storage"
    )


def _default_memory_mib() -> int:
    raw = os.environ.get("CRAWLEE_MEMORY_MBYTES") or os.environ.get("GOODFETCH_MEMORY_MIB")
    return _parse_env_positive_int(raw, DEFAULT_MEMORY_MIB)


async def _read_run_input(
    config: Configuration,
    storage_client: FileSystemStorageClient,
) -> dict[str, Any]:
    input_file = os.environ.get("GOODFETCH_INPUT_FILE")
    if input_file:
        parsed = json.loads(Path(input_file).read_text(encoding="utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError(f'Run input file "{input_file}" must contain a JSON object.')
        return parsed

    store = await KeyValueStore.open(configuration=config, storage_client=storage_client)
    stored = await store.get_value("INPUT")
    if stored is not None:
        if not isinstance(stored, dict):
            raise ValueError("Stored INPUT record must be a JSON object.")
        return stored

    return {}


async def run_crawl(
    *,
    start_url: str | None = None,
    max_pages: int | None = None,
    output_dir: str | None = None,
    memory_mib: int | None = None,
) -> None:
    resolved_output_dir = output_dir or _default_output_dir()
    resolved_memory_mib = memory_mib if memory_mib is not None else _default_memory_mib()

    # Keep storage across Restarts (`purge_on_start=False`) and pass the machine's memory
    # explicitly so Crawlee's autoscaler does not misread host memory.
    config = Configuration(
        purge_on_start=False,
        memory_mbytes=resolved_memory_mib,
        storage_dir=resolved_output_dir,
    )
    storage_client = FileSystemStorageClient()

    raw_input = (
        {}
        if start_url is not None and max_pages is not None
        else await _read_run_input(config, storage_client)
    )

    resolved_start_url = _parse_start_url(
        start_url if start_url is not None else raw_input.get("start_url")
    )
    resolved_max_pages = _parse_max_pages(
        max_pages if max_pages is not None else raw_input.get("max_pages")
    )

    # Disable Firefox browser impersonation (`browser=None`) and identify with Crawlee's own name.
    http_client = ImpitHttpClient(
        browser=None,
        headers={"User-Agent": USER_AGENT},
    )

    crawler = BeautifulSoupCrawler(
        configuration=config,
        event_manager=LocalEventManager.from_config(config),
        storage_client=storage_client,
        http_client=http_client,
        respect_robots_txt_file=OBEY_ROBOTS_TXT,
        use_session_pool=False,
        max_requests_per_crawl=resolved_max_pages,
        concurrency_settings=ConcurrencySettings(
            min_concurrency=MAX_CONCURRENCY,
            max_concurrency=MAX_CONCURRENCY,
            desired_concurrency=MAX_CONCURRENCY,
        ),
    )

    next_allowed_by_host: dict[str, float] = {}

    @crawler.pre_navigation_hook
    async def pace_and_identify(context: Any) -> None:
        context.request.headers = HttpHeaders({**context.request.headers, "User-Agent": USER_AGENT})
        if SAME_DOMAIN_DELAY_SECONDS > 0:
            host = urlparse(context.request.url).hostname or ""
            now = time.monotonic()
            reserved_at = max(now, next_allowed_by_host.get(host, now))
            next_allowed_by_host[host] = reserved_at + SAME_DOMAIN_DELAY_SECONDS
            if reserved_at > now:
                await asyncio.sleep(reserved_at - now)

    @crawler.router.default_handler
    async def handle_page(context: BeautifulSoupCrawlingContext) -> None:
        title_tag = context.soup.title
        heading_tag = context.soup.find("h1")
        title = title_tag.get_text(strip=True) if title_tag is not None else ""
        heading = heading_tag.get_text(strip=True) if heading_tag is not None else ""

        await context.push_data(
            {
                "url": context.request.loaded_url or context.request.url,
                "title": title,
                "heading": heading,
            }
        )
        await context.enqueue_links(strategy="same-hostname")

    await crawler.run([resolved_start_url])


if __name__ == "__main__":
    asyncio.run(run_crawl())
