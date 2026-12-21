from __future__ import annotations

import json
import os
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any
from urllib.parse import urldefrag, urlparse

import scrapy
from scrapy.crawler import Crawler, CrawlerProcess
from scrapy.exceptions import IgnoreRequest
from scrapy.http import Request, Response
from scrapy.utils.defer import deferred_from_coro

# Polite defaults — change these lines if you want a different crawl policy;
# you alone answer for what your program sends.
DEFAULT_START_URL = "https://proving-ground.goodfetch.dev/"
DEFAULT_MAX_PAGES = 20
ROBOTSTXT_OBEY = True
CONCURRENT_REQUESTS = 1
CONCURRENT_REQUESTS_PER_DOMAIN = 1
DOWNLOAD_DELAY = 1.0
DOWNLOAD_DELAY_JITTER = 0.0
USER_AGENT = f"Scrapy/{scrapy.__version__} (+https://scrapy.org)"


class MaxPagesMiddleware:
    """Enforces an exact page cap after robots.txt filtering so queued requests never overshoot."""

    def __init__(self, crawler: Crawler, max_pages: int, already_crawled: int) -> None:
        self.crawler = crawler
        self.max_pages = max_pages
        self.pages_requested = already_crawled
        self._close_task: Any = None

    @classmethod
    def from_crawler(cls, crawler: Crawler) -> MaxPagesMiddleware:
        return cls(
            crawler=crawler,
            max_pages=crawler.settings.getint("GOODFETCH_MAX_PAGES"),
            already_crawled=crawler.settings.getint("GOODFETCH_ALREADY_CRAWLED", 0),
        )

    def process_request(self, request: Request) -> None:
        if request.meta.get("is_robotstxt_request"):
            return None
        if self.pages_requested >= self.max_pages:
            if self._close_task is None and self.crawler.engine is not None:
                self._close_task = deferred_from_coro(
                    self.crawler.engine.close_spider_async(reason="max_pages_reached")
                )
            raise IgnoreRequest("max_pages reached")
        self.pages_requested += 1
        return None


class OutputDirectoryPipeline:
    """Writes each extracted item as a numbered JSON record under datasets/default/."""

    def __init__(self, output_dir: Path, already_crawled: int) -> None:
        self.dataset_dir = output_dir / "datasets" / "default"
        self.counter = already_crawled

    @classmethod
    def from_crawler(cls, crawler: Crawler) -> OutputDirectoryPipeline:
        return cls(
            output_dir=Path(crawler.settings["GOODFETCH_OUTPUT_DIR"]),
            already_crawled=crawler.settings.getint("GOODFETCH_ALREADY_CRAWLED", 0),
        )

    def open_spider(self) -> None:
        self.dataset_dir.mkdir(parents=True, exist_ok=True)

    def process_item(self, item: dict[str, Any]) -> dict[str, Any]:
        self.counter += 1
        record_path = self.dataset_dir / f"{self.counter:09d}.json"
        record_path.write_text(f"{json.dumps(item, ensure_ascii=False)}\n", encoding="utf-8")
        return item


class PoliteSiteSpider(scrapy.Spider):
    name = "polite_site"

    def __init__(self, start_url: str, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.start_url = start_url
        self.allowed_host = urlparse(start_url).hostname

    async def start(self) -> AsyncIterator[Request]:
        # Allow DupeFilter to skip start_url when resuming from a persisted JOBDIR queue.
        yield Request(self.start_url, callback=self.parse, dont_filter=False)

    def parse(self, response: Response) -> Iterator[dict[str, str] | Request]:
        title = (response.css("title::text").get() or "").strip()
        heading = (response.css("h1::text").get() or "").strip()
        yield {
            "url": response.url,
            "title": title,
            "heading": heading,
        }

        for href in response.css("a::attr(href)").getall():
            next_url, _ = urldefrag(response.urljoin(href))
            parsed = urlparse(next_url)
            if parsed.scheme in ("http", "https") and parsed.hostname == self.allowed_host:
                yield response.follow(next_url, callback=self.parse)


def _count_saved_records(dataset_dir: Path) -> int:
    if not dataset_dir.is_dir():
        return 0
    return sum(
        1
        for path in dataset_dir.iterdir()
        if path.is_file() and path.suffix == ".json" and "__metadata__" not in path.name
    )


def _default_output_dir() -> Path:
    return Path(
        os.environ.get("GOODFETCH_OUTPUT_DIR")
        or os.environ.get("CRAWLEE_STORAGE_DIR")
        or "./storage"
    )


def _parse_start_url(value: Any) -> str:
    if value is None:
        return DEFAULT_START_URL
    if not isinstance(value, str):
        raise ValueError('Invalid input "start_url": expected an http or https URL string.')
    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(
            f'Invalid input "start_url": "{value}" must use http or https with a host.'
        )
    return value


def _parse_max_pages(value: Any) -> int:
    if value is None:
        return DEFAULT_MAX_PAGES
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError('Invalid input "max_pages": expected a positive integer.')
    return value


def _read_run_input(output_dir: Path) -> dict[str, Any]:
    input_file = os.environ.get("GOODFETCH_INPUT_FILE")
    if input_file:
        raw = Path(input_file).read_text(encoding="utf-8")
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            raise ValueError(f'Run input file "{input_file}" must contain a JSON object.')
        return parsed

    stored_input = output_dir / "key_value_stores" / "default" / "INPUT.json"
    if stored_input.is_file():
        parsed = json.loads(stored_input.read_text(encoding="utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("Stored INPUT record must be a JSON object.")
        return parsed

    return {}


def run_crawl(
    *,
    start_url: str | None = None,
    max_pages: int | None = None,
    output_dir: str | Path | None = None,
) -> None:
    resolved_output = Path(output_dir) if output_dir is not None else _default_output_dir()
    raw_input = (
        {} if (start_url is not None and max_pages is not None) else _read_run_input(resolved_output)
    )
    resolved_url = _parse_start_url(
        start_url if start_url is not None else raw_input.get("start_url")
    )
    resolved_max_pages = _parse_max_pages(
        max_pages if max_pages is not None else raw_input.get("max_pages")
    )

    dataset_dir = resolved_output / "datasets" / "default"
    already_crawled = _count_saved_records(dataset_dir)
    if already_crawled >= resolved_max_pages:
        return

    job_dir = resolved_output / "request_queues" / "scrapy"

    settings = {
        "ROBOTSTXT_OBEY": ROBOTSTXT_OBEY,
        "CONCURRENT_REQUESTS": CONCURRENT_REQUESTS,
        "CONCURRENT_REQUESTS_PER_DOMAIN": CONCURRENT_REQUESTS_PER_DOMAIN,
        "DOWNLOAD_DELAY": DOWNLOAD_DELAY,
        "DOWNLOAD_DELAY_JITTER": DOWNLOAD_DELAY_JITTER,
        "USER_AGENT": USER_AGENT,
        "JOBDIR": str(job_dir),
        "DEPTH_PRIORITY": 1,
        "SCHEDULER_DISK_QUEUE": "scrapy.squeues.PickleFifoSQLiteQueue",
        "SCHEDULER_MEMORY_QUEUE": "scrapy.squeues.FifoMemoryQueue",
        "TELNETCONSOLE_ENABLED": False,
        "REMOTE_CONTROL_ENABLED": False,
        "LOG_LEVEL": "WARNING",
        "GOODFETCH_OUTPUT_DIR": str(resolved_output),
        "GOODFETCH_MAX_PAGES": resolved_max_pages,
        "GOODFETCH_ALREADY_CRAWLED": already_crawled,
        "DOWNLOADER_MIDDLEWARES": {
            MaxPagesMiddleware: 150,
        },
        "ITEM_PIPELINES": {
            OutputDirectoryPipeline: 300,
        },
    }

    process = CrawlerProcess(settings=settings)
    process.crawl(PoliteSiteSpider, start_url=resolved_url)
    process.start()


if __name__ == "__main__":
    run_crawl()
