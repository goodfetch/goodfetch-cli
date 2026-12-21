from __future__ import annotations

import asyncio
import json
import os
import time
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.error import HTTPError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

import pydantic_ai
from pydantic import BaseModel
from pydantic_ai import Agent
from pydantic_ai.messages import ModelMessage, ModelResponse, ToolCallPart, ToolReturnPart
from pydantic_ai.models.function import AgentInfo, FunctionModel

# Polite defaults — change these lines if you want a different policy;
# you alone answer for what your program sends.
DEFAULT_URL = "https://proving-ground.goodfetch.dev/"
DEFAULT_PROMPT = "Fetch the page and report its title and main heading."
DEFAULT_MODEL = "openai:gpt-4o-mini"
LOCAL_STUB_MODEL = "local-stub"
OBEY_ROBOTS_TXT = True
SAME_DOMAIN_DELAY_SECONDS = 1.0
DISABLE_TELEMETRY = True
REQUEST_TIMEOUT_SECONDS = 30
USER_AGENT = "PydanticAI/2.80.0 (+https://ai.pydantic.dev)"


class PageSummary(BaseModel):
    url: str
    title: str
    heading: str
    summary: str


class _PageTextParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self._capture_tag: str | None = None
        self.title_parts: list[str] = []
        self.heading_parts: list[str] = []
        self._got_title = False
        self._got_heading = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lower = tag.lower()
        if lower == "title" and not self._got_title:
            self._capture_tag = "title"
        elif lower == "h1" and not self._got_heading:
            self._capture_tag = "h1"

    def handle_endtag(self, tag: str) -> None:
        lower = tag.lower()
        if lower == self._capture_tag:
            if lower == "title":
                self._got_title = True
            elif lower == "h1":
                self._got_heading = True
            self._capture_tag = None

    def handle_data(self, data: str) -> None:
        if self._capture_tag == "title":
            self.title_parts.append(data)
        elif self._capture_tag == "h1":
            self.heading_parts.append(data)


def _apply_telemetry_defaults() -> None:
    if not DISABLE_TELEMETRY:
        return
    # Switch off Pydantic Logfire / OpenTelemetry export and terminal banners by default.
    os.environ["LOGFIRE_SEND_TO_LOGFIRE"] = "false"
    os.environ["OTEL_SDK_DISABLED"] = "true"
    os.environ["PYDANTIC_AI_NO_BANNER"] = "1"
    pydantic_ai.BANNER_ENABLED = False
    Agent.instrument_all(False)


def _parse_url(value: Any) -> str:
    if value is None:
        return DEFAULT_URL
    if not isinstance(value, str):
        raise ValueError('Invalid input "url": expected an http or https URL string.')
    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f'Invalid input "url": "{value}" must use http or https.')
    return value


def _parse_text(value: Any, name: str, fallback: str) -> str:
    if value is None:
        return fallback
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f'Invalid input "{name}": expected a non-empty string.')
    return value.strip()


def _default_output_dir() -> str:
    return os.environ.get("GOODFETCH_OUTPUT_DIR") or "./output"


def _read_run_input() -> dict[str, Any]:
    input_file = os.environ.get("GOODFETCH_INPUT_FILE")
    if not input_file:
        return {}
    parsed = json.loads(Path(input_file).read_text(encoding="utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError(f'Run input file "{input_file}" must contain a JSON object.')
    return parsed


def _is_path_allowed_by_robots(robots_txt: str, path_with_query: str, product_token: str) -> bool:
    token = product_token.lower()
    groups: list[tuple[list[str], list[tuple[bool, str]]]] = []
    current_agents: list[str] | None = None
    current_rules: list[tuple[bool, str]] | None = None
    seen_rule = False

    for raw_line in robots_txt.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        field, value = (part.strip() for part in line.split(":", 1))
        field_lower = field.lower()
        if field_lower == "user-agent":
            if current_agents is None or current_rules is None or seen_rule:
                current_agents = []
                current_rules = []
                groups.append((current_agents, current_rules))
                seen_rule = False
            current_agents.append(value.lower())
        elif field_lower in ("allow", "disallow") and current_rules is not None:
            seen_rule = True
            if value:
                current_rules.append((field_lower == "allow", value))

    specific = [rules for agents, rules in groups if token in agents]
    matching = specific if specific else [rules for agents, rules in groups if "*" in agents]

    best_length = -1
    best_allow = True
    for rules in matching:
        for allow, prefix in rules:
            if path_with_query.startswith(prefix):
                if len(prefix) > best_length or (len(prefix) == best_length and allow):
                    best_length = len(prefix)
                    best_allow = allow
    return best_allow


def _http_get_text(url: str) -> tuple[int, str, str]:
    req = Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urlopen(req, timeout=REQUEST_TIMEOUT_SECONDS) as resp:  # noqa: S310
            body = resp.read().decode("utf-8", errors="replace")
            return resp.status, resp.geturl(), body
    except HTTPError as err:
        return err.code, url, ""


def _check_robots_allowed(target_url: str) -> None:
    parsed = urlparse(target_url)
    robots_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt"
    status, _, robots_txt = _http_get_text(robots_url)
    if 400 <= status < 500:
        return
    if status >= 500:
        raise RuntimeError(f"Failed to fetch {robots_url} (HTTP {status}).")

    path_with_query = parsed.path or "/"
    if parsed.query:
        path_with_query = f"{path_with_query}?{parsed.query}"
    if not _is_path_allowed_by_robots(robots_txt, path_with_query, "PydanticAI"):
        raise PermissionError(f"Disallowed by robots.txt: {target_url}")


def _fetch_page_politely(target_url: str) -> dict[str, str]:
    validated = _parse_url(target_url)
    if OBEY_ROBOTS_TXT:
        _check_robots_allowed(validated)

    status, final_url, html = _http_get_text(validated)
    if status >= 400:
        raise RuntimeError(f"Failed to fetch {validated} (HTTP {status}).")

    parser = _PageTextParser()
    parser.feed(html)
    return {
        "url": final_url or validated,
        "title": "".join(parser.title_parts).strip(),
        "heading": "".join(parser.heading_parts).strip(),
    }


def _build_local_stub_model(target_url: str) -> FunctionModel:
    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        for message in reversed(messages):
            for part in message.parts:
                if isinstance(part, ToolReturnPart) and part.tool_name == "fetch_page":
                    data = part.content if isinstance(part.content, dict) else {}
                    page_url = str(data.get("url", target_url))
                    title = str(data.get("title", ""))
                    heading = str(data.get("heading", ""))
                    output_tool = info.output_tools[0].name
                    return ModelResponse(
                        parts=[
                            ToolCallPart(
                                output_tool,
                                {
                                    "url": page_url,
                                    "title": title,
                                    "heading": heading,
                                    "summary": f"{title} — {heading}",
                                },
                            )
                        ]
                    )
        return ModelResponse(parts=[ToolCallPart("fetch_page", {"page_url": target_url})])

    return FunctionModel(respond)


async def run_agent(
    *,
    url: str | None = None,
    prompt: str | None = None,
    model: str | None = None,
    output_dir: str | None = None,
) -> dict[str, Any]:
    _apply_telemetry_defaults()

    resolved_output_dir = Path(output_dir or _default_output_dir())
    raw_input = (
        {}
        if url is not None and prompt is not None and model is not None
        else _read_run_input()
    )

    target_url = _parse_url(url if url is not None else raw_input.get("url"))
    resolved_prompt = _parse_text(
        prompt if prompt is not None else raw_input.get("prompt"),
        "prompt",
        DEFAULT_PROMPT,
    )
    resolved_model_name = _parse_text(
        model if model is not None else raw_input.get("model"),
        "model",
        DEFAULT_MODEL,
    )

    if resolved_model_name == LOCAL_STUB_MODEL:
        agent_model: str | FunctionModel = _build_local_stub_model(target_url)
    else:
        if resolved_model_name.startswith("openai:") and not os.environ.get("OPENAI_API_KEY"):
            raise RuntimeError(
                "This Starter needs a model's key before a first run: set OPENAI_API_KEY "
                'as a Secret (or set model to "local-stub" for an offline smoke run).'
            )
        agent_model = resolved_model_name

    agent: Agent[None, PageSummary] = Agent(
        agent_model,
        output_type=PageSummary,
        instructions="Use fetch_page to read the requested URL, then summarize its title and main heading.",
    )

    next_allowed_by_host: dict[str, float] = {}
    fetch_lock = asyncio.Lock()

    @agent.tool_plain(sequential=True)
    async def fetch_page(page_url: str) -> dict[str, str]:
        """Fetch a web page politely: one request at a time, spaced per host, obeying robots.txt."""
        validated = _parse_url(page_url)
        async with fetch_lock:
            if SAME_DOMAIN_DELAY_SECONDS > 0:
                host = urlparse(validated).hostname or ""
                now = time.monotonic()
                reserved_at = max(now, next_allowed_by_host.get(host, now))
                next_allowed_by_host[host] = reserved_at + SAME_DOMAIN_DELAY_SECONDS
                if reserved_at > now:
                    await asyncio.sleep(reserved_at - now)
            return await asyncio.to_thread(_fetch_page_politely, validated)

    run_result = await agent.run(f"{resolved_prompt}\nURL: {target_url}")
    summary = run_result.output

    result: dict[str, Any] = {
        "url": summary.url,
        "title": summary.title,
        "heading": summary.heading,
        "summary": summary.summary,
        "model": resolved_model_name,
    }

    resolved_output_dir.mkdir(parents=True, exist_ok=True)
    (resolved_output_dir / "result.json").write_text(
        f"{json.dumps(result, indent=2)}\n",
        encoding="utf-8",
    )
    return result


if __name__ == "__main__":
    asyncio.run(run_agent())
