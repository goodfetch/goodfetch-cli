from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import requests
from bs4 import BeautifulSoup

# Polite defaults — change these lines if you want a different policy;
# you alone answer for what your program sends.
DEFAULT_URL = "https://proving-ground.goodfetch.dev/"
OBEY_ROBOTS_TXT = True
REQUEST_TIMEOUT_SECONDS = 30
USER_AGENT = "python-requests/2.34.2 BeautifulSoup/4.15.0"


def _parse_url(value: Any) -> str:
    if value is None:
        return DEFAULT_URL
    if not isinstance(value, str):
        raise ValueError('Invalid input "url": expected an http or https URL string.')
    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f'Invalid input "url": "{value}" must use http or https.')
    return value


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


def _check_robots_allowed(target_url: str, session: requests.Session) -> None:
    parsed = urlparse(target_url)
    robots_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt"
    response = session.get(robots_url, timeout=REQUEST_TIMEOUT_SECONDS)
    if 400 <= response.status_code < 500:
        return
    response.raise_for_status()

    path_with_query = parsed.path or "/"
    if parsed.query:
        path_with_query = f"{path_with_query}?{parsed.query}"
    if not _is_path_allowed_by_robots(response.text, path_with_query, "python-requests"):
        raise PermissionError(f"Disallowed by robots.txt: {target_url}")


def run_fetch(
    *,
    url: str | None = None,
    output_dir: str | None = None,
) -> dict[str, Any]:
    resolved_output_dir = Path(output_dir or _default_output_dir())
    raw_input = {} if url is not None else _read_run_input()
    target_url = _parse_url(url if url is not None else raw_input.get("url"))

    with requests.Session() as session:
        session.headers["User-Agent"] = USER_AGENT
        if OBEY_ROBOTS_TXT:
            _check_robots_allowed(target_url, session)

        response = session.get(target_url, timeout=REQUEST_TIMEOUT_SECONDS)
        response.raise_for_status()

    soup = BeautifulSoup(response.text, "html.parser")
    title_tag = soup.title
    heading_tag = soup.find("h1")
    result: dict[str, Any] = {
        "url": response.url or target_url,
        "title": title_tag.get_text(strip=True) if title_tag is not None else "",
        "heading": heading_tag.get_text(strip=True) if heading_tag is not None else "",
        "link_count": len(soup.find_all("a", href=True)),
    }

    resolved_output_dir.mkdir(parents=True, exist_ok=True)
    (resolved_output_dir / "result.json").write_text(
        f"{json.dumps(result, indent=2)}\n",
        encoding="utf-8",
    )
    return result


if __name__ == "__main__":
    run_fetch()
