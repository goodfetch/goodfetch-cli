from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

DEFAULT_MESSAGE = "Hello from Goodfetch."


def _parse_message(value: Any) -> str:
    if value is None:
        return DEFAULT_MESSAGE
    if not isinstance(value, str):
        raise ValueError('Invalid input "message": expected a string.')
    return value


def _read_run_input() -> dict[str, Any]:
    input_file = os.environ.get("GOODFETCH_INPUT_FILE")
    if not input_file:
        return {}
    parsed = json.loads(Path(input_file).read_text(encoding="utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError(f'Run input file "{input_file}" must contain a JSON object.')
    return parsed


def run(*, message: str | None = None, output_dir: str | None = None) -> dict[str, str]:
    resolved_output_dir = Path(output_dir or os.environ.get("GOODFETCH_OUTPUT_DIR") or "./output")
    raw_input = {} if message is not None else _read_run_input()
    resolved_message = _parse_message(message if message is not None else raw_input.get("message"))

    result = {"message": resolved_message}
    resolved_output_dir.mkdir(parents=True, exist_ok=True)
    (resolved_output_dir / "result.json").write_text(
        f"{json.dumps(result, indent=2)}\n",
        encoding="utf-8",
    )
    return result


if __name__ == "__main__":
    run()
