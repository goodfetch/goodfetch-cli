from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from main import run


class EmptyStarterTest(unittest.TestCase):
    def test_writes_result_to_output_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            output_dir = Path(tmp)
            result = run(message="Hello test", output_dir=str(output_dir))
            self.assertEqual(result, {"message": "Hello test"})

            saved = json.loads((output_dir / "result.json").read_text(encoding="utf-8"))
            self.assertEqual(saved, {"message": "Hello test"})

    def test_reads_input_file_and_rejects_non_string_message(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            input_file = root / "input.json"
            output_dir = root / "output"
            prev_input = os.environ.get("GOODFETCH_INPUT_FILE")
            prev_output = os.environ.get("GOODFETCH_OUTPUT_DIR")
            try:
                input_file.write_text(json.dumps({"message": "From input file"}), encoding="utf-8")
                os.environ["GOODFETCH_INPUT_FILE"] = str(input_file)
                os.environ["GOODFETCH_OUTPUT_DIR"] = str(output_dir)

                result = run()
                self.assertEqual(result, {"message": "From input file"})

                input_file.write_text(json.dumps({"message": 42}), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, 'Invalid input "message"'):
                    run()
            finally:
                if prev_input is None:
                    os.environ.pop("GOODFETCH_INPUT_FILE", None)
                else:
                    os.environ["GOODFETCH_INPUT_FILE"] = prev_input
                if prev_output is None:
                    os.environ.pop("GOODFETCH_OUTPUT_DIR", None)
                else:
                    os.environ["GOODFETCH_OUTPUT_DIR"] = prev_output


if __name__ == "__main__":
    unittest.main()
