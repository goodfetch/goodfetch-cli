import assert from "node:assert/strict"
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { describe, test } from "node:test"

import { run } from "./main.ts"

describe("empty (TypeScript) Starter", () => {
  test("writes result.json to the Output directory", async () => {
    const outputDir = await mkdtemp(join(tmpdir(), "empty-ts-test-"))
    try {
      const result = await run({ message: "Hello test", outputDir })
      assert.deepEqual(result, { message: "Hello test" })

      const saved: unknown = JSON.parse(await readFile(join(outputDir, "result.json"), "utf8"))
      assert.deepEqual(saved, { message: "Hello test" })
    } finally {
      await rm(outputDir, { recursive: true, force: true })
    }
  })

  test("reads GOODFETCH_INPUT_FILE and rejects non-string message", async () => {
    const tempDir = await mkdtemp(join(tmpdir(), "empty-ts-input-"))
    const inputFile = join(tempDir, "input.json")
    const outputDir = join(tempDir, "output")
    const prevInput = process.env["GOODFETCH_INPUT_FILE"]
    const prevOutput = process.env["GOODFETCH_OUTPUT_DIR"]
    try {
      await writeFile(inputFile, JSON.stringify({ message: "From input file" }), "utf8")
      process.env["GOODFETCH_INPUT_FILE"] = inputFile
      process.env["GOODFETCH_OUTPUT_DIR"] = outputDir

      const result = await run()
      assert.deepEqual(result, { message: "From input file" })

      await writeFile(inputFile, JSON.stringify({ message: 42 }), "utf8")
      await assert.rejects(() => run(), /Invalid input "message"/)
    } finally {
      if (prevInput === undefined) delete process.env["GOODFETCH_INPUT_FILE"]
      else process.env["GOODFETCH_INPUT_FILE"] = prevInput
      if (prevOutput === undefined) delete process.env["GOODFETCH_OUTPUT_DIR"]
      else process.env["GOODFETCH_OUTPUT_DIR"] = prevOutput
      await rm(tempDir, { recursive: true, force: true })
    }
  })
})
