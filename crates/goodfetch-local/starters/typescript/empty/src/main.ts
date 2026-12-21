import { mkdir, readFile, writeFile } from "node:fs/promises"
import { join, resolve } from "node:path"
import { fileURLToPath } from "node:url"

export const DEFAULT_MESSAGE = "Hello from Goodfetch."

export type EmptyInput = {
  message: string
  outputDir: string
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

function parseMessage(value: unknown): string {
  if (value === undefined) return DEFAULT_MESSAGE
  if (typeof value !== "string") {
    throw new Error('Invalid input "message": expected a string.')
  }
  return value
}

async function readRunInput(): Promise<Record<string, unknown>> {
  const inputFile = process.env["GOODFETCH_INPUT_FILE"]
  if (inputFile === undefined || inputFile === "") return {}
  const parsed: unknown = JSON.parse(await readFile(inputFile, "utf8"))
  if (!isRecord(parsed)) {
    throw new Error(`Run input file "${inputFile}" must contain a JSON object.`)
  }
  return parsed
}

export async function run(overrides: Partial<EmptyInput> = {}): Promise<{ message: string }> {
  const outputDir = overrides.outputDir ?? process.env["GOODFETCH_OUTPUT_DIR"] ?? "./output"
  const rawInput = overrides.message !== undefined ? {} : await readRunInput()
  const message = parseMessage(overrides.message ?? rawInput["message"])

  const result = { message }
  await mkdir(outputDir, { recursive: true })
  await writeFile(join(outputDir, "result.json"), `${JSON.stringify(result, null, 2)}\n`, "utf8")
  return result
}

const isEntrypoint =
  process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)

if (isEntrypoint) {
  await run()
}
