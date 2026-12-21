import { mkdir, readFile, writeFile } from "node:fs/promises"
import { join, resolve } from "node:path"
import { fileURLToPath } from "node:url"

import * as cheerio from "cheerio"

// Polite defaults — change these lines if you want a different policy;
// you alone answer for what your program sends.
export const DEFAULT_URL = "https://proving-ground.goodfetch.dev/"
export const OBEY_ROBOTS_TXT = true
export const REQUEST_TIMEOUT_MS = 30_000
export const USER_AGENT = "Node-fetch-Cheerio/1.2.0 (+https://cheerio.js.org)"

export type FetchInput = {
  url: string
  outputDir: string
}

export type PageResult = {
  url: string
  title: string
  heading: string
  linkCount: number
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

function parseUrl(value: unknown): URL {
  if (value === undefined) return new URL(DEFAULT_URL)
  if (typeof value !== "string") {
    throw new Error(`Invalid input "url": expected an http or https URL string.`)
  }
  let parsed: URL
  try {
    parsed = new URL(value)
  } catch {
    throw new Error(`Invalid input "url": "${value}" is not a valid URL.`)
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`Invalid input "url": "${value}" must use http or https.`)
  }
  return parsed
}

function defaultOutputDir(): string {
  return process.env["GOODFETCH_OUTPUT_DIR"] ?? "./output"
}

async function readRunInput(): Promise<Record<string, unknown>> {
  const inputFile = process.env["GOODFETCH_INPUT_FILE"]
  if (inputFile === undefined || inputFile === "") return {}
  const raw = await readFile(inputFile, "utf8")
  const parsed: unknown = JSON.parse(raw)
  if (!isRecord(parsed)) {
    throw new Error(`Run input file "${inputFile}" must contain a JSON object.`)
  }
  return parsed
}

function isPathAllowedByRobots(
  robotsTxt: string,
  pathWithQuery: string,
  productToken: string,
): boolean {
  const token = productToken.toLowerCase()
  const groups: { agents: string[]; rules: { allow: boolean; prefix: string }[] }[] = []
  let current: { agents: string[]; rules: { allow: boolean; prefix: string }[] } | undefined
  let seenRule = false

  for (const rawLine of robotsTxt.split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, "").trim()
    if (line === "") continue
    const colon = line.indexOf(":")
    if (colon < 0) continue
    const field = line.slice(0, colon).trim().toLowerCase()
    const value = line.slice(colon + 1).trim()
    if (field === "user-agent") {
      if (current === undefined || seenRule) {
        current = { agents: [], rules: [] }
        groups.push(current)
        seenRule = false
      }
      current.agents.push(value.toLowerCase())
    } else if ((field === "allow" || field === "disallow") && current !== undefined) {
      seenRule = true
      if (value !== "") {
        current.rules.push({ allow: field === "allow", prefix: value })
      }
    }
  }

  const specific = groups.filter((group) => group.agents.some((agent) => agent === token))
  const matching =
    specific.length > 0 ? specific : groups.filter((group) => group.agents.includes("*"))

  let bestLength = -1
  let bestAllow = true
  for (const group of matching) {
    for (const rule of group.rules) {
      if (pathWithQuery.startsWith(rule.prefix)) {
        if (rule.prefix.length > bestLength || (rule.prefix.length === bestLength && rule.allow)) {
          bestLength = rule.prefix.length
          bestAllow = rule.allow
        }
      }
    }
  }
  return bestAllow
}

async function checkRobotsAllowed(target: URL): Promise<void> {
  const robotsUrl = new URL("/robots.txt", target.origin)
  const response = await fetch(robotsUrl, {
    headers: { "user-agent": USER_AGENT },
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
  })
  if (response.status >= 400 && response.status < 500) {
    return
  }
  if (!response.ok) {
    throw new Error(`Failed to fetch ${robotsUrl.toString()} (HTTP ${response.status}).`)
  }
  const robotsTxt = await response.text()
  const pathWithQuery = `${target.pathname}${target.search}`
  if (!isPathAllowedByRobots(robotsTxt, pathWithQuery, "Node-fetch-Cheerio")) {
    throw new Error(`Disallowed by robots.txt: ${target.toString()}`)
  }
}

export async function runFetch(overrides: Partial<FetchInput> = {}): Promise<PageResult> {
  const outputDir = overrides.outputDir ?? defaultOutputDir()
  const rawInput = overrides.url !== undefined ? {} : await readRunInput()
  const target = parseUrl(overrides.url ?? rawInput["url"])

  if (OBEY_ROBOTS_TXT) {
    await checkRobotsAllowed(target)
  }

  const response = await fetch(target, {
    headers: { "user-agent": USER_AGENT },
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
  })
  if (!response.ok) {
    throw new Error(`Failed to fetch ${target.toString()} (HTTP ${response.status}).`)
  }

  const html = await response.text()
  const $ = cheerio.load(html)
  const result: PageResult = {
    url: response.url || target.toString(),
    title: $("title").first().text().trim(),
    heading: $("h1").first().text().trim(),
    linkCount: $("a[href]").length,
  }

  await mkdir(outputDir, { recursive: true })
  await writeFile(join(outputDir, "result.json"), `${JSON.stringify(result, null, 2)}\n`, "utf8")
  return result
}

const isEntrypoint =
  process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)

if (isEntrypoint) {
  await runFetch()
}
