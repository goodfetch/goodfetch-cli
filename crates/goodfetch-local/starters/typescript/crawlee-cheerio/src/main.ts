import { readFile } from "node:fs/promises"
import { resolve } from "node:path"
import { fileURLToPath } from "node:url"

import {
  CheerioCrawler,
  Configuration,
  KeyValueStore,
  ServiceLocator,
  serviceLocator,
} from "@crawlee/cheerio"

// Polite defaults — change these lines if you want a different crawl policy;
// you alone answer for what your program sends.
export const DEFAULT_START_URL = "https://proving-ground.goodfetch.dev/"
export const DEFAULT_MAX_PAGES = 20
export const OBEY_ROBOTS_TXT = true
export const MAX_CONCURRENCY = 1
export const SAME_DOMAIN_DELAY_SECONDS = 1
export const DEFAULT_MEMORY_MIB = 256
export const USER_AGENT = "Crawlee/4.0.0 (+https://crawlee.dev)"

export type CrawlInput = {
  startUrl: string
  maxPages: number
  outputDir: string
  memoryMib: number
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

function parseStartUrl(value: unknown): string {
  if (value === undefined) return DEFAULT_START_URL
  if (typeof value !== "string") {
    throw new Error(`Invalid input "start_url": expected an http or https URL string.`)
  }
  let parsed: URL
  try {
    parsed = new URL(value)
  } catch {
    throw new Error(`Invalid input "start_url": "${value}" is not a valid URL.`)
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`Invalid input "start_url": "${value}" must use http or https.`)
  }
  return parsed.toString()
}

function parseMaxPages(value: unknown): number {
  if (value === undefined) return DEFAULT_MAX_PAGES
  if (typeof value !== "number" || !Number.isInteger(value) || value < 1) {
    throw new Error(`Invalid input "max_pages": expected a positive integer.`)
  }
  return value
}

function parseEnvPositiveInt(value: string | undefined, fallback: number): number {
  if (value === undefined || !/^\d+$/.test(value.trim())) return fallback
  const parsed = Number.parseInt(value.trim(), 10)
  return parsed >= 1 ? parsed : fallback
}

function defaultOutputDir(): string {
  return process.env["CRAWLEE_STORAGE_DIR"] ?? process.env["GOODFETCH_OUTPUT_DIR"] ?? "./storage"
}

function defaultMemoryMib(): number {
  return parseEnvPositiveInt(
    process.env["CRAWLEE_MEMORY_MBYTES"] ?? process.env["GOODFETCH_MEMORY_MIB"],
    DEFAULT_MEMORY_MIB,
  )
}

async function readRunInput(
  config: Configuration,
  storageBackend: ReturnType<ServiceLocator["getStorageBackend"]>,
): Promise<Record<string, unknown>> {
  const inputFile = process.env["GOODFETCH_INPUT_FILE"]
  if (inputFile !== undefined && inputFile !== "") {
    const raw = await readFile(inputFile, "utf8")
    const parsed: unknown = JSON.parse(raw)
    if (!isRecord(parsed)) {
      throw new Error(`Run input file "${inputFile}" must contain a JSON object.`)
    }
    return parsed
  }

  const store = await KeyValueStore.open(undefined, { configuration: config, storageBackend })
  const storedInput = await store.getValue<unknown>("INPUT")
  if (storedInput !== null && storedInput !== undefined) {
    if (!isRecord(storedInput)) {
      throw new Error("Stored INPUT record must be a JSON object.")
    }
    return storedInput
  }

  return {}
}

function createCrawlerConfiguration(outputDir: string, memoryMib: number): Configuration {
  // Keep storage across Restarts (`purgeOnStart: false`) and pass the machine's memory
  // explicitly so Crawlee's autoscaler does not misread host memory.
  return new Configuration({
    purgeOnStart: false,
    persistStorage: true,
    memoryMbytes: memoryMib,
    storageDir: outputDir,
  })
}

export async function runCrawl(overrides: Partial<CrawlInput> = {}): Promise<void> {
  const outputDir = overrides.outputDir ?? defaultOutputDir()
  const memoryMib = overrides.memoryMib ?? defaultMemoryMib()
  const config = createCrawlerConfiguration(outputDir, memoryMib)
  const storageBackend = new ServiceLocator(config).getStorageBackend()

  const rawInput =
    overrides.startUrl !== undefined && overrides.maxPages !== undefined
      ? {}
      : await readRunInput(config, storageBackend)

  const startUrl =
    overrides.startUrl !== undefined
      ? parseStartUrl(overrides.startUrl)
      : parseStartUrl(rawInput["start_url"])
  const maxPages =
    overrides.maxPages !== undefined
      ? parseMaxPages(overrides.maxPages)
      : parseMaxPages(rawInput["max_pages"])

  const delayMs = SAME_DOMAIN_DELAY_SECONDS * 1000
  const nextAllowedByHost = new Map<string, number>()

  const crawler = new CheerioCrawler({
    configuration: config,
    storageBackend,
    respectRobotsTxtFile: OBEY_ROBOTS_TXT ? { userAgent: "Crawlee" } : false,
    minConcurrency: MAX_CONCURRENCY,
    maxConcurrency: MAX_CONCURRENCY,
    sameDomainDelaySecs: SAME_DOMAIN_DELAY_SECONDS,
    maxRequestsPerCrawl: maxPages,
    preNavigationHooks: [
      async ({ request }) => {
        // Identify with Crawlee's own name rather than disguising as a browser.
        request.headers = {
          ...request.headers,
          "user-agent": USER_AGENT,
        }

        // Reserve the next per-host slot synchronously before awaiting so per-host
        // spacing holds on IP/localhost hosts (where Crawlee's public-suffix lookup
        // returns null) and stays serialized even if MAX_CONCURRENCY is raised.
        if (delayMs > 0) {
          const host = new URL(request.url).hostname
          const now = Date.now()
          const reservedAt = Math.max(now, nextAllowedByHost.get(host) ?? now)
          nextAllowedByHost.set(host, reservedAt + delayMs)
          if (reservedAt > now) {
            await new Promise((done) => setTimeout(done, reservedAt - now))
          }
        }
      },
    ],
    async requestHandler({ request, $, enqueueLinks, pushData }) {
      const title = $("title").first().text().trim()
      const heading = $("h1").first().text().trim()

      await pushData({
        url: request.loadedUrl ?? request.url,
        title,
        heading,
      })

      await enqueueLinks({
        strategy: "same-hostname",
      })
    },
  })

  // Release RequestQueue locks on SIGINT/SIGTERM so a Restart resumes immediately
  // instead of waiting for Crawlee's 180-second request lock to expire.
  let stopping = false
  const handleStopSignal = (): void => {
    if (stopping) return
    stopping = true
    serviceLocator.getEventManager().emit("migrating", {})
    void crawler.teardown()
  }
  process.once("SIGINT", handleStopSignal)
  process.once("SIGTERM", handleStopSignal)
  try {
    await crawler.run([startUrl])
  } finally {
    process.off("SIGINT", handleStopSignal)
    process.off("SIGTERM", handleStopSignal)
    await crawler.destroy()
    await storageBackend.teardown?.()
  }
}

const isEntrypoint =
  process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)

if (isEntrypoint) {
  await runCrawl()
}
