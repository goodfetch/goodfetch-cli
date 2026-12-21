import assert from "node:assert/strict"
import { spawn } from "node:child_process"
import { createServer, type IncomingMessage, type ServerResponse } from "node:http"
import { mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { fileURLToPath } from "node:url"
import { describe, test } from "node:test"

import { runCrawl } from "./main.ts"

type RequestRecord = { path: string; userAgent: string; timestampMs: number }

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

async function startTestSite(options: { onPageResponse?: (count: number) => void } = {}) {
  const requests: RequestRecord[] = []
  let pageCount = 0

  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const pathname = new URL(req.url ?? "/", "http://127.0.0.1").pathname
    if (pathname === "/favicon.ico") {
      res.writeHead(204)
      res.end()
      return
    }

    const userAgent = String(req.headers["user-agent"] ?? "")
    const timestampMs = Date.now()
    requests.push({ path: pathname, userAgent, timestampMs })

    const sendHtml = (html: string): void => {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" })
      res.end(html, () => {
        pageCount += 1
        options.onPageResponse?.(pageCount)
      })
    }

    if (pathname === "/robots.txt") {
      res.writeHead(200, { "content-type": "text/plain; charset=utf-8" })
      res.end("User-agent: *\nAllow: /\nDisallow: /private/\n")
      return
    }

    if (pathname === "/") {
      sendHtml(
        [
          "<!doctype html><html><head><title>Index</title></head><body>",
          "<h1>Home</h1>",
          '<a href="/page-1">Page 1</a>',
          '<a href="/page-2">Page 2</a>',
          '<a href="/page-3">Page 3</a>',
          '<a href="/page-4">Page 4</a>',
          '<a href="/private/blocked">Blocked</a>',
          "</body></html>",
        ].join(""),
      )
      return
    }

    const match = /^\/page-(\d+)$/.exec(pathname)
    if (match !== null) {
      const id = match[1]
      sendHtml(
        `<!doctype html><html><head><title>Page ${id}</title></head><body><h1>Heading ${id}</h1></body></html>`,
      )
      return
    }

    sendHtml(
      "<!doctype html><html><head><title>Blocked</title></head><body><h1>Blocked</h1></body></html>",
    )
  })

  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve())
  })
  const address = server.address()
  if (address === null || typeof address === "string") {
    throw new Error("Test site did not bind to an IPv4 loopback port.")
  }
  return {
    origin: `http://127.0.0.1:${address.port}`,
    requests,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((error) => (error !== undefined ? reject(error) : resolve()))
      }),
  }
}

async function readDefaultDataset(outputDir: string): Promise<Record<string, unknown>[]> {
  const datasetDir = join(outputDir, "datasets", "default")
  const names = (await readdir(datasetDir))
    .filter((name) => name.endsWith(".json") && !name.includes("__metadata__"))
    .sort()
  const records: Record<string, unknown>[] = []
  for (const name of names) {
    const parsed: unknown = JSON.parse(await readFile(join(datasetDir, name), "utf8"))
    if (!isRecord(parsed)) {
      throw new Error(`Expected JSON object in ${name}`)
    }
    records.push(parsed)
  }
  return records
}

describe("crawlee-playwright Starter", () => {
  test("crawls allowed pages politely in Chromium, obeys robots.txt, and writes records to the Output directory", async () => {
    const site = await startTestSite()
    const outputDir = await mkdtemp(join(tmpdir(), "crawlee-playwright-test-"))
    try {
      await runCrawl({
        startUrl: `${site.origin}/`,
        maxPages: 3,
        outputDir,
      })

      const pageHits = site.requests.filter((entry) => entry.path !== "/robots.txt")
      assert.ok(site.requests.some((entry) => entry.path === "/robots.txt"))
      assert.equal(pageHits.length, 3)
      assert.equal(
        pageHits.some((entry) => entry.path.startsWith("/private/")),
        false,
      )
      for (let i = 1; i < pageHits.length; i += 1) {
        const gapMs = pageHits[i]!.timestampMs - pageHits[i - 1]!.timestampMs
        assert.ok(gapMs >= 900, `Expected >= 900ms gap between requests, got ${gapMs}ms`)
      }
      for (const hit of pageHits) {
        assert.match(hit.userAgent, /Crawlee/i)
        assert.doesNotMatch(
          hit.userAgent,
          /Mozilla\/5\.0|Chrome\/|Firefox\/|Safari\/|Edg\/|Goodfetch/i,
        )
      }

      const records = await readDefaultDataset(outputDir)
      assert.deepEqual(records, [
        { url: `${site.origin}/`, title: "Index", heading: "Home" },
        { url: `${site.origin}/page-1`, title: "Page 1", heading: "Heading 1" },
        { url: `${site.origin}/page-2`, title: "Page 2", heading: "Heading 2" },
      ])
    } finally {
      await site.close()
      await rm(outputDir, { recursive: true, force: true })
    }
  })

  test("rejects invalid start_url or max_pages instead of silently falling back", async () => {
    const outputDir = await mkdtemp(join(tmpdir(), "crawlee-playwright-invalid-"))
    try {
      await assert.rejects(
        () => runCrawl({ startUrl: "not-a-url", maxPages: 3, outputDir }),
        /Invalid input "start_url"/,
      )
      await assert.rejects(
        () => runCrawl({ startUrl: "http://127.0.0.1/", maxPages: 0, outputDir }),
        /Invalid input "max_pages"/,
      )
    } finally {
      await rm(outputDir, { recursive: true, force: true })
    }
  })

  test("preserves its storage and queue across a Restart without re-fetching completed pages", async () => {
    const mainPath = fileURLToPath(new URL("./main.ts", import.meta.url))
    const tempDir = await mkdtemp(join(tmpdir(), "crawlee-playwright-restart-"))
    const outputDir = join(tempDir, "output")
    const inputFile = join(tempDir, "input.json")

    let firstChild: ReturnType<typeof spawn> | undefined
    let stopSent = false
    const site = await startTestSite({
      onPageResponse(count) {
        if (count === 2 && !stopSent && firstChild !== undefined) {
          stopSent = true
          const child = firstChild
          setTimeout(() => {
            if (child.exitCode === null && child.signalCode === null) {
              child.kill("SIGINT")
            }
          }, 450)
        }
      },
    })

    const env: NodeJS.ProcessEnv = {
      ...process.env,
      GOODFETCH_INPUT_FILE: inputFile,
      GOODFETCH_OUTPUT_DIR: outputDir,
      CRAWLEE_STORAGE_DIR: outputDir,
    }
    delete env["CRAWLEE_PURGE_ON_START"]

    try {
      await writeFile(
        inputFile,
        JSON.stringify({ start_url: `${site.origin}/`, max_pages: 4 }),
        "utf8",
      )

      // First start: interrupted with SIGINT after 2 pages.
      await new Promise<void>((resolve, reject) => {
        firstChild = spawn(process.execPath, [mainPath], { env, stdio: "ignore" })
        firstChild.once("error", reject)
        firstChild.once("close", () => resolve())
      })

      const hitsBeforeRestart = site.requests
        .filter((entry) => entry.path !== "/robots.txt")
        .map((entry) => entry.path)
      assert.ok(
        hitsBeforeRestart.length >= 2 && hitsBeforeRestart.length < 4,
        `Expected first run to stop mid-crawl between 2 and 3 pages, got ${hitsBeforeRestart.length}`,
      )

      // Restart with the exact same Output directory continues from the saved queue.
      const exitCode = await new Promise<number | null>((resolve, reject) => {
        const secondChild = spawn(process.execPath, [mainPath], {
          env: { ...env, GOODFETCH_RESTART: "1" },
          stdio: "ignore",
        })
        secondChild.once("error", reject)
        secondChild.once("close", (code) => resolve(code))
      })
      assert.equal(exitCode, 0)

      const allHits = site.requests
        .filter((entry) => entry.path !== "/robots.txt")
        .map((entry) => entry.path)
      assert.equal(allHits.length, 4)
      assert.deepEqual([...allHits].sort(), ["/", "/page-1", "/page-2", "/page-3"])

      const records = await readDefaultDataset(outputDir)
      const sortedRecords = [...records].sort((a, b) =>
        String(a["url"]).localeCompare(String(b["url"])),
      )
      assert.deepEqual(sortedRecords, [
        { url: `${site.origin}/`, title: "Index", heading: "Home" },
        { url: `${site.origin}/page-1`, title: "Page 1", heading: "Heading 1" },
        { url: `${site.origin}/page-2`, title: "Page 2", heading: "Heading 2" },
        { url: `${site.origin}/page-3`, title: "Page 3", heading: "Heading 3" },
      ])
    } finally {
      await site.close()
      await rm(tempDir, { recursive: true, force: true })
    }
  })
})
