import assert from "node:assert/strict"
import { createServer, type IncomingMessage, type ServerResponse } from "node:http"
import { mkdtemp, readFile, rm } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { describe, test } from "node:test"

import { runFetch } from "./main.ts"

type RequestRecord = { path: string; userAgent: string }

async function startTestSite() {
  const requests: RequestRecord[] = []

  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const pathname = new URL(req.url ?? "/", "http://127.0.0.1").pathname
    const userAgent = String(req.headers["user-agent"] ?? "")
    requests.push({ path: pathname, userAgent })

    if (pathname === "/robots.txt") {
      res.writeHead(200, { "content-type": "text/plain; charset=utf-8" })
      res.end("User-agent: *\nAllow: /\nDisallow: /private/\n")
      return
    }

    res.writeHead(200, { "content-type": "text/html; charset=utf-8" })
    res.end(
      '<!doctype html><html><head><title>Proving Page</title></head><body><h1>Welcome</h1><a href="/pages/01">Item 1</a></body></html>',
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

describe("fetch-cheerio Starter", () => {
  test("checks robots.txt, fetches one page politely, and writes result.json to the Output directory", async () => {
    const site = await startTestSite()
    const outputDir = await mkdtemp(join(tmpdir(), "fetch-cheerio-test-"))
    try {
      await runFetch({ url: `${site.origin}/`, outputDir })

      assert.deepEqual(
        site.requests.map((entry) => entry.path),
        ["/robots.txt", "/"],
      )
      const pageHit = site.requests[1]!
      assert.match(pageHit.userAgent, /Cheerio/i)
      assert.doesNotMatch(pageHit.userAgent, /Mozilla\/5\.0|Chrome\/|Goodfetch/i)

      const raw = await readFile(join(outputDir, "result.json"), "utf8")
      const result: unknown = JSON.parse(raw)
      assert.deepEqual(result, {
        url: `${site.origin}/`,
        title: "Proving Page",
        heading: "Welcome",
        linkCount: 1,
      })
    } finally {
      await site.close()
      await rm(outputDir, { recursive: true, force: true })
    }
  })

  test("refuses a URL disallowed by robots.txt without requesting it", async () => {
    const site = await startTestSite()
    const outputDir = await mkdtemp(join(tmpdir(), "fetch-cheerio-blocked-"))
    try {
      await assert.rejects(
        () => runFetch({ url: `${site.origin}/private/secret`, outputDir }),
        /Disallowed by robots\.txt/,
      )
      assert.deepEqual(
        site.requests.map((entry) => entry.path),
        ["/robots.txt"],
      )
    } finally {
      await site.close()
      await rm(outputDir, { recursive: true, force: true })
    }
  })

  test("rejects an invalid URL input instead of silently falling back", async () => {
    const outputDir = await mkdtemp(join(tmpdir(), "fetch-cheerio-invalid-"))
    try {
      await assert.rejects(() => runFetch({ url: "not-a-url", outputDir }), /Invalid input "url"/)
    } finally {
      await rm(outputDir, { recursive: true, force: true })
    }
  })
})
