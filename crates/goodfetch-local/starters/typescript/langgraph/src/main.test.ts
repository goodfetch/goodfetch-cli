import assert from "node:assert/strict"
import { createServer, type IncomingMessage, type ServerResponse } from "node:http"
import { mkdtemp, readFile, rm } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { describe, test } from "node:test"

import { LOCAL_STUB_MODEL, runAgent } from "./main.ts"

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
      "<!doctype html><html><head><title>Proving Page</title></head><body><h1>Welcome Agent</h1></body></html>",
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

const SAVED_ENV_KEYS = [
  "OPENAI_API_KEY",
  "LANGSMITH_TRACING",
  "LANGSMITH_TRACING_V2",
  "LANGCHAIN_TRACING",
  "LANGCHAIN_TRACING_V2",
  "LANGCHAIN_CALLBACKS_BACKGROUND",
] as const

async function withRestoredEnv(fn: () => Promise<void>): Promise<void> {
  const snapshot = new Map<string, string | undefined>(
    SAVED_ENV_KEYS.map((key) => [key, process.env[key]]),
  )
  try {
    await fn()
  } finally {
    for (const [key, value] of snapshot) {
      if (value === undefined) delete process.env[key]
      else process.env[key] = value
    }
  }
}

describe("langgraph Starter", () => {
  test("runs the StateGraph without a paid model, obeys robots.txt, and disables LangSmith tracing", async () => {
    await withRestoredEnv(async () => {
      process.env["LANGSMITH_TRACING"] = "true"
      delete process.env["OPENAI_API_KEY"]

      const site = await startTestSite()
      const outputDir = await mkdtemp(join(tmpdir(), "langgraph-test-"))
      try {
        const result = await runAgent({
          url: `${site.origin}/`,
          prompt: "Fetch the page and report its title and main heading.",
          model: LOCAL_STUB_MODEL,
          outputDir,
        })

        assert.equal(process.env["LANGSMITH_TRACING"], "false")
        assert.equal(process.env["LANGSMITH_TRACING_V2"], "false")
        assert.equal(process.env["LANGCHAIN_TRACING"], "false")
        assert.equal(process.env["LANGCHAIN_TRACING_V2"], "false")
        assert.equal(process.env["LANGCHAIN_CALLBACKS_BACKGROUND"], "false")

        assert.deepEqual(
          site.requests.map((entry) => entry.path),
          ["/robots.txt", "/"],
        )
        const ua = site.requests[1]!.userAgent
        assert.match(ua, /LangGraph/i)
        assert.doesNotMatch(ua, /Mozilla\/5\.0|Chrome\/|Goodfetch/i)

        const saved: unknown = JSON.parse(await readFile(join(outputDir, "result.json"), "utf8"))
        assert.deepEqual(saved, result)
        assert.equal(result.url, `${site.origin}/`)
        assert.equal(result.title, "Proving Page")
        assert.equal(result.heading, "Welcome Agent")
        assert.equal(result.model, LOCAL_STUB_MODEL)
      } finally {
        await site.close()
        await rm(outputDir, { recursive: true, force: true })
      }
    })
  })

  test("refuses a URL disallowed by robots.txt without requesting it", async () => {
    await withRestoredEnv(async () => {
      const site = await startTestSite()
      const outputDir = await mkdtemp(join(tmpdir(), "langgraph-blocked-"))
      try {
        await assert.rejects(
          () =>
            runAgent({
              url: `${site.origin}/private/secret`,
              model: LOCAL_STUB_MODEL,
              outputDir,
            }),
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
  })

  test("requires OPENAI_API_KEY before running with a real model", async () => {
    await withRestoredEnv(async () => {
      delete process.env["OPENAI_API_KEY"]
      const outputDir = await mkdtemp(join(tmpdir(), "langgraph-nokey-"))
      try {
        await assert.rejects(
          () =>
            runAgent({
              url: "http://127.0.0.1/",
              model: "gpt-4o-mini",
              outputDir,
            }),
          /OPENAI_API_KEY/,
        )
      } finally {
        await rm(outputDir, { recursive: true, force: true })
      }
    })
  })

  test("rejects an invalid URL input", async () => {
    await withRestoredEnv(async () => {
      const outputDir = await mkdtemp(join(tmpdir(), "langgraph-invalid-"))
      try {
        await assert.rejects(
          () => runAgent({ url: "not-a-url", model: LOCAL_STUB_MODEL, outputDir }),
          /Invalid input "url"/,
        )
      } finally {
        await rm(outputDir, { recursive: true, force: true })
      }
    })
  })
})
