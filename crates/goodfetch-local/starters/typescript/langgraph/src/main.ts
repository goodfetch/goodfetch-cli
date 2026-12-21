import { mkdir, readFile, writeFile } from "node:fs/promises"
import { join, resolve } from "node:path"
import { fileURLToPath } from "node:url"

import {
  AIMessage,
  HumanMessage,
  ToolMessage,
  isAIMessage,
  isToolMessage,
} from "@langchain/core/messages"
import { tool } from "@langchain/core/tools"
import { END, MessagesAnnotation, START, StateGraph } from "@langchain/langgraph"
import { ChatOpenAI } from "@langchain/openai"
import { z } from "zod"

// Polite defaults — change these lines if you want a different policy;
// you alone answer for what your program sends.
export const DEFAULT_URL = "https://proving-ground.goodfetch.dev/"
export const DEFAULT_PROMPT = "Fetch the page and report its title and main heading."
export const DEFAULT_MODEL = "gpt-4o-mini"
export const LOCAL_STUB_MODEL = "local-stub"
export const OBEY_ROBOTS_TXT = true
export const SAME_DOMAIN_DELAY_SECONDS = 1
export const DISABLE_LANGSMITH_TRACING = true
export const REQUEST_TIMEOUT_MS = 30_000
export const USER_AGENT = "LangGraph/1.7.8 (+https://github.com/langchain-ai/langgraphjs)"

export type AgentInput = {
  url: string
  prompt: string
  model: string
  outputDir: string
}

export type AgentResult = {
  url: string
  title: string
  heading: string
  summary: string
  model: string
}

type PageData = {
  url: string
  title: string
  heading: string
}

const pageDataSchema = z.object({
  url: z.string(),
  title: z.string(),
  heading: z.string(),
})

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

function applyTracingDefaults(): void {
  if (!DISABLE_LANGSMITH_TRACING) return
  // Switch off LangSmith / LangChain tracing so runs send nothing to LangChain Inc. by default.
  process.env["LANGSMITH_TRACING"] = "false"
  process.env["LANGSMITH_TRACING_V2"] = "false"
  process.env["LANGCHAIN_TRACING"] = "false"
  process.env["LANGCHAIN_TRACING_V2"] = "false"
  process.env["LANGCHAIN_CALLBACKS_BACKGROUND"] = "false"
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

function parseText(value: unknown, name: string, fallback: string): string {
  if (value === undefined) return fallback
  if (typeof value !== "string" || value.trim() === "") {
    throw new Error(`Invalid input "${name}": expected a non-empty string.`)
  }
  return value.trim()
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
  if (!isPathAllowedByRobots(robotsTxt, pathWithQuery, "LangGraph")) {
    throw new Error(`Disallowed by robots.txt: ${target.toString()}`)
  }
}

function extractTagText(html: string, tag: "title" | "h1"): string {
  const pattern = new RegExp(`<${tag}[^>]*>([\\s\\S]*?)<\\/${tag}>`, "i")
  const match = pattern.exec(html)
  if (match === null) return ""
  return (match[1] ?? "").replace(/<[^>]+>/g, "").trim()
}

async function fetchPagePolitely(
  rawUrl: string,
  nextAllowedByHost: Map<string, number>,
): Promise<PageData> {
  const target = parseUrl(rawUrl)
  const delayMs = SAME_DOMAIN_DELAY_SECONDS * 1000
  if (delayMs > 0) {
    const host = target.hostname
    const now = Date.now()
    const reservedAt = Math.max(now, nextAllowedByHost.get(host) ?? now)
    nextAllowedByHost.set(host, reservedAt + delayMs)
    if (reservedAt > now) {
      await new Promise((done) => setTimeout(done, reservedAt - now))
    }
  }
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
  return {
    url: response.url || target.toString(),
    title: extractTagText(html, "title"),
    heading: extractTagText(html, "h1"),
  }
}

function messageText(content: unknown): string {
  if (typeof content === "string") return content
  if (!Array.isArray(content)) return ""
  return content
    .map((part) => (isRecord(part) && typeof part["text"] === "string" ? part["text"] : ""))
    .join("")
}

export async function runAgent(overrides: Partial<AgentInput> = {}): Promise<AgentResult> {
  applyTracingDefaults()

  const outputDir = overrides.outputDir ?? defaultOutputDir()
  const rawInput =
    overrides.url !== undefined && overrides.prompt !== undefined && overrides.model !== undefined
      ? {}
      : await readRunInput()

  const targetUrl = parseUrl(overrides.url ?? rawInput["url"]).toString()
  const prompt = parseText(overrides.prompt ?? rawInput["prompt"], "prompt", DEFAULT_PROMPT)
  const modelName = parseText(overrides.model ?? rawInput["model"], "model", DEFAULT_MODEL)

  const nextAllowedByHost = new Map<string, number>()

  const fetchPageTool = tool(
    async ({ pageUrl }: { pageUrl: string }) => {
      const page = await fetchPagePolitely(pageUrl, nextAllowedByHost)
      return JSON.stringify(page)
    },
    {
      name: "fetch_page",
      description: "Fetch a web page politely while obeying robots.txt.",
      schema: z.object({
        pageUrl: z.string().describe("The http or https URL to fetch."),
      }),
    },
  )

  let boundChatModel: ReturnType<ChatOpenAI["bindTools"]> | undefined
  if (modelName !== LOCAL_STUB_MODEL) {
    const apiKey = process.env["OPENAI_API_KEY"]
    if (apiKey === undefined || apiKey.trim() === "") {
      throw new Error(
        `This Starter needs a model's key before a first run: set OPENAI_API_KEY as a Secret (or set model to "${LOCAL_STUB_MODEL}" for an offline smoke run).`,
      )
    }
    boundChatModel = new ChatOpenAI({ model: modelName, apiKey }).bindTools([fetchPageTool])
  }

  let fetchedPage: PageData | undefined

  const callModel = async (state: typeof MessagesAnnotation.State) => {
    if (boundChatModel !== undefined) {
      const reply = await boundChatModel.invoke(state.messages)
      return { messages: [reply] }
    }

    const lastTool = [...state.messages].reverse().find(isToolMessage)
    if (lastTool === undefined) {
      return {
        messages: [
          new AIMessage({
            content: "",
            tool_calls: [
              {
                id: "call_fetch_page",
                name: "fetch_page",
                args: { pageUrl: targetUrl },
              },
            ],
          }),
        ],
      }
    }

    const parsedToolOutput = pageDataSchema.parse(JSON.parse(messageText(lastTool.content)))
    return {
      messages: [
        new AIMessage({
          content: `${parsedToolOutput.title} — ${parsedToolOutput.heading}`,
        }),
      ],
    }
  }

  const runTools = async (state: typeof MessagesAnnotation.State) => {
    const lastMessage = state.messages[state.messages.length - 1]
    if (lastMessage === undefined || !isAIMessage(lastMessage) || !lastMessage.tool_calls?.length) {
      return { messages: [] }
    }

    const toolMessages: ToolMessage[] = []
    const fetchPageArgsSchema = z.object({ pageUrl: z.string() })
    for (const call of lastMessage.tool_calls) {
      if (call.name !== "fetch_page") {
        throw new Error(`Unexpected tool call: ${call.name}`)
      }
      const args = fetchPageArgsSchema.parse(call.args)
      const output = await fetchPageTool.invoke(args)
      const outputText = typeof output === "string" ? output : JSON.stringify(output)
      fetchedPage = pageDataSchema.parse(JSON.parse(outputText))
      toolMessages.push(
        new ToolMessage({
          tool_call_id: call.id ?? "call_fetch_page",
          name: call.name,
          content: outputText,
        }),
      )
    }
    return { messages: toolMessages }
  }

  const routeAfterAgent = (state: typeof MessagesAnnotation.State): "tools" | typeof END => {
    const lastMessage = state.messages[state.messages.length - 1]
    if (lastMessage !== undefined && isAIMessage(lastMessage) && lastMessage.tool_calls?.length) {
      return "tools"
    }
    return END
  }

  const graph = new StateGraph(MessagesAnnotation)
    .addNode("agent", callModel)
    .addNode("tools", runTools)
    .addEdge(START, "agent")
    .addConditionalEdges("agent", routeAfterAgent, { tools: "tools", [END]: END })
    .addEdge("tools", "agent")
    .compile()

  const finalState = await graph.invoke({
    messages: [new HumanMessage(`${prompt}\nURL: ${targetUrl}`)],
  })
  const finalMessage = finalState.messages[finalState.messages.length - 1]

  const result: AgentResult = {
    url: fetchedPage?.url ?? targetUrl,
    title: fetchedPage?.title ?? "",
    heading: fetchedPage?.heading ?? "",
    summary: finalMessage !== undefined ? messageText(finalMessage.content) : "",
    model: modelName,
  }

  await mkdir(outputDir, { recursive: true })
  await writeFile(join(outputDir, "result.json"), `${JSON.stringify(result, null, 2)}\n`, "utf8")
  return result
}

const isEntrypoint =
  process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)

if (isEntrypoint) {
  await runAgent()
}
