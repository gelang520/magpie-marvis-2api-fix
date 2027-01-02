import test from "node:test"
import assert from "node:assert/strict"
import { withSseTerminal } from "../src/marvis/sse-terminal.mjs"

const encoder = new TextEncoder()
const terminal = "data: [DONE]\n\n"
const frame = (index, reason = "stop") => "data: " + JSON.stringify({ choices: [{ index, delta: {}, finish_reason: reason }] }) + "\n\n"

function response(chunks) {
  return new Response(new ReadableStream({
    start(controller) {
      for (const chunk of chunks) controller.enqueue(typeof chunk === "string" ? encoder.encode(chunk) : chunk)
      controller.close()
    },
  }), { headers: { "content-type": "text/event-stream", "content-length": "123" } })
}

test("valid completion and usage events retain every original byte", async () => {
  const body = frame(0) + 'data: {"choices":[],"usage":{"total_tokens":23}}\n\n'
  const result = withSseTerminal(response([body]))
  assert.equal(result.headers.get("content-length"), null)
  assert.equal(await result.text(), body + terminal)
})

test("all requested choices must finish", async () => {
  assert.equal(await withSseTerminal(response([frame(0)]), 2).text(), frame(0))
  const body = frame(0) + frame(1, "length")
  assert.equal(await withSseTerminal(response([body]), 2).text(), body + terminal)
})

test("malformed, partial, and unknown terminal events are not marked complete", async () => {
  for (const body of [
    frame(0) + "data: {invalid}\n\n",
    frame(0) + 'data: {"choices":',
    frame(0, "unexpected"),
    frame(1),
    'event: error\ndata: {"message":"failed"}\n\n' + frame(0),
  ]) assert.equal(await withSseTerminal(response([body])).text(), body)
})

test("an existing sentinel split across chunks is never duplicated", async () => {
  const body = frame(0) + terminal
  assert.equal(await withSseTerminal(response([body.slice(0, -6), body.slice(-6)])).text(), body)
})

test("UTF-8 content and multiline data remain intact", async () => {
  const body = 'data: {"choices":[{"index":0,"delta":{"content":"\u4e2d\u6587"},\ndata: "finish_reason":"stop"}]}\n\n'
  const bytes = encoder.encode(body)
  assert.equal(await withSseTerminal(response([...bytes].map(byte => new Uint8Array([byte])))).text(), body + terminal)
})

test("a large event disables inspection without discarding output", async () => {
  const body = 'data: {"content":"' + "a".repeat(1024 * 1024 + 1) + '"}\n\n' + frame(0)
  assert.equal(await withSseTerminal(response([body])).text(), body)
})

test("transport errors propagate instead of synthesizing completion", async () => {
  const broken = new Response(new ReadableStream({
    pull(controller) { controller.error(new Error("network interrupted")) },
  }))
  await assert.rejects(withSseTerminal(broken).text(), /network interrupted/)
})

test("caller cancellation reaches the upstream producer", async () => {
  let cancelled = false
  const upstream = new Response(new ReadableStream({
    pull(controller) { controller.enqueue(encoder.encode(frame(0, null))) },
    cancel() { cancelled = true },
  }))
  const reader = withSseTerminal(upstream).body.getReader()
  await reader.read()
  await reader.cancel()
  await new Promise(resolve => setTimeout(resolve, 0))
  assert.equal(cancelled, true)
})
