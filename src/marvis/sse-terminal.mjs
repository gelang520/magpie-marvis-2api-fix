const MAX_EVENT_CHARS = 1024 * 1024
const FINISH_REASONS = new Set(["stop", "length", "tool_calls", "function_call", "content_filter"])

/** Add a missing sentinel only after every requested choice actually finished. */
export function withSseTerminal(response, choices = 1) {
  if (!response.body || !Number.isSafeInteger(choices) || choices < 1 || choices > 128) return response
  const decoder = new TextDecoder()
  const finished = new Set()
  const seen = new Set()
  let carry = ""
  let data = ""
  let event = ""
  let done = false
  let unsafe = false

  function dispatch() {
    if (event === "error") unsafe = true
    if (data.trim() === "[DONE]") done = true
    else if (data) {
      try {
        const frame = JSON.parse(data)
        if (frame.error) unsafe = true
        for (const choice of Array.isArray(frame.choices) ? frame.choices : []) {
          const index = choice?.index ?? 0
          if (!Number.isInteger(index) || index < 0 || index >= choices) { unsafe = true; continue }
          seen.add(index)
          if (FINISH_REASONS.has(choice.finish_reason)) finished.add(index)
          else finished.delete(index)
        }
      } catch { unsafe = true }
    }
    data = ""
    event = ""
  }

  function inspect(text) {
    if (unsafe) return
    carry += text
    let offset = 0
    let newline
    while ((newline = carry.indexOf("\n", offset)) !== -1) {
      let line = carry.slice(offset, newline)
      offset = newline + 1
      if (line.endsWith("\r")) line = line.slice(0, -1)
      if (line.length + data.length > MAX_EVENT_CHARS) { unsafe = true; break }
      if (!line) dispatch()
      else if (line.startsWith("data:")) data += (data ? "\n" : "") + line.slice(5).replace(/^ /, "")
      else if (line.startsWith("event:")) event = line.slice(6).trim()
      if (unsafe) break
    }
    carry = unsafe ? "" : carry.slice(offset)
    if (carry.length + data.length > MAX_EVENT_CHARS) { unsafe = true; carry = ""; data = "" }
  }

  const stream = new TransformStream({
    transform(chunk, controller) {
      inspect(decoder.decode(chunk, { stream: true }))
      controller.enqueue(chunk)
    },
    flush(controller) {
      inspect(decoder.decode())
      if (!unsafe && !done && !carry && !data && seen.size === choices && finished.size === choices) {
        controller.enqueue(new TextEncoder().encode("data: [DONE]\n\n"))
      }
    },
  })
  const headers = new Headers(response.headers)
  headers.delete("content-length")
  headers.delete("content-encoding")
  return new Response(response.body.pipeThrough(stream), { status: response.status, statusText: response.statusText, headers })
}
