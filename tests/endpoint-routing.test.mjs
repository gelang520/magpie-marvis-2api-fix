import test from "node:test"
import assert from "node:assert/strict"
import { loaderHook } from "../src/hooks/loader.mjs"
import { providerModels, staticModels } from "../src/context.mjs"

const CHAT = "https://yybadaccess.3g.qq.com/v1/chat/completions"
const MESSAGES = CHAT.replace("chat/completions", "messages")
const MODEL = "deepseek-v4.1-flash-external"
let sequence = 0

function account() {
  sequence += 1
  return { access: `offline-token-${sequence}`, metadata: { openid: `offline-${sequence}`, guid: `device-${sequence}`, loginType: "6" } }
}

function ok() {
  return new Response(JSON.stringify({ model: MODEL, choices: [{ message: { role: "assistant", content: "ok" }, finish_reason: "stop" }] }), { headers: { "content-type": "application/json" } })
}

function blocked() {
  return new Response(JSON.stringify({ code: 4100406, msg: "非法请求" }), { status: 403, headers: { "content-type": "application/json" } })
}

async function exercise(handler, run) {
  const real = globalThis.fetch
  const calls = []
  globalThis.fetch = async (url, init) => {
    const call = { url: String(url), init, json: JSON.parse(init.body) }
    calls.push(call)
    return handler(call, calls.length)
  }
  try { await run(calls) } finally { globalThis.fetch = real }
}

async function client(auth = account(), options = {}) {
  return loaderHook({ magpie: { option: () => undefined } }, options)(async () => auth)
}

function send(d, json = {}, signal) {
  return d.fetch(CHAT, {
    method: "POST", signal,
    headers: { "content-type": "application/json", "x-magpie-caller": "test" },
    body: JSON.stringify({ model: MODEL, messages: [{ role: "user", content: "hi" }], max_tokens: 32, stream: false, ...json }),
  })
}

test("unknown account starts at chat and retries 4100406 on messages with the same model", async () => {
  await exercise((c) => c.url === CHAT ? blocked() : ok(), async (calls) => {
    const res = await send(await client())
    assert.equal(res.status, 200)
    assert.deepEqual(calls.map(c => c.url), [CHAT, MESSAGES])
    assert.deepEqual(calls[1].json, calls[0].json)
    assert.equal(res.headers.get("x-marvis-endpoint"), "messages")
  })
})

test("successful endpoint is remembered per account and model only", async () => {
  const auth = account()
  await exercise(c => c.url === CHAT ? blocked() : ok(), async calls => {
    const d = await client(auth)
    await send(d)
    await send(d)
    await send(await client())
    await send(d, { model: "file-auto" })
    assert.deepEqual(calls.map(c => c.url), [CHAT, MESSAGES, MESSAGES, CHAT, MESSAGES, CHAT, MESSAGES])
  })
})

test("a failed account does not suppress the same request on a healthy account", async () => {
  await exercise((_c, n) => n <= 2 ? blocked() : ok(), async calls => {
    const a = await send(await client())
    assert.equal(a.status, 403)
    const b = await send(await client())
    assert.equal(b.status, 200)
    assert.equal(calls.length, 3)
    const error = (await a.json()).error
    assert.equal(error.code, "endpoint_access_denied")
    assert.doesNotMatch(error.message, /拦截点在.*出口|换一枚设备码|身份指纹/)
  })
})

test("both endpoints failing leaves no negative cache across repeated requests", async () => {
  await exercise(() => blocked(), async calls => {
    const d = await client()
    assert.equal((await send(d)).status, 403)
    assert.equal((await send(d)).status, 403)
    assert.equal(calls.length, 4)
  })
})

test("complete large history and native tool definitions survive endpoint retry", async () => {
  const messages = [{ role: "system", content: "original system" }, { role: "developer", content: "original developer" }]
  for (let i = 0; i < 40; i += 1) messages.push({ role: i % 2 ? "assistant" : "user", content: `${i}:` + "context".repeat(1000) })
  const tools = [{ type: "function", function: { name: "read_file", parameters: { type: "object", properties: { path: { type: "string" } }, required: ["path"] } } }]
  await exercise(c => c.url === CHAT ? blocked() : ok(), async calls => {
    assert.equal((await send(await client(), { messages, tools, tool_choice: "auto" })).status, 200)
    for (const c of calls) {
      assert.deepEqual(c.json.messages, messages)
      assert.deepEqual(c.json.tools, tools)
      assert.equal(c.json.model, MODEL)
    }
  })
})

test("RPC 5104002 stays on the requested model without automatic substitution", async () => {
  await exercise((_c, n) => n === 1 ? blocked() : new Response(JSON.stringify({ code: 5104002, msg: "RPC error" }), { status: 500 }), async calls => {
    const res = await send(await client())
    assert.equal(res.status, 500)
    const payload = await res.json()
    assert.equal(payload.code, 5104002)
    assert.equal(payload.msg, "RPC error")
    assert.equal(payload.error.code, "upstream_rpc_error")
    assert.match(payload.error.message, /chat=403\/4100406, messages=500\/5104002/)
    assert.equal(res.headers.get("x-marvis-endpoint"), "messages")
    assert.equal(calls.length, 2)
    assert.ok(calls.every(c => c.json.model === MODEL))
  })
})

test("direct JSON gateway failures expose their status and business code to the host", async () => {
  await exercise(() => new Response(JSON.stringify({ code: 5104999, msg: "service unavailable" }), { status: 502 }), async calls => {
    const res = await send(await client())
    const payload = await res.json()
    assert.equal(res.status, 502)
    assert.equal(payload.code, 5104999)
    assert.equal(payload.error.code, "upstream_http_error")
    assert.match(payload.error.message, /chat=502\/5104999/)
    assert.equal(res.headers.get("x-marvis-endpoint"), "chat")
    assert.equal(calls.length, 1)
  })
})

test("non-JSON gateway failures remain visible without changing the model or caching failure", async () => {
  await exercise(() => new Response("<html>gateway unavailable</html>", { status: 503 }), async calls => {
    const d = await client()
    for (let i = 0; i < 2; i += 1) {
      const res = await send(d)
      assert.equal(res.status, 503)
      const payload = await res.json()
      assert.equal(payload.error.code, "upstream_http_error")
      assert.match(payload.error.message, /gateway unavailable/)
    }
    assert.equal(calls.length, 2)
    assert.ok(calls.every(c => c.url === CHAT && c.json.model === MODEL))
  })
})

test("ordinary content filtering does not trigger endpoint retry", async () => {
  await exercise(() => new Response(JSON.stringify({ code: "moderation_blocked", msg: "content policy" }), { status: 403 }), async calls => {
    const res = await send(await client())
    assert.equal(res.status, 403)
    assert.equal(calls.length, 1)
  })
})

test("an unavailable learned endpoint can recover through chat", async () => {
  await exercise((_c, n) => n === 1 || n === 3 ? blocked() : ok(), async calls => {
    const d = await client()
    await send(d)
    assert.equal((await send(d)).status, 200)
    assert.deepEqual(calls.map(c => c.url), [CHAT, MESSAGES, MESSAGES, CHAT])
  })
})

test("context budget retry uses the selected endpoint and preserves history", async () => {
  await exercise((_c, n) => n === 1 ? blocked() : n === 2 ? new Response(JSON.stringify({ code: 3000100, msg: "context length exceeded" }), { status: 400 }) : ok(), async calls => {
    const res = await send(await client(), { max_tokens: 32000 })
    assert.equal(res.status, 200)
    assert.deepEqual(calls.map(c => c.url), [CHAT, MESSAGES, MESSAGES])
    assert.equal(calls[2].json.max_tokens, 8192)
    assert.deepEqual(calls[2].json.messages, calls[0].json.messages)
  })
})

test("explicit chat or messages mode performs one request", async () => {
  await exercise(() => blocked(), async calls => {
    await send(await client(account(), { endpointMode: "chat" }))
    await send(await client(account(), { endpointMode: "messages" }))
    assert.deepEqual(calls.map(c => c.url), [CHAT, MESSAGES])
  })
})

test("credential rotation causes chat to be evaluated again", async () => {
  const auth = account()
  await exercise(c => c.url === CHAT ? blocked() : ok(), async calls => {
    await send(await client(auth))
    await send(await client({ ...auth, access: auth.access + "-renewed" }))
    assert.deepEqual(calls.map(c => c.url), [CHAT, MESSAGES, CHAT, MESSAGES])
  })
})

test("invalid endpoint setting produces a configuration error before network access", async () => {
  await exercise(() => ok(), async calls => {
    const res = await send(await client(account(), { endpointMode: "invalid" }))
    assert.equal(res.status, 400)
    assert.equal((await res.json()).error.code, "invalid_endpoint_mode")
    assert.equal(calls.length, 0)
  })
})

test("explicit messages slots start at messages and never replace the requested model", async () => {
  for (const model of ["main-auto", "observation-compress-model"]) {
    await exercise(c => c.url === MESSAGES ? ok() : blocked(), async calls => {
      const res = await send(await client(), { model })
      assert.equal(res.status, 200)
      assert.equal(calls.length, 1)
      assert.equal(calls[0].url, MESSAGES)
      assert.equal(calls[0].json.model, model)
      assert.equal(res.headers.get("x-marvis-requested-model"), model)
    })
  }
})

test("explicit endpoint settings override a model's preferred endpoint", async () => {
  await exercise(() => ok(), async calls => {
    await send(await client(account(), { endpointMode: "chat" }), { model: "observation-compress-model" })
    assert.deepEqual(calls.map(c => c.url), [CHAT])
  })
})

test("observation is a separate text-only model with an unknown context limit", () => {
  const config = staticModels()["observation-compress-model"]
  const provider = providerModels()["observation-compress-model"]
  assert.ok(config)
  assert.ok(provider)
  assert.equal(config.apiId, "observation-compress-model")
  assert.equal(provider.api.id, "observation-compress-model")
  assert.equal(config.limit.context, 0)
  assert.equal(provider.limit.context, 0)
  assert.equal(config.attachment, false)
  assert.equal(provider.capabilities.input.image, false)
  assert.equal(provider.capabilities.toolcall, true)
  assert.equal(providerModels()["deepseek-v4.1-flash-official"].api.id, "deepseek-v4.1-flash-official")
})
