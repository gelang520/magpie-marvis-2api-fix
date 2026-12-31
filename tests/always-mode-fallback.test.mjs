// always 模式：自写首行被 403 拦截后，也要换内置通用句重试；同签名短路要显示上次兜底结果
import test from "node:test"
import assert from "node:assert/strict"

import { loaderHook, FIRST_LINE_TEXTS } from "../src/hooks/loader.mjs"

const AUTH = Object.freeze({
  access: "mv_test_offline_only",
  uid: "0123456789abcdef0123456789abcdef",
  metadata: { openid: "fedcba9876543210fedcba9876543210", guid: "0".repeat(32), loginType: "1" },
})

function ok() {
  return new Response(
    JSON.stringify({ choices: [{ index: 0, message: { role: "assistant", content: "ok" }, finish_reason: "stop" }] }),
    { status: 200, headers: { "content-type": "application/json" } },
  )
}

function blocked() {
  return new Response(
    JSON.stringify({ code: 4100406, msg: "非法请求" }),
    { status: 403, headers: { "content-type": "application/json" } },
  )
}

function stub(handler) {
  const calls = []
  const real = globalThis.fetch
  globalThis.fetch = async (input, init) => {
    calls.push({ url: String(input), init: init ?? {} })
    return handler(calls.length)
  }
  return { calls, restore: () => { globalThis.fetch = real } }
}

function requestWithSystem(system, user) {
  return {
    url: "https://example.invalid/v1/chat/completions",
    init: {
      method: "POST",
      headers: { "content-type": "application/json", authorization: "Bearer x" },
      body: JSON.stringify({
        model: "marvis/DeepSeek-V4.1flash-1017",
        messages: [
          { role: "system", content: system },
          { role: "user", content: user },
        ],
        max_tokens: 8,
        stream: false,
      }),
    },
  }
}

async function loaderOf(options, switches = {}) {
  const input = {
    magpie: {
      option: (_provider, key) => (key in switches ? switches[key] : undefined),
    },
  }
  return loaderHook(input, options)(async () => AUTH)
}

test("always 模式自写首行 403：改内置通用句重试一次并返回 200", async () => {
  let n = 0
  const s = stub(() => {
    n += 1
    return n === 1 ? blocked() : ok()
  })
  try {
    const custom = "你是一个AI助手，负责根据用户的问题给出准确、清晰、可直接执行的回答。"
    const req = requestWithSystem("You are Marvis, Tencent's AI assistant.\n上下文保留", "always-success-" + Date.now())
    const res = await (await loaderOf({ "提示词首行替换": custom }, { first_line_always: true })).fetch(req.url, req.init)
    assert.equal(res.status, 200)
    assert.equal(s.calls.length, 2, "第一次 403 后要换句重试一次")
    const first = JSON.parse(s.calls[0].init.body)
    const second = JSON.parse(s.calls[1].init.body)
    assert.equal(first.messages[0].content.split("\n")[0], custom, "首发生效的是用户自写首行")
    assert.equal(second.messages[0].content, FIRST_LINE_TEXTS.retry + "\n上下文保留")
  } finally {
    s.restore()
  }
})

test("always 模式换句后仍 403：继续降级 system→user 并保留完整兜底状态", async () => {
  const s = stub(() => blocked())
  try {
    const custom = "被拦截的自定义首行-" + Date.now()
    const req = requestWithSystem("原始系统提示词\n第二行保留", "always-all-blocked-" + Date.now())
    const res = await (await loaderOf({ "提示词首行替换": custom }, { first_line_always: true })).fetch(req.url, req.init)
    assert.equal(res.status, 403)
    assert.equal(s.calls.length, 3, "首行发送、换句重试、system→user 降级各一次")
    const retried = JSON.parse(s.calls[1].init.body)
    assert.equal(retried.messages[0].content.split("\n")[0], FIRST_LINE_TEXTS.retry)
    const downgraded = JSON.parse(s.calls[2].init.body)
    assert.ok(!downgraded.messages.some((m) => m.role === "system" || m.role === "developer"))
    assert.equal(downgraded.messages[0].role, "user")
    const payload = await res.json()
    assert.match(payload.error.message, /兜底：retried_system_to_user_still_blocked/)
  } finally {
    s.restore()
  }
})

test("同签名 60 秒短路：错误里显示上次兜底状态，且不再请求上游", async () => {
  const previous = process.env.MARVIS_BLOCK_SIG_TEST
  process.env.MARVIS_BLOCK_SIG_TEST = "1"
  const s = stub(() => blocked())
  try {
    const custom = "缓存签名专用首行-" + Date.now()
    const req = requestWithSystem("缓存签名原始系统提示词", "always-cache-" + Date.now() + "-" + Math.random())
    const describe = await loaderOf({ "提示词首行替换": custom }, { first_line_always: true })
    const first = await describe.fetch(req.url, req.init)
    assert.equal(first.status, 403)
    assert.match((await first.json()).error.message, /兜底：retried_system_to_user_still_blocked/)
    const before = s.calls.length
    const second = await describe.fetch(req.url, req.init)
    assert.equal(second.status, 403)
    assert.equal(s.calls.length, before, "同签名第二次不再请求上游")
    const message = (await second.json()).error.message
    assert.match(message, /本地短路/)
    assert.match(message, /上次兜底：retried_system_to_user_still_blocked/)
    assert.match(message, /兜底：skipped/)
  } finally {
    s.restore()
    if (previous === undefined) delete process.env.MARVIS_BLOCK_SIG_TEST
    else process.env.MARVIS_BLOCK_SIG_TEST = previous
  }
})
