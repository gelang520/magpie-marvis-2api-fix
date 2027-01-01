// always 模式：自写首行被 403 拦截后，也要换内置通用句重试；同签名短路要显示上次兜底结果
import test from "node:test"
import assert from "node:assert/strict"

import { loaderHook, FIRST_LINE_TEXTS } from "../src/hooks/loader.mjs"
import { OFFICIAL_SYSTEM_FALLBACK } from "../src/marvis/official-system.mjs"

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
    const res = await (await loaderOf({ "提示词首行替换": custom }, { first_line_always: true, system_to_user: false })).fetch(req.url, req.init)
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

test("always 模式换句后仍 403：继续降级 system→user，最后用官方 system 模板重试并保留完整兜底状态", async () => {
  const s = stub(() => blocked())
  try {
    const custom = "被拦截的自定义首行-" + Date.now()
    const req = requestWithSystem("原始系统提示词\n第二行保留", "always-all-blocked-" + Date.now())
    const res = await (await loaderOf({ "提示词首行替换": custom }, { first_line_always: true, system_to_user: false })).fetch(req.url, req.init)
    assert.equal(res.status, 403)
    assert.equal(s.calls.length, 4, "首行发送、换句重试、system→user 降级、官方模板兜底各一次")
    const retried = JSON.parse(s.calls[1].init.body)
    assert.equal(retried.messages[0].content.split("\n")[0], FIRST_LINE_TEXTS.retry)
    const downgraded = JSON.parse(s.calls[2].init.body)
    assert.ok(!downgraded.messages.some((m) => m.role === "system" || m.role === "developer"))
    assert.equal(downgraded.messages[0].role, "user")
    const official = JSON.parse(s.calls[3].init.body)
    assert.equal(official.messages[0].role, "system")
    assert.ok(official.messages[0].content.startsWith(OFFICIAL_SYSTEM_FALLBACK))
    assert.match(official.messages[0].content, /原始系统提示词\n第二行保留/)
    const payload = await res.json()
    assert.match(payload.error.message, /兜底：official_system_still_blocked/)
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
    const describe = await loaderOf({ "提示词首行替换": custom }, { first_line_always: true, system_to_user: false })
    const first = await describe.fetch(req.url, req.init)
    assert.equal(first.status, 403)
    assert.match((await first.json()).error.message, /兜底：official_system_still_blocked/)
    const before = s.calls.length
    const second = await describe.fetch(req.url, req.init)
    assert.equal(second.status, 403)
    assert.equal(s.calls.length, before, "同签名第二次不再请求上游")
    const message = (await second.json()).error.message
    assert.match(message, /本地短路/)
    assert.match(message, /上次兜底：official_system_still_blocked/)
    assert.match(message, /兜底：skipped/)
  } finally {
    s.restore()
    if (previous === undefined) delete process.env.MARVIS_BLOCK_SIG_TEST
    else process.env.MARVIS_BLOCK_SIG_TEST = previous
  }
})

// ── 0.5.11-fix4：403 诊断按实际兜底分支输出；数组 content 与 developer 角色不再漏判 ──

function requestBody(messages) {
  return {
    url: "https://example.invalid/v1/chat/completions",
    init: {
      method: "POST",
      headers: { "content-type": "application/json", authorization: "Bearer x" },
      body: JSON.stringify({
        model: "marvis/DeepSeek-V4.1flash-1017",
        messages,
        max_tokens: 8,
        stream: false,
      }),
    },
  }
}

test("纯 user 请求没有 system 可改：补官方 system 模板重试一次，仍 403 时诊断写明与首行指纹无关并指向设备指纹 / 出口 IP", async () => {
  const s = stub(() => blocked())
  try {
    const req = requestBody([{ role: "user", content: "hi nosystem-" + Date.now() + "-" + Math.random() }])
    const res = await (
      await loaderOf({ "提示词首行替换": "你是一个AI助手，负责根据用户的问题给出准确、清晰、可直接执行的回答。" }, { first_line_always: true, system_to_user: false })
    ).fetch(req.url, req.init)
    assert.equal(res.status, 403)
    assert.equal(s.calls.length, 2, "没有 system/developer 消息：只补一次官方 system 模板重试")
    const first = JSON.parse(s.calls[0].init.body)
    assert.ok(!first.messages.some((m) => m.role === "system" || m.role === "developer"), "首发保持纯 user")
    const official = JSON.parse(s.calls[1].init.body)
    assert.equal(official.messages[0].role, "system")
    assert.ok(official.messages[0].content.startsWith(OFFICIAL_SYSTEM_FALLBACK), "重试补官方模板")
    assert.equal(official.messages[1].role, "user")
    const payload = await res.json()
    assert.equal(payload.error.code, "content_filtered")
    assert.match(payload.error.message, /没有首行可改写/)
    assert.match(payload.error.message, /与「系统提示词首句被当成身份指纹」无关/)
    assert.match(payload.error.message, /设备指纹 \/ 出口 IP 风控/)
    assert.match(payload.error.message, /兜底：official_system_still_blocked/)
    assert.doesNotMatch(payload.error.message, /三级都已执行/)
  } finally {
    s.restore()
  }
})

test("always 模式：system 为内容数组时同样换句重试，数组结构保留", async () => {
  let n = 0
  const s = stub(() => {
    n += 1
    return n === 1 ? blocked() : ok()
  })
  try {
    const custom = "数组内容专用的自写首行-" + Date.now()
    const req = requestBody([
      { role: "system", content: [{ type: "text", text: "原始数组系统提示词第一行\n第二行保留" }] },
      { role: "user", content: "always-array-" + Date.now() },
    ])
    const res = await (await loaderOf({ "提示词首行替换": custom }, { first_line_always: true, system_to_user: false })).fetch(req.url, req.init)
    assert.equal(res.status, 200)
    assert.equal(s.calls.length, 2, "数组形态的 system 应当判成可改写，而不是 not_applicable")
    const first = JSON.parse(s.calls[0].init.body)
    const second = JSON.parse(s.calls[1].init.body)
    assert.ok(Array.isArray(first.messages[0].content), "首发保持内容数组")
    assert.equal(first.messages[0].content[0].text.split("\n")[0], custom)
    assert.ok(Array.isArray(second.messages[0].content), "换句后仍保持内容数组")
    assert.equal(second.messages[0].content[0].type, "text")
    assert.equal(second.messages[0].content[0].text, FIRST_LINE_TEXTS.retry + "\n第二行保留")
  } finally {
    s.restore()
  }
})

test("blocked 模式：developer 消息的首行已是自写首行，403 后不再白发一次同样的换句重试", async () => {
  const s = stub(() => blocked())
  try {
    const custom = "开发者消息专用自写首行-" + Date.now()
    const req = requestBody([
      { role: "developer", content: custom + "\n指令第二行" },
      { role: "user", content: "blocked-developer-" + Date.now() + "-" + Math.random() },
    ])
    const res = await (
      await loaderOf({ "提示词首行替换": custom }, { first_line_sanitize: false, system_to_user: false })
    ).fetch(req.url, req.init)
    assert.equal(res.status, 403)
    assert.equal(s.calls.length, 3, "首发 403 + 一次 system/developer→user 降级 + 一次官方模板兜底；中间换句重试因首行已经相同而跳过")
    const first = JSON.parse(s.calls[0].init.body)
    assert.equal(first.messages[0].role, "developer")
    assert.equal(first.messages[0].content, custom + "\n指令第二行")
    const downgraded = JSON.parse(s.calls[1].init.body)
    assert.ok(!downgraded.messages.some((m) => m.role === "system" || m.role === "developer"))
    assert.ok(downgraded.messages[0].content.startsWith(custom))
    const official = JSON.parse(s.calls[2].init.body)
    assert.equal(official.messages[0].role, "system")
    assert.ok(official.messages[0].content.startsWith(OFFICIAL_SYSTEM_FALLBACK))
    assert.ok(official.messages[0].content.includes(custom + "\n指令第二行"))
    const payload = await res.json()
    assert.match(payload.error.message, /兜底：official_system_still_blocked/)
  } finally {
    s.restore()
  }
})

test("always 模式：developer 角色 + 数组 content 同样被改写并换句重试", async () => {
  let n = 0
  const s = stub(() => {
    n += 1
    return n === 1 ? blocked() : ok()
  })
  try {
    const custom = "开发者数组专用自写首行-" + Date.now()
    const req = requestBody([
      { role: "developer", content: [{ type: "text", text: "原始开发者指令第一行\n指令第二行" }] },
      { role: "user", content: "always-developer-array-" + Date.now() },
    ])
    const res = await (await loaderOf({ "提示词首行替换": custom }, { first_line_always: true, system_to_user: false })).fetch(req.url, req.init)
    assert.equal(res.status, 200)
    assert.equal(s.calls.length, 2, "developer 角色 + 数组 content 也要判成可改写")
    const first = JSON.parse(s.calls[0].init.body)
    const second = JSON.parse(s.calls[1].init.body)
    assert.equal(first.messages[0].role, "developer")
    assert.equal(first.messages[0].content[0].text.split("\n")[0], custom)
    assert.ok(Array.isArray(second.messages[0].content), "换句后仍保持内容数组")
    assert.equal(second.messages[0].content[0].text, FIRST_LINE_TEXTS.retry + "\n指令第二行")
  } finally {
    s.restore()
  }
})

test("blocked 模式换句重试仍 403（system_to_user 关闭）：再降级 system→user，诊断写明三级都已执行并指向设备指纹", async () => {
  const s = stub(() => blocked())
  try {
    const custom = "重试仍被拦专用首行-" + Date.now()
    const req = requestWithSystem("一段普通的系统提示词\n第二行保留", "blocked-retried-" + Date.now() + "-" + Math.random())
    const res = await (
      await loaderOf({ "提示词首行替换": custom }, { first_line_sanitize: false, system_to_user: false, official_system_fallback: false })
    ).fetch(req.url, req.init)
    assert.equal(res.status, 403)
    assert.equal(s.calls.length, 3, "首发 403 + 换成自写首行重试一次 + 降级 system→user 再试一次")
    const retried = JSON.parse(s.calls[1].init.body)
    assert.equal(retried.messages[0].content.split("\n")[0], custom)
    assert.equal(retried.messages[0].content.split("\n")[1], "第二行保留")
    const downgraded = JSON.parse(s.calls[2].init.body)
    assert.ok(!downgraded.messages.some((m) => m.role === "system" || m.role === "developer"), "降级那次不应再有 system/developer")
    assert.equal(downgraded.messages[0].role, "user")
    const payload = await res.json()
    assert.match(payload.error.message, /兜底：retried_system_to_user_still_blocked/)
    assert.match(payload.error.message, /三级都已执行/)
    assert.match(payload.error.message, /设备指纹 \/ 出口 IP 风控/)
  } finally {
    s.restore()
  }
})
