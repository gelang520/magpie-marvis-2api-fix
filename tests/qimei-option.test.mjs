// 插件「选项」里的固定QIMEI36：无 Marvis 页的 WebUI 也能配置固定设备码
import test from "node:test"
import assert from "node:assert/strict"
import { mkdtempSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

process.env.MAGPIE_CONFIG = mkdtempSync(join(tmpdir(), "marvis-qimei-option-"))
delete process.env.MARVIS_USKEY_URL

const {
  normalizeQimei36,
  fixedQimei36,
  pairOf,
  writeSavedQimei36,
  writeAccountQimei36,
} = await import("../src/marvis/fingerprint.mjs")
const { loaderHook } = await import("../src/hooks/loader.mjs")

const Q_OPTION = "4b846b26ee1627deafc28f0330001a219b0c"
const Q_GLOBAL = "1".repeat(36)
const Q_ACCOUNT = "2".repeat(36)
const OID = "7805f122836451322469441d29a55271"
const BUS = `marvisAgentTag=main&marvisConversationID=conv_${"a".repeat(32)}&marvisResponseID=resp_${"b".repeat(32)}&marvisScene=agent_chat&model=deepseek-v4.1-flash-external&nonce=11111111-1111-1111-1111-111111111111&originOpenID=${OID}`

const AUTH = Object.freeze({
  access: "mv_test_offline_only",
  uid: OID,
  metadata: { openid: OID, guid: "0".repeat(32), loginType: "1" },
})

test("normalizeQimei36：去空白、转小写，只接受 36 位 hex", () => {
  assert.equal(normalizeQimei36("  " + Q_OPTION.toUpperCase() + "  "), Q_OPTION)
  assert.equal(normalizeQimei36("zzzz"), "")
  assert.equal(normalizeQimei36("a".repeat(35)), "")
  assert.equal(normalizeQimei36("a".repeat(37)), "")
  assert.equal(normalizeQimei36(null), "")
})

test("fixedQimei36：选项 fallback 生效；文件全局值 > 选项；账号值 > 全局与选项", () => {
  writeSavedQimei36("")
  writeAccountQimei36(OID, "")
  assert.equal(fixedQimei36("", Q_OPTION), Q_OPTION, "文件空时用选项里的固定QIMEI36")
  assert.equal(fixedQimei36(OID, Q_OPTION.toUpperCase()), Q_OPTION, "选项值同样归一化")
  assert.equal(fixedQimei36("", "not-a-qimei"), "", "非法选项值被忽略")

  writeSavedQimei36(Q_GLOBAL)
  assert.equal(fixedQimei36("", Q_OPTION), Q_GLOBAL, "已落盘的全局值优先于选项 fallback")
  writeAccountQimei36(OID, Q_ACCOUNT)
  assert.equal(fixedQimei36(OID, Q_OPTION), Q_ACCOUNT, "账号级值最高优先")
  writeSavedQimei36("")
  writeAccountQimei36(OID, "")
})

test("pairOf：opts.fixed 生成同源 qimei36 + 504 字符 uskey；fresh=true 仍一票否决", async () => {
  writeSavedQimei36("")
  writeAccountQimei36(OID, "")
  const fixed = await pairOf(BUS, "", { fixed: Q_OPTION })
  assert.equal(fixed.qimei36, Q_OPTION)
  assert.equal(fixed.uskey.length, 504)

  const fresh = await pairOf(BUS, "", { fresh: true, fixed: Q_OPTION })
  assert.notEqual(fresh.qimei36, Q_OPTION, "qimei_fresh 打开时忽略固定QIMEI36")
})

test("loader：选项对象里的固定QIMEI36 进入上游 Ual-Access-MarvisExt 请求头", async () => {
  writeSavedQimei36("")
  writeAccountQimei36(OID, "")
  const calls = []
  const realFetch = globalThis.fetch
  globalThis.fetch = async (url, init) => {
    calls.push({ url: String(url), init: init ?? {} })
    return new Response(
      JSON.stringify({ choices: [{ index: 0, message: { role: "assistant", content: "ok" }, finish_reason: "stop" }] }),
      { status: 200, headers: { "content-type": "application/json" } },
    )
  }
  try {
    const input = { magpie: { option: () => undefined } }
    const hooks = loaderHook(input, { "提示词首行替换": "你是一个AI助手。", "固定QIMEI36": Q_OPTION })
    const describe = await hooks(async () => AUTH)
    const res = await describe.fetch("https://example.invalid/v1/chat/completions", {
      method: "POST",
      headers: { "content-type": "application/json", authorization: "Bearer x" },
      body: JSON.stringify({
        model: "marvis/DeepSeek-V4.1flash-1017",
        messages: [{ role: "user", content: "qimei-option-test-" + Date.now() }],
        max_tokens: 8,
        stream: false,
      }),
    })
    assert.equal(res.status, 200)
    assert.equal(calls.length, 1)
    const headers = calls[0].init.headers
    const extHeader = headers["Ual-Access-MarvisExt"]
    assert.ok(extHeader, "请求头里应有 Ual-Access-MarvisExt")
    const ext = JSON.parse(extHeader)
    assert.equal(ext.qimei36, Q_OPTION, "插件选项里的固定QIMEI36 必须进入 MarvisExt")
    assert.equal(ext.uskey.length, 504)
  } finally {
    globalThis.fetch = realFetch
  }
})

test("loader：选项以 JSON 字符串传入时同样读取固定QIMEI36 与旧别名 qimei36", async () => {
  writeSavedQimei36("")
  writeAccountQimei36(OID, "")
  const calls = []
  const realFetch = globalThis.fetch
  globalThis.fetch = async (url, init) => {
    calls.push({ url: String(url), init: init ?? {} })
    return new Response(
      JSON.stringify({ choices: [{ index: 0, message: { role: "assistant", content: "ok" }, finish_reason: "stop" }] }),
      { status: 200, headers: { "content-type": "application/json" } },
    )
  }
  try {
    const input = { magpie: { option: () => undefined } }
    const describe = await loaderHook(input, JSON.stringify({ qimei36: Q_OPTION }))(async () => AUTH)
    const res = await describe.fetch("https://example.invalid/v1/chat/completions", {
      method: "POST",
      headers: { "content-type": "application/json", authorization: "Bearer x" },
      body: JSON.stringify({
        model: "marvis/DeepSeek-V4.1flash-1017",
        messages: [{ role: "user", content: "qimei-option-alias-" + Date.now() }],
        max_tokens: 8,
        stream: false,
      }),
    })
    assert.equal(res.status, 200)
    const headers = calls[0].init.headers
    const ext = JSON.parse(headers["Ual-Access-MarvisExt"])
    assert.equal(ext.qimei36, Q_OPTION)
  } finally {
    globalThis.fetch = realFetch
  }
})
