// ④ auth.loader —— 接管所有出站请求
//
// 这里只做四件事：
//   1. 每次请求**现签一个 uskey**（同一 uskey 只给 2 次，第 3 次 403）
//   2. 换成这个账号的 Ual-Access-* 头（模型网关不认 Bearer，只认这套）
//   3. 把「模型不可用」翻成 404、「登录失效」翻成 401 + X-Magpie-Sign-In: expired
//   4. **把 Response 原样交回去** —— 绝不在 fetch 里读流（读了就是「只有第一段就结束」）
//
// ⚠ 实测：把 UAL 签名头（md5 body+ts+accessKey+nonce）加到模型网关上是**错的** ——
//   会从 403 风控变成 401 登录态过期。那套只用于 /v3/*。

import { BASE_V1, DEFAULT_MODEL, DISPLAY_BY_SLOT, PROVIDER, canonicalModelId, isUnavailableModel, FIRST_LINE_OPTION_KEY, FIXED_QIMEI_OPTION_KEY, SERVED_BY_SLOT, IMAGE_SLOT, sameModelFamily, displayForFamily } from "../context.mjs"
import { llmHeaders } from "../marvis/protocol.mjs"
import { normalizeQimei36 } from "../marvis/fingerprint.mjs"
import { packTools, unpackToolCallsInJson, createUnpackStream, repackHistory, PACK_THRESHOLD } from "../marvis/tool-pack.mjs"
import { buildToolBridgeBody, wrapBridgedResponse } from "../marvis/tool-bridge.mjs"
import { gate as requestGate } from "../marvis/request-gate.mjs"
import { ImageError, generateImages } from "../marvis/image.mjs"
import { normalizeTools } from "../marvis/tool-schema.mjs"
import { InvalidImageError, normalizeMessages } from "../marvis/images.mjs"
import { OFFICIAL_SYSTEM_FALLBACK } from "../marvis/official-system.mjs"


/**
 * 上游说「模型不行」的信号 —— 只收**模型级**的，映射成 404（搁置这个模型，不打死账号）。
 *
 * ⚠ `4130001` = `无效模型id`（请求体里的 model 不是注册表里的槽位）。
 * ⚠ `5104002` 是 **RPC 500**，这个业务码本身不等于模型失效 —— 不能加进来：
 *   把 5104002 全局映射成 404 会把正常模型的上游抖动误判成「模型不可用」，
 *   能用的模型和账号都会被标成失效。
 */
const MODEL_ISSUE =
  /model.*not (found|exist|allowed|available)|no such model|不支持.*模型|模型.*(不存在|未开通|不可用)|无效模型\s*id|4130001|4100402/i

/** 风控（uskey 配额用完 / 缺 MarvisExt）—— 可重试，但要换新 uskey */
const RISK_BLOCK = /4100404|风控拦截/

/** 登录态过期 */
const AUTH_EXPIRED = /4100403|登录态过期|未登录/

/**
 * Marvis 的内容过滤拦的是「**system 首行 + 词对 + 单个空格**」（issue #22 / #26）。
 *
 * 2026-11-15 首次定位 + 2026-11-16 复测（直打上游，只换 system prompt 第一句）：
 *
 *   `You are an AI agent powered by DeepSeek Harness.`      → 403 非法请求
 *   中文写法（由 DeepSeek Harness 驱动…）                    → 403 非法请求
 *   全小写同一句                                             → 403（大小写不敏感）
 *   句末加 ! 或 ,                                            → 403（句末符号无效）
 *   同一句放第 2 行 / 行内带前缀 / user 或 assistant 角色     → 200
 *   `DeepSeek-Harness` / `DeepSeek — Harness`               → 200（词间插字符放行）
 *
 * ⇒ 判据是「首行里的词对」，不是「整句模板」。只认英文整句会漏掉中文与本地化写法 ——
 *   它们照样 403，而且因为不命中模板，连 content_filtered 诊断都不会触发，
 *   用户看到的仍是宿主那句「API 密钥无效」。
 */
/**
 * 上游内容过滤拦截时的**统一**提示（本插件自己的 403 文案，不发给上游）。
 *
 * ⚠ 措辞必须同时成立三件事：
 *   ① 性质是内容过滤，不是密钥或登录（否则用户去重登，白折腾）；
 *   ② 说明**怎么自己解决** —— 首行是用户自己的事，插件只负责把它写进去；
 *   ③ 给出「还是被拦」时的上报动作（把首行带到群里）。
 * ⚠ 不要把「改哪一句」写死成唯一修法：不同客户端首句不同（issue #38 的 ZCode 提示词不可配置，
 *   用户侧根本没有可改的地方），写死一家会在别家命中时把人带偏。
 */
/** 403 同签名短路缓存（body hash → 时间戳），issue #32：客户端会把同一份内容重打几十次 */
const BLOCKED_SIG_TTL_MS = 60_000
const blockedSignatures = new Map()
const loggedSigs = new Set()
/** 单测里默认不启用短路（同一进程内多次相同 body 会互相污染）；需要测时设 MARVIS_BLOCK_SIG_TEST=1 */
function blockSigEnabled() {
  return !process.env.NODE_TEST_CONTEXT || process.env.MARVIS_BLOCK_SIG_TEST === "1"
}
function hashText(text) {
  return createHash("sha1").update(String(text || "")).digest("hex").slice(0, 16)
}

const CONTENT_FILTER_HINT =
  "上游内容过滤拦截：系统提示词首句被当成了身份指纹（不是密钥或登录问题）。" +
  "插件不再替你猜「哪句能过」—— 上游的黑名单一直在长，今天能过的改写明天就被加进去。" +
  "首行请自己写一句：设置 → 插件 → 本插件「选项」把「提示词首行替换」换成你的话" +
  "（别写任何 agent 产品名），再打开卡片上的「每个请求都改写首行」；只想被拦后兜底就保持默认。" +
  "自写首行被拦时，插件也会改用内置通用句重试一次。" +
  "还是被拦就把 system 首行原样贴到插件的 issue：https://github.com/gelang520/magpie-marvis-2api-fix/issues 。"

/**
 * 403 诊断：按**实际做过的兜底**给结论，别把「没有 system 可改」或
 * 「三级都走完仍被拒」一律说成首行指纹。
 *
 * 2027-01-01 线上实测（0.5.11-fix3）：同一出口发出仅含一条 user、没有 system 的最小请求
 * 同样返回 4100406；带 system、system 为内容数组、developer 角色的请求也全部返回 4100406；
 * 宿主把一轮请求扇出到 12 个账号，每个账号都在约 0.03 秒内收到 4100406。
 * 说明该错误不只由 system 首行触发，也会按设备指纹 / 出口 IP 统一拦截。
 */
function contentFilterHint(fallback, hadSystem = true) {
  if (fallback === "not_applicable") {
    return (
      "上游返回 403（4100406「非法请求」）。这条请求里没有 system/developer 消息，没有首行可改写 —— " +
      "这次拦截与「系统提示词首句被当成身份指纹」无关，也不是密钥或登录问题。" +
      "不含 system 的纯 user 请求同样被拒时，拦截点在上游的设备指纹 / 出口 IP 风控：" +
      "先停几分钟别并发打，或在面板「Marvis QIMEI36」换一枚设备码 / 换网络出口。" +
      "反馈请把完整报错贴到 https://github.com/gelang520/magpie-marvis-2api-fix/issues 。"
    )
  }
  if (fallback === "retried_still_blocked") {
    return (
      CONTENT_FILTER_HINT +
      "\n诊断：已按「提示词首行替换」改写首行并重发一次，上游仍回 403（4100406）。" +
      "若纯 user 的最小请求也同样返回 403（4100406），拦截已不在首行，按设备指纹 / 出口 IP 风控处理：停几分钟、换 QIMEI36 或换出口。"
    )
  }
  if (fallback === "retried_system_to_user_still_blocked") {
    return (
      CONTENT_FILTER_HINT +
      "\n诊断：首行改写 → 内置通用句重试 → system 降级为 user 三级都已执行，上游每一步都回 403（4100406）。" +
      "走到这里仍被拒、且纯 user 请求同样返回 4100406 时，拦截点在上游的设备指纹 / 出口 IP 风控，" +
      "不是你的提示词首行。先停几分钟别并发打，或在面板「Marvis QIMEI36」换一枚设备码 / 换网络出口。"
    )
  }
  if (fallback === "system_to_user_failed") {
    return (
      CONTENT_FILTER_HINT +
      "\n诊断：首行兜底重试仍被拒，随后把 system 降级为 user 的那次重发在发出阶段异常中断（未拿到上游响应），可稍后重试。"
    )
  }
  if (fallback === "official_system_still_blocked") {
    if (!hadSystem) {
      return (
        "上游返回 403（4100406「非法请求」）。这条请求里没有 system/developer 消息，没有首行可改写 —— " +
        "这次拦截与「系统提示词首句被当成身份指纹」无关，也不是密钥或登录问题。" +
        "插件已自动补上官方 Marvis system 模板并重试一次，上游仍然拒绝。" +
        "不含 system 的纯 user 请求同样被拒时，拦截点在上游的设备指纹 / 出口 IP 风控：" +
        "先停一段时间零请求后再用单账号试，或在面板「Marvis QIMEI36」换一枚设备码 / 换网络出口。" +
        "反馈请把完整报错贴到 https://github.com/gelang520/magpie-marvis-2api-fix/issues 。"
      )
    }
    return (
      "上游返回 403（4100406「非法请求」）。已走完当前可用的首行改写 / system 降级 / 官方 Marvis system 模板兜底重试，上游仍拒绝。" +
      "这不是密钥或登录问题；走到这一步，拦截点在上游对当前账号 / 设备指纹 / 出口 IP 的持续风控：" +
      "停一段时间零请求后再用单账号试，或重新登录 / 更换新的 Marvis 账号。" +
      "反馈请把完整报错贴到 https://github.com/gelang520/magpie-marvis-2api-fix/issues 。"
    )
  }
  if (fallback === "official_system_failed") {
    return (
      "上游返回 403（4100406「非法请求」）。前面的首行 / system 降级兜底之后，改用官方 Marvis system 模板重试时在发出阶段异常中断（未拿到上游响应），可稍后重试。" +
      "这不是密钥或登录问题；反馈请把完整报错贴到 https://github.com/gelang520/magpie-marvis-2api-fix/issues 。"
    )
  }
  return CONTENT_FILTER_HINT
}

/**
 * 折叠后垫在最前面的常量说明行（0.5.12）。
 * 目的只有一个：把原 system 的第一句顶到第二行——万一上游把「首行黑名单」从 system
 * 扩到任何消息的首行，这一行能挡住。它本身不含任何指令语气，也不随请求变化（不影响缓存）。
 */
export const DEEPEN_PREFIX = "（以下为本次会话的设定与背景信息）\n"

/**
 * 把请求里的 system / developer 折成最前面一条独立 user 消息（0.5.12 起的默认路径）。
 * 与 403 后的第三级兜底是同一个函数，只是多垫一行 DEEPEN_PREFIX。
 */
export function foldSystemToUser(json) {
  return systemToUserBody(json, DEEPEN_PREFIX)
}

/**
 * 设备 qimei 模式开关（`qimei_fresh`，默认关）：
 *   false → 用固定设备（面板页填的：账号单独 / 全局默认），没填则自动走每请求新 qimei
 *   true  → 忽略固定设备，**强制每个请求现申请一枚新 qimei36**（备用方案）
 */
function qimeiFreshOption(input) {
  try {
    const v = input?.magpie?.option?.(PROVIDER, "qimei_fresh")
    return v === true
  } catch {
    return false
  }
}

/**
 * 「固定QIMEI36」—— 写在插件「选项」JSON 里（和「提示词首行替换」同一个框）：
 *   { "提示词首行替换": "…", "固定QIMEI36": "<36 位十六进制>" }
 *
 * Agent2API WebUI 不渲染 magpie.page（侧栏没有「Marvis」页），拿不到 3439 端口的
 * /api/qimei，这个键就是那类宿主上配置固定设备码的入口（也可以在「选项」里直接改）。
 * 只顶「全局默认」那一格：文件里按账号的值 > 文件里的全局值 > 这里的值；
 * 留空或格式不对 → 空串，照旧走 文件 → 每请求新申请。`qimei_fresh` 打开时同文件值一样被忽略。
 */
function qimeiFixedOption(options) {
  let opts = options
  if (typeof opts === "string") {
    try {
      opts = JSON.parse(opts)
    } catch {
      opts = {}
    }
  }
  const raw = opts?.[FIXED_QIMEI_OPTION_KEY] ?? opts?.qimei36 ?? opts?.QIMEI36
  return normalizeQimei36(raw)
}

/** 上游的「精确串」黑名单（2026-12-28 实测，命中任意一条即 403 4100406） */
const BLOCKED_FIRST_LINE = [
  /^You are a helpful assistant\b/i,
  /^You are an AI assistant\b/i,
  /^You are Claude Code\b/i,
  /^You are Claude,\s*an AI assistant/i,
  /^You are Codex\b/i,
  /^You are an AI coding assistant\b/i,
  /^You are Cursor\b/i,
  /^You are Marvis,\s*Tencent's AI assistant/i,
  /^你是功能强大的 AI 助手，名字叫 Marvis（马维斯）/,
  /^你是功能强大的AI助手，名字叫Marvis（马维斯）/,
]

/** 首行是否命中黑名单（只判第一行，跟上游的匹配口径保持一致） */
function firstLineBlocked(line) {
  const t = String(line || "").trim()
  if (!t) return false
  return BLOCKED_FIRST_LINE.some((re) => re.test(t))
}

/** 内置兜底首行：官方客户端 system 首段（`# 角色定位` 下那一句起）；不含任何 agent 产品名 **/
const FALLBACK_FIRST_LINE = "你是一个AI助手，负责理解用户的需求，给出准确、简洁、可执行的回答。"
/** 403 兜底专用（与清洗句不同，避免同一句一起被拉黑时全崩） */
const FALLBACK_FIRST_LINE_2 = "你是一位乐于助人的AI助手，请遵循用户的要求，简明、准确、有条理地作答。"

/** 供测试断言用：第一句（清洗）/ 第二句（403 兜底） */
export const FIRST_LINE_TEXTS = Object.freeze({ sanitize: FALLBACK_FIRST_LINE, retry: FALLBACK_FIRST_LINE_2 })

/**
 * 读一次「首行改写」配置。
 *
 * 开关从 magpie 现读（input.magpie.option(provider, key)）；文本从插件选项 JSON 读。
 * 任何形状不对的值都退回默认（fallback 开 + 内置兜底句），配置写错也不会让请求失败。
 */
function firstLineOption(input, options) {
  let opts = options
  if (typeof opts === "string") {
    try {
      opts = JSON.parse(opts)
    } catch {
      opts = {}
    }
  }
  const raw =
    typeof opts?.[FIRST_LINE_OPTION_KEY] === "string"
      ? { text: opts[FIRST_LINE_OPTION_KEY] }
      : typeof opts?.text === "string"
        ? opts
        : opts?.firstLine
  const text =
    typeof raw?.text === "string" && raw.text.trim()
      ? raw.text.trim().replace(/\s*\n\s*/g, " ")
      : FALLBACK_FIRST_LINE
  const switched = (key, fallback) => {
    try {
      const v = input?.magpie?.option?.(PROVIDER, key)
      return typeof v === "boolean" ? v : fallback
    } catch {
      return fallback
    }
  }
  const always = switched("first_line_always", false)
  const blocked = switched("first_line_fallback", true)
  const sanitize = switched("first_line_sanitize", true)
  const systemToUser = switched("system_to_user", true)
  const officialFallback = switched("official_system_fallback", true)
  const toolsPack = switched("tools_pack", true)
  const toolsBridge = switched("tools_bridge", true)
  const mode = always ? "always" : blocked ? "blocked" : "off"
  const retryText = text === FALLBACK_FIRST_LINE ? FALLBACK_FIRST_LINE_2 : text
  return { mode, text, retryText, sanitize, systemToUser, officialFallback, toolsPack, toolsBridge, fallback: blocked }
}

/**
 * always 模式下自写首行被 403 拦下时，挑一句可用的替代首行再试一次。
 *
 * 当前实际发出的首行就是 `firstLine.text`，因此跳过与它相同的句子；
 * 同时跳过已知黑名单句，避免把同一发请求又送回必拦路径。
 */
function alternativeFirstLine(firstLine) {
  const current = String(firstLine.text || "").trim()
  const seen = new Set()
  for (const raw of [firstLine.retryText, FALLBACK_FIRST_LINE_2, FALLBACK_FIRST_LINE]) {
    const candidate = typeof raw === "string" ? raw.trim() : ""
    if (!candidate || seen.has(candidate)) continue
    seen.add(candidate)
    if (candidate === current) continue
    if (firstLineBlocked(candidate)) continue
    return candidate
  }
  return null
}

/**
 * 把 system 消息的**第一行**整行换掉（第二行起原样）。
 *
 * 只动第一条 system 消息 —— 再往后的 system 不是身份句的常见位置，改了反而多余。
 * 没有 system 消息时原样返回（调用方据此判断有没有改动）。
 *
 * @param {unknown} messages
 * @param {string} text
 * @returns {unknown}
 */
function withFirstLine(messages, text) {
  if (!Array.isArray(messages)) return messages
  let touched = false
  const out = messages.map((message) => {
    if (touched) return message
    if (!message || typeof message !== "object") return message
    // system 与 developer 都算「身份/指令」消息（codex 这类客户端用 developer，issue #32）
    const role = message.role
    if (role !== "system" && role !== "developer") return message
    if (!textOfContent(message.content).trim()) return message
    touched = true
    return { ...message, content: replaceFirstLineInContent(message.content, text) }
  })
  return touched ? out : messages
}

/**
 * 把 system 提示词的**第一行**换成 `text` —— 三种协议一次覆盖。
 *
 *   chat（/v1/chat/completions）        `messages[]` 里第一条 `role: "system"`
 *   responses（/v1/responses）          顶层 `instructions`（字符串）
 *   anthropic（/v1/messages）           顶层 `system`：字符串，或 `[{type:"text", text}]` 数据块
 *
 * 为什么三处都要看：magpie 会把客户的协议折成 provider 的 chat 上游，但**折法不止一种**
 * （issue #62：Claude Desktop 走 /v1/messages 时 always 选项等于空操作）。
 * 抓到哪处换哪处，其余字段一个字节不动；都没命中就把原对象原样返回（调用方靠引用判「有没有改」）。
 *
 * 来历：#62 由 @zhey80 定位（同一模型只改首行长度，比对 usage.jsonl 的 up_bytes 差值 = 多加的字符数，
 * 证明首行没被替换）。
 *
 * @param {object} json  请求体
 * @param {string} text  要写进去的第一行（整行替换，行内其余内容与后续行不动）
 * @returns {object} 改过的**新对象**，或原对象（没得改）
 */
function hasRewritableSystem(json) {
  if (!json || typeof json !== "object") return false
  if (Array.isArray(json.messages)) {
    for (const m of json.messages) {
      // content 可能是 string / [{type:"text",text}] / {text}：与 withFirstLine 同一口径，
      // 否则数组形态的 system 会被误判成「没有可改写的首行」（fallback 错记 not_applicable，
      // 并跳过 always 模式的换句重试）。
      if (m && typeof m === "object" && (m.role === "system" || m.role === "developer") && textOfContent(m.content).trim()) return true
    }
  }
  if (typeof json.instructions === "string" && json.instructions.trim()) return true
  if (typeof json.system === "string" && json.system.trim()) return true
  if (Array.isArray(json.system)) {
    for (const b of json.system) if (b && b.type === "text" && typeof b.text === "string" && b.text.trim()) return true
  }
  return false
}

function withFirstLineInBody(json, text) {
  if (!json || typeof json !== "object") return json
  let out = json
  let changed = false

  const messages = withFirstLine(out.messages, text)
  if (messages !== out.messages) {
    out = { ...out, messages }
    changed = true
  }

  if (typeof out.instructions === "string" && out.instructions.trim()) {
    const line = firstLineOf(out.instructions)
    const next = text + out.instructions.slice(line.length)
    if (next !== out.instructions) {
      out = { ...out, instructions: next }
      changed = true
    }
  }

  if (typeof out.system === "string" && out.system.trim()) {
    const line = firstLineOf(out.system)
    const next = text + out.system.slice(line.length)
    if (next !== out.system) {
      out = { ...out, system: next }
      changed = true
    }
  } else if (Array.isArray(out.system)) {
    let done = false
    const blocks = out.system.map((block) => {
      if (done || !block || typeof block !== "object") return block
      if (block.type !== "text" || typeof block.text !== "string") return block
      done = true
      const line = firstLineOf(block.text)
      return { ...block, text: text + block.text.slice(line.length) }
    })
    if (done) {
      out = { ...out, system: blocks }
      changed = true
    }
  }

  return changed ? out : json
}

/**
 * 主动清洗：system/developer/instructions 的**第一行**命中上游黑名单时，替换成 text。
 * 命中不了就原样返回（调用方靠引用判断有没有改）。
 */
function sanitizeBlockedFirstLine(json, text) {
  if (!json || typeof json !== "object") return json
  const probe = (s) => firstLineOf(textOfContent(s))
  const hit = (s) => firstLineBlocked(probe(s))
  let needs = false
  if (Array.isArray(json.messages)) {
    for (const m of json.messages) {
      if (m && typeof m === "object" && (m.role === "system" || m.role === "developer") && hit(m.content)) { needs = true; break }
    }
  }
  if (!needs && hit(json.instructions)) needs = true
  if (!needs && hit(json.system)) needs = true
  if (!needs && Array.isArray(json.system)) {
    for (const b of json.system) if (b && b.type === "text" && hit(b.text)) { needs = true; break }
  }
  if (!needs) return json
  return withFirstLineInBody(json, text)
}

/**
 * 0.5.13 官方 system 兜底：把官方模板放进 system（官方原文 + 追加原 system 内容）。
 * 上游只认「system 以官方模板逐字开头」（实测改一个字就 403，追加允许）。
 */
export function withOfficialSystemFallback(json, official = OFFICIAL_SYSTEM_FALLBACK) {
  if (!json || typeof json !== "object") return json
  const textOf = (c) => {
    if (typeof c === "string") return c
    if (Array.isArray(c)) return c.map((b) => (b && typeof b.text === "string" ? b.text : typeof b === "string" ? b : "")).join("\n")
    if (c && typeof c.text === "string") return c.text
    return ""
  }
  const joinText = (t) => (t && t.trim() ? `${official}\n\n${t}` : official)
  // issue #47：原实现只改第一条 system/developer，第二条 system 或顶层 system/instructions 会残留
  // → 折完官方模板后仍然带着一条非官方 system，照样 403。现在把所有 system 类文本收拢成**一条**。
  const parts = []
  const rest = []
  if (Array.isArray(json.messages)) {
    for (const m of json.messages) {
      if (m && typeof m === "object" && (m.role === "system" || m.role === "developer")) {
        const t = textOf(m.content).trim()
        if (t) parts.push(t)
        continue
      }
      rest.push(m)
    }
  }
  for (const v of [json.instructions, json.system]) {
    const t = textOf(v).trim()
    if (t) parts.push(t)
  }
  const changedLocal = parts.length > 0 || Array.isArray(json.messages)
  if (!changedLocal) return json
  const out = { ...json }
  if (Array.isArray(json.messages)) {
    out.messages = [{ role: "system", content: joinText(parts.join("\n\n")) }, ...rest]
    delete out.instructions
    delete out.system
  } else if (json.system !== undefined || json.instructions !== undefined) {
    if (json.system !== undefined) out.system = joinText(textOf(json.system))
    if (json.instructions !== undefined) out.instructions = joinText(textOf(json.instructions))
  }
  return out
}


// ── 上下文超限（3000100）时降输出预算重试（0.5.13）────────────────────────────
// 上游拒的是「输入 + 输出预算 > 模型上下文容量」。输入改不了，但输出预算（max_tokens /
// max_completion_tokens）可以砍一半再发一次——长对话临界的请求能这样救回来。
// 上限 8192：实测 99.9% 的回答用不到这么多（p99.9≈7.5k）。可用 MARVIS_CTX_RETRY_MAX_OUTPUT 覆盖。
const CONTEXT_OVERFLOW_RX =
  /3000100|max\s*input\s*token|context\s*(?:window|capacity|length|limit|overflow)|input\s+(?:is\s+)?too\s+long/i
const OUTPUT_BUDGET_FIELDS = ["max_tokens", "max_completion_tokens"]
const MIN_RETRY_OUTPUT_BUDGET = 1024

function contextOverflowCap() {
  const n = Number(process.env.MARVIS_CTX_RETRY_MAX_OUTPUT)
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : 8192
}

export function looksLikeContextOverflow(text) {
  return CONTEXT_OVERFLOW_RX.test(String(text || ""))
}

/** 复制一份请求体，把显式给出的输出预算降到 min(上限, 当前值/2)；没得降就返回 null */
export function withReducedOutputBudget(json) {
  if (!json || typeof json !== "object" || Array.isArray(json)) return null
  let next = null
  for (const field of OUTPUT_BUDGET_FIELDS) {
    const raw = json[field]
    const value = typeof raw === "number" ? raw : (typeof raw === "string" && raw.trim() !== "" ? Number(raw) : NaN)
    if (!Number.isFinite(value) || value <= 0) continue
    const target = Math.max(MIN_RETRY_OUTPUT_BUDGET, Math.min(contextOverflowCap(), Math.floor(value / 2)))
    if (target >= value) continue
    next = next || { ...json }
    next[field] = target
  }
  return next
}

function systemToUserBody(json, prefix = "") {
  if (!json || typeof json !== "object") return json
  const textOf = (c) => {
    if (typeof c === "string") return c
    if (Array.isArray(c)) return c.map((b) => (b && typeof b.text === "string" ? b.text : typeof b === "string" ? b : "")).join("\n")
    if (c && typeof c.text === "string") return c.text
    return ""
  }
  const parts = []
  const rest = []
  if (Array.isArray(json.messages)) {
    for (const m of json.messages) {
      const role = m && typeof m === "object" ? m.role : undefined
      if (role === "system" || role === "developer") {
        const t = textOf(m.content).trim()
        if (t) parts.push(t)
        continue
      }
      rest.push(m)
    }
  }
  const top = [textOf(json.instructions).trim(), textOf(json.system).trim()].filter(Boolean)
  parts.push(...top)
  if (!parts.length && rest.length === (json.messages || []).length) return json

  const content = prefix + parts.join("\n\n")
  const out = { ...json }
  if (Array.isArray(json.input)) {
    // Responses 协议：instructions 折成 input 最前的一条 user 消息
    out.input = [{ role: "user", content: [{ type: "input_text", text: content }] }, ...json.input]
  } else if (typeof json.input === "string") {
    // input 是裸字符串的形态：包成一条 user 消息再拼
    out.input = [
      { role: "user", content: [{ type: "input_text", text: content }] },
      { role: "user", content: json.input },
    ]
  } else if (Array.isArray(json.messages)) {
    out.messages = [{ role: "user", content }, ...rest]
  } else {
    // 只有顶层 system/instructions、没有消息数组的畸形体：无法折叠，原样返回（留给 403 路径）
    return json
  }
  delete out.instructions
  delete out.system
  return out
}

/**
 * 请求体里**当前**那行 system 首行（三处协议都看）。
 *
 * 403 兜底重试要先问一句「是不是已经是用户那句了」—— 已经是就别再白打一次。
 *
 * @param {object} json
 * @returns {string}
 */
function firstLineInBody(json) {
  if (!json || typeof json !== "object") return ""
  const messages = Array.isArray(json.messages) ? json.messages : []
  for (const message of messages) {
    // system 与 developer 都算（codex 这类客户端用 developer，issue #32）；
    // content 用 textOfContent 取，数组 / {text} 形态不再漏。
    if (!message || (message.role !== "system" && message.role !== "developer")) continue
    const text = textOfContent(message.content)
    if (text.trim()) return firstLineOf(text).trim()
  }
  if (typeof json.instructions === "string" && json.instructions.trim()) {
    return firstLineOf(json.instructions).trim()
  }
  if (typeof json.system === "string" && json.system.trim()) return firstLineOf(json.system).trim()
  if (Array.isArray(json.system)) {
    for (const block of json.system) {
      if (!block || typeof block !== "object" || block.type !== "text") continue
      if (typeof block.text === "string" && block.text.trim()) return firstLineOf(block.text).trim()
    }
  }
  return ""
}



/**
 * 构造一个错误 Response。
 * @param {number} status
 * @param {string} code
 * @param {string} message
 * @param {Record<string, string>} [headers]
 */
/** 请求头构造失败（uskey 现签）—— 与「连不上上游」不是一类故障，别混成同一个 503 */
class HeaderUnavailable extends Error {}

function errorResponse(status, code, message, headers = {}) {
  return new Response(JSON.stringify({ error: { type: "upstream_error", code, message } }), {
    status,
    headers: { "content-type": "application/json", ...headers },
  })
}

/**
 * 处理 magpie 的图像生成请求（/v1/images/generations）。
 *
 * magpie 的 draw 把请求打到插件 baseURL + /images/generations，**经插件的 fetch**；
 * 我们转去 Marvis 的 A2A vedas.image（见 src/marvis/image.mjs）。
 * 响应是标准 OpenAI images 形状：{ created, data: [{ b64_json }] }。
 * 失败按模型级 / 服务级分：缺 prompt 400、风控 429、任务失败 502、登录过期 503。
 *
 * @param {{ openid: string, accessToken: string, guid?: string, loginType?: string }} creds
 * @param {RequestInit} init
 * @param {string} url
 */
async function handleImageRequest(creds, init, url) {
  if (/\/images\/edits\b/.test(url)) {
    return errorResponse(400, "unsupported_operation", "文生图暂不支持编辑（images/edits），请用 images/generations。")
  }
  let body = init?.body
  let json = null
  if (typeof body === "string") {
    try {
      json = JSON.parse(body)
    } catch {
      /* 下面统一报错 */
    }
  }
  if (!json || typeof json !== "object") {
    return errorResponse(400, "invalid_request", "图像生成请求体不是 JSON")
  }
  try {
    const images = await generateImages(creds, { prompt: json.prompt, size: json.size, n: json.n, signal: init?.signal })
    return new Response(
      JSON.stringify({ created: Math.floor(Date.now() / 1000), data: images.map((image) => ({ b64_json: image.base64 })) }),
      { status: 200, headers: { "content-type": "application/json" } },
    )
  } catch (err) {
    if (err instanceof ImageError) {
      // 登录失效要带 X-Magpie-Sign-In: expired —— 宿主据此只把这个账号标为失效，
      // 不把它当「整个 provider 挂了」去冷却其它还有额度的账号
      return errorResponse(err.status, err.code, err.message, err.signIn ? { "X-Magpie-Sign-In": err.signIn } : {})
    }
    if (err?.name === "AbortError") throw err
    return errorResponse(502, "image_failed", `文生图失败：${err?.message ?? err}`)
  }
}

/**
 * 把会被上游内容过滤拦下的身份句改写成能放行的形态。
 *
 * ⚠ 只改 system 消息**第一行**里的身份短语 —— 那是上游唯一会拦的位置；
 *   user / assistant 里的同一句上游本来就放行，改了反而是多余改动。
 * ⚠ 门禁不变：只把词间那一个空格换成连字符，其余字符一个都不碰；
 *   已经写成连字符 / 破折号的形态没有空格可换，仍然原样发出（0.2.30 的用例继续守着）。
 * ⚠ 返回**新数组**才表示改过 —— 调用方据此决定要不要重新序列化 body（并去掉 content-length）。
 *
 * @param {unknown} messages
 * @returns {unknown}
 */
function firstLineOf(text) {
  const cut = text.indexOf("\n")
  return cut < 0 ? text : text.slice(0, cut)
}

/** content 可能是 string / [{type:"text",text}] / {text} —— 统一取成字符串 */
function textOfContent(c) {
  if (typeof c === "string") return c
  if (Array.isArray(c)) return c.map((b) => (b && typeof b.text === "string" ? b.text : typeof b === "string" ? b : "")).filter(Boolean).join("\n")
  if (c && typeof c.text === "string") return c.text
  return ""
}

/** 只替换 content 里第一段文本的第一行，其余结构原样保留 */
function replaceFirstLineInContent(c, text) {
  if (typeof c === "string") {
    const line = firstLineOf(c)
    return text + c.slice(line.length)
  }
  if (Array.isArray(c)) {
    let done = false
    return c.map((b) => {
      if (done || !b || typeof b !== "object" || typeof b.text !== "string") return b
      done = true
      const line = firstLineOf(b.text)
      return { ...b, text: text + b.text.slice(line.length) }
    })
  }
  if (c && typeof c.text === "string") {
    const line = firstLineOf(c.text)
    return { ...c, text: text + c.text.slice(line.length) }
  }
  return c
}

/**
 * 这次请求里的 system 首行 —— 403 兜底重试拿它跟用户自己那句比：一样就不再白试一次。
 *
 * @param {unknown} bodyString
 * @returns {string}
 */
function systemFirstLineOf(bodyString) {
  if (typeof bodyString !== "string") return ""
  let json = null
  try {
    json = JSON.parse(bodyString)
  } catch {
    return ""
  }
  return firstLineInBody(json)
}




// ⚠ 不要用 TABLE（`DISPLAY_BY_SLOT`）当准入集合。
//   TABLE 是**对外展示目录**，不是「上游可用集合」：`app-auto` / `file-auto` /
//   `computer-auto` / `browser-auto` 这类旧真实槽位不在 TABLE 里，上游却仍然 200。
//   拿 TABLE 做 allowlist 会把它们本地 404 掉（0.2.21 的事故）。
//   准入只查 `isUnavailableModel`（明确不可用名单：0.4.0 起是 6 个 4130001 槽位），其余交给上游判。

/** 请求体里到底有没有指定模型（空 / null 的交回上游判） */
function hasModelId(value) {
  return value != null && String(value) !== ""
}

/**
 * 明确不可用的模型：**本地** 404，不出网、不 fallback。
 *
 * 只对 `isUnavailableModel` 命中名单的模型生效（0.4.0 起：claude/gpt/glm-5v-thinking/memory-compress 6 个）。
 * TABLE 外的旧真实槽位不归这里管 —— 它们照常出网，可用性由上游响应决定。
 *
 * 为什么是 404 而不是 401/500（AGENTS 坑 6）：
 *   · 401 会被宿主当登录问题，failover 到**每一个账号**；
 *   · 500 会被当可重试的上游故障，同一个请求连打 8 次（kimi-k2.5 的 5104002 现场）；
 *   · 404 只搁置这个模型，文案把用户引导回模型列表里**真实模型名**的条目。
 */
function modelUnavailableResponse(id) {
  const example = DISPLAY_BY_SLOT[DEFAULT_MODEL] ?? DEFAULT_MODEL
  return errorResponse(
    404,
    "model_unavailable",
    `模型「${String(id).slice(0, 120)}」已被标记为持续不可用（上游稳定失败），` +
      `这次请求没有发往上游。请在模型列表里重新选择一个真实模型名条目（例如 ${example}）。`,
  )
}

/** 从账号凭据里取模型网关要的四件套 */
function credsOf(auth) {
  const meta = auth?.metadata ?? {}
  return {
    openid: String(meta.openid ?? auth?.uid ?? ""),
    accessToken: String(auth?.access ?? auth?.key ?? ""),
    guid: String(meta.guid ?? ""),
    loginType: String(meta.loginType ?? "1"),
  }
}

export function loaderHook(input, options = {}) {
  return async (getAuth) => {
    const auth = await getAuth()
    const creds = credsOf(auth)
    if (!creds.accessToken || !creds.openid) {
      return {}
    }

    return {
      baseURL: BASE_V1,
      apiKey: "placeholder",
      fetch: async (target, init) => {
        // ⚠ 每次请求都现读开关：magpie 的 option() 本来就是现查的，改了立刻生效
        const firstLine = firstLineOption(input, options)
        const url = typeof target === "string" ? target : target instanceof URL ? target.href : target.url

        // 文生图（插件供图）：magpie 的 draw 把 /images/generations 打到插件的 baseURL 上。
        // 这条不走模型网关：转去 A2A vedas.image（src/marvis/image.mjs），返回 OpenAI images 形状。
        if (/\/images\/(?:generations|edits)\b/.test(url)) {
          return handleImageRequest(creds, init, url)
        }

        // 非补全请求（/models 之类）原样放行 —— 上游没有这个端点，交给上层兜底。
        // 三种补全协议都要进来：/chat/completions、/messages（Anthropic）、/responses，
        // 否则那两种协议下「每个请求都改写首行」等于空操作（issue #62）。
        if (!/\/(?:chat\/completions|messages|responses)\b(?!\/)/.test(url)) {
          return fetch(target, init)
        }

        /**
         * 发一次上游请求。**每次都重新签 uskey** —— 它是一次性的：
         * 403 兜底重试若复用上一次的 uskey，会直接撞风控（`risk_blocked`），
         * 看起来像另一个故障，排查时会被带偏。
         */
        // 设备级请求闸门（0.5.13）：同一设备最多 2 个在飞、5 秒内最多 2 次发起，超出排队 10 秒。
        const gateKey = creds.guid || creds.openid
        try {
          await requestGate.take(gateKey)
        } catch {
          return errorResponse(429, "request_busy", "同一设备的请求排队超时，请稍后再试或切换账号。", { "retry-after": "3" })
        }
        try {
        const callUpstream = async (payload) => {
          let headers
          try {
            // ⚠ uskey 必须与这次请求的身份字段严格对应：
            //   每次请求换一组 conversation/response id，model 取自请求体。
            // ⚠ 用**最终要发的 body**（payload）而不是原始 init.body：
            //   重试时 payload 里的 model 才是真正发出去的那个，归一也在这里一次做完。
            const requestMeta = requestIdentity(payload)
            requestMeta.qimeiFresh = qimeiFreshOption(input)
            requestMeta.qimeiFixed = qimeiFixedOption(options)
            headers = await llmHeaders(creds, requestMeta)
          } catch (err) {
            throw new HeaderUnavailable(err?.message ?? String(err))
          }
          // 保留调用方传的 stream / 业务体，只换鉴权头。
          // ⚠ 必须**按小写判重**：magpie 传进来的头是普通对象、键的大小写不固定
          //   （`user-agent` 与 `User-Agent` 同时存在时，Headers 会把两条**用逗号连起来**，
          //   于是上游收到 `magpie/0.1.4342, AsyncOpenAI/Python 2.32.0` —— 既不是官方 UA，
          //   也可能被当成伪造头触发 4100404 风控）。
          const oursLower = new Set(Object.keys(headers).map((k) => k.toLowerCase()))
          const merged = {}
          const incoming = init?.headers
          if (incoming && typeof incoming.forEach === "function" && !Array.isArray(incoming)) {
            // Headers 实例
            incoming.forEach((value, key) => {
              if (!oursLower.has(String(key).toLowerCase())) merged[key] = value
            })
          } else if (Array.isArray(incoming)) {
            for (const [key, value] of incoming) {
              if (!oursLower.has(String(key).toLowerCase())) merged[key] = value
            }
          } else {
            for (const [key, value] of Object.entries(incoming ?? {})) {
              if (!oursLower.has(String(key).toLowerCase())) merged[key] = value
            }
          }
          Object.assign(merged, headers)
          if (payload !== init?.body) {
            // body 变了，长度 / 压缩头必须去掉，让 fetch 重新算
            delete merged["content-length"]
            delete merged["Content-Length"]
            delete merged["content-encoding"]
            delete merged["Content-Encoding"]
          }
          return fetch(url, { ...init, body: payload, headers: merged })
        }

        /** 上游给流式响应时带的是 text/plain，但 body 是标准 SSE —— 归一化 content-type */
        // ⚠ 只在**请求本身要流式**时才改写（2026-12-30）：非流式请求上游回的是
        //   普通 application/json，把它标成 text/event-stream 会让严格客户端按 SSE 解析而报错。
        const wantsStream = () => Boolean(requestJson && requestJson.stream === true)
        const normalizeStreaming = (res) => {
          const ct = res.headers.get("content-type") ?? ""
          if (res.body && wantsStream() && !/event-stream/i.test(ct)) {
            const headers = new Headers(res.headers)
            headers.set("content-type", "text/event-stream; charset=utf-8")
            return new Response(res.body, { status: res.status, headers })
          }
          return res
        }

        /**
         * 把响应里的 `model` 换成**实际请求的模型**。
         *
         * 为什么：Marvis 上游对同一槽位回的 `model` 可能是 `"default"`（它只说「按默认路由答的」），
         * 宿主拿它和请求的模型名一比，就以为「被换成了别的模型」，在路由记录里标 swapped。
         * 实测内容仍来自请求的那个模型（旧版代理也是这么回显的），所以这里按 OpenCode /
         * OpenAI 兼容层的惯例回显请求名，既消掉误导提示，也不影响上游语义。
         *
         * 只替换 `"model":"default"` 这一种字面量，其余一律原样通过。
         * 按行缓冲：SSE 是按行切帧的，跨 chunk 断开的行先攒着，避免替换到半个 JSON。
         */
        const echoRequestedModel = (res, model, slot = "") => {
          if (!res.body || !model) return res
          const dec = new TextDecoder()
          const enc = new TextEncoder()
          // ⚠ 2026-12-30 收窄：不再拿全量 KNOWN_WIRE_MODELS 无条件替换。
          //   那样会把「上游真的换了模型」的信号一起抹掉（例：请求 hy4、上游回 hy4-flash，
          //   面板就再也看不到 swapped）。只在该字面量等于「本槽位应返回的模型」、
          //   请求名本身、占位符 default，或与请求/预期同家族时才改写。
          const expected = slot ? (SERVED_BY_SLOT[slot] ?? slot) : ""
          const shouldEcho = (found) =>
            found === "default" ||
            found === model ||
            (expected !== "" && found === expected) ||
            sameModelFamily(found, model) ||
            (expected !== "" && sameModelFamily(found, expected))
          // 同家族尾缀（official/external/h20…）也回显成请求的展示名：
          // 上游按节点返回不同尾缀，宿主拿它一比就标「换成了别的模型」（issue #33）。
          const familyRe = /"model"\s*:\s*"([^"]+)"/g
          const patch = (text) =>
            text.replace(familyRe, (whole, found) =>
              shouldEcho(found) ? `"model":${JSON.stringify(model)}` : whole,
            )
          // issue #43：上游 SSE 的 `data: [DONE]` 后面没有换行（正常的 OpenAI 流是 `\n\n`），
          // 原样透传后 okhttp-sse 等客户端收尾会报 `byteCount < 0: -1`。
          // 在这个结尾处把它补成完整事件（"\n\n"）再放出去。
          const ensureDoneTerminated = (text) => {
            if (!/(?:^|\n)data:\s*\[DONE\][ \t]*\n?$/.test(text)) return text
            if (text.endsWith("\n\n")) return text
            return text.endsWith("\n") ? text + "\n" : text + "\n\n"
          }
          let carry = ""
          const stream = new TransformStream({
            transform(chunk, ctrl) {
              carry += dec.decode(chunk, { stream: true })
              const cut = carry.lastIndexOf("\n")
              if (cut < 0) return
              const done = carry.slice(0, cut + 1)
              carry = carry.slice(cut + 1)
              ctrl.enqueue(enc.encode(ensureDoneTerminated(patch(done))))
            },
            flush(ctrl) {
              carry += dec.decode()
              if (carry) ctrl.enqueue(enc.encode(ensureDoneTerminated(patch(carry))))
            },
          })
          return new Response(res.body.pipeThrough(stream), {
            status: res.status,
            statusText: res.statusText,
            headers: res.headers,
          })
        }

        /**
         * 成功响应的统一收尾：回显展示名 + 写 `x-marvis-actual-model` + 打一行诊断日志。
         *
         * ⚠ 所有「把上游响应交给宿主」的出口都必须走这里 —— 包括 **403 兜底重试成功** 那条
         * （issue #34：dsh 那批请求正好走的重试分支，之前直接 `return retried`，
         * 既不改写也不打日志，宿主拿上游原名一比就标 swapped）。
         */
        const finalizeResponse = async (res) => {
          if (!res || !res.ok) return res
          const wire = (requestJson && typeof requestJson.model === "string" && requestJson.model) || null
          const shown = wire ? (DISPLAY_BY_SLOT[wire] ?? canonicalModelId(wire)) : null
          const actualModel = String(res.headers.get("marvis-actual-model") || "").trim()
          if (actualModel && wire && actualModel !== wire) {
            try {
              console.error(
                sameModelFamily(actualModel, wire)
                  ? `[marvis] 实际落点（同族）：${wire} → ${actualModel}`
                  : `[marvis] 实际落点：${wire} → ${actualModel}`,
              )
            } catch { /* 没有 console 就算了 */ }
          }
          let out = echoRequestedModel(normalizeStreaming(res), shown || wire, wire || "")
          if (packedThisRequest) {
            // issue #45 响应侧拆包：别名 tool_call（invoke_mcp_tool）→ 原工具名 + 原参数
            try {
              const ct = out.headers.get("content-type") ?? ""
              if (/event-stream/i.test(ct) && out.body) {
                out = new Response(out.body.pipeThrough(createUnpackStream()), {
                  status: out.status, statusText: out.statusText, headers: out.headers,
                })
              } else {
                const raw = await out.text()
                let parsed = null
                try { parsed = JSON.parse(raw) } catch { /* 不是 JSON 原样放回 */ }
                out = parsed && unpackToolCallsInJson(parsed)
                  ? new Response(JSON.stringify(parsed), { status: out.status, statusText: out.statusText, headers: out.headers })
                  : new Response(raw, { status: out.status, statusText: out.statusText, headers: out.headers })
              }
            } catch { /* 拆包失败不影响主流程：按原样返回 */ }
          }
          const sameFamily = Boolean(actualModel && wire) && sameModelFamily(actualModel, wire)
          const familyDisplay = sameFamily ? displayForFamily(actualModel) : null
          const shownActual = actualModel
            ? (sameFamily ? (familyDisplay || shown || wire) : actualModel)
            : (familyDisplay || shown || wire || "")
          if (!shownActual) {
            // 静默出口会让人以为「没生效」：留一行日志，至少可见（issue #34）
            try {
              console.error(`[marvis] hdr skip: 拿不到模型名 wire=${wire} upstream=${actualModel || "-"}`)
            } catch { /* 没有 console 就算了 */ }
            return out
          }
          try {
            const hs = new Headers(out.headers)
            hs.set("x-marvis-actual-model", shownActual)
            if (actualModel && shownActual !== actualModel) hs.set("x-marvis-upstream-model", actualModel)
            try {
              // 默认只在「有意义」时打一行：上游落点与请求名不同（同族改写或真换模型）。
              // 每条请求都打太吵（issue #34 的建议）；要看全量就设 MARVIS_DEBUG_HDR=1。
              const verbose = process.env.MARVIS_DEBUG_HDR === "1"
              const interesting = Boolean(actualModel) && actualModel !== wire
              if (verbose || interesting) {
                const streaming = /text\/event-stream/i.test(res.headers.get("content-type") || "")
                console.error(
                  "[marvis] hdr " +
                    JSON.stringify({ wire, upstream: actualModel || null, shown: shownActual, sameFamily, streaming }),
                )
              }
            } catch { /* 没有 console 就算了 */ }
            return new Response(out.body, { status: out.status, statusText: out.statusText, headers: hs })
          } catch {
            return out
          }
        }

        // ⚠ 旧路由里模型 ID 是数组下标 `"0"…"7"`，上游只认槽位名。
        //   在这里做一次归一，旧路由不改配置也能继续用。
        let body = init?.body
        /** 改写前的原始请求体 —— 403 诊断要靠它判断上游拦的是哪句身份声明（body 可能已被改写） */
        const originalBody = typeof body === "string" ? body : ""
        /** @type {string | null} 命中「明确不可用」名单的模型 ID */
        let unavailableModel = null
        /** 解析后的请求体 —— 403 兜底重试要用它重建 body */
        let requestJson = null
        /** 本次请求是否把 tools 打包成了 [1 原生 + 1 别名]（issue #45 的 tools ≥3 → 403） */
        let packedThisRequest = false
        /** 归一后的原始工具列表（打包前）—— 403 时文本桥接要用它写工具说明 */
        let originalTools = null
        /** 未改动过的原始请求体（0.5.13 官方 system 兜底重试用） */
        let originalJson = null
        /** 原始 system 首行（403 兜底链判断是否已换过句） */
        let systemFirstLine = ""
        /** 本次请求是否在本地做过首行黑名单清洗 */
        let firstLineCleaned = false
        if (typeof body === "string") {
          let json = null
          try {
            json = JSON.parse(body)
          } catch {
            /* 不是 JSON 就原样转发 */
          }
          if (json && typeof json === "object") {
            requestJson = json
            try { originalJson = JSON.parse(JSON.stringify(json)) } catch { originalJson = json }
            systemFirstLine = systemFirstLineOf(originalBody)
            let changed = false
            const canonical = canonicalModelId(json.model)
            if (canonical === IMAGE_SLOT) {
              return errorResponse(404, "model_unavailable", `${IMAGE_SLOT} 是图像生成模型：请在 magpie 的「图像生成」里选它，不要用于对话。`)
            }
            if (canonical !== json.model) {
              json.model = canonical
              changed = true
            }
            if (hasModelId(json.model) && isUnavailableModel(json.model)) {
              unavailableModel = String(json.model)
            }
            if (unavailableModel === null) {
              const tools = normalizeTools(json.tools)
              if (tools !== json.tools) {
                json.tools = tools
                changed = true
              }
              if (Array.isArray(json.tools) && json.tools.length > 0) originalTools = json.tools.slice()
              if (firstLine.toolsPack !== false && Array.isArray(json.tools) && json.tools.length >= PACK_THRESHOLD) {
                const packed = packTools(json.tools)
                if (packed.packed) {
                  json.tools = packed.tools
                  packedThisRequest = true
                  changed = true
                  if (repackHistory(json, packed.packedNames)) changed = true
                }
              }
              try {
                const messages = await normalizeMessages(json.messages)
                if (messages !== json.messages) {
                  json.messages = messages
                  changed = true
                }
              } catch (err) {
                if (err instanceof InvalidImageError) {
                  return errorResponse(400, "invalid_image", `图片输入无效：${err.message}`)
                }
                throw err
              }
              // 本地首行清洗只在「不会做发送前折叠」时执行：默认折叠会把原 system 顶到
              // DEEPEN_PREFIX 之后并完整保留内容，此时不改写用户原文。
              if (
                firstLine.sanitize !== false &&
                firstLine.mode !== "always" &&
                firstLine.systemToUser === false
              ) {
                const cleaned = sanitizeBlockedFirstLine(json, firstLine.text)
                if (cleaned !== json) {
                  json = cleaned
                  requestJson = cleaned
                  changed = true
                  firstLineCleaned = true
                  systemFirstLine = firstLine.text
                }
              }
              if (firstLine.mode === "always") {
                const next = withFirstLineInBody(json, firstLine.text)
                if (next !== json) {
                  json = next
                  requestJson = next
                  changed = true
                  systemFirstLine = firstLine.text
                }
              }
            }
            // ③ 0.5.12：发送前就把 system 折成 user（默认路径）。
            if (firstLine.systemToUser !== false && unavailableModel === null) {
              const folded = foldSystemToUser(json)
              if (folded !== json) {
                json = folded
                requestJson = folded
                changed = true
              }
            }
            if (changed) body = JSON.stringify(json)
            if (firstLineCleaned) {
              try { console.error("[marvis] 首行命中上游黑名单，已本地替换为通用句（未发 403 请求）") } catch {}
            }
          }
        }

        // 明确不可用模型：本地 404，一次 fetch 都不发
        if (unavailableModel !== null) {
          return modelUnavailableResponse(unavailableModel)
        }

        // 同签名 60 秒内已被判 403 content_filter：本地直接回，不再打上游（issue #32 的 33 连打）
        const blockSig = `${body ? String(body).length : 0}:${hashText(originalBody || body || "")}`
        if (blockSigEnabled()) {
          const nowMs = Date.now()
          for (const [k, v] of blockedSignatures) if (nowMs - (v?.at ?? v) > BLOCKED_SIG_TTL_MS) blockedSignatures.delete(k)
          const cached = blockedSignatures.get(blockSig)
          if (cached) {
            const lastFallback = cached.fallback || "unknown"
            const cachedHadSystem = cached.hadSystem !== false
            return errorResponse(
              403,
              "content_filtered",
              contentFilterHint(lastFallback, cachedHadSystem) +
                `\n\n上游原文：（同一请求 60 秒内已被判 403，本地短路，未再请求上游；上次兜底：${lastFallback}）\n兜底：skipped`,
            )
          }
        }

        let response
        try {
          response = await callUpstream(body)
        } catch (err) {
          if (err instanceof HeaderUnavailable) {
            return errorResponse(503, "header_unavailable", `请求头构造失败：${err.message}`)
          }
          return errorResponse(503, "upstream_unreachable", `连不上 Marvis 网关：${err?.message ?? err}`)
        }

        if (response.ok) {
          return finalizeResponse(response)
        }

        // —— 错误分流：只读 **错误** 的 body（成功响应绝不读，见文件头 ⚠）——
        let text = ""
        try {
          text = await response.clone().text()
        } catch {
          /* 读不出来就按状态码判 */
        }

        // 额度耗尽：上游 402 + 3000001「用户名下token不足」。
        // 同样必须是 429 —— 402 的语义是「客户端该付费」，magpie 会把它当终态直接甩给用户，
        // 既不换账号也不重试，等于这个 provider 在这一刻废了。
        if (response.status === 402 || /3000001|token\s*不足|额度不足/i.test(text)) {
          return errorResponse(
            429,
            "quota_exhausted",
            "这个 Marvis 账号今天的令牌额度已用完（上游 402 / 3000001），已交给宿主换下一个账号。",
          )
        }

        if (AUTH_EXPIRED.test(text) || response.status === 401) {
          return errorResponse(401, "sign_in_expired", "Marvis 登录态已过期，请重新登录。", {
            "X-Magpie-Sign-In": "expired",
          })
        }
        if (RISK_BLOCK.test(text)) {
          // ⚠ 必须是 429 不能是 503：magpie 把 5xx 当「整个 provider 挂了」并做冷却，
          //   会让同一 provider 下的其它还有额度的账号一起被停用。
          //   4xx 才会被当成「这个账号这次不行」，按路由换下一个账号。
          //   风控本身是设备/出口级的，换账号多半也没用，但至少不会连坐。
          //
          // 0.5.13：不再做本地分级冷却（10→120 分钟）——冷却锁的是账号而风控是设备级，
          //   上游恢复后本地还锁着；改由设备级闸门压并发 + 这里直接 fail-fast 429。
          return errorResponse(
            429,
            "risk_blocked",
            "上游风控拦截（4100404）：Marvis 按设备指纹和出口 IP 判的风控，"
              + "不是登录失效、也不是密钥错。"
              + "偶发一次交给宿主重试即可；如果连续每次都是这句，说明这台机器或出口 IP 被盯上了 —— "
              + "停几分钟别并发打，或换个网络出口。同一设备上的多个账号会一起被拦，换账号无效。"
              + `原始返回：${text.slice(0, 300)}`,
            { "retry-after": "3" },
          )
        }
        if (MODEL_ISSUE.test(text) || response.status === 404) {
          // 模型级错误 → 404，只搁置这个模型，不打死账号（AGENTS 坑 6）
          return errorResponse(404, "model_unavailable", `该模型在当前账号不可用：${text.slice(0, 300)}`)
        }
        // ⚠ 403 +「非法请求」一律按内容过滤处理，**不再看是否命中已知指纹**。
        //   理由：上游的指纹在持续扩大（英文 → 中文 → 还没见过的写法），按指纹判定永远漏；
        //   而 403 + 这个组合目前只出现在内容过滤上（模型无权限是 400「无效模型id」）。
        //   宁可多给一句「进群」，也不要把人甩回宿主那句「API 密钥无效」。
        if (response.status === 403 && /非法请求|permission_error/i.test(text)) {
          const hadSystem = originalJson ? hasRewritableSystem(originalJson) : false
          const sentHasSystem = requestJson ? hasRewritableSystem(requestJson) : false
          let fallback = hadSystem ? "none" : "not_applicable"

          // A. 0.5.16 工具文本桥接最优先：去掉 tools，把工具说明写进 user，响应侧还原 tool_calls
          if (firstLine.toolsBridge !== false && Array.isArray(originalTools) && originalTools.length > 0 && (requestJson || originalJson)) {
            const bridged = buildToolBridgeBody(requestJson || originalJson, originalTools, OFFICIAL_SYSTEM_FALLBACK)
            if (bridged) {
              try {
                const r2 = await callUpstream(JSON.stringify(bridged))
                if (r2.ok) {
                  try {
                    const wants = Boolean(requestJson && requestJson.stream === true)
                    const wrapped = await wrapBridgedResponse(r2, wants, String(bridged.model || ""))
                    try { console.error("[marvis] 403 工具文本桥接重试成功 fallback=tool_bridge") } catch {}
                    return finalizeResponse(wrapped)
                  } catch { fallback = "tool_bridge_parse_failed" }
                } else {
                  fallback = "tool_bridge_still_blocked"
                  try { await r2.body?.cancel?.() } catch {}
                }
              } catch { fallback = "tool_bridge_failed" }
            }
          }

          // B. 首行三级链 + 官方模板第四级（仅在工具桥接未接手时）
          if (fallback === "none" || fallback === "not_applicable") {
            // ① blocked：换兜底首行重试一次
            if (firstLine.mode === "blocked" && sentHasSystem && systemFirstLine !== firstLine.text && systemFirstLine !== firstLine.retryText) {
              const next = withFirstLineInBody(requestJson, firstLine.retryText)
              if (next !== requestJson) {
                try {
                  const r = await callUpstream(JSON.stringify(next))
                  if (r.ok) {
                    try { console.error("[marvis] 403 重试成功 fallback=retried") } catch {}
                    return finalizeResponse(normalizeStreaming(r))
                  }
                } catch {}
                fallback = "retried_still_blocked"
              }
            }
            // ② always：自写首行被拦，换另一句通用首行再试
            if (firstLine.mode === "always" && firstLine.fallback && sentHasSystem) {
              const alt = alternativeFirstLine(firstLine)
              if (alt) {
                const next = withFirstLineInBody(requestJson, alt)
                if (next !== requestJson) {
                  try {
                    const r = await callUpstream(JSON.stringify(next))
                    if (r.ok) {
                      try { console.error("[marvis] 403 重试成功 fallback=retried") } catch {}
                      return finalizeResponse(normalizeStreaming(r))
                    }
                  } catch {}
                  fallback = "retried_still_blocked"
                }
              }
            }
            // ③ system 降级为 user
            if (requestJson) {
              const converted = systemToUserBody(requestJson)
              if (converted !== requestJson) {
                try {
                  const r2 = await callUpstream(JSON.stringify(converted))
                  if (r2.ok) {
                    try { console.error("[marvis] 403 降级 system→user 重试成功 fallback=retried_system_to_user") } catch {}
                    return finalizeResponse(normalizeStreaming(r2))
                  }
                  fallback = "retried_system_to_user_still_blocked"
                } catch { fallback = "system_to_user_failed" }
              }
            }
            // ④ 官方 system 模板兜底（用未改动过的 originalJson）
            if (firstLine.officialFallback && originalJson) {
              const withOfficial = withOfficialSystemFallback(originalJson, OFFICIAL_SYSTEM_FALLBACK)
              if (withOfficial !== originalJson) {
                try {
                  const r3 = await callUpstream(JSON.stringify(withOfficial))
                  if (r3.ok) {
                    try { console.error("[marvis] 403 官方 system 兜底重试成功 fallback=official_system") } catch {}
                    return finalizeResponse(normalizeStreaming(r3))
                  }
                  try { const t3 = await r3.clone().text().catch(() => ""); if (t3) text = t3 } catch {}
                  fallback = "official_system_still_blocked"
                } catch { fallback = "official_system_failed" }
              }
            }
          }
          if (blockSigEnabled()) blockedSignatures.set(blockSig, { at: Date.now(), fallback, hadSystem })
          const upstreamSnippet = text.replace(/\s+/g, " ").slice(0, 200)
          if (blockSigEnabled() && !loggedSigs.has(blockSig)) {
            loggedSigs.add(blockSig)
            try { console.error(`[marvis] 403 非法请求 fallback=${fallback} body=${upstreamSnippet}`) } catch {}
          }
          const retryable = process.env.MARVIS_403_RETRYABLE === "1" || process.env.MARVIS_403_RETRYABLE === "true"
          return errorResponse(
            retryable ? 429 : 403,
            retryable ? "content_filtered_retryable" : "content_filtered",
            contentFilterHint(fallback, hadSystem) +
              `\n\n上游原文：${upstreamSnippet}` +
              `\n兜底：${fallback}` +
              (retryable ? "\n（按 MARVIS_403_RETRYABLE 当作临时状态返回 429，建议 60 秒后重试）" : ""),
            retryable ? { "retry-after": "60" } : {},
          )
        }
        // 上游「输入太长」：**必须转成 5xx**，否则宿主把它当客户端错误直接回给对话，
        // 不会换下一家。实测同一份 49 万 tokens 的请求，上一发 200、这一发
        // `400 max input token error`，说明上限是按后端节点浮动的，不是固定窗口 ——
        // 所以正确的处理是「这家这发接不住，换一家」，而不是报错给用户。
        if (looksLikeContextOverflow(text)) {
          // 0.5.13：输入 + 输出预算超过上下文容量。先降输出预算重试一次（救临界的长对话）；
          // 还是不行才 502 —— 宿主会换下一个 provider。
          const srcJson = requestJson || originalJson
          const reduced = srcJson ? withReducedOutputBudget(srcJson) : null
          if (reduced) {
            let r2 = null
            try {
              r2 = await callUpstream(JSON.stringify(reduced))
            } catch {
              r2 = null
            }
            if (r2 && r2.ok) {
              try {
                const cut = OUTPUT_BUDGET_FIELDS.filter((f) => reduced[f] !== undefined).map((f) => `${f}=${reduced[f]}`).join(" ")
                console.error(`[marvis] 上下文超限（3000100）：降输出预算重试成功 ${cut}`)
              } catch { /* 无 console */ }
              return finalizeResponse(normalizeStreaming(r2))
            }
          }
          return errorResponse(
            502,
            "context_overflow",
            "Marvis 这一发拒收：输入历史 + 输出预算超过模型上下文容量（3000100 / max input token，上限按后端节点浮动）。"
              + (reduced ? "已自动降低输出预算重试一次仍被拒；" : "请求里没有可再降低的输出预算；")
              + "请缩短历史消息或调小 max_tokens / max_completion_tokens。"
              + "已交给宿主换下一个 provider。原始返回：" + text.slice(0, 200),
          )
        }
        // 上游「瞬时不合法参数」：同一份报文换个账号/重发就 200。
        // 2026-12-30 社区实测（Gyl1219 hub）：11 个账号对同一报文重放，11/11 全 200，
        // 说明 3000101 不是报文错，是账号侧抖动。当硬错误透出，宿主会直接判死、不换号，
        // 所以这里转成 503，让宿主换下一个账号重试。
        if (/"code"\s*:\s*3000101\b/.test(text)) {
          return errorResponse(
            503,
            "upstream_transient_invalid_parameter",
            "Marvis 这一发回了 3000101 invalid parameter（实测属瞬时抖动，换账号重放即 200）；"
              + "已交给宿主换下一个账号重试。原始返回：" + text.slice(0, 200),
          )
        }
        // 其余原样透出
        return new Response(text || null, {
          status: response.status,
          headers: response.headers,
        })
        } finally {
          requestGate.release(gateKey)
        }
      },
    }
  }
}

export { DEFAULT_MODEL, credsOf }
import { randomUUID, createHash } from "node:crypto"

/**
 * 从 magpie 传进来的 init.body 里取 model，并生成一组会话身份。
 * uskey 的 bus_info 要用它，所以每次请求都必须重算，不能复用。
 */
function requestIdentity(bodyText) {
  // 归一在这里一次做完（等价于 zuanyhuan-sudo/magpie-marvis-fix 的 payloadModel 写法）：
  // 解析出的 model 直接过 canonicalModelId，后面 body 与 bus_info 用的都是这个值。
  let model = DEFAULT_MODEL
  try {
    const text = typeof bodyText === "string" ? bodyText : ""
    if (text) {
      const body = JSON.parse(text)
      if (typeof body?.model === "string" && body.model) model = body.model
    }
  } catch {
    /* 解析不了就用默认值 */
  }
  const id = randomUUID().replace(/-/g, "")
  return {
    scene: "agent_chat",
    agentTag: "main",
    conversationId: "conv_" + id,
    responseId: "resp_" + id,
    // ⚠ 必须归一：这个值会进 `Ual-Access-MarvisExt` 里的 bus_info，
    //   而上游要求 **bus_info.model 与请求体 model 一字不差**，否则 403 4100404。
    //   请求体的 model 在下面会被 `canonicalModelId()` 替换（如 main-auto →
    //   deepseek-v4.1-flash-external），这里不跟着归一就会对不上：
    //   实测 `marvis/main-auto` 稳定 403，正是这个原因。
    model: canonicalModelId(model),
  }
}
