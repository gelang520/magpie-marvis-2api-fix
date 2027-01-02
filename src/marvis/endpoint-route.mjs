import { createHash } from "node:crypto"

const TTL_MS = 30 * 60 * 1000
const MAX_ENTRIES = 512

function keyOf(creds, model, url) {
  return createHash("sha256").update(JSON.stringify([new URL(url).origin, creds.openid, creds.guid, creds.loginType, creds.accessToken, model])).digest("hex")
}

export function endpointName(url) {
  return /\/messages\/?$/.test(new URL(url).pathname) ? "messages" : "chat"
}

export function endpointUrl(url, endpoint) {
  const parsed = new URL(url)
  parsed.pathname = parsed.pathname.replace(/\/(?:chat\/completions|messages)\/?$/, endpoint === "messages" ? "/messages" : "/chat/completions")
  return parsed.href
}

export function createEndpointRoutes(now = Date.now) {
  const successful = new Map()
  return {
    get(creds, model, url) {
      const key = keyOf(creds, model, url)
      const record = successful.get(key)
      if (!record || now() - record.at >= TTL_MS) {
        successful.delete(key)
        return null
      }
      return record.endpoint
    },
    remember(creds, model, url) {
      const key = keyOf(creds, model, url)
      successful.delete(key)
      if (successful.size >= MAX_ENTRIES) successful.delete(successful.keys().next().value)
      successful.set(key, { endpoint: endpointName(url), at: now() })
    },
    forget(creds, model, url) {
      successful.delete(keyOf(creds, model, url))
    },
  }
}

export const endpointRoutes = createEndpointRoutes()
