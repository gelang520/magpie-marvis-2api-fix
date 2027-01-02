import test from "node:test"
import assert from "node:assert/strict"
import { createEndpointRoutes } from "../src/marvis/endpoint-route.mjs"

const URL = "https://example.invalid/v1/messages"
const AUTH = { openid: "offline", accessToken: "offline-token", guid: "offline-device", loginType: "1" }

test("learned endpoints expire after thirty minutes", () => {
  let now = 0
  const routes = createEndpointRoutes(() => now)
  routes.remember(AUTH, "model", URL)
  assert.equal(routes.get(AUTH, "model", URL), "messages")
  now = 30 * 60 * 1000
  assert.equal(routes.get(AUTH, "model", URL), null)
})

test("endpoint memory is bounded and distinct origins remain isolated", () => {
  const routes = createEndpointRoutes(() => 0)
  for (let n = 0; n < 513; n += 1) routes.remember(AUTH, `model-${n}`, URL)
  assert.equal(routes.get(AUTH, "model-0", URL), null)
  assert.equal(routes.get(AUTH, "model-512", URL), "messages")
  assert.equal(routes.get(AUTH, "model-512", "https://other.invalid/v1/messages"), null)
})
