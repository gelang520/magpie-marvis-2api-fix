import test from "node:test"
import assert from "node:assert/strict"
import { spawnSync } from "node:child_process"
import { mkdtempSync, readFileSync, writeFileSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

test("service startup preserves OAuth, NAS and other provider records byte for byte", () => {
  const dir = mkdtempSync(join(tmpdir(), "marvis-preserve-"))
  try {
    const auth = JSON.stringify({ marvis: { access: "offline-a", metadata: { loginType: "1" } }, "marvis#wx": { access: "offline-b", metadata: { loginType: "2" } }, "marvis#nas": { access: "offline-c", metadata: { loginType: "6" } }, other: { access: "offline-d" } })
    const logins = JSON.stringify(["marvis", "marvis#wx", "marvis#nas", "other"].map(home => ({ home, on: true })))
    writeFileSync(join(dir, "plugin-auth.json"), auth)
    writeFileSync(join(dir, "logins.json"), logins)
    const script = `
      delete process.env.NODE_TEST_CONTEXT
      delete process.env.MAGPIE_EXE
      const { startQimeiService } = await import(${JSON.stringify(new URL("../src/ui/qimei-service.mjs", import.meta.url).href)})
      const server = startQimeiService({ port: 0 })
      await new Promise(resolve => setTimeout(resolve, 3400))
      await new Promise(resolve => server.close(resolve))
    `
    const result = spawnSync(process.execPath, ["--input-type=module", "-e", script], { env: { ...process.env, MAGPIE_CONFIG: dir }, timeout: 10000, encoding: "utf8" })
    assert.equal(result.status, 0, result.stderr)
    assert.equal(readFileSync(join(dir, "plugin-auth.json"), "utf8"), auth)
    assert.equal(readFileSync(join(dir, "logins.json"), "utf8"), logins)
  } finally { rmSync(dir, { recursive: true, force: true }) }
})
