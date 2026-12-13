import assert from "node:assert/strict";
import { test } from "node:test";
import { createServer } from "node:http";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";

import { parseAccounts } from "../lib/credentials.mjs";
import { cpaAuthFile } from "../lib/cpa-export.mjs";
import {
  CODEX_BASE,
  clearCodexRuntimeState,
  invalidateRotationCache,
  isWebOnlyToken,
  poolFetch,
  probeAccountImageQuota,
  renewAccount,
  rotateAccountsForTest,
  verifyAccessToken,
} from "../lib/codex-pool.mjs";
import { startAutoRefresh } from "../lib/auto-refresh.mjs";
import { executeWebTextGeneration } from "../lib/chatgpt-web-text.mjs";
import { createGuiService } from "../lib/gui-service.mjs";
import { proxyFetch } from "../lib/http-proxy.mjs";
import { runBatch } from "../lib/importer.mjs";
import { accountSlotTag } from "../lib/pool-connection.mjs";
import { listPool, upsertPool } from "../lib/pool-vault.mjs";
import { createWebOAuthFlow } from "../lib/web-oauth.mjs";

const execFileAsync = promisify(execFile);

function b64(obj) {
  return Buffer.from(JSON.stringify(obj)).toString("base64url");
}

function makeJwt(claims) {
  return [b64({ alg: "RS256", typ: "JWT" }), b64(claims), "sig_v073"].join(".");
}

function makeCodexJwt(email, offsetSec = 7200, extra = {}) {
  return makeJwt({
    iat: Math.floor(Date.now() / 1000) - 60,
    exp: Math.floor(Date.now() / 1000) + offsetSec,
    client_id: "app_EMoamEEZ73f0CkXaXp7hrann",
    "https://api.openai.com/profile": { email },
    "https://api.openai.com/auth": {
      chatgpt_account_id: "acct_codex_v073",
      chatgpt_plan_type: "plus",
    },
    ...extra,
  });
}

test("P0-1: proxyFetch rejects stream promptly when upstream closes mid-chunk without end", async () => {
  const upstream = createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "text/event-stream", "Transfer-Encoding": "chunked" });
    res.write("data: hello\n\n");
    setTimeout(() => {
      res.socket.destroy();
    }, 30);
  });
  await new Promise((r) => upstream.listen(0, "127.0.0.1", r));
  const { port } = upstream.address();

  const proxy = createServer((req, res) => {
    const reqOpts = new URL(req.url);
    const pReq = createServer;
    void pReq;
    import("node:http").then(({ request }) => {
      const out = request({
        host: reqOpts.hostname,
        port: reqOpts.port,
        path: reqOpts.pathname,
        method: req.method,
      }, (pRes) => {
        res.writeHead(pRes.statusCode, pRes.headers);
        pRes.on("data", (c) => res.write(c));
        pRes.on("close", () => res.socket.destroy());
      });
      out.end();
    });
  });
  await new Promise((r) => proxy.listen(0, "127.0.0.1", r));
  const proxyPort = proxy.address().port;

  try {
    const response = await proxyFetch(`http://127.0.0.1:${port}/stream`, {}, {
      proxy: `http://127.0.0.1:${proxyPort}`,
      timeoutMs: 5000,
    });
    assert.equal(response.status, 200);
    await assert.rejects(async () => {
      const reader = response.body.getReader();
      while (true) {
        const { done } = await reader.read();
        if (done) break;
      }
    }, /中断|aborted|closed|terminated/i);
  } finally {
    upstream.close();
    proxy.close();
  }
});

test("P0-2: importer never burns RT on transient 503 verify failure and persists rotated RT before second verify", async () => {
  const liveAt = makeCodexJwt("keep@example.com", 7200);
  const expiredAt = makeCodexJwt("rotate@example.com", -300);
  const newAt = makeCodexJwt("rotate@example.com", 7200);

  let refreshCountForKeep = 0;
  const saved = [];
  const res = await runBatch({
    file: "cpa.json",
    consent: true,
    read: async () => JSON.stringify([
      { type: "codex", email: "keep@example.com", access_token: liveAt, refresh_token: "rt_keep_untouched" },
      { type: "codex", email: "rotate@example.com", access_token: expiredAt, refresh_token: "rt_old_rotate" },
    ]),
    refreshOAuth: async ({ refreshToken }) => {
      if (refreshToken === "rt_keep_untouched") {
        refreshCountForKeep++;
        throw new Error("must not burn RT on 503");
      }
      return { accessToken: newAt, refreshToken: "rt_new_rotated_must_save", idToken: "id_new" };
    },
    verifyToken: async (tok) => {
      if (tok === liveAt) return { accepted: false, status: 503, reason: "status_503" };
      // Second verify fails transiently even after RT rotation
      return { accepted: false, status: 502, reason: "status_502" };
    },
    savePool: async (rec) => { saved.push(rec); },
  });

  assert.equal(refreshCountForKeep, 0, "transient 503 must not rotate RT");
  assert.equal(saved.length, 1, "rotated RT must be persisted even when post-refresh verify fails");
  assert.equal(saved[0].email, "rotate@example.com");
  assert.equal(saved[0].refreshToken, "rt_new_rotated_must_save");
  assert.equal(res.failed.length, 2);
});

test("P0-2: renewAccount re-reads vault to avoid replaying rotated RT from stale snapshots and deduplicates across proxy values", async () => {
  const oldAt = makeCodexJwt("race@example.com", -60);
  const freshAt = makeCodexJwt("race@example.com", 7200);
  let refreshCalls = 0;
  let stored = {
    email: "race@example.com",
    password: "",
    totp: "",
    accessToken: oldAt,
    refreshToken: "rt_v1",
  };
  const staleSnapshot = { ...stored };

  // Two concurrent callers with DIFFERENT proxy strings must share one in-flight renewal
  const [r1, r2] = await Promise.all([
    renewAccount(staleSnapshot, {
      proxy: "",
      load: async () => [stored],
      save: async (rec) => { stored = rec; },
      refreshOAuth: async ({ refreshToken }) => {
        refreshCalls++;
        assert.equal(refreshToken, "rt_v1");
        await new Promise((r) => setTimeout(r, 25));
        return { accessToken: freshAt, refreshToken: "rt_v2", idToken: "" };
      },
      verify: async () => ({ accepted: true, status: 200 }),
    }),
    renewAccount(staleSnapshot, {
      proxy: "http://127.0.0.1:7890",
      load: async () => [stored],
      save: async (rec) => { stored = rec; },
      refreshOAuth: async () => {
        refreshCalls++;
        throw new Error("duplicate concurrent refresh");
      },
      verify: async () => ({ accepted: true, status: 200 }),
    }),
  ]);
  assert.equal(refreshCalls, 1);
  assert.equal(r1.refreshToken, "rt_v2");
  assert.equal(r2.refreshToken, "rt_v2");

  // Subsequent caller holding the old stale snapshot must read latest vault record instead of replaying rt_v1
  const r3 = await renewAccount(staleSnapshot, {
    load: async () => [stored],
    save: async (rec) => { stored = rec; },
    refreshOAuth: async () => {
      refreshCalls++;
      throw new Error("stale snapshot must not replay rt_v1");
    },
    verify: async () => ({ accepted: true, status: 200 }),
  });
  assert.equal(refreshCalls, 1);
  assert.equal(r3.accessToken, freshAt);
  assert.equal(r3.refreshToken, "rt_v2");
});

test("P0-3: isWebOnlyToken prioritizes client_id and cpaAuthFile supports migration mode + planType", () => {
  const webWithAcctId = makeJwt({
    exp: Math.floor(Date.now() / 1000) + 3600,
    client_id: "app_2SKx67EdpoN0G6j64rFvigXD",
    "https://api.openai.com/auth": { chatgpt_account_id: "acct_web_should_stay_web" },
  });
  const codexWithoutAcctId = makeJwt({
    exp: Math.floor(Date.now() / 1000) + 3600,
    client_id: "app_EMoamEEZ73f0CkXaXp7hrann",
    "https://api.openai.com/profile": { email: "codex@example.com" },
  });
  assert.equal(isWebOnlyToken(webWithAcctId), true);
  assert.equal(isWebOnlyToken(codexWithoutAcctId), false);

  const rec = {
    email: "plus@example.com",
    accessToken: codexWithoutAcctId,
    refreshToken: "rt_mig_123",
    idToken: makeJwt({ "https://api.openai.com/auth": { chatgpt_account_id: "acct_from_id", chatgpt_plan_type: "plus" } }),
    planType: "plus",
  };
  const defaultOut = cpaAuthFile(rec);
  assert.equal(defaultOut.refresh_token, "");
  assert.equal(defaultOut.plan_type, "plus");
  assert.equal(defaultOut.account_id, "acct_from_id");

  const migrationOut = cpaAuthFile(rec, { includeRefreshToken: true });
  assert.equal(migrationOut.refresh_token, "rt_mig_123");
  assert.equal(migrationOut.id_token, rec.idToken);
});

test("P1-1: upsertPool merges fields instead of wiping password/TOTP/refreshToken or overwriting newer RT with old backup", async () => {
  const dir = await mkdtemp(join(tmpdir(), "magpie-vault-merge-"));
  try {
    const newerAt = makeCodexJwt("merge@example.com", 7200);
    const olderAt = makeCodexJwt("merge@example.com", 1800);
    await upsertPool({
      email: "merge@example.com",
      password: "secret_password",
      totp: "JBSWY3DPEHPK3PXP",
      accessToken: newerAt,
      refreshToken: "rt_newer",
      planType: "plus",
    }, { root: dir });

    // Importing a passwordless/RT-less CPA export must NOT wipe password, TOTP, refreshToken, or planType
    await upsertPool({
      email: "merge@example.com",
      password: "",
      totp: "",
      accessToken: newerAt,
      authType: "oauth",
    }, { root: dir });
    let rows = await listPool({ root: dir });
    assert.equal(rows[0].password, "secret_password");
    assert.equal(rows[0].totp, "JBSWY3DPEHPK3PXP");
    assert.equal(rows[0].refreshToken, "rt_newer");
    assert.equal(rows[0].planType, "plus");

    // Importing an older backup with an older access_token + older RT must NOT overwrite newer RT
    await upsertPool({
      email: "merge@example.com",
      password: "",
      totp: "",
      accessToken: olderAt,
      refreshToken: "rt_older_backup",
    }, { root: dir });
    rows = await listPool({ root: dir });
    assert.equal(rows[0].refreshToken, "rt_newer");
    assert.equal(rows[0].accessToken, newerAt);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("P1-2: GUI /ui rejects Sec-Fetch-Dest image probes and session eviction never aborts a running import", async () => {
  let jobAborted = false;
  let releaseJob;
  const service = createGuiService({
    port: 0,
    sessionFile: false,
    poolRead: async () => [],
    batch: async ({ signal }) => {
      signal.addEventListener("abort", () => { jobAborted = true; });
      await new Promise((r) => { releaseJob = r; });
      return { total: 1, added: 0, reused: 0, failed: [], duplicates: 0 };
    },
  });
  const { port } = await service.listen();
  const base = `http://127.0.0.1:${port}/`;
  try {
    // Cross-site <img src="http://127.0.0.1:PORT/ui"> rejected
    const imgProbe = await fetch(base + "ui", { headers: { "Sec-Fetch-Dest": "image" } });
    assert.equal(imgProbe.status, 403);

    // Legitimate navigation opens session and starts a job
    const html = await (await fetch(base + "ui", { headers: { "Sec-Fetch-Dest": "iframe" } })).text();
    const token = html.match(/meta name="gptfree-session" content="([0-9a-f]{64})"/)?.[1];
    assert(token);
    const headers = { "X-GPTFree-Session": token, Origin: "null", "Content-Type": "application/json" };
    await fetch(base + "api/preview", { method: "POST", headers, body: JSON.stringify({ text: "a@example.com----pw" }) });
    const startRes = await fetch(base + "api/start", { method: "POST", headers, body: JSON.stringify({ mode: "pool", consent: true }) });
    assert.equal(startRes.status, 202);

    // Flood 205 valid /ui navigations to trigger session eviction
    for (let i = 0; i < 205; i++) {
      await fetch(base + "ui", { headers: { "Sec-Fetch-Dest": "iframe" } });
    }
    assert.equal(jobAborted, false, "session eviction must never abort a running import job");
    releaseJob?.();
  } finally {
    await service.close();
  }
});

test("P1-3 & P2-1 & P2-2: CPA whitelist, JWT email mismatch rejection, newest-wins dedup, JSONL comments, and profile.email verify", async () => {
  const olderAt = makeCodexJwt("dup@example.com", -600);
  const newerAt = makeCodexJwt("dup@example.com", 7200);
  const mismatchAt = makeCodexJwt("real@example.com", 7200);

  // Non-OpenAI types rejected by whitelist
  const nonOpenAi = parseAccounts(JSON.stringify([
    { type: "qwen", email: "q@example.com", refresh_token: "rt_qwen" },
    { type: "kimi", email: "k@example.com", refresh_token: "rt_kimi" },
    { type: "vertex", email: "v@example.com", refresh_token: "rt_vertex" },
  ]));
  assert.equal(nonOpenAi.accounts.length, 0);
  assert.equal(nonOpenAi.errors.length, 3);

  // Metadata email conflicting with JWT identity rejected
  const conflict = parseAccounts(JSON.stringify({
    type: "codex",
    email: "wrong@example.com",
    access_token: mismatchAt,
    refresh_token: "rt_mismatch",
  }));
  assert.equal(conflict.accounts.length, 0);
  assert.equal(conflict.errors.length, 1);
  assert.match(conflict.errors[0].reason, /不一致/);

  // Duplicate email keeps newer live token over earlier expired one
  const dedup = parseAccounts(JSON.stringify([
    { type: "codex", email: "dup@example.com", access_token: olderAt, refresh_token: "rt_old" },
    { type: "codex", email: "dup@example.com", access_token: newerAt, refresh_token: "rt_new" },
  ]));
  assert.equal(dedup.accounts.length, 1);
  assert.equal(dedup.duplicates, 1);
  assert.equal(dedup.accounts[0].refreshToken, "rt_new");
  assert.equal(dedup.accounts[0].tokenState, "unexpired_unverified");

  // Comment-prefixed JSONL and nested accounts get unique line numbers
  const jsonl = [
    "# comment header",
    JSON.stringify({
      type: "sub2api-data",
      accounts: [
        { platform: "openai", type: "oauth", credentials: { refresh_token: "rt_a" }, extra: { email: "a@example.com" } },
        { platform: "openai", type: "oauth", credentials: { refresh_token: "rt_b" }, extra: { email: "b@example.com" } },
      ],
    }),
    JSON.stringify({ type: "codex", email: "c@example.com", refresh_token: "rt_c" }),
  ].join("\n");
  const parsedJsonl = parseAccounts(jsonl);
  assert.equal(parsedJsonl.errors.length, 0);
  assert.equal(parsedJsonl.accounts.length, 3);
  const lines = parsedJsonl.accounts.map((a) => a.line);
  assert.equal(new Set(lines).size, 3, "nested JSONL accounts must have unique line IDs");

  // verifyAccessToken checks profile.email claim
  const mismatchCheck = await verifyAccessToken(mismatchAt, {
    expectedEmail: "someone-else@example.com",
    fetcher: async () => new Response("{}", { status: 200 }),
  });
  assert.equal(mismatchCheck.accepted, false);
  assert.equal(mismatchCheck.reason, "identity_mismatch");
});

test("P1-4: auto-refresh scales lead time for 24h tokens and skips non-renewable pure AT records", async () => {
  const now = 1_800_000_000_000;
  const nowSec = Math.floor(now / 1000);
  // Fresh 24h token issued 1 minute ago (23h59m left) should NOT be due even with leadMs=48h
  const fresh24h = makeJwt({ iat: nowSec - 60, exp: nowSec + 24 * 3600 - 60 });
  // Pure access_token without password or refreshToken cannot be renewed
  const expiredNoCreds = makeJwt({ iat: nowSec - 7200, exp: nowSec - 60 });

  const calls = [];
  const handle = startAutoRefresh({
    immediate: false,
    now: () => now,
    leadMs: 48 * 3600 * 1000,
    read: async () => [
      { email: "short24h@example.com", password: "", totp: "", refreshToken: "rt_24h", accessToken: fresh24h },
      { email: "atonly@example.com", password: "", totp: "", accessToken: expiredNoCreds },
    ],
    renew: async (acc) => { calls.push(acc.email); return acc; },
  });
  try {
    const stats = await handle.tick();
    assert.deepEqual(calls, []);
    assert.equal(stats.renewed, 0);
    assert.equal(stats.failed, 0);
  } finally {
    handle.stop();
  }
});

test("P1-5 & P1-6: pure Codex OAuth web 401 is not marked error; preferredSlot overrides old sticky slot; tool-call prefix preserved", async () => {
  // 1. Pure Codex OAuth account receiving web 401 on quota check is treated as codexOnly, not error
  const codexAcc = {
    email: "purecodex@example.com",
    password: "",
    totp: "",
    accessToken: makeCodexJwt("purecodex@example.com", 7200),
    refreshToken: "rt_pure",
    planType: "plus",
  };
  const qRes = await probeAccountImageQuota(codexAcc, {
    statsFile: null,
    reauthenticate: null,
    runWorker: async () => ({ ok: false, http_status: 401, error_code: "unauthorized" }),
  });
  assert.equal(qRes.ok, true);
  assert.equal(qRes.codexOnly, true);
  assert.equal(qRes.error, null);

  // 2. Switching preferredSlot to another healthy (<80%) account is honored instead of hijacked by stickyCodexSlot
  invalidateRotationCache();
  clearCodexRuntimeState();
  const a1 = { email: "slot1@example.com", accessToken: makeCodexJwt("slot1@example.com", 7200) };
  const a2 = { email: "slot2@example.com", accessToken: makeCodexJwt("slot2@example.com", 7200) };
  const s1 = accountSlotTag(a1.email);
  const s2 = accountSlotTag(a2.email);
  const first = rotateAccountsForTest([a1, a2], null, { strategy: "preferred", mode: "codex", preferredSlot: s1 });
  assert.equal(first[0].email, a1.email);
  const switched = rotateAccountsForTest([a1, a2], null, { strategy: "preferred", mode: "codex", preferredSlot: s2 });
  assert.equal(switched[0].email, a2.email);

  // 3. Web tool bridge preserves plain text prefix when the same chunk contains both prefix and <tool_call>
  const body = JSON.stringify({
    model: "gpt-6-luna",
    stream: true,
    input: "check file",
    tools: [{ type: "function", name: "read_file", parameters: { type: "object", properties: {} } }],
  });
  const sseRes = await executeWebTextGeneration(body, [a1], {
    worker: async (_payload, { onDelta }) => {
      const full = '我先检查一下。\n<tool_call>\n{"name":"read_file","arguments":{}}\n</tool_call>';
      onDelta(full);
      return { ok: true, text: full };
    },
  });
  const sseText = await sseRes.text();
  assert(sseText.includes("response.output_text.delta"), "plain prefix before <tool_call> must be emitted as text delta");
  assert(sseText.includes("我先检查一下"), "prefix content must appear in SSE stream");
  assert(sseText.includes("function_call"), "tool call must still be emitted");
});

test("P2-4 & P2-5: OAuth 1455 /cancel rejects cross-site browser headers; Python get_totp strips '=' and '-'", async () => {
  const flow = await createWebOAuthFlow({ callbackPort: 0, timeoutMs: 30_000 });
  try {
    const port = new URL(flow.redirectUri).port;
    const crossSiteCancel = await fetch(`http://127.0.0.1:${port}/cancel`, {
      headers: { "Sec-Fetch-Site": "cross-site", "Sec-Fetch-Dest": "image" },
    });
    assert.equal(crossSiteCancel.status, 403);
    assert.equal(flow.status().state, "waiting");

    // Forged ?error= with wrong state must NOT kill waiting flow
    const forgedErr = await fetch(`http://127.0.0.1:${port}/auth/callback?error=access_denied&state=wrong_state`);
    assert.equal(forgedErr.status, 400);
    assert.equal(flow.status().state, "waiting");
  } finally {
    flow.cancel();
  }

  // Python auth_worker.get_totp handles Base32 secrets with hyphens and trailing '='
  const { stdout } = await execFileAsync("python", [
    "-B", "-c",
    "import sys; sys.path.insert(0, 'python'); import auth_worker; print(auth_worker.get_totp('JBSW-Y3DP-EHPK-3PXP=='))",
  ], { windowsHide: true });
  assert.match(stdout.trim(), /^\d{6}$/);
});
