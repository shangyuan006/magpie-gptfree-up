import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  executeWebImageGeneration,
  looksLikeQuotaExhausted,
  parseResetAfterSeconds,
} from "../lib/chatgpt-web-image.mjs";
import {
  CODEX_BASE,
  poolFetch,
  refreshPoolAccount,
  rotateAccountsForTest,
} from "../lib/codex-pool.mjs";
import {
  clearAccountTerminal,
  isTerminalVaultAccount,
  listPool,
  markAccountTerminal,
  upsertPool,
} from "../lib/pool-vault.mjs";
import {
  createInMemoryStatsStore,
  isAccountForbidden,
  isAccountRateLimited,
  readPoolStats,
  recordImageCall,
  recordQuotaCheck,
  summarizePoolStats,
} from "../lib/pool-stats.mjs";
import { createPoolConnector } from "../lib/pool-connection.mjs";
import { buildCpaExport } from "../lib/cpa-export.mjs";
import { runQuotaSweep } from "../lib/quota-sweep.mjs";
import { createGuiService } from "../lib/gui-service.mjs";
import { accountSlotTag } from "../lib/pool-connection.mjs";

function makeJwt(offsetSec, email, { codex = false } = {}) {
  const header = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT" })).toString("base64url");
  const payload = Buffer.from(JSON.stringify({
    exp: Math.floor(Date.now() / 1000) + offsetSec,
    email,
    client_id: codex ? "app_EMoamEEZ73f0CkXaXp7hrann" : "app_2SKx67EdpoN0G6j64rFvigXD",
    ...(codex ? { "https://api.openai.com/auth": { chatgpt_account_id: "acct-codex-1" } } : {}),
  })).toString("base64url");
  return `${header}.${payload}.sig`;
}

test("v0.8.5: execution_budget_secs stays <=225 and aligns with explicit worker timeout <=240s", async () => {
  const a1 = { email: "b1@example.com", password: "p", totp: "", accessToken: makeJwt(3600, "b1@example.com") };
  const a2 = { email: "b2@example.com", password: "p", totp: "", accessToken: makeJwt(3600, "b2@example.com") };
  const observed = [];
  const res = await executeWebImageGeneration({
    accounts: [a1, a2],
    request: { model: "gpt-image-2", prompt: "sunset", n: 2 },
    runWorker: async (payload, opts) => {
      observed.push({ budget: payload.execution_budget_secs, timeout: opts.timeout });
      return { ok: true, created: 1731150000, data: [{ b64_json: Buffer.from("png").toString("base64"), media_type: "image/png" }] };
    },
  });
  assert.equal(res.data.length, 2);
  for (const item of observed) {
    assert.ok(item.budget <= 225, `budget ${item.budget} must be <= 225`);
    assert.ok(item.timeout >= (item.budget + 15) * 1000 && item.timeout <= 240_000);
  }
});

test("v0.8.5: internal_error aborts outer pool loop immediately instead of retrying every account", async () => {
  const accounts = Array.from({ length: 5 }, (_, i) => ({
    email: `int${i}@example.com`,
    password: "p",
    totp: "",
    accessToken: makeJwt(3600, `int${i}@example.com`),
  }));
  let calls = 0;
  await assert.rejects(
    () => executeWebImageGeneration({
      accounts,
      request: { model: "gpt-image-2", prompt: "cat", n: 1 },
      runWorker: async () => {
        calls++;
        throw new Error("Python venv missing");
      },
    }),
    (err) => err.status === 500 && err.code === "internal_error",
  );
  assert.equal(calls, 1);
});

test("v0.8.5: partial reauthenticate return does not leak accountConcurrency slot lock", async () => {
  const email = "partial@example.com";
  const expiredAcc = { email, password: "p", totp: "", accessToken: makeJwt(-60, email) };
  const freshTok = makeJwt(3600, email);

  // First call: reauthenticate returns an object WITHOUT email; must still release slot cleanly
  const r1 = await executeWebImageGeneration({
    accounts: [expiredAcc],
    request: { model: "gpt-image-2", prompt: "cat", n: 1 },
    accountConcurrency: 1,
    reauthenticate: async () => ({ accessToken: freshTok }),
    runWorker: async () => ({
      ok: true,
      created: 1731150000,
      data: [{ b64_json: Buffer.from("png").toString("base64"), media_type: "image/png" }],
    }),
  });
  assert.equal(r1.data.length, 1);

  // Second call on the same email must acquire immediately without stalling
  const t0 = Date.now();
  const r2 = await executeWebImageGeneration({
    accounts: [{ email, password: "p", totp: "", accessToken: freshTok }],
    request: { model: "gpt-image-2", prompt: "dog", n: 1 },
    accountConcurrency: 1,
    runWorker: async () => ({
      ok: true,
      created: 1731150001,
      data: [{ b64_json: Buffer.from("png2").toString("base64"), media_type: "image/png" }],
    }),
  });
  assert.equal(r2.data.length, 1);
  assert.ok(Date.now() - t0 < 500, "slot must not stay leaked");
});

test("v0.8.5: mixed pool fast-429s when all Web-capable accounts are exhausted and runtime all-429 returns 429", async () => {
  const webEmail = "web1@example.com";
  const codexEmail = "codex1@example.com";
  const webAcc = { email: webEmail, password: "p", totp: "", accessToken: makeJwt(3600, webEmail) };
  const codexAcc = { email: codexEmail, password: "", totp: "", accessToken: makeJwt(3600, codexEmail, { codex: true }) };
  const store = createInMemoryStatsStore();

  await recordQuotaCheck({ email: codexEmail, codexOnly: true }, { statsStore: store });
  await recordImageCall({ email: webEmail, success: false, rateLimited: true, retryAfter: 900 }, { statsStore: store });

  let workerCalls = 0;
  const resMixed = await poolFetch(CODEX_BASE + "/images/generations", {
    method: "POST",
    body: JSON.stringify({ model: "gpt-image-2", prompt: "cat" }),
  }, {
    read: async () => [codexAcc, webAcc],
    statsStore: store,
    runWorker: async () => { workerCalls++; return { ok: true, data: [] }; },
  });
  assert.equal(resMixed.status, 429);
  assert.equal(workerCalls, 0);
  assert.ok(Number(resMixed.headers.get("retry-after")) > 0);
  const bodyMixed = await resMixed.json();
  assert.equal(bodyMixed.error.code, "pool_quota_exhausted");

  // Runtime all-429 (unprobed accounts hit 429 during dispatch) also surfaces HTTP 429 + Retry-After
  const w2 = { email: "w2@example.com", password: "p", totp: "", accessToken: makeJwt(3600, "w2@example.com") };
  const w3 = { email: "w3@example.com", password: "p", totp: "", accessToken: makeJwt(3600, "w3@example.com") };
  const resRuntime = await poolFetch(CODEX_BASE + "/images/generations", {
    method: "POST",
    body: JSON.stringify({ model: "gpt-image-2", prompt: "cat" }),
  }, {
    read: async () => [w2, w3],
    statsStore: createInMemoryStatsStore(),
    runWorker: async () => ({ ok: false, http_status: 429, error_code: "rate_limited", error: "limit", retry_after: 600 }),
  });
  assert.equal(resRuntime.status, 429);
  assert.equal(resRuntime.headers.get("retry-after"), "600");
  const bodyRuntime = await resRuntime.json();
  assert.equal(bodyRuntime.error.code, "pool_quota_exhausted");
});

test("v0.8.5: legacy v0.8.1 zero-quota entries without limitedUntil do not trap pool in permanent 429", () => {
  const email = "legacy@example.com";
  const tag = accountSlotTag(email);
  // No limitedUntil, no restoreAt, no quotaCheckedAt -> not permanently limited
  assert.equal(
    isAccountRateLimited(email, { accounts: { [tag]: { imageQuota: 0, limitedUntil: null, restoreAt: null } } }),
    false,
  );
  // With old quotaCheckedAt (>1h ago) -> expired, self-healed
  const twoHoursAgo = new Date(Date.now() - 2 * 3600 * 1000).toISOString();
  assert.equal(
    isAccountRateLimited(email, { accounts: { [tag]: { imageQuota: 0, limitedUntil: null, restoreAt: null, quotaCheckedAt: twoHoursAgo } } }),
    false,
  );
  // With recent quotaCheckedAt (10min ago) -> still inside 1h fallback cooldown
  const tenMinAgo = new Date(Date.now() - 10 * 60 * 1000).toISOString();
  assert.equal(
    isAccountRateLimited(email, { accounts: { [tag]: { imageQuota: 0, limitedUntil: null, restoreAt: null, quotaCheckedAt: tenMinAgo } } }),
    true,
  );
});

test("v0.8.5: HTTP 403 exponential backoff persists, deprioritizes slot, and clears on success or 429", async () => {
  const email = "cf403@example.com";
  const other = "good@example.com";
  const store = createInMemoryStatsStore();

  await recordImageCall({ email, success: false, forbidden: true, error: "forbidden" }, { statsStore: store });
  const s1 = await readPoolStats({ statsStore: store });
  assert.equal(isAccountForbidden(email, s1), true);
  assert.equal(s1.accounts[accountSlotTag(email)].forbiddenCount, 1);

  const ordered = rotateAccountsForTest([{ email }, { email: other }], s1, { strategy: "preferred" });
  assert.equal(ordered[0].email, other);

  // Second 403 doubles rest window (2m)
  await recordImageCall({ email, success: false, forbidden: true, error: "forbidden" }, { statsStore: store });
  const s2 = await readPoolStats({ statsStore: store });
  assert.equal(s2.accounts[accountSlotTag(email)].forbiddenCount, 2);

  // Success clears forbidden state
  await recordImageCall({ email, success: true, count: 1 }, { statsStore: store });
  const s3 = await readPoolStats({ statsStore: store });
  assert.equal(isAccountForbidden(email, s3), false);
});

test("v0.8.5: terminal accounts excluded from Magpie connector, CPA export, quota-sweep; failed probes retry after 5m; manual refresh revives", async () => {
  const dir = await mkdtemp(join(tmpdir(), "gptfree-v085-"));
  try {
    const deadEmail = "dead85@example.com";
    const liveEmail = "live85@example.com";
    const deadTok = makeJwt(3600, deadEmail, { codex: true });
    const liveTok = makeJwt(3600, liveEmail, { codex: true });
    await upsertPool({ email: deadEmail, password: "pw", totp: "", accessToken: deadTok }, { root: dir });
    await upsertPool({ email: liveEmail, password: "pw", totp: "", accessToken: liveTok }, { root: dir });
    await markAccountTerminal(deadEmail, "account_deactivated", { root: dir });

    const rows = await listPool({ root: dir });
    // CPA export skips terminal dead accounts
    const cpa = buildCpaExport(rows);
    const cpaJsonFiles = cpa.files.filter((f) => f.name.endsWith(".json"));
    assert.equal(cpaJsonFiles.length, 1);
    assert.ok(cpaJsonFiles[0].name.includes("live85"));

    // Magpie connector skips terminal dead accounts
    const savedAuth = new Map();
    const mockClient = {
      auth: {
        async set({ path, body }) { savedAuth.set(path.id, body); return { data: true }; },
        async remove({ path }) { savedAuth.delete(path.id); return { data: true }; },
      },
    };
    const connector = createPoolConnector(mockClient, {
      poolRead: () => listPool({ root: dir }),
      slotsFile: join(dir, "slots.json"),
    });
    const syncOut = await connector.sync();
    assert.equal(syncOut.count, 1);
    assert.equal(savedAuth.size, 1);

    // summarizePoolStats prioritizes terminalError over stale quotaError
    const statsStore = createInMemoryStatsStore();
    await recordQuotaCheck({ email: deadEmail, error: "old proxy timeout" }, { statsStore });
    const sum = summarizePoolStats(rows, statsStore.state);
    const deadSum = sum.accounts.find((a) => a.terminalError === "account_deactivated");
    assert.ok(deadSum.quotaError.includes("账号已停用"));

    // quota-sweep skips terminal accounts, and retries failed probes after 5m (not 2h)
    const nowMs = Date.now();
    const sixMinAgo = new Date(nowMs - 6 * 60 * 1000).toISOString();
    const statsWithFail = createInMemoryStatsStore();
    statsWithFail.state.accounts[accountSlotTag(liveEmail)] = {
      imageQuota: null,
      quotaCheckedAt: sixMinAgo,
      quotaError: "temporary network error",
    };
    const probed = [];
    await runQuotaSweep({
      poolRead: () => listPool({ root: dir }),
      probe: async (row) => { probed.push(row.email); return { ok: true }; },
      staleAfterMinutes: 120,
      statsTarget: { statsStore: statsWithFail },
      now: () => nowMs,
      record: async () => {},
    });
    assert.deepEqual(probed, [liveEmail]);

    // Manual refreshPoolAccount passes allowTerminal=true so operators can revive un-deactivated accounts
    let sawAllowTerminal = false;
    const deadRow = rows.find((r) => r.email === deadEmail);
    const refRes = await refreshPoolAccount(deadRow, {
      forceRenew: true,
      includeQuota: false,
      reauthenticate: async (acc, opts) => {
        sawAllowTerminal = opts?.allowTerminal === true;
        await clearAccountTerminal(acc.email, { root: dir });
        return { ...acc, accessToken: makeJwt(7200, deadEmail, { codex: true }) };
      },
    });
    assert.equal(refRes.ok, true);
    assert.equal(sawAllowTerminal, true);
    const revivedRows = await listPool({ root: dir });
    assert.equal(isTerminalVaultAccount(revivedRows.find((r) => r.email === deadEmail)), false);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("v0.8.5: GUI root route '/' works for Web reverse proxy and async refresh job completes via status polling", async () => {
  const email = "async85@example.com";
  const rows = [{ email, password: "pw", totp: "", accessToken: makeJwt(3600, email) }];
  const srv = createGuiService({
    port: 0,
    poolRead: async () => rows,
    refreshAccount: async (row) => {
      await new Promise((r) => setTimeout(r, 25));
      return { ok: true, status: "valid", renewed: false, tokenState: "unexpired_unverified" };
    },
    statsStore: createInMemoryStatsStore(),
  });
  const addr = await srv.listen();
  try {
    const rootResp = await fetch(`http://127.0.0.1:${addr.port}/`);
    assert.equal(rootResp.status, 200);
    const html = await rootResp.text();
    const token = html.match(/meta name="gptfree-session" content="([0-9a-f]{64})"/)?.[1];
    assert.ok(token);

    const startResp = await fetch(`http://127.0.0.1:${addr.port}/api/accounts/refresh`, {
      method: "POST",
      headers: { "content-type": "application/json", origin: "null", "X-GPTFree-Session": token },
      body: JSON.stringify({ all: true, async: true }),
    });
    assert.equal(startResp.status, 202);
    const { jobId } = await startResp.json();
    assert.ok(jobId);

    let statusBody = null;
    for (let i = 0; i < 20; i++) {
      const stResp = await fetch(
        `http://127.0.0.1:${addr.port}/api/accounts/refresh/status?jobId=${encodeURIComponent(jobId)}`,
        { headers: { origin: "null", "X-GPTFree-Session": token } },
      );
      assert.equal(stResp.status, 200);
      statusBody = await stResp.json();
      if (statusBody.status === "done") break;
      await new Promise((r) => setTimeout(r, 20));
    }
    assert.equal(statusBody.status, "done");
    assert.equal(statusBody.result.valid, 1);
  } finally {
    await srv.close();
  }
});

test("v0.8.5: JS compound reset parser fixes day+hour+min, PM clock, bare 'after', and avoids generic '用量上限' false positive", () => {
  assert.equal(looksLikeQuotaExhausted("你已达到 GPT-5 的用量上限"), false);
  assert.equal(parseResetAfterSeconds("上限将在 1天2小时30分钟 后重置"), 86400 + 2 * 3600 + 30 * 60);
  const nowMs = Date.parse("2026-12-17T02:00:00Z"); // 10:00 +08:00
  assert.equal(parseResetAfterSeconds("今天下午 3:45 后可用", { nowMs }), 5 * 3600 + 45 * 60);
  assert.equal(parseResetAfterSeconds("After 2 minutes please wait, resets in 20 hours"), 20 * 3600);
  assert.equal(parseResetAfterSeconds("Resets in 45 seconds"), 45);
});
