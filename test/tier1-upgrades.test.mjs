import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  buildImageModelCatalog,
  executeWebImageGeneration,
  looksLikeQuotaExhausted,
  parseResetAfterSeconds,
} from "../lib/chatgpt-web-image.mjs";
import { buildWebTextModelCatalog } from "../lib/chatgpt-web-text.mjs";
import {
  CODEX_BASE,
  parseCodexCatalog,
  poolFetch,
  renewAccount,
} from "../lib/codex-pool.mjs";
import { isTerminalAuthError, normalizeWorkerResult } from "../lib/dsh-http-auth.mjs";
import {
  isTerminalVaultAccount,
  listPool,
  markAccountTerminal,
  upsertPool,
} from "../lib/pool-vault.mjs";
import {
  createInMemoryStatsStore,
  isAccountRateLimited,
  readPoolStats,
  recordImageCall,
  recordQuotaCheck,
  summarizePoolStats,
} from "../lib/pool-stats.mjs";
import { createDefaultSettings, normalizeSettings } from "../lib/pool-settings.mjs";
import { startAutoRefresh } from "../lib/auto-refresh.mjs";
import { createGuiService } from "../lib/gui-service.mjs";

function makeJwt(offsetSec, email) {
  const header = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT" })).toString("base64url");
  const payload = Buffer.from(JSON.stringify({
    exp: Math.floor(Date.now() / 1000) + offsetSec,
    email,
    client_id: "app_2SKx67EdpoN0G6j64rFvigXD",
  })).toString("base64url");
  return `${header}.${payload}.sig`;
}

test("all model catalogs (image, web-text, codex) declare free=true and explicit zero cost", () => {
  const zeroCost = { input: 0, output: 0, cache: { read: 0, write: 0 } };

  const imgCatalog = buildImageModelCatalog(CODEX_BASE);
  for (const model of Object.values(imgCatalog)) {
    assert.equal(model.free, true);
    assert.deepEqual(model.cost, zeroCost);
  }

  const textCatalog = buildWebTextModelCatalog(CODEX_BASE);
  for (const model of Object.values(textCatalog)) {
    assert.equal(model.free, true);
    assert.deepEqual(model.cost, zeroCost);
  }

  const codexCatalog = parseCodexCatalog({
    models: [{ slug: "gpt-5.4", display_name: "GPT-5.4", visibility: "list", context_window: 200000 }],
  });
  assert.equal(codexCatalog["gpt-5.4"].free, true);
  assert.deepEqual(codexCatalog["gpt-5.4"].cost, zeroCost);
});

test("JS quota exhaustion & compound reset time parser matches Chinese/English compound & clock strings", () => {
  assert.equal(looksLikeQuotaExhausted("你的套餐目前额度不足，暂时无法创建图像"), true);
  assert.equal(looksLikeQuotaExhausted("Your plan currently doesn't have enough quota to create images."), true);
  assert.equal(looksLikeQuotaExhausted("普通错误提示"), false);

  assert.equal(parseResetAfterSeconds("上限将在 2小时30分钟 后恢复"), 2 * 3600 + 30 * 60);
  assert.equal(parseResetAfterSeconds("Limit resets in 1 hour and 45 minutes"), 3600 + 45 * 60);
  // 2026-12-17 10:00 +08:00 == 2026-12-17T02:00:00Z
  const nowMs = Date.parse("2026-12-17T02:00:00Z");
  assert.equal(parseResetAfterSeconds("明天 08:30 后可用", { nowMs }), 22 * 3600 + 30 * 60);
});

test("terminal account death detection flows through auth, vault, auto-refresh, renewAccount, stats, and invalid removal", async () => {
  assert.throws(
    () => normalizeWorkerResult(JSON.stringify({
      ok: false,
      error: "password_verify_failed_401",
      error_code: "account_deactivated",
      error_kind: "terminal",
    })),
    (err) => err.terminal === true && err.errorCode === "account_deactivated" && isTerminalAuthError(err),
  );

  const dir = await mkdtemp(join(tmpdir(), "gptfree-terminal-"));
  try {
    const email = "dead@example.com";
    const tok1 = makeJwt(3600, email);
    await upsertPool({ email, password: "pw", totp: "", accessToken: tok1 }, { root: dir });
    const marked = await markAccountTerminal(email, "account_deactivated", { root: dir });
    assert.equal(marked, true);

    let rows = await listPool({ root: dir });
    assert.equal(isTerminalVaultAccount(rows[0]), true);
    assert.equal(rows[0].terminalError, "account_deactivated");

    // renewAccount refuses terminal accounts without calling authenticate
    let authCalls = 0;
    await assert.rejects(
      () => renewAccount(rows[0], {
        load: () => listPool({ root: dir }),
        save: (rec) => upsertPool(rec, { root: dir }),
        authenticate: async () => { authCalls++; return { tokens: { access: makeJwt(7200, email) } }; },
      }),
      (err) => err.terminal === true && err.errorCode === "account_deactivated",
    );
    assert.equal(authCalls, 0);

    // startAutoRefresh skips terminal accounts
    let refreshCalls = 0;
    const ar = startAutoRefresh({
      read: async () => rows.map((r) => ({ ...r, accessToken: makeJwt(-60, email) })),
      renew: async () => { refreshCalls++; return rows[0]; },
      immediate: false,
    });
    await ar.tick();
    ar.stop();
    assert.equal(refreshCalls, 0);

    // summarizePoolStats marks terminal account unavailable
    const summary = summarizePoolStats(rows, createInMemoryStatsStore().state);
    assert.equal(summary.accounts[0].quotaStatus, "unavailable");
    assert.equal(summary.accounts[0].terminalError, "account_deactivated");

    // poolFetch skips terminal accounts; all-terminal returns 503 pool_accounts_deactivated
    const imgRes = await poolFetch(CODEX_BASE + "/images/generations", {
      method: "POST",
      body: JSON.stringify({ model: "gpt-image-2", prompt: "cat" }),
    }, {
      read: async () => rows,
      statsFile: null,
      runWorker: async () => { throw new Error("must not call worker on terminal account"); },
    });
    assert.equal(imgRes.status, 503);
    const body = await imgRes.json();
    assert.equal(body.error.code, "pool_accounts_deactivated");

    // GUI /api/remove-batch mode=invalid removes terminal accounts
    const liveEmail = "alive@example.com";
    await upsertPool({ email: liveEmail, password: "pw", totp: "", accessToken: makeJwt(3600, liveEmail) }, { root: dir });
    const removed = [];
    const srv = createGuiService({
      port: 0,
      poolRead: () => listPool({ root: dir }),
      poolRemoveMany: async (emails) => { removed.push(...emails); },
      statsStore: createInMemoryStatsStore(),
    });
    const addr = await srv.listen();
    try {
      const uiResp = await fetch(`http://127.0.0.1:${addr.port}/ui`);
      const html = await uiResp.text();
      const token = html.match(/meta name="gptfree-session" content="([0-9a-f]{64})"/)?.[1];
      assert.ok(token);
      const resp = await fetch(`http://127.0.0.1:${addr.port}/api/remove-batch`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "null",
          "X-GPTFree-Session": token,
        },
        body: JSON.stringify({ mode: "invalid" }),
      });
      assert.equal(resp.status, 200);
      assert.deepEqual(removed, [email]);
    } finally {
      await srv.close();
    }

    // Re-importing with a fresh token clears terminalError automatically
    const tok2 = makeJwt(7200, email);
    await upsertPool({ email, password: "pw", totp: "", accessToken: tok2 }, { root: dir });
    rows = await listPool({ root: dir });
    const revived = rows.find((r) => r.email === email);
    assert.equal(isTerminalVaultAccount(revived), false);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("three-state image quota: local zero is uncertain (not parked), success self-heals, confirmed-all-limited fast-429s", async () => {
  const email = "tri@example.com";
  const store = createInMemoryStatsStore();

  // Start with known quota = 1
  await recordQuotaCheck({ email, quota: 1, hasImageLimit: true }, { statsStore: store });
  assert.equal(isAccountRateLimited(email, store.state), false);

  // Local decrement to 0 -> uncertain (not confirmed limited)
  await recordImageCall({ email, success: true, count: 1 }, { statsStore: store });
  const afterDec = await readPoolStats({ statsStore: store });
  assert.equal(isAccountRateLimited(email, afterDec), false);
  const sumUncertain = summarizePoolStats([{ email, accessToken: makeJwt(3600, email) }], afterDec);
  assert.equal(sumUncertain.accounts[0].quotaStatus, "available");
  assert.equal(sumUncertain.accounts[0].quotaUncertain, true);

  // Upstream 429 confirms rate limit
  await recordImageCall({ email, success: false, rateLimited: true, retryAfter: 1800 }, { statsStore: store });
  const after429 = await readPoolStats({ statsStore: store });
  assert.equal(isAccountRateLimited(email, after429), true);

  // When every account is confirmed rate-limited, poolFetch short-circuits with HTTP 429
  let workerCalled = 0;
  const fast429 = await poolFetch(CODEX_BASE + "/images/generations", {
    method: "POST",
    body: JSON.stringify({ model: "gpt-image-2", prompt: "cat" }),
  }, {
    read: async () => [{ email, password: "p", totp: "", accessToken: makeJwt(3600, email) }],
    statsStore: store,
    runWorker: async () => { workerCalled++; return { ok: true, data: [] }; },
  });
  assert.equal(fast429.status, 429);
  assert.equal(workerCalled, 0);
  const fastBody = await fast429.json();
  assert.equal(fastBody.error.code, "pool_quota_exhausted");

  // Self-healing: a real success clears limitedUntil immediately
  await recordImageCall({ email, success: true, count: 1 }, { statsStore: store });
  const healed = await readPoolStats({ statsStore: store });
  assert.equal(isAccountRateLimited(email, healed), false);
});

test("accountConcurrency caps per-account parallel image jobs and serializes single-slot n=2 without false 503", async () => {
  assert.equal(createDefaultSettings().rotation.accountConcurrency, 1);
  assert.equal(normalizeSettings({ rotation: { accountConcurrency: 99 } }).rotation.accountConcurrency, 4);
  assert.equal(normalizeSettings({ rotation: { accountConcurrency: 0 } }).rotation.accountConcurrency, 1);

  const a1 = { email: "c1@example.com", password: "p", totp: "", accessToken: makeJwt(3600, "c1@example.com") };
  const a2 = { email: "c2@example.com", password: "p", totp: "", accessToken: makeJwt(3600, "c2@example.com") };

  // Two accounts, n=2, accountConcurrency=1 -> spread across both accounts, max 1 per account
  const activeByToken = new Map();
  let peakPerAccount = 0;
  const usedTokens = new Set();
  const res2 = await executeWebImageGeneration({
    accounts: [a1, a2],
    request: { model: "gpt-image-2", prompt: "two cats", n: 2 },
    accountConcurrency: 1,
    runWorker: async (payload) => {
      const tok = payload.access_token;
      usedTokens.add(tok);
      const cur = (activeByToken.get(tok) || 0) + 1;
      activeByToken.set(tok, cur);
      peakPerAccount = Math.max(peakPerAccount, cur);
      await new Promise((r) => setTimeout(r, 35));
      activeByToken.set(tok, activeByToken.get(tok) - 1);
      return {
        ok: true,
        created: 1731150000,
        data: [{ b64_json: Buffer.from("png").toString("base64"), media_type: "image/png" }],
      };
    },
  });
  assert.equal(res2.data.length, 2);
  assert.equal(peakPerAccount, 1);
  assert.equal(usedTokens.size, 2);

  // Single account, n=2, accountConcurrency=1 -> queues cleanly and succeeds without 503
  let singlePeak = 0;
  let singleCur = 0;
  const resSingle = await executeWebImageGeneration({
    accounts: [a1],
    request: { model: "gpt-image-2", prompt: "two dogs", n: 2 },
    accountConcurrency: 1,
    runWorker: async () => {
      singleCur++;
      singlePeak = Math.max(singlePeak, singleCur);
      await new Promise((r) => setTimeout(r, 30));
      singleCur--;
      return {
        ok: true,
        created: 1731150001,
        data: [{ b64_json: Buffer.from("png").toString("base64"), media_type: "image/png" }],
      };
    },
  });
  assert.equal(resSingle.data.length, 2);
  assert.equal(singlePeak, 1);
});

test("local worker crash is classified as internal_error (HTTP 500) and does not penalize healthy account stats", async () => {
  const email = "healthy@example.com";
  const store = createInMemoryStatsStore();
  await recordQuotaCheck({ email, quota: 5, hasImageLimit: true }, { statsStore: store });

  const res = await poolFetch(CODEX_BASE + "/images/generations", {
    method: "POST",
    body: JSON.stringify({ model: "gpt-image-2", prompt: "cat" }),
  }, {
    read: async () => [{ email, password: "p", totp: "", accessToken: makeJwt(3600, email) }],
    statsStore: store,
    runWorker: async () => {
      throw new Error("Python worker spawn ENOENT");
    },
  });

  assert.equal(res.status, 500);
  const body = await res.json();
  assert.equal(body.error.code, "internal_error");

  const stats = await readPoolStats({ statsStore: store });
  assert.equal(stats.totals.failCalls, 0);
  const summary = summarizePoolStats([{ email, accessToken: makeJwt(3600, email) }], stats);
  assert.equal(summary.accounts[0].quotaStatus, "available");
  assert.equal(summary.accounts[0].failCalls, 0);
});
