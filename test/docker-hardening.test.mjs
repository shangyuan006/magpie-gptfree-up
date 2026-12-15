import { strict as assert } from "node:assert";
import { test } from "node:test";
import { createServer, request as httpRequest } from "node:http";
import { mkdtemp, rm, utimes, writeFile, readdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createGuiService } from "../lib/gui-service.mjs";
import {
  CODEX_BASE,
  clearCodexRuntimeState,
  discoverPoolModels,
  poolFetch,
  probeAccountImageQuota,
  renewAccount,
  rotateAccountsForTest,
} from "../lib/codex-pool.mjs";
import {
  createInMemoryStatsStore,
  isAccountRateLimited,
  summarizePoolStats,
} from "../lib/pool-stats.mjs";
import { accountSlotTag } from "../lib/pool-connection.mjs";
import {
  matchesNoProxy,
  proxyFetch,
  resolveEffectiveProxy,
  sanitizeProxyForDisplay,
} from "../lib/http-proxy.mjs";
import { openExternalUrl } from "../lib/web-oauth.mjs";
import { pickAccountTxt } from "../lib/native-file-dialog.mjs";
import { parseAccounts } from "../lib/credentials.mjs";
import { createPythonDaemonPool } from "../lib/python-daemon-pool.mjs";
import { spawnSync } from "node:child_process";

const SEED = "JBSWY3DPEHPK3PXP";

function makeJwt(payload) {
  const h = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT" })).toString("base64url");
  const b = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${h}.${b}.sig`;
}

function codexJwt(email, offsetSec = 3600) {
  return makeJwt({
    exp: Math.floor(Date.now() / 1000) + offsetSec,
    email,
    "https://api.openai.com/auth": { chatgpt_account_id: "acct_" + email.split("@")[0] },
  });
}

function webJwt(email, offsetSec = 3600) {
  return makeJwt({
    exp: Math.floor(Date.now() / 1000) + offsetSec,
    email,
    client_id: "app_2SKx67EdpoN0G6j64rFvigXD",
    "https://api.openai.com/profile": { email },
  });
}

function resolvePython() {
  const candidates = process.platform === "win32" ? ["python", "python3"] : ["python3", "python"];
  for (const cmd of candidates) {
    const r = spawnSync(cmd, ["-c", "import sys; print(sys.version_info.major)"], {
      encoding: "utf8", windowsHide: true, timeout: 5000,
    });
    if (r.status === 0 && r.stdout.trim() === "3") return cmd;
  }
  return "python";
}

function rawGet(port, path, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = httpRequest({
      host: "127.0.0.1",
      port,
      path,
      method: "GET",
      headers: { Host: `127.0.0.1:${port}`, ...headers },
    }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => resolve({
        status: res.statusCode,
        headers: res.headers,
        text: Buffer.concat(chunks).toString("utf8"),
      }));
    });
    req.on("error", reject);
    req.end();
  });
}

test("GUI strips Origin:null CORS from /ui and /assets while preserving /api/* CORS", async () => {
  const service = createGuiService({
    port: 0,
    sessionFile: false,
    startSweep: null,
    poolRead: async () => [],
  });
  const addr = await service.listen();
  const base = `http://127.0.0.1:${addr.port}/`;
  try {
    // 1. Browser cross-origin fetch to /ui with Origin: null + Sec-Fetch-Mode: cors is blocked
    const blockedFetch = await rawGet(addr.port, "/ui", {
      Origin: "null",
      "Sec-Fetch-Mode": "cors",
    });
    assert.equal(blockedFetch.status, 403);
    assert.equal(blockedFetch.headers["access-control-allow-origin"], undefined);
    assert.equal(blockedFetch.headers["access-control-allow-private-network"], undefined);

    // 2. Direct frame navigation to /ui succeeds WITHOUT exposing ACAO: null or PNA
    const nav = await rawGet(addr.port, "/ui", {
      Origin: "null",
      "Sec-Fetch-Mode": "navigate",
    });
    assert.equal(nav.status, 200);
    assert.equal(nav.headers["access-control-allow-origin"], undefined);
    assert.equal(nav.headers["access-control-allow-private-network"], undefined);

    // 3. Static assets never emit ACAO: null
    const asset = await rawGet(addr.port, "/assets/app.js", { Origin: "null" });
    assert.equal(asset.status, 200);
    assert.equal(asset.headers["access-control-allow-origin"], undefined);

    // 4. /api/* still emits ACAO: null for Magpie sandboxed iframe (Desktop & Magpie Web)
    const token = nav.text.match(/meta name="gptfree-session" content="([0-9a-f]{64})"/)?.[1];
    assert.ok(token);
    const apiRes = await fetch(base + "api/accounts", {
      headers: { Origin: "null", "X-GPTFree-Session": token },
    });
    assert.equal(apiRes.status, 200);
    assert.equal(apiRes.headers.get("access-control-allow-origin"), "null");
  } finally {
    await service.close();
  }
});

test("renewAccount persists rotated OAuth refresh_token even when subsequent verify fails", async () => {
  const newAccess = codexJwt("oauth-rt@example.com", 7200);
  const saved = [];
  await assert.rejects(
    () => renewAccount(
      {
        email: "oauth-rt@example.com",
        password: "",
        totp: "",
        accessToken: codexJwt("oauth-rt@example.com", -10),
        refreshToken: "rt_old_1",
        authType: "oauth",
      },
      {
        refreshOAuth: async () => ({
          accessToken: newAccess,
          refreshToken: "rt_rotated_2",
          idToken: "id_tok_2",
        }),
        verify: async () => ({ accepted: false, status: 0, reason: "network_error" }),
        save: async (rec) => { saved.push(rec); },
      },
    ),
    /已保存新令牌/,
  );
  assert.equal(saved.length, 1);
  assert.equal(saved[0].refreshToken, "rt_rotated_2");
  assert.equal(saved[0].accessToken, newAccess);
});

test("has_image_limit=false (Plus/Team unlimited) is never marked rate-limited or 0 quota", async () => {
  const store = createInMemoryStatsStore();
  const account = {
    email: "plus@example.com",
    password: "",
    totp: "",
    accessToken: codexJwt("plus@example.com"),
  };
  const probe = await probeAccountImageQuota(account, {
    statsStore: store,
    runWorker: async () => ({
      ok: true,
      quota: 0,
      restore_at: null,
      has_image_limit: false,
      plan_type: "plus",
    }),
  });
  assert.equal(probe.ok, true);
  assert.equal(probe.hasImageLimit, false);
  assert.equal(probe.imageQuota, null);
  assert.equal(probe.rateLimited, false);
  assert.equal(isAccountRateLimited("plus@example.com", store.state), false);

  const summary = summarizePoolStats([account], store.state);
  assert.equal(summary.accounts[0].quotaStatus, "available");
  assert.equal(summary.accounts[0].imageQuota, null);
  assert.equal(summary.quotaStats.active, 1);
  assert.equal(summary.quotaStats.limited, 0);
});

test("discoverPoolModels avoids re-login storm on Web-only pool and keeps Web catalog in mixed pools", async () => {
  const webAccs = [
    { email: "w1@example.com", password: "p", totp: SEED, accessToken: webJwt("w1@example.com") },
    { email: "w2@example.com", password: "p", totp: SEED, accessToken: webJwt("w2@example.com") },
    { email: "w3@example.com", password: "p", totp: SEED, accessToken: webJwt("w3@example.com") },
  ];
  let reauthCount = 0;
  const webCatalog = await discoverPoolModels({
    read: async () => webAccs,
    fetcher: async () => new Response("forbidden", { status: 403 }),
    reauthenticate: async () => { reauthCount++; throw new Error("should not reauth"); },
  });
  assert.equal(reauthCount, 0);
  assert.ok(webCatalog["gpt-5.6-luna"]);
  assert.ok(webCatalog["gpt-image-2"]);

  // Mixed pool: Codex verify succeeds on first account AND Web text catalog is still merged
  const mixed = [
    { email: "c1@example.com", password: "", totp: "", accessToken: codexJwt("c1@example.com") },
    webAccs[0],
  ];
  const mixedCatalog = await discoverPoolModels({
    read: async () => mixed,
    fetcher: async () => new Response(JSON.stringify({
      models: [{ slug: "gpt-5.4", display_name: "GPT-5.4", visibility: "list" }],
    }), { status: 200 }),
  });
  assert.ok(mixedCatalog["gpt-5.4"]);
  assert.ok(mixedCatalog["gpt-5.6-luna"]);
});

test("quotaFirst ranks unknown quota ahead of exhausted(0) and Codex preferred keeps sticky slot", () => {
  clearCodexRuntimeState();
  const accounts = [
    { email: "zero@example.com" },
    { email: "unknown@example.com" },
    { email: "low@example.com" },
    { email: "high@example.com" },
  ];
  const stats = {
    accounts: {
      [accountSlotTag("zero@example.com")]: { imageQuota: 0, limitedUntil: null },
      [accountSlotTag("low@example.com")]: { imageQuota: 2, limitedUntil: null },
      [accountSlotTag("high@example.com")]: { imageQuota: 10, limitedUntil: null },
    },
  };
  const ordered = rotateAccountsForTest(accounts, stats, {
    strategy: "quotaFirst",
    skipRateLimited: false,
  });
  assert.deepEqual(
    ordered.map((a) => a.email),
    ["high@example.com", "low@example.com", "unknown@example.com", "zero@example.com"],
  );

  // Codex default preferred strategy with stats=null and no preferredSlot stays sticky
  const codexPool = [{ email: "c1@example.com" }, { email: "c2@example.com" }];
  const r1 = rotateAccountsForTest(codexPool, null, { strategy: "preferred", mode: "codex" });
  const r2 = rotateAccountsForTest(codexPool, null, { strategy: "preferred", mode: "codex" });
  assert.equal(r1[0].email, r2[0].email);
});

test("single-account /api/accounts/ping does not silently fail over to sibling account", async () => {
  const broken = { email: "dead@example.com", password: "", totp: "", accessToken: codexJwt("dead@example.com") };
  const healthy = { email: "good@example.com", password: "", totp: "", accessToken: codexJwt("good@example.com") };
  const calledTokens = [];
  const service = createGuiService({
    port: 0,
    sessionFile: false,
    startSweep: null,
    poolRead: async () => [broken, healthy],
    fetcher: async (_url, init) => {
      const auth = init.headers.get("Authorization");
      calledTokens.push(auth);
      if (auth.includes(broken.accessToken)) {
        return new Response('{"error":{"message":"account dead"}}', { status: 403 });
      }
      return new Response('event: response.output_text.delta\ndata: {"delta":"Pong"}\n\n', { status: 200 });
    },
  });
  const addr = await service.listen();
  const base = `http://127.0.0.1:${addr.port}/`;
  try {
    const html = await (await fetch(base + "ui")).text();
    const cap = html.match(/meta name="gptfree-session" content="([0-9a-f]{64})"/)?.[1];
    const api = async (route, body) => {
      const headers = { Origin: "null", "X-GPTFree-Session": cap };
      if (body !== undefined) headers["Content-Type"] = "application/json";
      const r = await fetch(`${base}api/${route}`, {
        method: body === undefined ? "GET" : "POST",
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
      });
      return { status: r.status, json: await r.json() };
    };
    const list = await api("accounts");
    const deadRow = list.json.accounts.find((a) => a.slotTag === accountSlotTag("dead@example.com"));
    const ping = await api("accounts/ping", { id: deadRow.id });
    assert.equal(ping.status, 200);
    assert.equal(ping.json.ok, false);
    assert.equal(calledTokens.length, 1);
    assert.ok(calledTokens[0].includes(broken.accessToken));
  } finally {
    await service.close();
  }
});

test("http-proxy resolves env/NO_PROXY, masks credentials, and forwards HTTP requests via forward proxy", async () => {
  assert.equal(sanitizeProxyForDisplay("http://alice:s3cret@proxy.internal:7890"), "http://***@proxy.internal:7890");
  assert.equal(matchesNoProxy("https://chatgpt.com/backend-api", "localhost,.chatgpt.com"), true);
  assert.equal(matchesNoProxy("https://chatgpt.com/backend-api", "localhost,example.com"), false);
  assert.equal(
    resolveEffectiveProxy("", "https://chatgpt.com/test", {
      MAGPIE_GPTFREE_PROXY: "host.docker.internal:7890",
      NO_PROXY: "127.0.0.1",
    }),
    "http://host.docker.internal:7890",
  );
  assert.equal(
    resolveEffectiveProxy("", "https://chatgpt.com/test", {
      HTTPS_PROXY: "http://proxy.test:8080",
      NO_PROXY: "chatgpt.com",
    }),
    "",
  );
  // Explicit per-account proxy must NOT be bypassed by env NO_PROXY (anti-IP-leak),
  // while loopback targets still always bypass proxy.
  assert.equal(
    resolveEffectiveProxy("http://proxy.test:8080", "https://chatgpt.com/test", {
      NO_PROXY: "chatgpt.com",
    }),
    "http://proxy.test:8080",
  );
  assert.equal(
    resolveEffectiveProxy("http://proxy.test:8080", "http://127.0.0.1:37986/ui", {}),
    "",
  );

  // End-to-end forward HTTP proxy check (also verifies Proxy-Authorization forwarding)
  let seenAuth = "";
  let seenPath = "";
  const proxyServer = createServer((req, res) => {
    seenAuth = String(req.headers["proxy-authorization"] || "");
    seenPath = String(req.url || "");
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ proxied: true }));
  });
  await new Promise((resolve) => proxyServer.listen(0, "127.0.0.1", resolve));
  const proxyPort = proxyServer.address().port;
  try {
    const res = await proxyFetch("http://example.invalid/ping", { method: "GET" }, {
      proxy: `http://u1:p1@127.0.0.1:${proxyPort}`,
      env: {},
    });
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), { proxied: true });
    assert.equal(seenPath, "http://example.invalid/ping");
    assert.equal(seenAuth, "Basic " + Buffer.from("u1:p1").toString("base64"));
  } finally {
    await new Promise((resolve) => proxyServer.close(resolve));
  }
});

test("headless Linux guards fail cleanly without spawning xdg-open or zenity", async () => {
  let spawned = false;
  assert.throws(
    () => openExternalUrl("https://auth.openai.com/oauth/authorize?client_id=x", {
      platform: "linux",
      env: {},
      spawner: () => { spawned = true; return { on() {}, unref() {} }; },
    }),
    /无头\/Docker/,
  );
  assert.equal(spawned, false);

  await assert.rejects(
    () => pickAccountTxt({
      platform: "linux",
      env: {},
      runner: async () => { spawned = true; return { stdout: "" }; },
    }),
    /无头\/Docker/,
  );
  assert.equal(spawned, false);
});

test("5-column TXT parser preserves refreshToken string", () => {
  const tok = codexJwt("five@example.com");
  const parsed = parseAccounts(`five@example.com----pass123----${SEED}----${tok}----rt_five_col_value`);
  assert.equal(parsed.errors.length, 0);
  assert.equal(parsed.accounts.length, 1);
  assert.equal(parsed.accounts[0].refreshToken, "rt_five_col_value");
});

test("CPA export provides one-shot authenticated download and prunes stale zips", async () => {
  const dir = await mkdtemp(join(tmpdir(), "gptfree-cpa-dl-"));
  try {
    // Seed 6 old zip files (48h old) so cleanup prunes the oldest beyond 5
    const oldTime = new Date(Date.now() - 48 * 3600 * 1000);
    for (let i = 0; i < 6; i++) {
      const f = join(dir, `gptfree-cpa-2026-01-0${i + 1}T00-00-00.zip`);
      await writeFile(f, "old");
      await utimes(f, oldTime, oldTime);
    }

    const service = createGuiService({
      port: 0,
      sessionFile: false,
      startSweep: null,
      exportDir: dir,
      poolRead: async () => [
        { email: "codex@example.com", password: "", totp: "", accessToken: codexJwt("codex@example.com") },
      ],
    });
    const addr = await service.listen();
    const base = `http://127.0.0.1:${addr.port}/`;
    try {
      const html = await (await fetch(base + "ui")).text();
      const cap = html.match(/meta name="gptfree-session" content="([0-9a-f]{64})"/)?.[1];
      const expRes = await fetch(base + "api/export/cpa", {
        method: "POST",
        headers: { Origin: "null", "X-GPTFree-Session": cap, "Content-Type": "application/json" },
        body: "{}",
      });
      assert.equal(expRes.status, 200);
      const body = await expRes.json();
      assert.ok(body.downloadToken);
      assert.equal(body.accounts, 1);

      // First download succeeds and returns ZIP bytes
      const dl1 = await fetch(`${base}api/export/cpa/download?token=${body.downloadToken}`, {
        headers: { Origin: "null", "X-GPTFree-Session": cap },
      });
      assert.equal(dl1.status, 200);
      assert.equal(dl1.headers.get("content-type"), "application/zip");
      const bytes = new Uint8Array(await dl1.arrayBuffer());
      assert.equal(bytes[0], 0x50); // 'P'
      assert.equal(bytes[1], 0x4b); // 'K'

      // Second download with same one-shot token returns 404
      const dl2 = await fetch(`${base}api/export/cpa/download?token=${body.downloadToken}`, {
        headers: { Origin: "null", "X-GPTFree-Session": cap },
      });
      assert.equal(dl2.status, 404);

      const remainingZips = (await readdir(dir)).filter((n) => n.endsWith(".zip"));
      assert.equal(remainingZips.length, 6); // 5 retained + 1 newly created
    } finally {
      await service.close();
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("python-daemon-pool immediately kills corrupted worker outputting non-JSON or missing id", async () => {
  const dir = await mkdtemp(join(tmpdir(), "gptfree-daemon-bad-"));
  const badWorker = join(dir, "bad_worker.py");
  await writeFile(
    badWorker,
    "import sys\nfor line in sys.stdin:\n    sys.stdout.write('not-valid-json\\n')\n    sys.stdout.flush()\n",
    "utf8",
  );
  const pool = createPythonDaemonPool({ maxWorkers: 1, idleMs: 5000 });
  try {
    const res = await pool.execute(resolvePython(), badWorker, { action: "probe" }, { timeout: 5000 });
    assert.equal(res.ok, false);
    assert.equal(res.error_code, "invalid_worker_output");
    assert.equal(pool.size(), 0);
  } finally {
    pool.closeAll();
    await rm(dir, { recursive: true, force: true });
  }
});

test("mixed pool routes explicit Web text models directly to Web channel instead of Codex 404", async () => {
  let codexCalled = 0;
  let webCalled = 0;
  const accounts = [
    { email: "codex@example.com", password: "", totp: "", accessToken: codexJwt("codex@example.com") },
    { email: "web@example.com", password: "p", totp: SEED, accessToken: webJwt("web@example.com") },
  ];
  const res = await poolFetch(
    `${CODEX_BASE}/responses`,
    {
      method: "POST",
      body: JSON.stringify({ model: "gpt-5.6-luna", input: "hello", stream: false }),
    },
    {
      read: async () => accounts,
      fetcher: async () => { codexCalled++; return new Response("not found", { status: 404 }); },
      webTextRunner: async () => { webCalled++; return { ok: true, text: "hi from web" }; },
    },
  );
  assert.equal(res.status, 200);
  assert.equal(codexCalled, 0);
  assert.equal(webCalled, 1);
});
