import assert from "node:assert/strict";
import { test } from "node:test";
import { createServer } from "node:http";
import { createServer as createNetServer } from "node:net";
import { mkdtemp, mkdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  buildAutoAssignPlan,
  isBlockedIp,
  maskSubscriptionUrl,
  parseManualProxyLines,
  parseSubscriptionContent,
  validateMirrorPrefixUrl,
  validateSubscriptionUrl,
  writeProxyPoolConfig,
} from "../lib/proxy-pool.mjs";
import {
  buildMihomoConfigYaml,
  findMihomoBinary,
  sanitizeMihomoLog,
  validateMihomoBinPath,
} from "../lib/mihomo-manager.mjs";
import {
  proxyFetch,
  resolveEffectiveProxy,
  sanitizeProxyForDisplay,
} from "../lib/http-proxy.mjs";
import {
  clearCodexRuntimeState,
  discoverPoolModels,
  probeAccountImageQuota,
  renewAccount,
} from "../lib/codex-pool.mjs";
import { executeWebImageGeneration } from "../lib/chatgpt-web-image.mjs";
import { parseAccounts, validateProxyUrl } from "../lib/credentials.mjs";
import { listPool, updateManyAccountProxies, upsertPool } from "../lib/pool-vault.mjs";
import { createInMemoryStatsStore, isAccountRateLimited, recordQuotaCheck } from "../lib/pool-stats.mjs";
import { buildCpaExport } from "../lib/cpa-export.mjs";
import { createGuiService } from "../lib/gui-service.mjs";

function b64(obj) {
  return Buffer.from(JSON.stringify(obj)).toString("base64url");
}

function makeCodexJwt(email, offsetSec = 7200) {
  return [
    b64({ alg: "RS256", typ: "JWT" }),
    b64({
      exp: Math.floor(Date.now() / 1000) + offsetSec,
      client_id: "app_EMoamEEZ73f0CkXaXp7hrann",
      "https://api.openai.com/auth": { chatgpt_account_id: "acct_codex_1", chatgpt_plan_type: "plus" },
      "https://api.openai.com/profile": { email },
    }),
    "sig_codex",
  ].join(".");
}

function makeWebJwt(email, offsetSec = 7200) {
  return [
    b64({ alg: "RS256", typ: "JWT" }),
    b64({
      exp: Math.floor(Date.now() / 1000) + offsetSec,
      client_id: "app_2SKx67EdpoN0G6j64rFvigXD",
      "https://api.openai.com/profile": { email },
    }),
    "sig_web",
  ].join(".");
}

test("P0-1 & P2-2: buildMihomoConfigYaml uses select proxy-groups with REJECT fallback and listener auth", () => {
  const yaml = buildMihomoConfigYaml({
    controllerPort: 19123,
    secret: "ctrl_sec",
    nodePorts: [{ name: "US-Reality-01", port: 18400 }],
    listenerAuth: { username: "magpie", password: "ephemeral_password_123" },
  });
  assert(yaml.includes("proxy-groups:"));
  assert(yaml.includes('name: "grp-0"'));
  assert(yaml.includes("type: select"));
  assert(yaml.includes('empty-fallback: "REJECT"'));
  assert(yaml.includes('proxy: "grp-0"'));
  assert(yaml.includes('username: "magpie"'));
  assert(yaml.includes('password: "ephemeral_password_123"'));
  assert(yaml.includes("MATCH,REJECT"));
  assert(!yaml.includes('proxy: "US-Reality-01"'), "listeners must never point directly to proxy-providers child");

  const sanitized = sanitizeMihomoLog("failed Bearer tok_abc http://user:pass@1.2.3.4:7890/sub?token=xyz password=123");
  assert(!sanitized.includes("tok_abc"));
  assert(!sanitized.includes("pass@"));
  assert(!sanitized.includes("token=xyz"));
  assert(!sanitized.includes("password=123"));
});

test("P0-2 & P1-5: findMihomoBinary rejects directories and validateMihomoBinPath rejects arbitrary binaries", async () => {
  const dir = await mkdtemp(join(tmpdir(), "magpie-bin-check-"));
  try {
    const fakeSubdir = join(dir, "mihomo");
    await mkdir(fakeSubdir, { recursive: true });
    const res = await findMihomoBinary({ root: dir, configuredPath: fakeSubdir });
    assert.notEqual(res.path, fakeSubdir, "directory named mihomo must never be treated as executable file");

    assert.ok(validateMihomoBinPath("/bin/sh").error);
    assert.ok(validateMihomoBinPath("/usr/bin/python3").error);
    assert.equal(validateMihomoBinPath("/data/gptfree/bin/mihomo").ok, true);
    assert.equal(validateMihomoBinPath("C:\\tools\\mihomo-linux-amd64.exe").ok, true);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("P0-3: proxyFetch follows 302 redirects through HTTP proxy and strips cross-origin Authorization", async () => {
  const seen = [];
  const proxyServer = createServer((req, res) => {
    seen.push({ url: req.url, auth: req.headers.authorization || "", proxyAuth: req.headers["proxy-authorization"] || "" });
    if (req.url === "http://origin-a.invalid/start") {
      res.writeHead(302, { Location: "http://origin-b.invalid/final" });
      res.end();
      return;
    }
    if (req.url === "http://origin-b.invalid/final") {
      res.writeHead(200, { "content-type": "text/plain" });
      res.end("redirect-ok");
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise((r) => proxyServer.listen(0, "127.0.0.1", r));
  const port = proxyServer.address().port;
  try {
    const res = await proxyFetch("http://origin-a.invalid/start", {
      method: "GET",
      headers: { Authorization: "Bearer supersecret" },
    }, {
      proxy: `http://u:p@127.0.0.1:${port}`,
      env: {},
    });
    assert.equal(res.status, 200);
    assert.equal(await res.text(), "redirect-ok");
    assert.equal(seen.length, 2);
    assert.equal(seen[0].auth, "Bearer supersecret");
    assert.equal(seen[1].auth, "", "cross-origin redirect must strip Authorization header");
  } finally {
    proxyServer.close();
  }
});

test("P0-4: maskSubscriptionUrl hides pathname tokens and sanitizeProxyForDisplay masks query secrets", () => {
  const maskedPath = maskSubscriptionUrl("https://sub.example.com/link/AbCdEf1234567890?clash=1");
  assert.equal(maskedPath, "https://sub.example.com/***");
  assert(!maskedPath.includes("AbCdEf1234567890"));

  const maskedProxy = sanitizeProxyForDisplay("https://gateway.example.com:8443/?token=topsecret#frag");
  assert(!maskedProxy.includes("topsecret"));
  assert(!maskedProxy.includes("frag"));
  assert.equal(maskedProxy, "https://gateway.example.com:8443?***");
});

test("Core P0-1: discoverPoolModels preserves per-account proxy inside renewAccount verify callback", async () => {
  const dir = await mkdtemp(join(tmpdir(), "magpie-discover-proxy-"));
  const oldDir = process.env.MAGPIE_GPTFREE_HOME;
  process.env.MAGPIE_GPTFREE_HOME = dir;
  try {
    await writeProxyPoolConfig({ enabled: true }, { root: dir });
    const expiredToken = makeCodexJwt("a@example.com", -600);
    const freshToken = makeCodexJwt("a@example.com", 7200);
    await upsertPool({
      email: "a@example.com",
      password: "",
      totp: "",
      accessToken: expiredToken,
      refreshToken: "rt_old",
      proxy: "http://10.20.30.40:7890",
    }, { root: dir });

    let seenVerifyProxy = "";
    const customVerify = async (_token, opts) => {
      seenVerifyProxy = opts?.proxy || "";
      return { accepted: true, models: { "gpt-5.4": { id: "gpt-5.4" } } };
    };
    // Direct renewAccount verify receives opts.proxy and must not be overwritten by global ""
    const rows = await listPool({ root: dir });
    await renewAccount(rows[0], {
      proxy: "",
      read: () => listPool({ root: dir }),
      save: (r) => upsertPool(r, { root: dir }),
      refreshOAuth: async ({ proxy }) => {
        assert.equal(proxy, "http://10.20.30.40:7890");
        return { accessToken: freshToken, refreshToken: "rt_new" };
      },
      verify: async (tok, opts) => customVerify(tok, { proxy: "", ...opts }),
    });
    assert.equal(seenVerifyProxy, "http://10.20.30.40:7890");

    // Also verify discoverPoolModels custom reauthenticate branch passes per-account proxy
    let customReauthProxy = "";
    await discoverPoolModels({
      read: async () => [{ email: "a@example.com", accessToken: expiredToken, proxy: "http://10.20.30.40:7890" }],
      proxy: "",
      reauthenticate: async (acc, opts) => {
        customReauthProxy = opts?.proxy || "";
        return { ...acc, accessToken: freshToken };
      },
      fetcher: async () => new Response(JSON.stringify({ models: [{ slug: "gpt-5.4" }] }), { status: 200 }),
    });
    assert.equal(customReauthProxy, "http://10.20.30.40:7890");
  } finally {
    if (oldDir === undefined) delete process.env.MAGPIE_GPTFREE_HOME;
    else process.env.MAGPIE_GPTFREE_HOME = oldDir;
    await rm(dir, { recursive: true, force: true });
  }
});

test("Core P0-2: renewAccount never resurrects deleted proxyNode and upsertPool keeps proxy/proxyNode mutually exclusive", async () => {
  const dir = await mkdtemp(join(tmpdir(), "magpie-vault-mutex-"));
  const oldDir = process.env.MAGPIE_GPTFREE_HOME;
  process.env.MAGPIE_GPTFREE_HOME = dir;
  try {
    const email = "u@example.com";
    const tok1 = makeCodexJwt(email, -300);
    const tok2 = makeCodexJwt(email, 7200);
    await upsertPool({ email, password: "", totp: "", accessToken: tok1, refreshToken: "rt_1", proxyNode: "US-Old" }, { root: dir });
    const staleSnapshot = (await listPool({ root: dir }))[0];
    assert.equal(staleSnapshot.proxyNode, "US-Old");

    // User unbinds proxyNode -> switches to manual proxy while background task holds staleSnapshot
    await updateManyAccountProxies([{ email, proxy: "http://5.5.5.5:7890", proxyNode: "" }], { root: dir });

    await renewAccount(staleSnapshot, {
      proxy: "",
      read: () => listPool({ root: dir }),
      save: (r) => upsertPool(r, { root: dir }),
      refreshOAuth: async () => ({ accessToken: tok2, refreshToken: "rt_2" }),
      verify: async () => ({ accepted: true, models: {} }),
    });

    const after = (await listPool({ root: dir }))[0];
    assert.equal(after.proxy, "http://5.5.5.5:7890");
    assert.equal(after.proxyNode, undefined, "deleted proxyNode must NEVER be resurrected by stale snapshot");

    // Incoming proxyNode clears existing manual proxy (mutual exclusion)
    await upsertPool({ email, password: "", totp: "", accessToken: tok2, proxyNode: "JP-New" }, { root: dir });
    const afterNode = (await listPool({ root: dir }))[0];
    assert.equal(afterNode.proxyNode, "JP-New");
    assert.equal(afterNode.proxy, undefined, "setting proxyNode must clear mutually exclusive manual proxy");
  } finally {
    if (oldDir === undefined) delete process.env.MAGPIE_GPTFREE_HOME;
    else process.env.MAGPIE_GPTFREE_HOME = oldDir;
    await rm(dir, { recursive: true, force: true });
  }
});

test("Core P0-3: pure Codex OAuth skips Web 401 reauth in quota probe & image gen and records quotaCheckedAt", async () => {
  clearCodexRuntimeState();
  const statsStore = createInMemoryStatsStore();
  const codexAcc = {
    email: "codex@example.com",
    password: "",
    totp: "",
    accessToken: makeCodexJwt("codex@example.com", 7200),
    refreshToken: "rt_precious",
  };
  let reauthCalls = 0;
  const probe = await probeAccountImageQuota(codexAcc, {
    statsStore,
    runWorker: async () => ({ ok: false, http_status: 401, error_code: "unauthorized" }),
    reauthenticate: async () => { reauthCalls++; return codexAcc; },
  });
  assert.equal(probe.ok, true);
  assert.equal(probe.codexOnly, true);
  assert.equal(reauthCalls, 0, "unexpired pure Codex OAuth must NOT rotate refresh_token on Web 401");

  const stored = Object.values(statsStore.state.accounts)[0];
  assert.ok(stored.quotaCheckedAt, "codexOnly exemption must stamp quotaCheckedAt for quota-sweep staleAfterMinutes");
  assert.equal(stored.imageQuota, null, "codexOnly must not mark imageQuota as 0");
  assert.equal(stored.quotaError, null);

  // Image generation must also skip burning RT on Web 401 for unexpired pure Codex OAuth
  let imgReauthCalls = 0;
  const webAcc = {
    email: "web@example.com",
    password: "pw",
    totp: "",
    accessToken: makeWebJwt("web@example.com", 7200),
  };
  const imgRes = await executeWebImageGeneration({
    accounts: [codexAcc, webAcc],
    request: { prompt: "a cat", model: "gpt-image-2", n: 1 },
    runWorker: async (payload) => {
      if (payload.access_token === codexAcc.accessToken) {
        return { ok: false, http_status: 401, error_code: "unauthorized" };
      }
      return { ok: true, data: [{ b64_json: "iVBORw0KGgo=" }] };
    },
    reauthenticate: async () => { imgReauthCalls++; return codexAcc; },
  });
  assert.equal(imgRes.data.length, 1);
  assert.equal(imgReauthCalls, 0, "image failover must not burn pure Codex OAuth refresh_token on Web 401");
});

test("P1-1: Clash YAML parser handles proxy-groups before proxies, flow comments, anchors, payload:, and SSR remarks", () => {
  const trickyYaml = [
    "proxy-groups:",
    "  - name: AUTO",
    "    type: url-test",
    "    proxies:",
    "      - US-01",
    "  - name: SELECT",
    "    type: select",
    "    proxies:",
    "      - AUTO",
    "proxies:",
    '  - &p1 { name: "US-Flow-Comment", type: vless, server: us.example.com, port: 443 } # inline comment',
    "  - name: JP-Block-01",
    "    type: hysteria2",
  ].join("\n");
  const parsed = parseSubscriptionContent(trickyYaml, { excludePattern: "" });
  assert.equal(parsed.format, "clash_yaml");
  assert.deepEqual(parsed.nodes.map((n) => n.name), ["US-Flow-Comment", "JP-Block-01"]);

  const providerPayload = [
    "payload:",
    '  - { name: "SG-Provider-01", type: trojan, server: sg.example.com, port: 443 }',
  ].join("\n");
  const parsedProvider = parseSubscriptionContent(providerPayload, { excludePattern: "" });
  assert.equal(parsedProvider.format, "clash_yaml");
  assert.deepEqual(parsedProvider.nodes.map((n) => n.name), ["SG-Provider-01"]);

  const ssrRemarks = Buffer.from("US-SSR-Node", "utf8").toString("base64url");
  const ssrBody = Buffer.from(`1.2.3.4:443:origin:aes-256-cfb:plain:cGFzcw/?remarks=${ssrRemarks}`, "utf8").toString("base64url");
  const parsedSsr = parseSubscriptionContent(`ssr://${ssrBody}`, { excludePattern: "" });
  assert.equal(parsedSsr.format, "uri_list");
  assert.deepEqual(parsedSsr.nodes.map((n) => n.name), ["US-SSR-Node"]);
});

test("P1-4: SOCKS5 handshake stalls time out instead of hanging forever", async () => {
  const stalledSocks = createNetServer((sock) => {
    // Accept TCP connection and read greeting, then intentionally never reply.
    sock.on("data", () => {});
  });
  await new Promise((r) => stalledSocks.listen(0, "127.0.0.1", r));
  const port = stalledSocks.address().port;
  const started = Date.now();
  try {
    await assert.rejects(
      () => proxyFetch("https://example.invalid/ping", { method: "GET" }, {
        proxy: `socks5://127.0.0.1:${port}`,
        timeoutMs: 1000,
        env: {},
      }),
      /超时|timeout/i,
    );
    assert(Date.now() - started < 3500, "stalled SOCKS5 handshake must abort promptly");
  } finally {
    stalledSocks.close();
  }
});

test("P1-5: SSRF blocks trailing-dot localhost, RFC1918, CGNAT/Alibaba IMDS, IPv4-mapped IPv6, ULA, and http mirrors", () => {
  for (const bad of [
    "http://localhost./sub",
    "http://0.0.0.1/sub",
    "http://10.0.0.1/sub",
    "http://100.100.100.200/latest/meta-data",
    "http://172.17.0.1/sub",
    "http://192.168.1.1/sub",
    "http://[::]/sub",
    "http://[::ffff:127.0.0.1]/sub",
    "http://[::ffff:7f00:1]/sub",
    "http://[fd00:ec2::254]/latest/meta-data",
    "http://host.docker.internal/sub",
  ]) {
    assert.ok(validateSubscriptionUrl(bad).error, `expected SSRF block for ${bad}`);
  }
  assert.equal(isBlockedIp("::ffff:169.254.169.254"), true);
  assert.equal(isBlockedIp("1.1.1.1"), false);

  assert.ok(validateMirrorPrefixUrl("http://ghfast.top/").error, "mirror must require https");
  assert.ok(validateMirrorPrefixUrl("https://ghfast.top/?x=1").error, "mirror must reject query");
  assert.ok(validateMirrorPrefixUrl("https://127.0.0.1/").error, "mirror must reject loopback");
  assert.equal(validateMirrorPrefixUrl("https://ghfast.top").url, "https://ghfast.top/");
});

test("P1-6 & P2: GUI append/delete manual proxies, disabled subscription assign guard, stats proxyPoolEnabled, dead-account prune, CPA collision, URL normalization & 5-col TXT", async () => {
  // URL normalization deduplicates trailing slash
  assert.equal(validateProxyUrl("HTTP://1.2.3.4:7890/").proxy, "http://1.2.3.4:7890");
  const dupManual = parseManualProxyLines("http://1.2.3.4:7890\nhttp://1.2.3.4:7890/");
  assert.equal(dupManual.entries.length, 1);

  // 5-col TXT with mail link before JWT
  const tok = makeWebJwt("m5@example.com", 7200);
  const parsedTxt = parseAccounts(`m5@example.com----pw----JBSWY3DPEHPK3PXP----https://mail.example/inbox----${tok}`);
  assert.equal(parsedTxt.accounts.length, 1);
  assert.equal(parsedTxt.accounts[0].accessToken, tok);
  assert.equal(parsedTxt.accounts[0].mailUrl, "https://mail.example/inbox");

  // CPA export keeps both a+b@example.com and a_b@example.com without dropping either
  const cpaExp = buildCpaExport([
    { email: "a+b@example.com", accessToken: makeCodexJwt("a+b@example.com") },
    { email: "a_b@example.com", accessToken: makeCodexJwt("a_b@example.com") },
  ]);
  const jsonFiles = cpaExp.files.filter((f) => f.name.endsWith(".json"));
  assert.equal(jsonFiles.length, 2);
  assert.equal(cpaExp.skipped, 0);

  // recordQuotaCheck remaining: 0 without restoreAt sets finite cooldown instead of permanent null lock
  const stStore = createInMemoryStatsStore();
  await recordQuotaCheck({ email: "q@example.com", quota: 0, restoreAt: null, hasImageLimit: true }, { statsStore: stStore });
  const qRec = Object.values(stStore.state.accounts)[0];
  assert.ok(qRec.limitedUntil, "zero quota without restoreAt must set a finite fallback cooldown");
  assert.equal(isAccountRateLimited("q@example.com", stStore.state), true);

  // buildAutoAssignPlan rebinds stale/deleted bindings even when onlyUnassigned: true
  const rebindPlan = buildAutoAssignPlan(
    [{ email: "x@example.com", proxyNode: "Deleted-Node" }],
    [{ kind: "manual", url: "http://9.9.9.9:8080" }],
    { onlyUnassigned: true },
  );
  assert.equal(rebindPlan.length, 1);
  assert.equal(rebindPlan[0].proxy, "http://9.9.9.9:8080");

  // GUI end-to-end checks
  const dir = await mkdtemp(join(tmpdir(), "magpie-v082-gui-"));
  await upsertPool({ email: "live@example.com", password: "pw", totp: "", accessToken: makeWebJwt("live@example.com", 7200) }, { root: dir });
  await upsertPool({ email: "dead@example.com", password: "", totp: "", accessToken: makeCodexJwt("dead@example.com", -3600) }, { root: dir });

  let syncForceFlag = null;
  const service = createGuiService({
    port: 0,
    sessionFile: false,
    proxyPoolRoot: dir,
    poolRead: () => listPool({ root: dir }),
    poolUpdateProxies: (updates) => updateManyAccountProxies(updates, { root: dir }),
    poolRemoveMany: async (emails) => {
      const { removeManyPool } = await import("../lib/pool-vault.mjs");
      return removeManyPool(emails, { root: dir });
    },
    onPoolChange: async (opts) => {
      syncForceFlag = opts?.force === true;
      return { connected: true, count: (await listPool({ root: dir })).length };
    },
  });
  const { port } = await service.listen();
  const base = `http://127.0.0.1:${port}/`;
  try {
    const html = await (await fetch(base + "ui")).text();
    const token = html.match(/meta name="gptfree-session" content="([0-9a-f]{64})"/)?.[1];
    const api = async (route, body) => {
      const res = await fetch(base + "api/" + route, {
        method: body === undefined ? "GET" : "POST",
        headers: {
          "X-GPTFree-Session": token,
          Origin: "null",
          ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      return { status: res.status, json: await res.json() };
    };

    // /api/sync passes force: true
    const synced = await api("sync", {});
    assert.equal(synced.status, 200);
    assert.equal(syncForceFlag, true);

    // Append manual proxies without wiping existing
    await api("proxy-pool/settings", { enabled: true, manualText: "P1 | http://1.1.1.1:8080" });
    const appended = await api("proxy-pool/settings", { manualText: "P2 | http://2.2.2.2:8080", manualMode: "append" });
    assert.equal(appended.status, 200);
    assert.equal(appended.json.manualProxies.length, 2);

    // Delete single manual proxy by ID
    const removedOne = await api("proxy-pool/settings", { removeManualId: appended.json.manualProxies[0].id });
    assert.equal(removedOne.status, 200);
    assert.equal(removedOne.json.manualProxies.length, 1);

    // /api/stats exposes proxyPoolEnabled
    const statsRes = await api("stats");
    assert.equal(statsRes.status, 200);
    assert.equal(statsRes.json.proxyPoolEnabled, true);

    // Assign with source=subscription rejected when subscription switch is OFF
    const badAssign = await api("proxy-pool/assign", { autoAssign: true, source: "subscription" });
    assert.equal(badAssign.status, 400);

    // /api/remove-batch mode=invalid prunes unrenewable expired account while keeping live account
    const pruned = await api("remove-batch", { mode: "invalid" });
    assert.equal(pruned.status, 200);
    assert.equal(pruned.json.removed, 1);
    assert.equal(pruned.json.remaining, 1);
  } finally {
    await service.close();
    await rm(dir, { recursive: true, force: true });
  }
});
