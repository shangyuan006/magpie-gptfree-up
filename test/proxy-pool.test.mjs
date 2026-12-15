import assert from "node:assert/strict";
import { test } from "node:test";
import { EventEmitter } from "node:events";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  buildAutoAssignPlan,
  defaultProxyPoolConfig,
  parseManualProxyLines,
  parseSubscriptionContent,
  readProxyPoolConfig,
  resolveAccountProxy,
  testProxyEndpoints,
  validateSubscriptionUrl,
  writeProxyPoolConfig,
} from "../lib/proxy-pool.mjs";
import {
  buildMihomoConfigYaml,
  getMihomoRuntimeState,
  refreshSubscription,
  selectMihomoReleaseAsset,
  stopMihomo,
} from "../lib/mihomo-manager.mjs";
import { createGuiService } from "../lib/gui-service.mjs";
import { listPool, updateManyAccountProxies, upsertPool } from "../lib/pool-vault.mjs";
import { executeWebTextGeneration } from "../lib/chatgpt-web-text.mjs";

function b64(obj) {
  return Buffer.from(JSON.stringify(obj)).toString("base64url");
}

function makeJwt(email, offsetSec = 7200) {
  return [
    b64({ alg: "RS256", typ: "JWT" }),
    b64({
      exp: Math.floor(Date.now() / 1000) + offsetSec,
      client_id: "app_2SKx67EdpoN0G6j64rFvigXD",
      "https://api.openai.com/profile": { email },
    }),
    "sig_proxy_test",
  ].join(".");
}

test("proxy pool defaults to disabled and preserves fallback global proxy with zero side effects", async () => {
  const dir = await mkdtemp(join(tmpdir(), "magpie-proxy-off-"));
  try {
    const cfg = await readProxyPoolConfig({ root: dir });
    assert.equal(cfg.enabled, false);
    assert.equal(cfg.subscription.enabled, false);

    // Even if an account carries a stored proxy/proxyNode, global switch OFF
    // transparently falls back to the global proxy.
    const resolved = await resolveAccountProxy(
      { email: "a@example.com", proxy: "socks5://1.2.3.4:1080", proxyNode: "US-1" },
      "http://127.0.0.1:7890",
      { root: dir },
    );
    assert.equal(resolved.ok, true);
    assert.equal(resolved.proxy, "http://127.0.0.1:7890");
    assert.equal(resolved.source, "global");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("parseManualProxyLines and validateSubscriptionUrl enforce protocol and SSRF safety", () => {
  const parsed = parseManualProxyLines([
    "# comment",
    "美国家宽1 | socks5://user:pass@1.2.3.4:1080",
    "http://5.6.7.8:7890",
    "http://5.6.7.8:7890", // duplicate
    "ftp://9.9.9.9:21",    // invalid
  ].join("\n"));
  assert.equal(parsed.entries.length, 2);
  assert.equal(parsed.entries[0].label, "美国家宽1");
  assert.equal(parsed.entries[0].url, "socks5://user:pass@1.2.3.4:1080");
  assert.equal(parsed.errors.length, 1);
  assert.equal(parsed.errors[0].line, 5);

  assert.equal(validateSubscriptionUrl("https://sub.example.com/api/sub?token=abc").ok, true);
  assert.ok(validateSubscriptionUrl("http://127.0.0.1:8080/sub").error);
  assert.ok(validateSubscriptionUrl("http://localhost/sub").error);
  assert.ok(validateSubscriptionUrl("http://169.254.169.254/latest/meta-data").error);
  assert.ok(validateSubscriptionUrl("file:///etc/passwd").error);
});

test("parseSubscriptionContent handles Clash YAML and Base64 V2Ray subscriptions with keyword filtering", () => {
  const clashYaml = [
    "proxies:",
    '  - { name: "香港 01", type: vless, server: hk.example.com, port: 443 }',
    '  - { name: "美国 住宅 01", type: vless, server: us1.example.com, port: 443 }',
    "  - name: 日本 原生 02",
    "    type: hysteria2",
    "    server: jp2.example.com",
    "    port: 443",
    '  - { name: "剩余流量：100GB", type: ss, server: info.example.com, port: 80 }',
  ].join("\n");

  const resYaml = parseSubscriptionContent(clashYaml);
  assert.equal(resYaml.format, "clash_yaml");
  assert.equal(resYaml.totalRaw, 4);
  assert.deepEqual(resYaml.nodes.map((n) => n.name), ["美国 住宅 01", "日本 原生 02"]);
  assert.deepEqual(resYaml.nodes.map((n) => n.type), ["vless", "hysteria2"]);

  const vmessObj = Buffer.from(JSON.stringify({ v: "2", ps: "新加坡-VMess", add: "sg.example.com", port: 443 })).toString("base64");
  const uriList = [
    "vless://uuid@us.example.com:443?security=reality#US-Reality-01",
    `vmess://${vmessObj}`,
    "trojan://pass@hk.example.com:443#HK-Filtered",
    "hy2://pass@jp.example.com:443#JP-Hy2-03",
  ].join("\n");
  const b64Sub = Buffer.from(uriList, "utf8").toString("base64");
  const resB64 = parseSubscriptionContent(b64Sub, { maxNodes: 10 });
  assert.equal(resB64.format, "v2ray_base64");
  assert.deepEqual(resB64.nodes.map((n) => n.name), ["US-Reality-01", "新加坡-VMess", "JP-Hy2-03"]);
  assert.deepEqual(resB64.nodes.map((n) => n.type), ["vless", "vmess", "hy2"]);
});

test("resolveAccountProxy enforces priority and fails closed when a bound subscription node is offline", async () => {
  const dir = await mkdtemp(join(tmpdir(), "magpie-proxy-resolve-"));
  try {
    await writeProxyPoolConfig({
      enabled: true,
      manualProxies: [{ id: "mp_1", label: "M1", url: "socks5://10.0.0.2:1080" }],
      subscription: { enabled: true },
    }, { root: dir });

    // 1. Bound manual proxy wins over global proxy
    const rManual = await resolveAccountProxy(
      { email: "m@example.com", proxy: "socks5://10.0.0.2:1080" },
      "http://127.0.0.1:7890",
      { root: dir, runtimeNodes: [] },
    );
    assert.equal(rManual.ok, true);
    assert.equal(rManual.proxy, "socks5://10.0.0.2:1080");
    assert.equal(rManual.source, "manual");

    // 2. Bound subscription node resolves to live local loopback listener
    const rLive = await resolveAccountProxy(
      { email: "s@example.com", proxyNode: "US-01" },
      "http://127.0.0.1:7890",
      { root: dir, runtimeNodes: [{ name: "US-01", proxyUrl: "http://127.0.0.1:18401" }] },
    );
    assert.equal(rLive.ok, true);
    assert.equal(rLive.proxy, "http://127.0.0.1:18401");
    assert.equal(rLive.source, "subscription");

    // 3. Bound subscription node OFFLINE -> fail closed (NEVER leak to direct host IP)
    const rOffline = await resolveAccountProxy(
      { email: "s@example.com", proxyNode: "US-01" },
      "http://127.0.0.1:7890",
      { root: dir, runtimeNodes: [] },
    );
    assert.equal(rOffline.ok, false);
    assert.equal(rOffline.proxy, "");
    assert.match(rOffline.error, /阻止直连|离线/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("buildAutoAssignPlan distributes accounts evenly and pool-vault preserves & updates proxy bindings", async () => {
  const dir = await mkdtemp(join(tmpdir(), "magpie-vault-proxy-"));
  try {
    for (const email of ["a@example.com", "b@example.com", "c@example.com", "d@example.com"]) {
      await upsertPool({ email, password: "pw", totp: "", accessToken: makeJwt(email) }, { root: dir });
    }
    const rows = await listPool({ root: dir });
    const plan = buildAutoAssignPlan(rows, [
      { kind: "manual", url: "http://1.1.1.1:8080" },
      { kind: "subscription", node: "US-Node-1" },
    ], { onlyUnassigned: false });
    assert.equal(plan.length, 4);
    assert.equal(plan.filter((p) => p.proxy === "http://1.1.1.1:8080").length, 2);
    assert.equal(plan.filter((p) => p.proxyNode === "US-Node-1").length, 2);

    await updateManyAccountProxies(plan, { root: dir });
    let after = await listPool({ root: dir });
    assert.equal(after[0].proxy, "http://1.1.1.1:8080");
    assert.equal(after[1].proxyNode, "US-Node-1");

    // Re-upserting token refresh must NOT wipe saved proxy / proxyNode
    await upsertPool({ email: "a@example.com", password: "pw", totp: "", accessToken: makeJwt("a@example.com", 9999) }, { root: dir });
    await upsertPool({ email: "b@example.com", password: "pw", totp: "", accessToken: makeJwt("b@example.com", 9999) }, { root: dir });
    after = await listPool({ root: dir });
    assert.equal(after[0].proxy, "http://1.1.1.1:8080");
    assert.equal(after[1].proxyNode, "US-Node-1");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("buildMihomoConfigYaml enforces loopback-only bindings, MATCH,REJECT and selectMihomoReleaseAsset picks platform build", () => {
  const yaml = buildMihomoConfigYaml({
    controllerPort: 19999,
    secret: "sec_123",
    nodePorts: [
      { name: 'US "Quote" : Node', port: 18401 },
      { name: "JP-02", port: 18402 },
    ],
    listenerAuth: { username: "magpie", password: "rnd_secret_password" },
  });
  assert(yaml.includes("bind-address: 127.0.0.1"));
  assert(yaml.includes("allow-lan: false"));
  assert(yaml.includes("MATCH,REJECT"));
  assert(yaml.includes("proxy-groups:"));
  assert(yaml.includes('name: "grp-0"'));
  assert(yaml.includes('empty-fallback: "REJECT"'));
  assert(yaml.includes('proxy: "grp-0"'));
  assert(yaml.includes('username: "magpie"'));
  assert(yaml.includes("port: 18401"));

  const asset = selectMihomoReleaseAsset([
    { name: "mihomo-linux-amd64-alpha-v1.19.0.gz", browser_download_url: "https://example/alpha" },
    { name: "mihomo-linux-amd64-compatible-v1.19.0.gz", browser_download_url: "https://example/compat" },
    { name: "mihomo-windows-amd64-v1.19.0.zip", browser_download_url: "https://example/win" },
  ], { platform: "linux", arch: "x64" });
  assert.equal(asset.url, "https://example/compat");
  assert.equal(asset.ext, "gz");
});

test("testProxyEndpoints detects exit country, latency, and duplicate shared exit IPs", async () => {
  const results = await testProxyEndpoints([
    { key: "n1", label: "US-1", kind: "subscription", proxyUrl: "http://127.0.0.1:18401" },
    { key: "n2", label: "US-2", kind: "subscription", proxyUrl: "http://127.0.0.1:18402" },
    { key: "n3", label: "JP-1", kind: "manual", proxyUrl: "socks5://1.2.3.4:1080" },
  ], {
    fetcher: async (_url, { proxy }) => {
      if (proxy === "http://127.0.0.1:18401" || proxy === "http://127.0.0.1:18402") {
        return new Response("ip=198.51.100.10\nloc=US\n", { status: 200 });
      }
      return new Response("ip=203.0.113.20\nloc=JP\n", { status: 200 });
    },
  });
  assert.equal(results[0].ok, true);
  assert.equal(results[0].loc, "US");
  assert.equal(results[0].ipMasked, "198.51.*.*");
  assert.equal(results[0].sharedIpCount, 2);
  assert.equal(results[1].sharedIpCount, 2);
  assert.equal(results[2].sharedIpCount, 1);
  assert.equal(results[2].loc, "JP");
});

test("GUI /api/proxy-pool end-to-end: toggle switches, manual pool, Clash subscription with managed Mihomo lifecycle, auto-assign, and zero secret leaks", async () => {
  const dir = await mkdtemp(join(tmpdir(), "magpie-gui-proxy-"));
  const fakeBin = join(dir, "bin", process.platform === "win32" ? "mihomo.exe" : "mihomo");
  await writeFile(join(dir, ".keep"), "");
  await import("node:fs/promises").then((fs) => fs.mkdir(join(dir, "bin"), { recursive: true }));
  await writeFile(fakeBin, "fake-mihomo-binary", { mode: 0o755 });

  await upsertPool({ email: "u1@example.com", password: "pw", totp: "", accessToken: makeJwt("u1@example.com") }, { root: dir });
  await upsertPool({ email: "u2@example.com", password: "pw", totp: "", accessToken: makeJwt("u2@example.com") }, { root: dir });

  let killedCount = 0;
  let spawnCount = 0;
  const mockSpawn = async () => {
    spawnCount++;
    const child = new EventEmitter();
    child.pid = 40000 + spawnCount;
    child.exitCode = null;
    child.signalCode = null;
    child.kill = () => {
      killedCount++;
      child.exitCode = 0;
      child.emit("exit", 0);
    };
    return { child, getLastStderr: () => "" };
  };

  const service = createGuiService({
    port: 0,
    sessionFile: false,
    proxyPoolRoot: dir,
    poolRead: () => listPool({ root: dir }),
    poolUpdateProxies: (updates) => updateManyAccountProxies(updates, { root: dir }),
    mihomoSpawn: mockSpawn,
    subscriptionFetcher: async () => new Response(
      'proxies:\n  - { name: "US-Sub-1", type: vless, server: us.example.com, port: 443 }\n',
      { status: 200 },
    ),
    proxyPoolTestFetcher: async () => new Response("ip=198.51.100.77\nloc=US\n", { status: 200 }),
  });

  const { port } = await service.listen();
  const base = `http://127.0.0.1:${port}/`;
  try {
    const html = await (await fetch(base + "ui")).text();
    const token = html.match(/meta name="gptfree-session" content="([0-9a-f]{64})"/)?.[1];
    assert(token);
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

    // 1. Initially disabled
    const init = await api("proxy-pool");
    assert.equal(init.status, 200);
    assert.equal(init.json.enabled, false);
    assert.equal(init.json.subscription.enabled, false);
    assert.equal(init.json.subscription.running, false);

    // 2. Enable global switch + add manual proxy with credentials + enable subscription
    const saved = await api("proxy-pool/settings", {
      enabled: true,
      manualText: "住宅1 | socks5://secretuser:secretpass@1.2.3.4:1080",
      subscription: {
        enabled: true,
        url: "https://sub.example.com/get?token=topsecret_sub_token",
      },
    });
    assert.equal(saved.status, 200);
    assert.equal(saved.json.enabled, true);
    assert.equal(saved.json.manualProxies.length, 1);
    const savedBlob = JSON.stringify(saved.json);
    assert(!savedBlob.includes("secretpass"), "manual proxy password must never leak to UI");
    assert(!savedBlob.includes("topsecret_sub_token"), "subscription query token must never leak to UI");

    // 3. Refresh subscription -> spawns managed Mihomo
    const refreshed = await api("proxy-pool/subscription/refresh", {});
    assert.equal(refreshed.status, 200);
    assert.equal(refreshed.json.subscription.running, true);
    assert.equal(refreshed.json.subscription.nodes.length, 1);
    assert.equal(refreshed.json.subscription.nodes[0].name, "US-Sub-1");
    assert.equal(spawnCount, 1);

    // 4. Auto-assign evenly across 1 manual proxy + 1 subscription node
    const assigned = await api("proxy-pool/assign", { autoAssign: true, source: "all", onlyUnassigned: false });
    assert.equal(assigned.status, 200);
    assert.equal(assigned.json.updated, 2);

    // 5. Test proxy endpoints
    const tested = await api("proxy-pool/test", { scope: "all" });
    assert.equal(tested.status, 200);
    assert.equal(tested.json.tested, 2);
    assert.equal(tested.json.passed, 2);
    assert.equal(tested.json.uniqueExitIps, 1);

    // 6. Turning off subscription switch immediately stops Mihomo
    const subOff = await api("proxy-pool/settings", { subscription: { enabled: false } });
    assert.equal(subOff.status, 200);
    assert.equal(subOff.json.subscription.running, false);
    assert.equal(killedCount, 1);
    assert.equal(getMihomoRuntimeState({ root: dir }).running, false);

    // 7. Verify frontend app.js remains free of innerHTML and localStorage
    const appJs = await (await fetch(base + "assets/app.js")).text();
    assert(!appJs.includes("innerHTML"));
    assert(!appJs.includes("localStorage"));
    assert(appJs.includes("proxy-pool/settings"));
  } finally {
    await stopMihomo({ root: dir });
    await service.close();
    await rm(dir, { recursive: true, force: true });
  }
});
