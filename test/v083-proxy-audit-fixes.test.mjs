import assert from "node:assert/strict";
import { test } from "node:test";
import { createServer } from "node:http";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";

import {
  assertSafeRemoteUrl,
  isBlockedIp,
  parseManualProxyLines,
  parseSubscriptionContent,
  testProxyEndpoints,
  validateSubscriptionUrl,
  writeProxyPoolConfig,
} from "../lib/proxy-pool.mjs";
import {
  buildMihomoConfigYaml,
  downloadMihomoBinary,
  normalizeSubscriptionRawForMihomo,
} from "../lib/mihomo-manager.mjs";
import { proxyFetch } from "../lib/http-proxy.mjs";
import { renewAccount } from "../lib/codex-pool.mjs";
import { listPool, upsertPool } from "../lib/pool-vault.mjs";
import { sanitizeStatsMessage } from "../lib/pool-stats.mjs";

function b64(obj) {
  return Buffer.from(JSON.stringify(obj)).toString("base64url");
}

function makeCodexJwt(email, offsetSec = 7200) {
  return [
    b64({ alg: "RS256", typ: "JWT" }),
    b64({
      exp: Math.floor(Date.now() / 1000) + offsetSec,
      client_id: "app_EMoamEEZ73f0CkXaXp7hrann",
      "https://api.openai.com/auth": { chatgpt_account_id: "acct_1", chatgpt_plan_type: "plus" },
      "https://api.openai.com/profile": { email },
    }),
    "sig_v083",
  ].join(".");
}

test("v0.8.3 P0-1: upsertPool returns authoritative merged record and renewAccount preserves proxy/proxyNode in return value", async () => {
  const dir = await mkdtemp(join(tmpdir(), "magpie-v083-p01-"));
  const oldHome = process.env.MAGPIE_GPTFREE_HOME;
  process.env.MAGPIE_GPTFREE_HOME = dir;
  try {
    await writeProxyPoolConfig({ enabled: true }, { root: dir });
    const email = "bound@example.com";
    const oldTok = makeCodexJwt(email, -300);
    const newTok = makeCodexJwt(email, 7200);
    const up = await upsertPool({
      email,
      password: "",
      totp: "",
      accessToken: oldTok,
      refreshToken: "rt_old",
      proxy: "socks5://10.1.2.3:1080",
    }, { root: dir });
    assert.equal(up.record.proxy, "socks5://10.1.2.3:1080");

    const rows = await listPool({ root: dir });
    const returned = await renewAccount(rows[0], {
      proxy: "",
      read: () => listPool({ root: dir }),
      save: (r) => upsertPool(r, { root: dir }),
      refreshOAuth: async ({ proxy }) => {
        assert.equal(proxy, "socks5://10.1.2.3:1080");
        return { accessToken: newTok, refreshToken: "rt_new" };
      },
      verify: async () => ({ accepted: true, models: {} }),
    });
    assert.equal(returned.accessToken, newTok);
    assert.equal(returned.proxy, "socks5://10.1.2.3:1080", "renewAccount return value MUST retain bound proxy for downstream callers");
  } finally {
    if (oldHome === undefined) delete process.env.MAGPIE_GPTFREE_HOME;
    else process.env.MAGPIE_GPTFREE_HOME = oldHome;
    await rm(dir, { recursive: true, force: true });
  }
});

test("v0.8.3 P0-2 & P2-1: buildMihomoConfigYaml sets store-selected:false & default-selected, and payload: normalizes to proxies:", () => {
  const yaml = buildMihomoConfigYaml({
    controllerPort: 19456,
    secret: "sec",
    nodePorts: [{ name: "US-Node-01", port: 18400 }],
  });
  assert(yaml.includes("profile:\n  store-selected: false"));
  assert(yaml.includes('default-selected: "US-Node-01"'));
  assert(yaml.includes('empty-fallback: "REJECT"'));

  const normalized = normalizeSubscriptionRawForMihomo("payload:\n  - { name: US-1, type: vless }\n");
  assert(normalized.startsWith("proxies:\n"));

  const multilineFlow = [
    "proxies:",
    "  - {",
    '      name: "US-Multiline",',
    "      type: vless,",
    "    }",
  ].join("\n");
  const parsed = parseSubscriptionContent(multilineFlow, { excludePattern: "" });
  assert.deepEqual(parsed.nodes.map((n) => n.name), ["US-Multiline"]);
  assert.deepEqual(parsed.nodes.map((n) => n.type), ["vless"]);
});

test("v0.8.3 P1-1: downloadMihomoBinary falls back to version.txt when mirror returns 403 on api.github.com", async () => {
  const dir = await mkdtemp(join(tmpdir(), "magpie-v083-mirror-"));
  const fakeGz = gzipSync(Buffer.alloc(2048, 0x41));
  const requested = [];
  try {
    const res = await downloadMihomoBinary({
      root: dir,
      mirror: "https://ghfast.top/",
      platform: "linux",
      arch: "x64",
      fetcher: async (url) => {
        requested.push(url);
        if (url.includes("api.github.com")) {
          return new Response("Invalid input.", { status: 403 });
        }
        if (url.endsWith("version.txt")) {
          return new Response("v1.19.35\n", { status: 200 });
        }
        if (url.includes("mihomo-linux-amd64-compatible-v1.19.35.gz")) {
          return new Response(fakeGz, { status: 200 });
        }
        return new Response("Not found", { status: 404 });
      },
    });
    assert.equal(res.ok, true);
    assert.equal(res.version, "v1.19.35");
    assert(requested.some((u) => u.endsWith("version.txt")));
    assert(requested.some((u) => u.includes("ghfast.top/https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/mihomo-linux-amd64-compatible-v1.19.35.gz")));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("v0.8.3 P1-3: 8x16-bit IPv6 SSRF blocks all mapped/SIIT/NAT64/6to4/compatible forms and DNS failure rejects", async () => {
  for (const badIp of [
    "0:0:0:0:0:ffff:127.0.0.1",
    "0::ffff:127.0.0.1",
    "::127.0.0.1",
    "::ffff:0:127.0.0.1",
    "64:ff9b::169.254.169.254",
    "64:ff9b:1::1",
    "2002:a9fe:a9fe::1",
    "100::1",
    "2001:db8::1",
  ]) {
    assert.equal(isBlockedIp(badIp), true, `expected IPv6 SSRF block for ${badIp}`);
  }
  assert.equal(isBlockedIp("2606:4700:4700::1111"), false);
  assert.ok(validateSubscriptionUrl("http://[::127.0.0.1]/sub").error);
  assert.ok(validateSubscriptionUrl("http://[64:ff9b::169.254.169.254]/sub").error);
  assert.ok(validateSubscriptionUrl("http://[2002:a9fe:a9fe::1]/sub").error);

  await assert.rejects(
    () => assertSafeRemoteUrl("https://nonexistent.invalid/sub", {
      checkDns: true,
      lookup: async () => { throw new Error("ENOTFOUND"); },
    }),
    /DNS 解析失败/,
  );
  await assert.rejects(
    () => assertSafeRemoteUrl("https://rebind.example/sub", {
      checkDns: true,
      lookup: async () => [{ address: "169.254.169.254", family: 4 }],
    }),
    /SSRF 防护/,
  );
});

test("v0.8.3 P1-4 & P2-3: socks5h credentials are redacted in stats/test errors and append labels increment cleanly", async () => {
  const cleaned = sanitizeStatsMessage("connect failed via socks5h://alice:SuperSecret99@198.51.100.5:1080/path");
  assert(!cleaned.includes("SuperSecret99"));
  assert(!cleaned.includes("alice"));
  assert(cleaned.includes("[url]"));

  const testRes = await testProxyEndpoints(
    [{ key: "k1", label: "S1", kind: "manual", proxyUrl: "socks5h://u:TopSecret@1.2.3.4:1080" }],
    {
      fetcher: async () => { throw new Error("tunnel error socks5h://u:TopSecret@1.2.3.4:1080"); },
    },
  );
  assert.equal(testRes[0].ok, false);
  assert(!testRes[0].error.includes("TopSecret"));

  const batch2 = parseManualProxyLines("http://8.8.8.8:8080\nhttp://9.9.9.9:8080", { startIndex: 2 });
  assert.equal(batch2.entries[0].label, "手动代理 #3");
  assert.equal(batch2.entries[1].label, "手动代理 #4");
});

test("v0.8.3 P1-5 & P2-2: proxyFetch clears header timeout after response headers arrive and strips #fragment from proxy path", async () => {
  let seenPath = "";
  const proxyServer = createServer((req, res) => {
    seenPath = String(req.url || "");
    res.writeHead(200, { "content-type": "text/event-stream" });
    res.write("data: chunk1\n\n");
    // Pause longer than header timeoutMs (300ms) to prove stream is NOT killed mid-thinking.
    setTimeout(() => {
      res.end("data: chunk2\n\n");
    }, 550);
  });
  await new Promise((r) => proxyServer.listen(0, "127.0.0.1", r));
  const port = proxyServer.address().port;
  try {
    const res = await proxyFetch("http://example.invalid/stream?x=1#frag-ignored", { method: "GET" }, {
      proxy: `http://127.0.0.1:${port}`,
      timeoutMs: 300,
      env: {},
    });
    assert.equal(res.status, 200);
    const body = await res.text();
    assert(body.includes("chunk1"));
    assert(body.includes("chunk2"));
    assert.equal(seenPath, "http://example.invalid/stream?x=1", "#fragment must not be sent in HTTP request-target");
  } finally {
    proxyServer.close();
  }
});
