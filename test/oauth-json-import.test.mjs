import assert from "node:assert/strict";
import { test } from "node:test";
import { deflateRawSync } from "node:zlib";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  MAX_ACCOUNTS,
  extractCredentialTextFromZip,
  parseAccounts,
} from "../lib/credentials.mjs";
import { buildCpaZip } from "../lib/cpa-export.mjs";
import { createGuiService } from "../lib/gui-service.mjs";
import { runBatch } from "../lib/importer.mjs";
import { isWebOnlyToken } from "../lib/codex-pool.mjs";
import { buildZip, crc32, extractZipFiles } from "../lib/zip.mjs";

function b64(obj) {
  return Buffer.from(JSON.stringify(obj)).toString("base64url");
}

function makeJwt(claims) {
  return [b64({ alg: "RS256", typ: "JWT" }), b64(claims), "sig_part_abc123"].join(".");
}

function makeCodexJwt(email, offsetSec = 7200, planType = "plus") {
  return makeJwt({
    exp: Math.floor(Date.now() / 1000) + offsetSec,
    client_id: "app_EMoamEEZ73f0CkXaXp7hrann",
    email,
    "https://api.openai.com/profile": { email },
    "https://api.openai.com/auth": {
      chatgpt_account_id: "acct_codex_001",
      chatgpt_plan_type: planType,
    },
  });
}

/** Build a minimal Deflate (method 8) ZIP archive for testing decompression & flags. */
function buildCustomZip(entries) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const entry of entries) {
    const name = Buffer.from(entry.name, "utf8");
    const raw = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data, "utf8");
    const method = entry.method ?? 8;
    const flags = entry.flags ?? 0x0800;
    const compressed = method === 8 ? deflateRawSync(raw) : raw;
    const crc = entry.crc !== undefined ? entry.crc : crc32(raw);

    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(flags, 6);
    local.writeUInt16LE(method, 8);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(compressed.length, 18);
    local.writeUInt32LE(raw.length, 22);
    local.writeUInt16LE(name.length, 26);
    local.writeUInt16LE(0, 28);
    locals.push(local, name, compressed);

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(flags, 8);
    central.writeUInt16LE(method, 10);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(compressed.length, 20);
    central.writeUInt32LE(raw.length, 24);
    central.writeUInt16LE(name.length, 28);
    central.writeUInt32LE(offset, 42);
    centrals.push(central, name);

    offset += local.length + name.length + compressed.length;
  }
  const centralSize = centrals.reduce((s, p) => s + p.length, 0);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(centralSize, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, ...centrals, end]);
}

test("parseAccounts parses CPA single object, array, JSONL, Sub2API, and Codex CLI auth.json", () => {
  const at1 = makeCodexJwt("cpa1@example.com", 7200, "plus");
  const at2 = makeCodexJwt("sub1@example.com", -300, "team");
  const id2 = makeJwt({ email: "sub1@example.com", "https://api.openai.com/auth": { chatgpt_plan_type: "team" } });
  const at3 = makeCodexJwt("cli1@example.com", 7200, "pro");

  // 1. CPA single object
  const cpaSingle = parseAccounts(JSON.stringify({
    type: "codex",
    email: "CPA1@Example.com",
    account_id: "acct_codex_001",
    plan_type: "plus",
    access_token: at1,
    refresh_token: "rt_cpa_secret_1",
  }));
  assert.equal(cpaSingle.errors.length, 0);
  assert.equal(cpaSingle.accounts.length, 1);
  assert.equal(cpaSingle.accounts[0].email, "cpa1@example.com");
  assert.equal(cpaSingle.accounts[0].kind, "oauth_json");
  assert.equal(cpaSingle.accounts[0].authType, "oauth");
  assert.equal(cpaSingle.accounts[0].sourceFormat, "cpa");
  assert.equal(cpaSingle.accounts[0].tokenState, "unexpired_unverified");
  assert.equal(cpaSingle.accounts[0].planType, "plus");
  assert.equal(cpaSingle.accounts[0].password, "");
  assert.equal(cpaSingle.accounts[0].totp, "");
  assert.equal(isWebOnlyToken(cpaSingle.accounts[0].accessToken), false);

  // 2. Sub2API export bundle with multiple accounts + non-OpenAI + disabled
  const sub2 = parseAccounts(JSON.stringify({
    type: "sub2api-data",
    version: 1,
    proxies: [],
    accounts: [
      {
        name: "sub1@example.com",
        platform: "openai",
        type: "oauth",
        credentials: {
          access_token: at2,
          refresh_token: "rt_sub2_secret_2",
          id_token: id2,
          chatgpt_account_id: "acct_codex_001",
        },
        extra: { email: "sub1@example.com" },
      },
      {
        name: "grok@example.com",
        platform: "grok",
        type: "oauth",
        credentials: { access_token: at1, refresh_token: "rt_grok_should_not_leak" },
      },
      {
        name: "disabled@example.com",
        platform: "openai",
        type: "oauth",
        disabled: true,
        credentials: { access_token: at1, refresh_token: "rt_disabled" },
      },
      {
        name: "apikey@example.com",
        platform: "openai",
        type: "apikey",
        credentials: { api_key: "sk-secret-key" },
      },
    ],
  }));
  assert.equal(sub2.accounts.length, 1);
  assert.equal(sub2.accounts[0].email, "sub1@example.com");
  assert.equal(sub2.accounts[0].sourceFormat, "sub2api");
  assert.equal(sub2.accounts[0].tokenState, "expired");
  assert.equal(sub2.accounts[0].hasRefreshToken, true);
  assert.equal(sub2.accounts[0].planType, "team");
  assert.equal(sub2.errors.length, 3);
  const errBlob = JSON.stringify(sub2.errors);
  assert(!errBlob.includes("rt_grok_should_not_leak"));
  assert(!errBlob.includes("sk-secret-key"));
  assert(!errBlob.includes(at1));

  // 3. Codex CLI auth.json (email inferred solely from JWT payload)
  const codexCli = parseAccounts(JSON.stringify({
    tokens: {
      access_token: at3,
      refresh_token: "rt_cli_3",
      id_token: "",
    },
  }));
  assert.equal(codexCli.errors.length, 0);
  assert.equal(codexCli.accounts.length, 1);
  assert.equal(codexCli.accounts[0].email, "cli1@example.com");
  assert.equal(codexCli.accounts[0].sourceFormat, "codex_json");
  assert.equal(codexCli.accounts[0].planType, "pro");

  // 4. JSONL with duplicate email + refresh_token-only record
  const jsonl = [
    JSON.stringify({ type: "codex", email: "cpa1@example.com", access_token: at1, refresh_token: "rt_1" }),
    JSON.stringify({ type: "codex", email: "CPA1@example.com", access_token: at1, refresh_token: "rt_dup" }),
    JSON.stringify({ type: "codex", email: "rtonly@example.com", refresh_token: "rt_only_valid" }),
  ].join("\n");
  const parsedJsonl = parseAccounts(jsonl);
  assert.equal(parsedJsonl.errors.length, 0);
  assert.equal(parsedJsonl.duplicates, 1);
  assert.equal(parsedJsonl.accounts.length, 2);
  assert.equal(parsedJsonl.accounts[1].email, "rtonly@example.com");
  assert.equal(parsedJsonl.accounts[1].tokenState, "missing");
  assert.equal(parsedJsonl.accounts[1].hasRefreshToken, true);
});

test("parseAccounts keeps MAX_ACCOUNTS = 100 cap for JSON imports and handles malformed JSON gracefully", () => {
  assert.equal(MAX_ACCOUNTS, 100);
  const items = Array.from({ length: 101 }, (_, i) => ({
    type: "codex",
    email: `u${i}@example.com`,
    refresh_token: `rt_${i}`,
  }));
  assert.throws(() => parseAccounts(JSON.stringify(items)), /100/);

  const bad = parseAccounts("{not valid json");
  assert.equal(bad.accounts.length, 0);
  assert.equal(bad.errors.length, 1);
});

test("extractZipFiles and extractCredentialTextFromZip handle Store, Deflate, CPA export round-trip, and reject unsafe archives", () => {
  const at1 = makeCodexJwt("zip1@example.com", 7200, "plus");
  const at2 = makeCodexJwt("zip2@example.com", 7200, "free");

  // Round-trip our own buildCpaZip export (Store + README.txt)
  const { zip: exportedZip } = buildCpaZip([
    { email: "zip1@example.com", password: "", totp: "", accessToken: at1 },
    { email: "zip2@example.com", password: "", totp: "", accessToken: at2 },
  ]);
  const extracted = extractCredentialTextFromZip(exportedZip);
  assert.equal(extracted.extractedFiles, 2);
  assert.equal(extracted.skippedFiles, 1); // README.txt skipped
  assert.equal(extracted.kind, "json");
  const parsed = parseAccounts(extracted.text);
  assert.equal(parsed.errors.length, 0);
  assert.equal(parsed.accounts.length, 2);
  assert.deepEqual(parsed.accounts.map((a) => a.email), ["zip1@example.com", "zip2@example.com"]);

  // Deflate (method 8) ZIP with nested folder, __MACOSX junk, README.txt, and one broken JSON file
  const deflateZip = buildCustomZip([
    { name: "__MACOSX/._codex-zip1.json", data: "junk" },
    { name: "README.txt", data: "ignore me" },
    {
      name: "accounts/sub2.json",
      data: JSON.stringify({
        type: "sub2api-data",
        accounts: [
          { platform: "openai", type: "oauth", credentials: { access_token: at1, refresh_token: "rt_z1" }, extra: { email: "zip1@example.com" } },
        ],
      }),
    },
    { name: "accounts/codex-broken@example.com.json", data: "{broken" },
  ]);
  const deflateRes = extractCredentialTextFromZip(deflateZip);
  assert.equal(deflateRes.extractedFiles, 2);
  const deflateParsed = parseAccounts(deflateRes.text);
  assert.equal(deflateParsed.accounts.length, 1);
  assert.equal(deflateParsed.accounts[0].email, "zip1@example.com");
  assert.equal(deflateParsed.errors.length, 1);
  // Broken filename email must be masked in error message
  assert(!deflateParsed.errors[0].reason.includes("broken@example.com"));

  // Path traversal rejected
  const traversalZip = buildCustomZip([{ name: "../escape.json", data: "{}" }]);
  assert.throws(() => extractZipFiles(traversalZip), /不安全/);

  // Encrypted entry rejected
  const encZip = buildCustomZip([{ name: "a.json", data: "{}", flags: 0x0801 }]);
  assert.throws(() => extractZipFiles(encZip), /加密/);

  // Corrupted CRC rejected
  const badCrcZip = buildCustomZip([{ name: "a.json", data: "{}", crc: 0xdeadbeef }]);
  assert.throws(() => extractZipFiles(badCrcZip), /CRC32/);

  // Zip bomb / oversized decompressed output rejected
  const bigRaw = "A".repeat(2 * 1024 * 1024);
  const bombZip = buildCustomZip([{ name: "big.json", data: bigRaw }]);
  assert.throws(() => extractZipFiles(bombZip, { maxFileBytes: 1024 * 1024 }), /过大|限制/);
});

test("runBatch imports oauth_json accounts: reuses valid Codex token, refreshes expired/missing token, never invokes password login", async () => {
  const validAt = makeCodexJwt("reuse@example.com", 7200, "plus");
  const expiredAt = makeCodexJwt("renew@example.com", -600, "team");
  const freshAt = makeCodexJwt("renew@example.com", 7200, "team");
  const rtOnlyAt = makeCodexJwt("rtonly@example.com", 7200, "free");
  const deadExpiredAt = makeCodexJwt("dead@example.com", -600, "free");

  const payload = JSON.stringify({
    type: "sub2api-data",
    version: 1,
    accounts: [
      {
        platform: "openai",
        type: "oauth",
        credentials: { access_token: validAt, refresh_token: "rt_reuse", id_token: "id_reuse", plan_type: "plus" },
        extra: { email: "reuse@example.com" },
      },
      {
        platform: "openai",
        type: "oauth",
        credentials: { access_token: expiredAt, refresh_token: "rt_old_renew", plan_type: "team" },
        extra: { email: "renew@example.com" },
      },
      {
        platform: "openai",
        type: "oauth",
        credentials: { refresh_token: "rt_only_init" },
        extra: { email: "rtonly@example.com" },
      },
      {
        platform: "openai",
        type: "oauth",
        credentials: { access_token: deadExpiredAt },
        extra: { email: "dead@example.com" },
      },
    ],
  });

  let passwordLoginCalls = 0;
  const refreshCalls = [];
  const saved = [];
  const events = [];

  const result = await runBatch({
    file: "sub2api.json",
    consent: true,
    proxy: "http://127.0.0.1:7890",
    read: async () => payload,
    login: async () => {
      passwordLoginCalls++;
      throw new Error("password login must never be called for oauth_json");
    },
    refreshOAuth: async ({ refreshToken, proxy }) => {
      refreshCalls.push({ refreshToken, proxy });
      if (refreshToken === "rt_old_renew") {
        return { accessToken: freshAt, refreshToken: "rt_rotated_new", idToken: "id_new_rotated" };
      }
      if (refreshToken === "rt_only_init") {
        return { accessToken: rtOnlyAt, refreshToken: "rt_only_rotated", idToken: "" };
      }
      throw new Error("unexpected refresh");
    },
    verifyToken: async (tok) => ({ accepted: [validAt, freshAt, rtOnlyAt].includes(tok), status: 200 }),
    savePool: async (rec) => { saved.push(rec); },
    onProgress: (ev) => events.push(ev),
  });

  assert.equal(passwordLoginCalls, 0);
  assert.equal(result.total, 4);
  assert.equal(result.added, 3);
  assert.equal(result.reused, 1);
  assert.equal(result.failed.length, 1);
  assert.equal(result.formats.oauth_json, 4);
  assert.equal(refreshCalls.length, 2);
  assert.equal(refreshCalls[0].proxy, "http://127.0.0.1:7890");

  // Reused account saved as oauth with refreshToken preserved
  assert.equal(saved[0].email, "reuse@example.com");
  assert.equal(saved[0].authType, "oauth");
  assert.equal(saved[0].kind, "oauth");
  assert.equal(saved[0].accessToken, validAt);
  assert.equal(saved[0].refreshToken, "rt_reuse");
  assert.equal(saved[0].planType, "plus");

  // Refreshed account saved with rotated refreshToken & idToken
  assert.equal(saved[1].email, "renew@example.com");
  assert.equal(saved[1].authType, "oauth");
  assert.equal(saved[1].accessToken, freshAt);
  assert.equal(saved[1].refreshToken, "rt_rotated_new");
  assert.equal(saved[1].idToken, "id_new_rotated");

  // Refresh-only account succeeded
  assert.equal(saved[2].email, "rtonly@example.com");
  assert.equal(saved[2].authType, "oauth");
  assert.equal(saved[2].accessToken, rtOnlyAt);
  assert.equal(saved[2].refreshToken, "rt_only_rotated");

  // Expired without refresh_token failed with clear reason
  assert.match(result.failed[0].reason, /缺少 refresh_token/);
});

test("runBatch directly reads a local .zip file containing CPA JSON accounts", async () => {
  const dir = await mkdtemp(join(tmpdir(), "magpie-zip-import-"));
  try {
    const at = makeCodexJwt("fromzip@example.com", 7200, "plus");
    const zipPath = join(dir, "cpa-bundle.zip");
    const zipBuf = buildZip([
      { name: "README.txt", data: "CPA export notes" },
      {
        name: "codex-fromzip.json",
        data: JSON.stringify({
          type: "codex",
          email: "fromzip@example.com",
          access_token: at,
          refresh_token: "rt_fromzip",
        }),
      },
    ]);
    await writeFile(zipPath, zipBuf);
    const saved = [];
    const res = await runBatch({
      file: zipPath,
      consent: true,
      verifyToken: async (tok) => ({ accepted: tok === at, status: 200 }),
      savePool: async (rec) => { saved.push(rec); },
    });
    assert.equal(res.added, 1);
    assert.equal(res.reused, 1);
    assert.equal(saved[0].email, "fromzip@example.com");
    assert.equal(saved[0].authType, "oauth");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("GUI /api/preview-zip unpacks ZIP, masks secrets, and runs /api/start end-to-end", async () => {
  const at1 = makeCodexJwt("gui1@example.com", 7200, "plus");
  const at2 = makeCodexJwt("gui2@example.com", -600, "team");
  const freshAt2 = makeCodexJwt("gui2@example.com", 7200, "team");

  const zipBuf = buildCustomZip([
    { name: "README.txt", data: "ignore" },
    {
      name: "codex-gui1.json",
      data: JSON.stringify({ type: "codex", email: "gui1@example.com", access_token: at1, refresh_token: "rt_secret_gui1" }),
    },
    {
      name: "sub2-gui2.json",
      data: JSON.stringify({
        type: "sub2api-data",
        accounts: [
          { platform: "openai", type: "oauth", credentials: { access_token: at2, refresh_token: "rt_secret_gui2" }, extra: { email: "gui2@example.com" } },
        ],
      }),
    },
  ]);

  const saved = [];
  let syncCalls = 0;
  const service = createGuiService({
    port: 0,
    sessionFile: false,
    poolRead: async () => saved,
    onPoolChange: async () => {
      syncCalls++;
      return { connected: true, count: saved.length };
    },
    batch: (opts) => runBatch({
      ...opts,
      verifyToken: async (tok) => ({ accepted: tok === at1 || tok === freshAt2, status: 200 }),
      refreshOAuth: async ({ refreshToken }) => {
        assert.equal(refreshToken, "rt_secret_gui2");
        return { accessToken: freshAt2, refreshToken: "rt_secret_gui2_rotated", idToken: "" };
      },
      savePool: async (rec) => { saved.push(rec); },
      checkQuota: null,
    }),
  });

  const { port } = await service.listen();
  const base = `http://127.0.0.1:${port}/`;
  try {
    const html = await (await fetch(base + "ui")).text();
    const token = html.match(/meta name="gptfree-session" content="([0-9a-f]{64})"/)?.[1];
    assert(token);

    const api = async (route, body, { origin = "null" } = {}) => {
      const res = await fetch(base + "api/" + route, {
        method: body === undefined ? "GET" : "POST",
        headers: {
          "X-GPTFree-Session": token,
          Origin: origin,
          ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      return { status: res.status, json: await res.json() };
    };

    // Security checks on /api/preview-zip
    assert.equal((await api("preview-zip", { zipBase64: "abc" }, { origin: "https://evil.test" })).status, 403);
    assert.equal((await api("preview-zip", { zipBase64: "not*base64!" })).status, 400);

    // Valid ZIP preview
    const prev = await api("preview-zip", {
      zipBase64: zipBuf.toString("base64"),
      filename: "bundle.zip",
    });
    assert.equal(prev.status, 200);
    assert.equal(prev.json.count, 2);
    assert.equal(prev.json.extractedFiles, 2);
    assert.equal(prev.json.sourceMode, "zip");
    assert.deepEqual(prev.json.rows.map((r) => r.format), ["oauth_json", "oauth_json"]);
    assert.deepEqual(prev.json.rows.map((r) => r.sourceFormat), ["cpa", "sub2api"]);
    assert.deepEqual(prev.json.rows.map((r) => r.hasRefreshToken), [true, true]);

    // Verify zero secret leakage in preview response
    const prevStr = JSON.stringify(prev.json);
    for (const secret of [at1, at2, "rt_secret_gui1", "rt_secret_gui2", "gui1@example.com", "gui2@example.com"]) {
      assert(!prevStr.includes(secret), "preview leaked secret: " + secret.slice(0, 8));
    }

    // Start import using server-side staged ZIP draft
    const started = await api("start", { mode: "pool", consent: true });
    assert.equal(started.status, 202);

    let st;
    for (let i = 0; i < 40; i++) {
      st = (await api("status")).json;
      if (st.state !== "running") break;
      await new Promise((r) => setTimeout(r, 20));
    }
    assert.equal(st.state, "completed");
    assert.equal(st.added, 2);
    assert.equal(st.reused, 1);
    assert.equal(st.failed, 0);
    assert.equal(saved.length, 2);
    assert(syncCalls >= 1);

    // Check /api/accounts classifies both as codex + oauth
    const snap = await api("accounts");
    assert.equal(snap.status, 200);
    assert.equal(snap.json.accounts.length, 2);
    for (const acc of snap.json.accounts) {
      assert.equal(acc.authType, "oauth");
      assert.equal(acc.channel, "codex");
    }

    // Also verify frontend bundle still avoids innerHTML / localStorage
    const appJs = await (await fetch(base + "assets/app.js")).text();
    assert(!appJs.includes("innerHTML"));
    assert(!appJs.includes("localStorage"));
    assert(appJs.includes("preview-zip"));
  } finally {
    await service.close();
  }
});
