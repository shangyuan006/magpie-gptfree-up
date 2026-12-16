/**
 * Owner-local, encrypted token pool. The key stays in the owner's home
 * directory; it is NOT a hardware-backed OS keychain. A compromise of the
 * same OS user can read both files, so we never claim otherwise.
 *
 * Never persist id_token or refresh_token acquired by a Codex sign-in that
 * Magpie's native importer may rotate. Pool mode stores only access tokens
 * plus the owner-provided email/password/TOTP needed for browser reauth.
 */
import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { chmod, mkdir, readFile, rename, rm, stat, writeFile } from "node:fs/promises";
import { accessTokenExpiryMs } from "./credentials.mjs";

const NAME = "pool.enc.json";
const KEYFILE = "master.key";
const FORMAT = 1;
const MAX_RECORDS = 1000;

// In-memory decrypted snapshot cache keyed by resolved vault root.
// Eliminates repeated 686KB+ base64 + AES-256-GCM decryption on every API call
// while staying coherent with external edits via file (mtimeMs, ctimeMs, size).
const vaultCache = new Map();
const keyCache = new Map();

function cloneRows(rows) {
  return rows.map((r) => ({ ...r }));
}

export function clearPoolVaultCache(root = null) {
  if (root) {
    const resolved = resolve(root);
    vaultCache.delete(resolved);
    keyCache.delete(resolved);
    return;
  }
  vaultCache.clear();
  keyCache.clear();
}

export function poolDir() {
  return resolve(process.env.MAGPIE_GPTFREE_HOME || join(homedir(), ".magpie-gptfree"));
}

async function machineKey(root) {
  const resolved = resolve(root);
  const file = join(resolved, KEYFILE);
  try {
    const st = await stat(file);
    const cached = keyCache.get(resolved);
    if (cached && cached.mtimeMs === st.mtimeMs && cached.size === st.size) {
      return cached.key;
    }
  } catch (err) {
    if (err.code !== "ENOENT") throw err;
  }
  try {
    await writeFile(file, randomBytes(32), { mode: 0o600, flag: "wx" });
  } catch (err) {
    if (err.code !== "EEXIST") throw err;
  }
  const key = await readFile(file);
  if (key.length !== 32) throw new Error("本地号池加密密钥无效；拒绝读取凭证");
  try { await chmod(file, 0o600); } catch {}
  try {
    const st = await stat(file);
    keyCache.set(resolved, { mtimeMs: st.mtimeMs, size: st.size, key });
  } catch {}
  return key;
}

async function readUnlocked(root, key) {
  let file;
  try { file = await readFile(join(root, NAME), "utf8"); }
  catch (err) {
    if (err.code === "ENOENT") return [];
    throw err;
  }
  let blob;
  try { blob = JSON.parse(file); }
  catch { throw new Error("本地号池数据文件无法解析"); }
  if (blob?.version !== FORMAT || typeof blob?.iv !== "string" ||
      typeof blob?.tag !== "string" || typeof blob?.data !== "string")
    throw new Error("本地号池数据文件格式无效");
  try {
    const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(blob.iv, "base64"));
    decipher.setAuthTag(Buffer.from(blob.tag, "base64"));
    const plaintext = Buffer.concat([
      decipher.update(Buffer.from(blob.data, "base64")), decipher.final(),
    ]);
    const records = JSON.parse(plaintext.toString("utf8"));
    if (!Array.isArray(records) || records.length > MAX_RECORDS)
      throw new Error("invalid size");
    return records;
  } catch {
    throw new Error("本地号池解密失败；检查当前系统用户/密钥及文件完整性");
  }
}

async function atomicRename(tmp, target) {
  let lastErr;
  for (let attempt = 0; attempt < 4; attempt++) {
    try {
      await rename(tmp, target);
      return;
    } catch (err) {
      lastErr = err;
      if (attempt < 3 && ["EPERM", "EBUSY", "EACCES"].includes(err?.code)) {
        await new Promise((r) => setTimeout(r, 25 * (attempt + 1)));
        continue;
      }
      throw err;
    }
  }
  throw lastErr;
}

async function storeUnlocked(root, key, rows) {
  if (rows.length > MAX_RECORDS) throw new Error("号池账号数量超过 1000");
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const ct = Buffer.concat([
    cipher.update(JSON.stringify(rows), "utf8"), cipher.final(),
  ]);
  const blob = JSON.stringify({
    version: FORMAT, iv: iv.toString("base64"),
    tag: cipher.getAuthTag().toString("base64"), data: ct.toString("base64"),
  });
  const target = join(root, NAME);
  const tmp = join(root, "." + NAME + "-" + randomBytes(8).toString("hex") + ".tmp");
  try {
    await writeFile(tmp, blob, { mode: 0o600, flag: "wx" });
    await atomicRename(tmp, target);
    try { await chmod(target, 0o600); } catch {}
    try {
      const st = await stat(target);
      vaultCache.set(resolve(root), {
        mtimeMs: st.mtimeMs,
        ctimeMs: st.ctimeMs,
        size: st.size,
        ino: st.ino,
        rows: cloneRows(rows),
      });
    } catch {
      vaultCache.delete(resolve(root));
    }
  } finally {
    await rm(tmp, { force: true }).catch(() => {});
  }
}

// The lock is advisory for this process; importing in more than one CLI
// simultaneously is not supported, and the README warns against it.
let pending = Promise.resolve();
async function exclusive(work) {
  const run = pending.then(work, work);
  pending = run.catch(() => {});
  return run;
}

function normalizeVaultRecord(record, nowIso = new Date().toISOString()) {
  if (!record || typeof record.email !== "string" || !record.email.trim().includes("@") ||
      typeof record.password !== "string" || typeof record.totp !== "string" ||
      typeof record.accessToken !== "string" || !record.accessToken)
    throw new Error("号池记录缺少账号凭证");
  const item = {
    email: record.email.trim().toLowerCase(),
    password: record.password,
    totp: record.totp,
    accessToken: record.accessToken,
    updatedAt: typeof record.updatedAt === "string" && record.updatedAt ? record.updatedAt : nowIso,
  };
  // Preserve optional encrypted fields for browser OAuth accounts (v0.7.0+) and
  // per-account proxy bindings (v0.8.0+) inside pool.enc.json.
  if (typeof record.refreshToken === "string" && record.refreshToken) item.refreshToken = record.refreshToken;
  if (typeof record.idToken === "string" && record.idToken) item.idToken = record.idToken;
  if (typeof record.authType === "string" && record.authType) item.authType = record.authType;
  if (typeof record.kind === "string" && record.kind) item.kind = record.kind;
  if (typeof record.planType === "string" && record.planType) item.planType = record.planType;
  if (typeof record.proxy === "string" && record.proxy.trim()) item.proxy = record.proxy.trim();
  if (typeof record.proxyNode === "string" && record.proxyNode.trim()) item.proxyNode = record.proxyNode.trim();
  if (typeof record.terminalError === "string" && /^[a-z][a-z0-9_]{2,63}$/.test(record.terminalError.trim().toLowerCase())) {
    item.terminalError = record.terminalError.trim().toLowerCase();
    item.terminalErrorAt = typeof record.terminalErrorAt === "string" && record.terminalErrorAt
      ? record.terminalErrorAt
      : nowIso;
  }
  return item;
}

function mergeVaultRecord(existing, incoming) {
  if (!existing) return incoming;
  const existingExp = accessTokenExpiryMs(existing.accessToken);
  const incomingExp = accessTokenExpiryMs(incoming.accessToken);
  const now = Date.now();
  const keepExistingTokens = Boolean(
    existing.refreshToken &&
    incoming.refreshToken &&
    existing.refreshToken !== incoming.refreshToken &&
    existingExp > now + 120_000 &&
    incomingExp > 0 &&
    existingExp > incomingExp,
  );
  const merged = {
    email: incoming.email,
    password: incoming.password || existing.password || "",
    totp: incoming.totp || existing.totp || "",
    accessToken: keepExistingTokens ? existing.accessToken : incoming.accessToken,
    updatedAt: incoming.updatedAt,
  };
  const refreshToken = keepExistingTokens
    ? existing.refreshToken
    : (incoming.refreshToken || existing.refreshToken || "");
  const idToken = keepExistingTokens
    ? (existing.idToken || incoming.idToken || "")
    : (incoming.idToken || existing.idToken || "");
  const authType = incoming.authType || existing.authType || "";
  const kind = incoming.kind || existing.kind || "";
  const planType = incoming.planType || existing.planType || "";
  // Treat (proxy, proxyNode) as a mutually exclusive pair so a stale refresh or
  // manual/subscription switch can never leave both fields coexisting on one record.
  const hasIncomingNode = Boolean(incoming.proxyNode);
  const hasIncomingProxy = Boolean(incoming.proxy);
  let proxy = "";
  let proxyNode = "";
  if (hasIncomingNode) {
    proxyNode = incoming.proxyNode;
  } else if (hasIncomingProxy) {
    proxy = incoming.proxy;
  } else if (existing.proxyNode) {
    proxyNode = existing.proxyNode;
  } else if (existing.proxy) {
    proxy = existing.proxy;
  }
  if (refreshToken) merged.refreshToken = refreshToken;
  if (idToken) merged.idToken = idToken;
  if (authType) merged.authType = authType;
  if (kind) merged.kind = kind;
  if (planType) merged.planType = planType;
  if (proxy) merged.proxy = proxy;
  if (proxyNode) merged.proxyNode = proxyNode;
  if (incoming.terminalError) {
    merged.terminalError = incoming.terminalError;
    merged.terminalErrorAt = incoming.terminalErrorAt || incoming.updatedAt;
  } else if (existing.terminalError && !incoming.clearTerminal && incoming.accessToken === existing.accessToken) {
    merged.terminalError = existing.terminalError;
    if (existing.terminalErrorAt) merged.terminalErrorAt = existing.terminalErrorAt;
  }
  return merged;
}

export async function listPool({ root = poolDir() } = {}) {
  const resolved = resolve(root);
  const target = join(resolved, NAME);
  try {
    const st = await stat(target);
    const cached = vaultCache.get(resolved);
    if (cached && cached.mtimeMs === st.mtimeMs && cached.ctimeMs === st.ctimeMs && cached.size === st.size && cached.ino === st.ino) {
      return cloneRows(cached.rows);
    }
  } catch (err) {
    if (err.code !== "ENOENT") throw err;
  }
  return exclusive(async () => {
    let st = null;
    try {
      st = await stat(target);
    } catch (err) {
      if (err.code === "ENOENT") {
        vaultCache.delete(resolved);
        await mkdir(resolved, { recursive: true, mode: 0o700 });
        return [];
      }
      throw err;
    }
    const cached = vaultCache.get(resolved);
    if (cached && cached.mtimeMs === st.mtimeMs && cached.ctimeMs === st.ctimeMs && cached.size === st.size && cached.ino === st.ino) {
      return cloneRows(cached.rows);
    }
    await mkdir(resolved, { recursive: true, mode: 0o700 });
    const rows = await readUnlocked(resolved, await machineKey(resolved));
    vaultCache.set(resolved, {
      mtimeMs: st.mtimeMs,
      ctimeMs: st.ctimeMs,
      size: st.size,
      ino: st.ino,
      rows: cloneRows(rows),
    });
    return cloneRows(rows);
  });
}

export function isTerminalVaultAccount(row) {
  return Boolean(row && typeof row.terminalError === "string" && row.terminalError.trim());
}

export async function markAccountTerminal(email, errorCode, { root = poolDir() } = {}) {
  const keyEmail = String(email || "").trim().toLowerCase();
  const code = String(errorCode || "").trim().toLowerCase();
  if (!keyEmail || !/^[a-z][a-z0-9_]{2,63}$/.test(code)) return false;
  return exclusive(async () => {
    await mkdir(root, { recursive: true, mode: 0o700 });
    const key = await machineKey(root);
    const rows = await readUnlocked(root, key);
    const idx = rows.findIndex((r) => r.email === keyEmail);
    if (idx < 0) return false;
    const nowIso = new Date().toISOString();
    rows[idx] = {
      ...rows[idx],
      terminalError: code,
      terminalErrorAt: nowIso,
      updatedAt: nowIso,
    };
    await storeUnlocked(root, key, rows);
    return true;
  });
}

export async function clearAccountTerminal(email, { root = poolDir() } = {}) {
  const keyEmail = String(email || "").trim().toLowerCase();
  if (!keyEmail) return false;
  return exclusive(async () => {
    await mkdir(root, { recursive: true, mode: 0o700 });
    const key = await machineKey(root);
    const rows = await readUnlocked(root, key);
    const idx = rows.findIndex((r) => r.email === keyEmail);
    if (idx < 0 || !rows[idx].terminalError) return false;
    const { terminalError: _te, terminalErrorAt: _tea, ...rest } = rows[idx];
    rows[idx] = { ...rest, updatedAt: new Date().toISOString() };
    await storeUnlocked(root, key, rows);
    return true;
  });
}

export async function upsertPool(record, { root = poolDir() } = {}) {
  return exclusive(async () => {
    const clearTerminal = record?.clearTerminal === true;
    const item = normalizeVaultRecord({ ...record, updatedAt: new Date().toISOString() });
    if (clearTerminal) item.clearTerminal = true;
    await mkdir(root, { recursive: true, mode: 0o700 });
    const key = await machineKey(root);
    const rows = await readUnlocked(root, key);
    const i = rows.findIndex((r) => r.email === item.email);
    let stored;
    if (i < 0) {
      delete item.clearTerminal;
      stored = item;
      rows.push(stored);
    } else {
      stored = mergeVaultRecord(rows[i], item);
      delete stored.clearTerminal;
      rows[i] = stored;
    }
    await storeUnlocked(root, key, rows);
    return { updated: i >= 0, total: rows.length, record: { ...stored } };
  });
}

export async function upsertManyPool(records, { root = poolDir() } = {}) {
  if (!Array.isArray(records) || !records.length) {
    const current = await listPool({ root });
    return { added: 0, updated: 0, total: current.length };
  }
  return exclusive(async () => {
    const nowIso = new Date().toISOString();
    const items = records.map((r) => {
      const clearTerminal = r?.clearTerminal === true;
      const item = normalizeVaultRecord({ ...r, updatedAt: nowIso });
      if (clearTerminal) item.clearTerminal = true;
      return item;
    });
    await mkdir(root, { recursive: true, mode: 0o700 });
    const key = await machineKey(root);
    const rows = await readUnlocked(root, key);
    const indexByEmail = new Map();
    for (let idx = 0; idx < rows.length; idx++) {
      indexByEmail.set(rows[idx].email, idx);
    }
    let added = 0;
    let updated = 0;
    for (const item of items) {
      const existingIdx = indexByEmail.get(item.email);
      if (existingIdx === undefined) {
        delete item.clearTerminal;
        indexByEmail.set(item.email, rows.length);
        rows.push(item);
        added++;
      } else {
        const merged = mergeVaultRecord(rows[existingIdx], item);
        delete merged.clearTerminal;
        rows[existingIdx] = merged;
        updated++;
      }
    }
    await storeUnlocked(root, key, rows);
    return { added, updated, total: rows.length };
  });
}

export async function removePool(email, { root = poolDir() } = {}) {
  return exclusive(async () => {
    await mkdir(root, { recursive: true, mode: 0o700 });
    const key = await machineKey(root), rows = await readUnlocked(root, key);
    const kept = rows.filter((r) => r.email !== String(email).trim().toLowerCase());
    if (kept.length !== rows.length) await storeUnlocked(root, key, kept);
    return { removed: rows.length - kept.length, total: kept.length };
  });
}

export async function removeManyPool(emails, { root = poolDir() } = {}) {
  const dropSet = new Set(
    (Array.isArray(emails) ? emails : [])
      .map((e) => String(e || "").trim().toLowerCase())
      .filter(Boolean),
  );
  if (!dropSet.size) {
    const current = await listPool({ root });
    return { removed: 0, total: current.length };
  }
  return exclusive(async () => {
    await mkdir(root, { recursive: true, mode: 0o700 });
    const key = await machineKey(root);
    const rows = await readUnlocked(root, key);
    const kept = rows.filter((r) => !dropSet.has(String(r?.email || "").trim().toLowerCase()));
    if (kept.length !== rows.length) await storeUnlocked(root, key, kept);
    return { removed: rows.length - kept.length, total: kept.length };
  });
}

/**
 * Atomically update per-account proxy bindings (`proxy` and/or `proxyNode`)
 * without touching credentials or tokens. Pass empty strings to clear bindings.
 */
export async function updateManyAccountProxies(updates, { root = poolDir() } = {}) {
  const list = Array.isArray(updates) ? updates : [];
  if (!list.length) return { updated: 0 };
  const byEmail = new Map();
  for (const u of list) {
    const email = String(u?.email || "").trim().toLowerCase();
    if (!email) continue;
    byEmail.set(email, {
      proxy: typeof u.proxy === "string" ? u.proxy.trim() : undefined,
      proxyNode: typeof u.proxyNode === "string" ? u.proxyNode.trim() : undefined,
    });
  }
  if (!byEmail.size) return { updated: 0 };
  return exclusive(async () => {
    await mkdir(root, { recursive: true, mode: 0o700 });
    const key = await machineKey(root);
    const rows = await readUnlocked(root, key);
    let updated = 0;
    for (let i = 0; i < rows.length; i++) {
      const email = String(rows[i]?.email || "").trim().toLowerCase();
      const patch = byEmail.get(email);
      if (!patch) continue;
      const next = { ...rows[i] };
      if (patch.proxy !== undefined) {
        if (patch.proxy) next.proxy = patch.proxy;
        else delete next.proxy;
      }
      if (patch.proxyNode !== undefined) {
        if (patch.proxyNode) next.proxyNode = patch.proxyNode;
        else delete next.proxyNode;
      }
      rows[i] = next;
      updated++;
    }
    if (updated > 0) await storeUnlocked(root, key, rows);
    return { updated };
  });
}
