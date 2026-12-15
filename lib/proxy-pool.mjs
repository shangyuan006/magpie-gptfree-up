/**
 * Opt-in per-account proxy pool & subscription parser (v0.8.0).
 *
 * Disabled by default (`enabled: false`, `subscription.enabled: false`) so
 * users who do not need per-account proxy routing pay zero memory, disk, or
 * background process overhead.
 *
 * Supports:
 * - Manual HTTP(S) / SOCKS5(H) proxy pools (zero extra binary required)
 * - Clash YAML & V2Ray Base64/URI subscription parsing (paired with managed
 *   Mihomo loopback multi-inbound listeners in `lib/mihomo-manager.mjs`)
 * - Fail-closed per-account resolution (a bound subscription node that is
 *   offline never silently leaks traffic to direct host IP)
 */
import { createHash, randomBytes } from "node:crypto";
import { lookup as dnsLookup } from "node:dns/promises";
import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { isIP } from "node:net";
import { join, resolve } from "node:path";

import { validateProxyUrl } from "./credentials.mjs";
import { proxyFetch, sanitizeProxyForDisplay } from "./http-proxy.mjs";
import { poolDir } from "./pool-vault.mjs";
import { sanitizeStatsMessage } from "./pool-stats.mjs";

const CONFIG_FILE = "proxy-pool.json";
const CACHE_TTL_MS = 3_000;
const MAX_MANUAL_PROXIES = 200;
const MAX_SUBSCRIPTION_NODES = 100;
const DEFAULT_MAX_NODES = 30;
const DEFAULT_BASE_PORT = 18400;
export const DEFAULT_EXCLUDE_PATTERN =
  "香港|澳门|中国|台湾|回国|剩余|到期|套餐|官网|流量|重置|过期|测试|通知|公告|HK|MO|CN|TW";

const URI_SCHEMES = new Set([
  "vless", "vmess", "trojan", "ss", "ssr", "hy2", "hysteria2", "hysteria", "tuic", "socks5", "socks", "http", "https", "anytls", "wireguard",
]);

const configCache = new Map();
let pendingWrite = Promise.resolve();
let runtimeNodeProvider = null;
let runtimeEnsureProvider = null;

export function registerRuntimeNodeProvider(fn) {
  runtimeNodeProvider = typeof fn === "function" ? fn : null;
}

export function registerRuntimeEnsureProvider(fn) {
  runtimeEnsureProvider = typeof fn === "function" ? fn : null;
}

export function defaultProxyPoolConfig() {
  return {
    version: 1,
    enabled: false,
    manualProxies: [],
    subscription: {
      enabled: false,
      url: "",
      userAgent: "clash.meta",
      fetchProxy: "",
      includePattern: "",
      excludePattern: DEFAULT_EXCLUDE_PATTERN,
      maxNodes: DEFAULT_MAX_NODES,
      basePort: DEFAULT_BASE_PORT,
      mihomoBin: "",
      downloadMirror: "",
      lastUpdatedAt: null,
      lastError: "",
      nodes: [],
    },
    updatedAt: null,
  };
}

function clampInt(val, min, max, fallback) {
  const n = Number(val);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, Math.trunc(n)));
}

function normalizeManualProxy(item, idx = 0) {
  if (!item || typeof item !== "object") return null;
  const check = validateProxyUrl(item.url);
  if (check.error || !check.proxy) return null;
  const id = typeof item.id === "string" && /^[a-z0-9_-]{3,40}$/i.test(item.id)
    ? item.id
    : "mp_" + createHash("sha256").update(check.proxy).digest("hex").slice(0, 10);
  const label = typeof item.label === "string" && item.label.trim()
    ? item.label.trim().slice(0, 60)
    : `手动代理 #${idx + 1}`;
  return { id, label, url: check.proxy };
}

function normalizeSubNode(item) {
  if (!item || typeof item !== "object") return null;
  const name = typeof item.name === "string" ? item.name.trim().slice(0, 512) : "";
  if (!name) return null;
  const type = typeof item.type === "string" ? item.type.trim().toLowerCase().slice(0, 24) : "proxy";
  const port = clampInt(item.port, 1024, 65535, 0);
  const proxyUrl = port > 0 ? `http://127.0.0.1:${port}` : "";
  return { name, type, port, proxyUrl };
}

export function normalizeProxyPoolConfig(raw) {
  const base = defaultProxyPoolConfig();
  if (!raw || typeof raw !== "object") return base;
  const manualSeen = new Set();
  const manualProxies = [];
  for (const [i, item] of (Array.isArray(raw.manualProxies) ? raw.manualProxies : []).entries()) {
    const norm = normalizeManualProxy(item, i);
    if (!norm || manualSeen.has(norm.url)) continue;
    manualSeen.add(norm.url);
    manualProxies.push(norm);
    if (manualProxies.length >= MAX_MANUAL_PROXIES) break;
  }

  const sub = raw.subscription && typeof raw.subscription === "object" ? raw.subscription : {};
  const fetchProxyCheck = validateProxyUrl(sub.fetchProxy || "");
  const nodes = [];
  const nodeSeen = new Set();
  for (const n of Array.isArray(sub.nodes) ? sub.nodes : []) {
    const norm = normalizeSubNode(n);
    if (!norm || nodeSeen.has(norm.name)) continue;
    nodeSeen.add(norm.name);
    nodes.push(norm);
    if (nodes.length >= MAX_SUBSCRIPTION_NODES) break;
  }

  return {
    version: 1,
    enabled: raw.enabled === true,
    manualProxies,
    subscription: {
      enabled: sub.enabled === true,
      url: typeof sub.url === "string" ? sub.url.trim().slice(0, 2048) : "",
      userAgent: typeof sub.userAgent === "string" && sub.userAgent.trim()
        ? sub.userAgent.trim().slice(0, 120)
        : "clash.meta",
      fetchProxy: fetchProxyCheck.ok ? fetchProxyCheck.proxy : "",
      includePattern: typeof sub.includePattern === "string" ? sub.includePattern.trim().slice(0, 300) : "",
      excludePattern: typeof sub.excludePattern === "string"
        ? sub.excludePattern.trim().slice(0, 500)
        : DEFAULT_EXCLUDE_PATTERN,
      maxNodes: clampInt(sub.maxNodes, 1, MAX_SUBSCRIPTION_NODES, DEFAULT_MAX_NODES),
      basePort: clampInt(sub.basePort, 10000, 60000, DEFAULT_BASE_PORT),
      mihomoBin: typeof sub.mihomoBin === "string" ? sub.mihomoBin.trim().slice(0, 512) : "",
      downloadMirror: typeof sub.downloadMirror === "string" ? sub.downloadMirror.trim().slice(0, 256) : "",
      lastUpdatedAt: typeof sub.lastUpdatedAt === "string" ? sub.lastUpdatedAt : null,
      lastError: typeof sub.lastError === "string" ? sub.lastError.slice(0, 240) : "",
      nodes,
    },
    updatedAt: typeof raw.updatedAt === "string" ? raw.updatedAt : null,
  };
}

export function invalidateProxyPoolCache(root = null) {
  if (root) configCache.delete(resolve(root));
  else configCache.clear();
}

export async function readProxyPoolConfig({ root = poolDir() } = {}) {
  const key = resolve(root);
  const cached = configCache.get(key);
  const nowMs = Date.now();
  if (cached && nowMs - cached.at < CACHE_TTL_MS) {
    return structuredClone(cached.value);
  }
  let value;
  try {
    const raw = JSON.parse(await readFile(join(key, CONFIG_FILE), "utf8"));
    value = normalizeProxyPoolConfig(raw);
  } catch {
    value = defaultProxyPoolConfig();
  }
  configCache.set(key, { at: nowMs, value });
  return structuredClone(value);
}

export async function writeProxyPoolConfig(patch, { root = poolDir() } = {}) {
  const key = resolve(root);
  const work = async () => {
    configCache.delete(key);
    const current = await readProxyPoolConfig({ root: key });
    const mergedRaw = {
      ...current,
      ...(patch && typeof patch === "object" ? patch : {}),
      subscription: {
        ...current.subscription,
        ...(patch?.subscription && typeof patch.subscription === "object" ? patch.subscription : {}),
      },
      updatedAt: new Date().toISOString(),
    };
    const next = normalizeProxyPoolConfig(mergedRaw);
    await mkdir(key, { recursive: true, mode: 0o700 });
    const target = join(key, CONFIG_FILE);
    const tmp = `${target}.${randomBytes(6).toString("hex")}.tmp`;
    try {
      await writeFile(tmp, JSON.stringify(next, null, 2) + "\n", { mode: 0o600, flag: "wx" });
      await rename(tmp, target);
    } finally {
      await rm(tmp, { force: true }).catch(() => {});
    }
    configCache.set(key, { at: Date.now(), value: structuredClone(next) });
    return next;
  };
  const run = pendingWrite.then(work, work);
  pendingWrite = run.catch(() => {});
  return run;
}

function isBlockedIpv4(ip, { allowFakeIp = false } = {}) {
  const parts = String(ip || "").split(".").map((n) => Number(n));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 0) return true;                          // 0.0.0.0/8 (local/unspecified)
  if (a === 10) return true;                         // 10.0.0.0/8 (RFC1918)
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT & Alibaba Cloud IMDS 100.100.100.200)
  if (a === 127) return true;                        // 127.0.0.0/8 (loopback)
  if (a === 169 && b === 254) return true;           // 169.254.0.0/16 (link-local & cloud IMDS)
  if (a === 172 && b >= 16 && b <= 31) return true;  // 172.16.0.0/12 (RFC1918 & Docker bridge)
  if (a === 192 && b === 168) return true;           // 192.168.0.0/16 (RFC1918)
  if (a === 192 && b === 0 && (parts[2] === 0 || parts[2] === 2)) return true;
  if (!allowFakeIp && a === 198 && (b === 18 || b === 19)) return true;
  if (a >= 224) return true;                         // multicast & reserved
  return false;
}

function parseIpv6Words(rawIp) {
  let s = String(rawIp || "").trim().toLowerCase().replace(/^\[|\]$/g, "").split("%")[0];
  if (!s) return null;
  const lastColon = s.lastIndexOf(":");
  if (lastColon >= 0 && s.slice(lastColon + 1).includes(".")) {
    const v4Parts = s.slice(lastColon + 1).split(".").map((n) => Number(n));
    if (v4Parts.length !== 4 || v4Parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    const hi = ((v4Parts[0] << 8) | v4Parts[1]).toString(16);
    const lo = ((v4Parts[2] << 8) | v4Parts[3]).toString(16);
    s = `${s.slice(0, lastColon)}:${hi}:${lo}`;
  }
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":").filter(Boolean) : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":").filter(Boolean) : [];
  const fill = halves.length === 2 ? 8 - (left.length + right.length) : 0;
  if (fill < 0 || (halves.length === 1 && left.length !== 8)) return null;
  const groups = [...left, ...new Array(fill).fill("0"), ...right];
  if (groups.length !== 8) return null;
  const words = [];
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    words.push(parseInt(g, 16));
  }
  return words;
}

function wordsToIpv4(hiWord, loWord) {
  return `${(hiWord >> 8) & 0xff}.${hiWord & 0xff}.${(loWord >> 8) & 0xff}.${loWord & 0xff}`;
}

export function isBlockedIp(rawIp, opts = {}) {
  const ip = String(rawIp || "").trim().toLowerCase().replace(/^\[|\]$/g, "").split("%")[0];
  if (!ip) return true;
  const kind = isIP(ip);
  if (kind === 4) return isBlockedIpv4(ip, opts);
  if (kind === 6) {
    const w = parseIpv6Words(ip);
    if (!w) return true;
    // ::/96 (unspecified ::, loopback ::1, deprecated IPv4-compatible ::a.b.c.d)
    if (w[0] === 0 && w[1] === 0 && w[2] === 0 && w[3] === 0 && w[4] === 0 && w[5] === 0) return true;
    // ::ffff:0:0/96 (IPv4-mapped IPv6, e.g. ::ffff:127.0.0.1, 0::ffff:127.0.0.1)
    if (w[0] === 0 && w[1] === 0 && w[2] === 0 && w[3] === 0 && w[4] === 0 && w[5] === 0xffff) {
      return isBlockedIpv4(wordsToIpv4(w[6], w[7]));
    }
    // ::ffff:0:0:0/96 (SIIT IPv4-translated, e.g. ::ffff:0:127.0.0.1)
    if (w[0] === 0 && w[1] === 0 && w[2] === 0 && w[3] === 0 && w[4] === 0xffff && w[5] === 0) {
      return isBlockedIpv4(wordsToIpv4(w[6], w[7]));
    }
    // 64:ff9b::/96 (NAT64 well-known prefix -> check embedded IPv4)
    if (w[0] === 0x0064 && w[1] === 0xff9b && w[2] === 0 && w[3] === 0 && w[4] === 0 && w[5] === 0) {
      return isBlockedIpv4(wordsToIpv4(w[6], w[7]));
    }
    // 64:ff9b:1::/48 (local-use NAT64)
    if (w[0] === 0x0064 && w[1] === 0xff9b && w[2] === 0x0001) return true;
    // 2002::/16 (6to4 -> check embedded IPv4 in words[1..2])
    if (w[0] === 0x2002) {
      return isBlockedIpv4(wordsToIpv4(w[1], w[2]));
    }
    // 100::/64 (discard-only)
    if (w[0] === 0x0100 && w[1] === 0 && w[2] === 0 && w[3] === 0) return true;
    // 2001:db8::/32 (documentation)
    if (w[0] === 0x2001 && w[1] === 0x0db8) return true;
    // fc00::/7 (ULA, includes AWS IPv6 IMDS fd00:ec2::254)
    if ((w[0] & 0xfe00) === 0xfc00) return true;
    // fe80::/10 (link-local)
    if ((w[0] & 0xffc0) === 0xfe80) return true;
    // ff00::/8 (multicast)
    if ((w[0] & 0xff00) === 0xff00) return true;
    return false;
  }
  return false;
}

function isBlockedHostName(rawHost) {
  const host = String(rawHost || "").trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (!host) return true;
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host === "host.docker.internal" ||
    host === "gateway.docker.internal" ||
    host === "metadata.google.internal" ||
    host === "metadata.goog" ||
    host === "instance-data"
  ) {
    return true;
  }
  if (isIP(host)) return isBlockedIp(host);
  return false;
}

/**
 * Validate a remote subscription URL (SSRF-hardened: http/https only, blocks
 * loopback, private RFC1918/Docker bridges, IPv4-mapped IPv6, and cloud IMDS).
 */
export function validateSubscriptionUrl(raw) {
  const value = typeof raw === "string" ? raw.trim() : "";
  if (!value) return { ok: true, url: "" };
  if (value.length > 2048 || /[\r\n\0\s]/.test(value)) {
    return { error: "订阅链接格式不正确" };
  }
  let u;
  try {
    u = new URL(value);
  } catch {
    return { error: "订阅链接不是合法的 URL" };
  }
  if (!["http:", "https:"].includes(u.protocol) || !u.hostname) {
    return { error: "订阅链接仅支持 http:// 或 https://" };
  }
  if (isBlockedHostName(u.hostname)) {
    return { error: "订阅链接不允许指向本机回环、内网或元数据地址" };
  }
  return { ok: true, url: value };
}

export function validateMirrorPrefixUrl(raw) {
  const value = typeof raw === "string" ? raw.trim() : "";
  if (!value) return { ok: true, url: "" };
  if (value.length > 256 || /[\r\n\0\s]/.test(value)) {
    return { error: "镜像前缀格式不正确" };
  }
  let u;
  try {
    u = new URL(value);
  } catch {
    return { error: "镜像前缀不是合法的 URL" };
  }
  if (u.protocol !== "https:" || !u.hostname) {
    return { error: "GitHub 镜像前缀仅支持 https:// 安全链接" };
  }
  if (u.search || u.hash || u.username || u.password) {
    return { error: "镜像前缀不允许包含查询参数、片段或内嵌凭据" };
  }
  if (isBlockedHostName(u.hostname)) {
    return { error: "镜像前缀不允许指向本机回环、内网或元数据地址" };
  }
  return { ok: true, url: u.toString().replace(/\/+$/, "") + "/" };
}

export async function assertSafeRemoteUrl(raw, {
  requireHttps = false,
  checkDns = true,
  label = "远程链接",
  lookup = dnsLookup,
} = {}) {
  const value = typeof raw === "string" ? raw.trim() : "";
  let u;
  try {
    u = new URL(value);
  } catch {
    throw new Error(`${label}不是合法的 URL`);
  }
  const allowedProtocols = requireHttps ? ["https:"] : ["http:", "https:"];
  if (!allowedProtocols.includes(u.protocol) || !u.hostname) {
    throw new Error(`${label}协议不受支持`);
  }
  if (isBlockedHostName(u.hostname)) {
    throw new Error(`${label}不允许指向本机回环、内网或云元数据地址`);
  }
  const bareHost = u.hostname.replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (checkDns && !isIP(bareHost)) {
    let records = [];
    try {
      records = await lookup(bareHost, { all: true, verbatim: true });
    } catch {
      throw new Error(`${label}域名 DNS 解析失败，已阻止直连；若容器需走代理，请配置拉取用代理`);
    }
    if (!Array.isArray(records) || records.length === 0) {
      throw new Error(`${label}域名未返回有效 IP，已拦截`);
    }
    for (const rec of records) {
      // Allow 198.18.0.0/15 from DNS lookup so users running Clash/Sing-box TUN Fake-IP are not falsely blocked.
      if (rec?.address && isBlockedIp(rec.address, { allowFakeIp: true })) {
        throw new Error(`${label}域名解析到内网或受限地址，已拦截（SSRF 防护）`);
      }
    }
  }
  return u.toString();
}

export function maskSubscriptionUrl(raw) {
  const value = typeof raw === "string" ? raw.trim() : "";
  if (!value) return "";
  try {
    const u = new URL(value);
    return `${u.protocol}//${u.host}/***`;
  } catch {
    return "***";
  }
}

/**
 * Parse multiline manual HTTP/SOCKS5 proxy definitions.
 * Accepts either `url` or `label | url` per line; ignores `#` and `//` comments.
 */
export function parseManualProxyLines(text, { startIndex = 0 } = {}) {
  const entries = [];
  const errors = [];
  const seen = new Set();
  const baseIdx = Number.isInteger(startIndex) && startIndex > 0 ? startIndex : 0;
  const lines = String(text || "").replace(/^\uFEFF/, "").split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i].trim();
    if (!raw || raw.startsWith("#") || raw.startsWith("//")) continue;
    let label = "";
    let urlPart = raw;
    const sepIdx = raw.indexOf("|");
    if (sepIdx > 0 && !raw.slice(0, sepIdx).includes("://")) {
      label = raw.slice(0, sepIdx).trim();
      urlPart = raw.slice(sepIdx + 1).trim();
    }
    const check = validateProxyUrl(urlPart);
    if (check.error || !check.proxy) {
      errors.push({ line: i + 1, reason: check.error || "代理地址为空" });
      continue;
    }
    if (seen.has(check.proxy)) continue;
    seen.add(check.proxy);
    const id = "mp_" + createHash("sha256").update(check.proxy).digest("hex").slice(0, 10);
    entries.push({
      id,
      label: label ? label.slice(0, 60) : `手动代理 #${baseIdx + entries.length + 1}`,
      url: check.proxy,
    });
    if (entries.length >= MAX_MANUAL_PROXIES) break;
  }
  return { entries, errors };
}

function hasUnsafeQuantifierNesting(pattern) {
  // Reject classic catastrophic backtracking shapes such as (a+)+, (a|aa)+, (.*a){2,}, (\w+)*
  if (/(\([^()]*[+*][^()]*\)|\[[^\]]*\][+*])[+*{]/.test(pattern)) return true;
  if (/\([^()]*\|[^()]*\)[+*{]/.test(pattern)) return true;
  if (/([+*]\s*){2,}/.test(pattern)) return true;
  return false;
}

function safeRegex(pattern) {
  const p = String(pattern || "").trim().slice(0, 300);
  if (!p) return null;
  const fallbackLiteral = () => {
    const escaped = p.split("|").map((s) => s.trim()).filter(Boolean)
      .map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
    return escaped.length ? new RegExp(escaped.join("|"), "i") : null;
  };
  if (hasUnsafeQuantifierNesting(p)) {
    return fallbackLiteral();
  }
  try {
    return new RegExp(p, "i");
  } catch {
    return fallbackLiteral();
  }
}

function decodeUriName(raw) {
  const s = String(raw || "").trim();
  if (!s) return "";
  try {
    return decodeURIComponent(s).trim();
  } catch {
    return s;
  }
}

function decodeBase64UrlUtf8(raw) {
  const compact = String(raw || "").trim().replace(/-/g, "+").replace(/_/g, "/");
  if (!compact) return "";
  return Buffer.from(compact, "base64").toString("utf8");
}

function parseUriLines(text) {
  const nodes = [];
  const lines = String(text || "").split(/\r?\n/);
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#") || line.startsWith("//")) continue;
    const schemeMatch = /^([a-z0-9+.-]+):\/\//i.exec(line);
    if (!schemeMatch) continue;
    const scheme = schemeMatch[1].toLowerCase();
    if (!URI_SCHEMES.has(scheme)) continue;
    let name = "";
    if (scheme === "vmess") {
      try {
        const body = line.slice("vmess://".length).split("#")[0].trim();
        const qIdx = body.indexOf("?");
        if (qIdx >= 0) {
          // Shadowrocket vmess://base64?remarks=...
          const params = new URLSearchParams(body.slice(qIdx + 1));
          const remarks = params.get("remarks");
          if (remarks) name = decodeUriName(remarks);
        } else {
          const json = JSON.parse(decodeBase64UrlUtf8(body));
          if (typeof json?.ps === "string" && json.ps.trim()) name = json.ps.trim();
        }
      } catch {}
    } else if (scheme === "ssr") {
      try {
        const decoded = decodeBase64UrlUtf8(line.slice("ssr://".length).split("#")[0]);
        const qIdx = decoded.indexOf("/?");
        if (qIdx >= 0) {
          const params = new URLSearchParams(decoded.slice(qIdx + 2));
          const remarksB64 = params.get("remarks");
          if (remarksB64) {
            const decodedRemarks = decodeBase64UrlUtf8(remarksB64).trim();
            if (decodedRemarks) name = decodedRemarks;
          }
        }
      } catch {}
    }
    if (!name) {
      const hashIdx = line.lastIndexOf("#");
      if (hashIdx >= 0 && hashIdx < line.length - 1) {
        name = decodeUriName(line.slice(hashIdx + 1));
      }
    }
    if (!name) {
      try {
        const u = new URL(line);
        name = `${scheme}-${u.hostname || "node"}-${nodes.length + 1}`;
      } catch {
        name = `${scheme}-node-${nodes.length + 1}`;
      }
    }
    nodes.push({ name: name.slice(0, 512), type: scheme });
  }
  return nodes;
}

function unquoteYamlScalar(raw) {
  const s = String(raw || "").trim();
  if (!s) return "";
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    const inner = s.slice(1, -1);
    if (s.startsWith('"')) {
      try { return JSON.parse(s); } catch { return inner; }
    }
    return inner.replace(/''/g, "'");
  }
  return s.replace(/\s+#.*$/, "").trim();
}

function stripYamlTrailingComment(str) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle) {
      if (i === 0 || str[i - 1] !== "\\") inDouble = !inDouble;
    } else if (ch === "#" && !inSingle && !inDouble && (i === 0 || /\s/.test(str[i - 1]))) {
      return str.slice(0, i).trim();
    }
  }
  return str.trim();
}

function parseClashYamlProxies(text) {
  const lines = String(text || "").split(/\r?\n/);
  let inProxies = false;
  const nodes = [];
  let current = null;

  const flushCurrent = () => {
    if (current && current.name) {
      nodes.push({
        name: current.name.slice(0, 512),
        type: (current.type || "proxy").toLowerCase().slice(0, 24),
      });
    }
    current = null;
  };

  for (const rawLine of lines) {
    if (!rawLine.trim() || rawLine.trim().startsWith("#")) continue;
    const indent = rawLine.length - rawLine.trimStart().length;
    const trimmed = rawLine.trim();

    if (!inProxies) {
      // Only enter top-level `proxies:` or provider `payload:` (indent === 0)
      // so indented `proxies:` inside `proxy-groups:` can never hijack parsing.
      if (indent === 0 && /^(?:proxies|payload)\s*:\s*(?:#.*)?$/.test(trimmed)) {
        inProxies = true;
      }
      continue;
    }

    // Leaving the top-level `proxies:` / `payload:` section
    if (indent === 0 && !trimmed.startsWith("-")) {
      flushCurrent();
      inProxies = false;
      continue;
    }

    if (trimmed.startsWith("-")) {
      flushCurrent();
      // Strip optional YAML anchor (`&anchor`) and trailing comments outside quotes.
      const rest = stripYamlTrailingComment(trimmed.slice(1).trim().replace(/^&[^\s]+\s+/, ""));
      if (rest.startsWith("{") && rest.endsWith("}")) {
        // Inline flow-style YAML mapping: `- { name: "US-1", type: vless, ... }`
        const nameMatch = /(?:^|[,{\s])name\s*:\s*("([^"\\]|\\.)*"|'([^']|'')*'|[^,}]+)/i.exec(rest);
        const typeMatch = /(?:^|[,{\s])type\s*:\s*("([^"\\]|\\.)*"|'([^']|'')*'|[^,}]+)/i.exec(rest);
        const name = nameMatch ? unquoteYamlScalar(nameMatch[1]) : "";
        const type = typeMatch ? unquoteYamlScalar(typeMatch[1]) : "proxy";
        if (name) nodes.push({ name: name.slice(0, 512), type: type.toLowerCase().slice(0, 24) });
      } else {
        current = { name: "", type: "" };
        const cleanRest = rest.replace(/^\{+/, "").trim();
        const kv = /^([a-zA-Z0-9_-]+)\s*:\s*(.+)$/.exec(cleanRest);
        if (kv) {
          const k = kv[1].toLowerCase();
          const val = stripYamlTrailingComment(kv[2]).replace(/[,}\s]+$/, "");
          if (k === "name") current.name = unquoteYamlScalar(val);
          else if (k === "type") current.type = unquoteYamlScalar(val);
        }
      }
      continue;
    }

    if (current) {
      const cleanLine = stripYamlTrailingComment(trimmed).replace(/^\}+/, "").trim();
      const kv = /^([a-zA-Z0-9_-]+)\s*:\s*(.+)$/.exec(cleanLine);
      if (kv) {
        const k = kv[1].toLowerCase();
        const val = kv[2].replace(/[,}\s]+$/, "");
        if (k === "name" && !current.name) current.name = unquoteYamlScalar(val);
        else if (k === "type" && !current.type) current.type = unquoteYamlScalar(val);
      }
    }
  }
  flushCurrent();
  return nodes;
}

/**
 * Filter and deduplicate a list of raw `{ name, type }` subscription nodes.
 */
export function filterSubscriptionNodes(rawNodes, {
  includePattern = "",
  excludePattern = DEFAULT_EXCLUDE_PATTERN,
  maxNodes = DEFAULT_MAX_NODES,
} = {}) {
  const incRe = safeRegex(includePattern);
  const excRe = safeRegex(excludePattern);
  const limit = clampInt(maxNodes, 1, MAX_SUBSCRIPTION_NODES, DEFAULT_MAX_NODES);

  const kept = [];
  const seen = new Set();
  let filteredOut = 0;

  for (const item of Array.isArray(rawNodes) ? rawNodes : []) {
    const name = typeof item?.name === "string" ? item.name.trim() : "";
    if (!name) continue;
    const type = typeof item?.type === "string" && item.type.trim() ? item.type.trim().toLowerCase() : "proxy";
    if ([
      "direct", "reject", "rejectdrop", "reject-drop", "pass", "compatible",
      "selector", "select", "urltest", "url-test", "fallback",
      "loadbalance", "load-balance", "relay",
    ].includes(type)) {
      continue;
    }
    if (incRe && !incRe.test(name)) {
      filteredOut++;
      continue;
    }
    if (excRe && excRe.test(name)) {
      filteredOut++;
      continue;
    }
    if (seen.has(name)) continue;
    seen.add(name);
    kept.push({ name: name.slice(0, 512), type: type.slice(0, 24) });
    if (kept.length >= limit) break;
  }

  return {
    totalRaw: Array.isArray(rawNodes) ? rawNodes.length : 0,
    filteredOut,
    nodes: kept,
  };
}

/**
 * Static zero-dependency parser for Clash YAML, raw URI lists, and Base64
 * V2Ray/Xray subscriptions.
 */
export function parseSubscriptionContent(rawText, filterOpts = {}) {
  const clean = String(rawText || "").replace(/^\uFEFF/, "").trim();
  if (!clean) {
    return { format: "empty", totalRaw: 0, filteredOut: 0, nodes: [] };
  }

  // 1. Clash YAML format (full config `proxies:` or provider `payload:`)
  if (/^(?:proxies|payload)\s*:/m.test(clean)) {
    const rawNodes = parseClashYamlProxies(clean);
    return { format: "clash_yaml", ...filterSubscriptionNodes(rawNodes, filterOpts) };
  }

  // 2. Direct URI list (`vless://...`, `vmess://...`, etc.)
  const directNodes = parseUriLines(clean);
  if (directNodes.length > 0) {
    return { format: "uri_list", ...filterSubscriptionNodes(directNodes, filterOpts) };
  }

  // 3. Base64-encoded V2Ray/Xray subscription
  const compact = clean.replace(/\s+/g, "");
  if (/^[A-Za-z0-9+/=_-]{16,}$/.test(compact)) {
    try {
      const normalized = compact.replace(/-/g, "+").replace(/_/g, "/");
      const decoded = Buffer.from(normalized, "base64").toString("utf8");
      const b64Nodes = parseUriLines(decoded);
      if (b64Nodes.length > 0) {
        return { format: "v2ray_base64", ...filterSubscriptionNodes(b64Nodes, filterOpts) };
      }
      if (/^(?:proxies|payload)\s*:/m.test(decoded)) {
        const yamlNodes = parseClashYamlProxies(decoded);
        return { format: "clash_yaml", ...filterSubscriptionNodes(yamlNodes, filterOpts) };
      }
    } catch {}
  }

  return { format: "unknown", totalRaw: 0, filteredOut: 0, nodes: [] };
}

/**
 * Build a balanced, deterministic assignment plan binding accounts to proxy
 * candidates (`{ kind: "manual", url }` or `{ kind: "subscription", node }`).
 */
export function buildAutoAssignPlan(accounts, candidates, { onlyUnassigned = true } = {}) {
  const accList = Array.isArray(accounts) ? accounts : [];
  const candList = Array.isArray(candidates) ? candidates : [];
  if (!accList.length || !candList.length) return [];

  const keyOfCandidate = (c) => (c.kind === "subscription" ? `node:${c.node}` : `manual:${c.url}`);
  const counts = new Map(candList.map((c) => [keyOfCandidate(c), 0]));

  if (onlyUnassigned) {
    for (const acc of accList) {
      if (acc?.proxyNode) {
        const k = `node:${acc.proxyNode}`;
        if (counts.has(k)) counts.set(k, counts.get(k) + 1);
      } else if (acc?.proxy) {
        const k = `manual:${acc.proxy}`;
        if (counts.has(k)) counts.set(k, counts.get(k) + 1);
      }
    }
  }

  const hasValidBinding = (acc) => {
    if (acc?.proxyNode) return counts.has(`node:${acc.proxyNode}`);
    if (acc?.proxy) return counts.has(`manual:${acc.proxy}`);
    return false;
  };

  const updates = [];
  for (const acc of accList) {
    if (!acc?.email) continue;
    if (onlyUnassigned && hasValidBinding(acc)) continue;
    // Pick the candidate with the lowest current assignment count (ties broken by list order).
    let best = candList[0];
    let bestCount = counts.get(keyOfCandidate(best)) ?? 0;
    for (let i = 1; i < candList.length; i++) {
      const c = candList[i];
      const cnt = counts.get(keyOfCandidate(c)) ?? 0;
      if (cnt < bestCount) {
        best = c;
        bestCount = cnt;
      }
    }
    counts.set(keyOfCandidate(best), bestCount + 1);
    if (best.kind === "subscription") {
      updates.push({ email: acc.email, proxy: "", proxyNode: best.node });
    } else {
      updates.push({ email: acc.email, proxy: best.url, proxyNode: "" });
    }
  }
  return updates;
}

/**
 * Resolve the effective proxy URL for a given account.
 *
 * - When `proxy-pool.enabled === false` (default), always falls back to
 *   `fallbackGlobalProxy` with zero side effects.
 * - When enabled:
 *   1. `account.proxyNode` -> active Mihomo listener URL; if unavailable,
 *      fails closed (`ok: false`) so traffic never leaks to direct host IP.
 *   2. `account.proxy` -> validated manual proxy URL.
 *   3. `fallbackGlobalProxy` -> existing global proxy / env proxy.
 */
export async function resolveAccountProxy(account, fallbackGlobalProxy = "", {
  root = poolDir(),
  config = null,
  runtimeNodes = undefined,
} = {}) {
  const fallback = typeof fallbackGlobalProxy === "string" ? fallbackGlobalProxy.trim() : "";
  const boundNode = typeof account?.proxyNode === "string" ? account.proxyNode.trim() : "";
  const boundManual = typeof account?.proxy === "string" ? account.proxy.trim() : "";
  // Fast path: accounts without a per-account binding always use the global proxy
  // without touching proxy-pool.json on disk.
  if (!boundNode && !boundManual) {
    return { ok: true, proxy: fallback, source: "global", node: "" };
  }
  const cfg = config || await readProxyPoolConfig({ root }).catch(() => defaultProxyPoolConfig());
  if (!cfg.enabled) {
    return { ok: true, proxy: fallback, source: "global", node: "" };
  }

  if (boundNode) {
    if (!cfg.subscription?.enabled) {
      return {
        ok: false,
        proxy: "",
        source: "subscription",
        node: boundNode,
        error: `账号绑定的订阅节点「${boundNode}」未启用：请开启订阅转换或清除该账号的节点绑定`,
      };
    }
    let liveList = runtimeNodes !== undefined
      ? runtimeNodes
      : (typeof runtimeNodeProvider === "function" ? runtimeNodeProvider(root) : null);
    if (runtimeNodes === undefined && (!Array.isArray(liveList) || liveList.length === 0) && typeof runtimeEnsureProvider === "function") {
      try {
        const ensured = await runtimeEnsureProvider(root);
        if (Array.isArray(ensured)) liveList = ensured;
      } catch {}
    }
    const activeNodes = Array.isArray(liveList) ? liveList : [];
    const hit = activeNodes.find((n) => n && n.name === boundNode && n.proxyUrl);
    if (!hit) {
      return {
        ok: false,
        proxy: "",
        source: "subscription",
        node: boundNode,
        error: `账号绑定的订阅节点「${boundNode}」当前离线或未启动，已阻止直连防漏 IP；请刷新订阅或重新分配代理`,
      };
    }
    return { ok: true, proxy: hit.proxyUrl, source: "subscription", node: hit.name };
  }

  if (boundManual) {
    const check = validateProxyUrl(boundManual);
    if (check.error) {
      return {
        ok: false,
        proxy: "",
        source: "manual",
        node: "",
        error: `账号绑定的手动代理无效：${check.error}`,
      };
    }
    return { ok: true, proxy: check.proxy, source: "manual", node: "" };
  }

  return { ok: true, proxy: fallback, source: "global", node: "" };
}

/**
 * Summarize safe display metadata for one account's proxy binding (never leaks
 * proxy credentials to UI responses).
 */
export function describeAccountProxyBinding(account, cfg, runtimeNodes = []) {
  const poolEnabled = cfg?.enabled === true;
  const subEnabled = poolEnabled && cfg?.subscription?.enabled === true;
  const boundNode = typeof account?.proxyNode === "string" ? account.proxyNode.trim() : "";
  const boundManual = typeof account?.proxy === "string" ? account.proxy.trim() : "";

  if (boundNode) {
    const liveHit = Array.isArray(runtimeNodes)
      ? runtimeNodes.find((n) => n && n.name === boundNode && n.proxyUrl)
      : null;
    return {
      proxyMode: "subscription",
      proxyNode: boundNode,
      proxyDisplay: `订阅：${boundNode}`,
      proxyReady: !poolEnabled ? true : Boolean(subEnabled && liveHit),
      proxyActive: poolEnabled,
    };
  }
  if (boundManual) {
    const manualMatch = (cfg?.manualProxies || []).find((m) => m.url === boundManual);
    return {
      proxyMode: "manual",
      proxyNode: "",
      proxyId: manualMatch?.id || "",
      proxyDisplay: manualMatch
        ? `${manualMatch.label} (${sanitizeProxyForDisplay(boundManual)})`
        : sanitizeProxyForDisplay(boundManual),
      proxyReady: true,
      proxyActive: poolEnabled,
    };
  }
  return {
    proxyMode: "global",
    proxyNode: "",
    proxyId: "",
    proxyDisplay: "跟随全局代理",
    proxyReady: true,
    proxyActive: false,
  };
}

function maskIpForDisplay(ip) {
  const s = String(ip || "").trim();
  if (!s) return "";
  if (s.includes(":")) {
    const parts = s.split(":");
    return parts.slice(0, 3).join(":") + ":****";
  }
  const octets = s.split(".");
  if (octets.length === 4) return `${octets[0]}.${octets[1]}.*.*`;
  return s.slice(0, 8) + "***";
}

/**
 * Probe proxy endpoints against `https://chatgpt.com/cdn-cgi/trace` to measure
 * latency, exit country (`loc`), and detect duplicate exit IPs across nodes
 * without sending any account credentials.
 */
export async function testProxyEndpoints(endpoints, {
  testUrl = "https://chatgpt.com/cdn-cgi/trace",
  timeoutMs = 10_000,
  concurrency = 5,
  fetcher = null,
} = {}) {
  const list = Array.isArray(endpoints) ? endpoints : [];
  if (!list.length) return [];
  const results = new Array(list.length);
  let cursor = 0;
  const limit = Math.max(1, Math.min(concurrency, list.length));

  const probeOne = async (ep) => {
    const started = Date.now();
    try {
      const res = typeof fetcher === "function"
        ? await fetcher(testUrl, { method: "GET", proxy: ep.proxyUrl, timeoutMs })
        : await proxyFetch(testUrl, { method: "GET", redirect: "error", signal: AbortSignal.timeout(timeoutMs) }, {
            proxy: ep.proxyUrl,
            timeoutMs,
            maxBytes: 16 * 1024,
          });
      const latencyMs = Date.now() - started;
      if (!res.ok) {
        return {
          key: ep.key,
          label: ep.label,
          kind: ep.kind,
          ok: false,
          latencyMs,
          status: res.status,
          loc: "",
          ipMasked: "",
          ipHash: "",
          error: `HTTP ${res.status}`,
        };
      }
      const text = await res.text();
      const map = {};
      for (const line of text.split(/\r?\n/)) {
        const idx = line.indexOf("=");
        if (idx > 0) map[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
      }
      const ip = map.ip || "";
      const loc = map.loc || "";
      const ipHash = ip ? createHash("sha256").update(ip).digest("hex").slice(0, 8) : "";
      return {
        key: ep.key,
        label: ep.label,
        kind: ep.kind,
        ok: true,
        latencyMs,
        status: res.status,
        loc,
        ipMasked: maskIpForDisplay(ip),
        ipHash,
        error: "",
      };
    } catch (err) {
      return {
        key: ep.key,
        label: ep.label,
        kind: ep.kind,
        ok: false,
        latencyMs: Date.now() - started,
        status: 0,
        loc: "",
        ipMasked: "",
        ipHash: "",
        error: sanitizeStatsMessage(err?.message || "连接失败", 120) || "连接失败",
      };
    }
  };

  await Promise.all(Array.from({ length: limit }, async () => {
    while (cursor < list.length) {
      const idx = cursor++;
      results[idx] = await probeOne(list[idx]);
    }
  }));

  // Count duplicate exit IPs so users can spot "fake multi-node" subscriptions
  // where many nodes exit through the exact same upstream IP.
  const ipCounts = new Map();
  for (const r of results) {
    if (r?.ok && r.ipHash) ipCounts.set(r.ipHash, (ipCounts.get(r.ipHash) || 0) + 1);
  }
  for (const r of results) {
    if (r) r.sharedIpCount = r.ipHash ? (ipCounts.get(r.ipHash) || 1) : 0;
  }
  return results;
}
