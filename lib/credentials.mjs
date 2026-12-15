import { createHmac } from "node:crypto";
import { extractZipFiles } from "./zip.mjs";

const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const BASE32 = /^[A-Z2-7]+=*$/;
const JWT = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;
const PLAN_TYPE = /^[a-z0-9_-]{1,32}$/i;
const SUPPORTED_PLATFORMS = new Set(["openai", "codex", "chatgpt"]);
const SUPPORTED_OAUTH_TYPES = new Set(["codex", "openai", "chatgpt", "oauth", "sub2api-data"]);
export const MAX_ACCOUNTS = 100;
export const MAX_BYTES = 1024 * 1024;
export const MAX_ZIP_BYTES = 2 * 1024 * 1024;

/**
 * Split on at most the first THREE 3+-dash separators; any dashes inside
 * the last URL/token remain untouched. Supports ----, --- and mixed files.
 */
export function splitAccountLine(line) {
  const fields = [], re = /-{3,}/g;
  let start = 0, match;
  while (fields.length < 3 && (match = re.exec(line))) {
    fields.push(line.slice(start, match.index).trim());
    start = re.lastIndex;
  }
  fields.push(line.slice(start).trim());
  return fields;
}

function jwtPayload(token) {
  try {
    const raw = token.split(".")[1];
    if (!raw || raw.length > 65536) return null;
    const payload = JSON.parse(Buffer.from(raw, "base64url").toString("utf8"));
    return payload && typeof payload === "object" && !Array.isArray(payload) ? payload : null;
  } catch {
    return null;
  }
}

/**
 * Local claims are never cryptographic validation. Even "unexpired" does
 * NOT mean OpenAI has accepted the token or granted Codex permission.
 */
export function accessTokenState(token, now = Date.now()) {
  if (typeof token !== "string" || token.length > 8192 || !JWT.test(token))
    return { state: "invalid" };
  const payload = jwtPayload(token);
  if (!payload) return { state: "invalid" };
  if (typeof payload.exp !== "number" || !Number.isFinite(payload.exp))
    return { state: "unknown" };
  const time = Math.floor(now / 1000);
  if (payload.exp <= time + 120) return { state: "expired" };
  if (typeof payload.nbf === "number" && payload.nbf > time + 60)
    return { state: "not_yet_valid" };
  return { state: "unexpired_unverified" };
}

/** JWT exp in epoch milliseconds, or 0 when the token carries no usable exp. */
export function accessTokenExpiryMs(token) {
  if (typeof token !== "string" || token.length > 8192 || !JWT.test(token)) return 0;
  const payload = jwtPayload(token);
  if (!payload || typeof payload.exp !== "number" || !Number.isFinite(payload.exp)) return 0;
  return payload.exp * 1000;
}

function validateSafeHttpUrl(raw, errorLabel) {
  try {
    const u = new URL(raw);
    if (!["http:", "https:"].includes(u.protocol) || !u.hostname ||
        u.username || u.password || raw.length > 8192) {
      return { error: errorLabel };
    }
    return { ok: true, url: raw };
  } catch {
    return { error: errorLabel };
  }
}

export function validateProxyUrl(raw) {
  const value = typeof raw === "string" ? raw.trim() : "";
  if (!value) return { ok: true, proxy: "" };
  if (value.length > 512 || /[\r\n\0\s]/.test(value)) {
    return { error: "代理地址格式不正确" };
  }
  let u;
  try { u = new URL(value); } catch {
    return { error: "代理地址格式不正确" };
  }
  if (!["http:", "https:", "socks5:", "socks5h:"].includes(u.protocol) || !u.hostname) {
    return { error: "代理只允许 http(s) 或 socks5(h) URL" };
  }
  let normalized = u.toString();
  if (u.pathname === "/" && !u.search && !u.hash && normalized.endsWith("/")) {
    normalized = normalized.slice(0, -1);
  }
  return { ok: true, proxy: normalized };
}

function classifyFourth(value) {
  if (!value) return { error: "第四字段为空" };
  const sep = /-{3,}/.exec(value);
  if (sep) {
    const rawCol4 = value.slice(0, sep.index).trim();
    const rawCol5 = value.slice(sep.index + sep[0].length).trim();
    if (!rawCol4) return { error: "第四字段为空" };
    if (!rawCol5) return { error: "第五字段为空" };
    const tok4 = rawCol4.replace(/^Bearer\s+/i, "").trim();
    if (tok4.startsWith("eyJ")) {
      const info4 = accessTokenState(tok4);
      if (info4.state === "invalid") return { error: "第四字段 JWT Token 格式不正确" };
      if (/^https?:\/\//i.test(rawCol5)) {
        const url5 = validateSafeHttpUrl(rawCol5, "第五字段邮箱链接格式不正确");
        if (url5.error) return url5;
        return { kind: "access_token", accessToken: tok4, tokenState: info4.state, mailUrl: url5.url };
      }
      if (rawCol5.length > 8192 || /[\r\n\0\s]/.test(rawCol5))
        return { error: "第五字段 Token 格式不正确" };
      return { kind: "access_token", accessToken: tok4, tokenState: info4.state, hasRefreshToken: true, refreshToken: rawCol5 };
    }
    const tok5 = rawCol5.replace(/^Bearer\s+/i, "").trim();
    if (tok5.startsWith("eyJ")) {
      const info5 = accessTokenState(tok5);
      if (info5.state === "invalid") return { error: "第五字段 JWT Token 格式不正确" };
      if (/^https?:\/\//i.test(rawCol4)) {
        const url4 = validateSafeHttpUrl(rawCol4, "第四字段邮箱链接格式不正确");
        if (url4.error) return url4;
        return { kind: "access_token", accessToken: tok5, tokenState: info5.state, mailUrl: url4.url };
      }
      if (rawCol4.length <= 8192 && !/[\r\n\0\s]/.test(rawCol4)) {
        return { kind: "access_token", accessToken: tok5, tokenState: info5.state, hasRefreshToken: true, refreshToken: rawCol4 };
      }
    }
  }
  if (/^https?:\/\//i.test(value)) {
    const check = validateSafeHttpUrl(value, "邮箱链接格式不正确");
    if (check.error) return check;
    // Metadata only: not fetched, never sent to a different host.
    return { kind: "mail_link", mailUrl: check.url };
  }
  const token = value.replace(/^Bearer\s+/i, "").trim();
  if (token.startsWith("eyJ")) {
    const info = accessTokenState(token);
    if (info.state === "invalid") return { error: "第四字段 JWT Token 格式不正确" };
    return { kind: "access_token", accessToken: token, tokenState: info.state };
  }
  return { error: "第四字段只能是 http(s) 邮箱链接或 JWT access_token" };
}

function isPlainObject(v) {
  return Boolean(v) && typeof v === "object" && !Array.isArray(v);
}

function pickStr(...values) {
  for (const v of values) {
    if (typeof v === "string") {
      const s = v.trim();
      if (s) return s;
    }
  }
  return "";
}

function jwtEmail(token) {
  if (typeof token !== "string" || !JWT.test(token)) return "";
  const payload = jwtPayload(token);
  if (!payload) return "";
  const direct = pickStr(payload.email, payload["https://api.openai.com/profile"]?.email);
  return EMAIL.test(direct.toLowerCase()) ? direct.toLowerCase() : "";
}

function jwtPlanType(token) {
  if (typeof token !== "string" || !JWT.test(token)) return "";
  const payload = jwtPayload(token);
  if (!payload) return "";
  const raw = pickStr(
    payload["https://api.openai.com/auth"]?.chatgpt_plan_type,
    payload.chatgpt_plan_type,
    payload.plan_type,
  );
  return PLAN_TYPE.test(raw) ? raw.toLowerCase() : "";
}

function collectJsonCandidates(value, out, hintFormat = "") {
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      const item = value[i];
      if (isPlainObject(item) && Array.isArray(item.accounts)) {
        collectJsonCandidates(item, out, "sub2api");
      } else {
        out.push({ item, line: out.length + 1, hintFormat });
      }
    }
    return;
  }
  if (isPlainObject(value) && Array.isArray(value.accounts)) {
    for (const acc of value.accounts) {
      out.push({ item: acc, line: out.length + 1, hintFormat: "sub2api" });
    }
    return;
  }
  if (isPlainObject(value)) {
    out.push({ item: value, line: out.length + 1, hintFormat });
    return;
  }
  out.push({ item: value, line: out.length + 1, hintFormat });
}

function normalizeOAuthJsonRecord(item, lineNumber, hintFormat = "") {
  if (!isPlainObject(item)) {
    return { error: "JSON 记录必须为对象格式" };
  }
  if (typeof item.__magpie_parse_error__ === "string" && item.__magpie_parse_error__) {
    return { error: item.__magpie_parse_error__.slice(0, 140) };
  }
  if (item.disabled === true || String(item.status || "").trim().toLowerCase() === "disabled") {
    return { error: "账号已标记为禁用（disabled），已跳过" };
  }

  const platform = pickStr(item.platform, item.provider).toLowerCase();
  if (platform && !SUPPORTED_PLATFORMS.has(platform)) {
    return { error: `不支持的平台类型（${platform.slice(0, 32)}），仅支持 OpenAI / Codex 账号` };
  }
  const recType = pickStr(item.type).toLowerCase();
  if (recType && !SUPPORTED_OAUTH_TYPES.has(recType)) {
    return { error: `不支持的账号类型（${recType.slice(0, 32)}），仅支持 Codex OAuth 账号` };
  }

  const hasSub2Creds = isPlainObject(item.credentials);
  const hasCodexTokens = isPlainObject(item.tokens);
  const cred = hasSub2Creds ? item.credentials : (hasCodexTokens ? item.tokens : item);
  const sourceFormat = (hasSub2Creds || platform || hintFormat === "sub2api")
    ? "sub2api"
    : (hasCodexTokens ? "codex_json" : "cpa");

  const rawAccess = pickStr(cred.access_token, cred.accessToken, item.access_token, item.accessToken)
    .replace(/^Bearer\s+/i, "").trim();
  const refreshToken = pickStr(cred.refresh_token, cred.refreshToken, item.refresh_token, item.refreshToken);
  const idToken = pickStr(cred.id_token, cred.idToken, item.id_token, item.idToken);

  if (!rawAccess && !refreshToken) {
    if (pickStr(cred.api_key, cred.apiKey, item.api_key, item.apiKey)) {
      return { error: "仅包含 API Key，不支持导入为 Codex OAuth 账号" };
    }
    return { error: "缺少 access_token 和 refresh_token" };
  }

  if (refreshToken && (refreshToken.length > 8192 || /[\r\n\0\s]/.test(refreshToken))) {
    return { error: "refresh_token 格式不正确" };
  }
  if (idToken && (idToken.length > 16384 || /[\r\n\0\s]/.test(idToken))) {
    return { error: "id_token 格式不正确" };
  }

  let accessToken = "";
  let tokenState = "missing";
  if (rawAccess) {
    const info = accessTokenState(rawAccess);
    if (info.state === "invalid") {
      if (!refreshToken) return { error: "access_token 不是合法的 JWT" };
      // Keep refreshToken and let importer renew a fresh access_token.
      accessToken = "";
      tokenState = "missing";
    } else {
      accessToken = rawAccess;
      tokenState = info.state;
    }
  }

  const extra = isPlainObject(item.extra) ? item.extra : null;
  const meta = isPlainObject(item.meta) ? item.meta : null;
  const tokenEmail = jwtEmail(idToken) || jwtEmail(accessToken);
  const explicitMetaEmail = [extra?.email, cred.email, item.email]
    .map((v) => (typeof v === "string" ? v.trim().toLowerCase() : ""))
    .find((v) => v && v.length <= 254 && EMAIL.test(v)) || "";
  if (tokenEmail && explicitMetaEmail && tokenEmail !== explicitMetaEmail) {
    return { error: "JSON 中的邮箱与 JWT 令牌身份邮箱不一致，已跳过以防账号错配" };
  }
  const fallbackLabelEmail = [item.name, meta?.label]
    .map((v) => (typeof v === "string" ? v.trim().toLowerCase() : ""))
    .find((v) => v && v.length <= 254 && EMAIL.test(v)) || "";
  const email = tokenEmail || explicitMetaEmail || fallbackLabelEmail;
  if (!email) {
    return { error: "无法识别账号邮箱（请在 JSON 或 JWT 中包含有效 email）" };
  }

  const rawPlan = pickStr(
    cred.plan_type, cred.planType,
    item.plan_type, item.planType,
    extra?.plan_type, extra?.planType,
    jwtPlanType(idToken), jwtPlanType(accessToken),
  );
  const planType = PLAN_TYPE.test(rawPlan) ? rawPlan.toLowerCase() : "";
  const refreshedAtRaw = pickStr(item.last_refresh, cred.last_refresh, item.updated_at, item.updatedAt);
  const refreshedAtMs = refreshedAtRaw ? (Date.parse(refreshedAtRaw) || 0) : 0;

  return {
    record: {
      email,
      password: "",
      totp: "",
      line: lineNumber,
      kind: "oauth_json",
      authType: "oauth",
      sourceFormat,
      accessToken,
      tokenState,
      hasRefreshToken: Boolean(refreshToken),
      ...(refreshToken ? { refreshToken } : {}),
      ...(idToken ? { idToken } : {}),
      ...(planType ? { planType } : {}),
      ...(refreshedAtMs > 0 ? { _refreshedAtMs: refreshedAtMs } : {}),
    },
  };
}

function shouldPreferOAuthRecord(next, prev) {
  const nextExp = accessTokenExpiryMs(next.accessToken);
  const prevExp = accessTokenExpiryMs(prev.accessToken);
  const nextLive = next.tokenState === "unexpired_unverified";
  const prevLive = prev.tokenState === "unexpired_unverified";
  if (nextLive !== prevLive) return nextLive;
  if (nextExp !== prevExp) return nextExp > prevExp;
  if (next.hasRefreshToken !== prev.hasRefreshToken) return next.hasRefreshToken;
  return (next._refreshedAtMs || 0) > (prev._refreshedAtMs || 0);
}

function parseJsonAccounts(rawContent) {
  const accounts = [], errors = [];
  const indexByEmail = new Map();
  let duplicates = 0;

  const trimmed = rawContent.trim();
  const candidates = [];
  let parsedDirect = false;
  try {
    const value = JSON.parse(trimmed);
    parsedDirect = true;
    collectJsonCandidates(value, candidates);
    if (candidates.length === 0) {
      errors.push({ line: 1, reason: "JSON 中没有可导入的账号记录" });
      return { accounts, errors, duplicates };
    }
  } catch {
    // Fallback: JSONL (one JSON object per line, supporting # and // comment lines)
    const rawLines = rawContent.split(/\r?\n/);
    const nonEmpty = rawLines
      .map((s, idx) => ({ text: s.trim(), line: idx + 1 }))
      .filter((x) => x.text && !x.text.startsWith("#") && !x.text.startsWith("//"));
    const looksLikeJsonl = nonEmpty.length >= 1 && nonEmpty.some((x) => x.text.startsWith("{"));
    if (!looksLikeJsonl) {
      errors.push({ line: 1, reason: "JSON 格式不正确，请检查括号、逗号与引号是否完整" });
      return { accounts, errors, duplicates };
    }
    let nextSeqLine = 1;
    const usedLines = new Set();
    const allocLine = (preferred) => {
      if (!usedLines.has(preferred)) {
        usedLines.add(preferred);
        nextSeqLine = Math.max(nextSeqLine, preferred + 1);
        return preferred;
      }
      while (usedLines.has(nextSeqLine)) nextSeqLine++;
      const out = nextSeqLine++;
      usedLines.add(out);
      return out;
    };
    for (const entry of nonEmpty) {
      try {
        const obj = JSON.parse(entry.text);
        if (isPlainObject(obj) && Array.isArray(obj.accounts)) {
          for (const acc of obj.accounts) {
            candidates.push({ item: acc, line: allocLine(entry.line), hintFormat: "sub2api" });
          }
        } else {
          candidates.push({ item: obj, line: allocLine(entry.line), hintFormat: "" });
        }
      } catch {
        errors.push({ line: allocLine(entry.line), reason: "该行不是有效的 JSON 对象" });
      }
    }
  }

  for (const cand of candidates) {
    const normalized = normalizeOAuthJsonRecord(cand.item, cand.line, cand.hintFormat);
    if (normalized.error) {
      errors.push({ line: cand.line, reason: normalized.error });
      continue;
    }
    const rec = normalized.record;
    const prevIdx = indexByEmail.get(rec.email);
    if (prevIdx !== undefined) {
      duplicates++;
      if (shouldPreferOAuthRecord(rec, accounts[prevIdx])) {
        accounts[prevIdx] = rec;
      }
      continue;
    }
    indexByEmail.set(rec.email, accounts.length);
    accounts.push(rec);
    if (accounts.length > MAX_ACCOUNTS) {
      throw new Error("单次最多导入 100 个账号；请分批执行");
    }
  }

  for (const acc of accounts) {
    delete acc._refreshedAtMs;
  }

  if (parsedDirect && !accounts.length && !errors.length) {
    errors.push({ line: 1, reason: "JSON 中没有可导入的账号记录" });
  }
  return { accounts, errors, duplicates };
}

function safeZipFileLabel(base) {
  const clean = String(base || "").slice(0, 60);
  if (clean.includes("@")) {
    return clean.replace(/[^\s@/\\]+@[^\s@/\\]+/g, (m) => safeAccountName(m));
  }
  return clean;
}
export function extractCredentialTextFromZip(zipBuffer) {
  const buf = Buffer.isBuffer(zipBuffer) ? zipBuffer : Buffer.from(zipBuffer || "");
  if (!buf.length) throw new Error("ZIP 文件为空");
  if (buf.length > MAX_ZIP_BYTES) throw new Error("ZIP 文件超过 2 MiB，请分批打包（单批最多 100 个账号）");

  const entries = extractZipFiles(buf);
  const jsonEntries = [];
  const txtEntries = [];
  let skippedFiles = 0;

  for (const entry of entries) {
    const base = entry.name.split("/").pop() || "";
    if (!base || base.startsWith(".") || /^readme(\..+)?$/i.test(base)) {
      skippedFiles++;
      continue;
    }
    if (/\.jsonl?$/i.test(base)) {
      jsonEntries.push({ ...entry, base });
    } else if (/\.txt$/i.test(base)) {
      txtEntries.push({ ...entry, base });
    } else {
      skippedFiles++;
    }
  }

  if (jsonEntries.length > 0) {
    skippedFiles += txtEntries.length;
    const merged = [];
    for (const item of jsonEntries) {
      const label = safeZipFileLabel(item.base);
      const raw = item.data.toString("utf8").replace(/^\uFEFF/, "").trim();
      if (!raw) {
        merged.push({ __magpie_parse_error__: `文件 ${label} 内容为空` });
        continue;
      }
      try {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) {
          for (const el of parsed) merged.push(el);
        } else {
          merged.push(parsed);
        }
      } catch {
        // Support .jsonl files inside ZIP (ignoring # and // comment lines)
        const lines = raw
          .split(/\r?\n/)
          .map((s) => s.trim())
          .filter((l) => l && !l.startsWith("#") && !l.startsWith("//"));
        let parsedAny = false;
        const looksLikeJsonl = lines.length >= 1 && lines.every((l) => l.startsWith("{"));
        if (looksLikeJsonl) {
          for (const line of lines) {
            try {
              merged.push(JSON.parse(line));
              parsedAny = true;
            } catch {
              merged.push({ __magpie_parse_error__: `文件 ${label} 中存在无效 JSON 行` });
            }
          }
        }
        if (!parsedAny && !looksLikeJsonl) {
          merged.push({ __magpie_parse_error__: `文件 ${label} 不是有效的 JSON` });
        }
      }
    }
    const text = JSON.stringify(merged);
    if (Buffer.byteLength(text, "utf8") > MAX_BYTES) {
      throw new Error("ZIP 解压合并后的账号 JSON 超过 1 MiB，请分批打包导入（单批最多 100 个）");
    }
    return {
      text,
      extractedFiles: jsonEntries.length,
      skippedFiles,
      skippedTxtFiles: txtEntries.length,
      kind: "json",
    };
  }

  if (txtEntries.length > 0) {
    const parts = [];
    for (const item of txtEntries) {
      const raw = item.data.toString("utf8").replace(/^\uFEFF/, "").trim();
      if (raw) parts.push(raw);
    }
    const text = parts.join("\n");
    if (!text) throw new Error("ZIP 压缩包内没有有效的 TXT 账号内容");
    if (Buffer.byteLength(text, "utf8") > MAX_BYTES) {
      throw new Error("ZIP 解压合并后的 TXT 超过 1 MiB，请分批打包导入");
    }
    return { text, extractedFiles: txtEntries.length, skippedFiles, skippedTxtFiles: 0, kind: "txt" };
  }

  throw new Error("ZIP 中未找到可导入的 .json / .jsonl / .txt 账号文件");
}

export function parseAccounts(content) {
  if (typeof content !== "string" || Buffer.byteLength(content, "utf8") > MAX_BYTES)
    throw new Error("账号文件超过 1 MiB 或不是 UTF-8 文本");
  const clean = content.replace(/^\uFEFF/, "");
  const firstMeaningful = clean
    .split(/\r?\n/)
    .map((s) => s.trim())
    .find((s) => s && !s.startsWith("#") && !s.startsWith("//")) || "";
  if (firstMeaningful.startsWith("{") || firstMeaningful.startsWith("[")) {
    return parseJsonAccounts(clean);
  }
  const accounts = [], errors = [], seen = new Set();
  let duplicates = 0;
  const lines = clean.split(/\r?\n/);
  for (const [i, raw] of lines.entries()) {
    const line = raw.trim(), number = i + 1;
    if (!line || line.startsWith("#") || line.startsWith("//")) continue;
    const cols = splitAccountLine(line);
    if (cols.length < 2 || cols.length > 4) {
      errors.push({ line: number, reason: "应为 邮箱----密码----2FA密钥[----邮箱链接/Token][----RefreshToken]" });
      continue;
    }
    const [rawEmail, password, rawSeed = "", fourth] = cols;
    const email = rawEmail.toLowerCase();
    const totp = rawSeed.replace(/[\s-]/g, "").toUpperCase();
    if (!EMAIL.test(email) || email.length > 254) {
      errors.push({ line: number, reason: "邮箱格式不正确" }); continue;
    }
    if (!password || password.length > 512 || /[\r\n\0]/.test(password)) {
      errors.push({ line: number, reason: "密码为空或太长" }); continue;
    }
    if (totp && (!BASE32.test(totp) || totp.replace(/=+$/, "").length < 16)) {
      errors.push({ line: number, reason: "2FA密钥不是合法的 Base32 TOTP Secret" }); continue;
    }
    const extra = cols.length === 4 ? classifyFourth(fourth) : { kind: "standard" };
    if (extra.error) {
      errors.push({ line: number, reason: extra.error }); continue;
    }
    if (seen.has(email)) { duplicates++; continue; }
    seen.add(email);
    accounts.push({ email, password, totp, line: number, ...extra });
    if (accounts.length > MAX_ACCOUNTS)
      throw new Error("单次最多导入 100 个账号；请分批执行");
  }
  return { accounts, errors, duplicates };
}

export function totpCode(seed, now = Date.now()) {
  const normalized = String(seed).toUpperCase().replace(/[\s=-]/g, "");
  if (!normalized || !/^[A-Z2-7]+$/.test(normalized))
    throw new Error("TOTP Secret 无效");
  let bits = 0, buffer = 0;
  const bytes = [];
  for (const ch of normalized) {
    const v = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(ch);
    buffer = (buffer << 5) | v;
    bits += 5;
    if (bits >= 8) {
      bytes.push((buffer >>> (bits -= 8)) & 255);
      buffer &= (1 << bits) - 1;
    }
  }
  const time = BigInt(Math.floor(now / 30000));
  const msg = Buffer.alloc(8); msg.writeBigUInt64BE(time);
  const hash = createHmac("sha1", Buffer.from(bytes)).update(msg).digest();
  const n = hash[hash.length - 1] & 0x0f;
  return String(((hash.readUInt32BE(n) & 0x7fffffff) % 1000000)).padStart(6, "0");
}

export function safeAccountName(email) {
  const [name, domain] = email.split("@");
  return name.length <= 2 ? "*@" + domain : name.slice(0, 2) + "***@" + domain;
}
