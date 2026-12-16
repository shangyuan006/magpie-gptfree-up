/**
 * Export the local token pool as CLIProxyAPI (CPA) Codex auth files.
 *
 * CPA reads one JSON per account under its auth dir (or through
 * POST /v0/management/auth-files). By default `refresh_token`/`id_token` are
 * omitted so CPA and the local pool do not concurrently rotate the same
 * single-use refresh_token; pass `{ includeRefreshToken: true }` for full
 * migration exports when you plan to stop renewing those accounts locally.
 */
import { buildZip } from "./zip.mjs";
import { isWebOnlyToken } from "./codex-pool.mjs";
import { accountSlotTag } from "./pool-connection.mjs";
import { isTerminalVaultAccount } from "./pool-vault.mjs";

const UNSAFE_NAME = /[^a-z0-9@._-]+/g;

function jwtClaims(token) {
  try {
    const raw = String(token || "").split(".")[1];
    if (!raw || raw.length > 65536) return null;
    const payload = JSON.parse(Buffer.from(raw, "base64url").toString("utf8"));
    return payload && typeof payload === "object" && !Array.isArray(payload) ? payload : null;
  } catch {
    return null;
  }
}

export function cpaFileName(email) {
  const norm = String(email || "").trim().toLowerCase();
  const safe = norm.replace(UNSAFE_NAME, "_").replace(/^_+|_+$/g, "").slice(0, 120);
  return `codex-${safe || "account"}.json`;
}

export function cpaAuthFile(record, { now = new Date(), includeRefreshToken = false } = {}) {
  const claims = jwtClaims(record?.accessToken);
  const idClaims = jwtClaims(record?.idToken);
  const auth = claims?.["https://api.openai.com/auth"];
  const idAuth = idClaims?.["https://api.openai.com/auth"];
  const exp = typeof claims?.exp === "number" && Number.isFinite(claims.exp)
    ? new Date(claims.exp * 1000)
    : null;
  const accountId =
    (typeof auth?.chatgpt_account_id === "string" && auth.chatgpt_account_id) ||
    (typeof claims?.chatgpt_account_id === "string" && claims.chatgpt_account_id) ||
    (typeof idAuth?.chatgpt_account_id === "string" && idAuth.chatgpt_account_id) ||
    (typeof idClaims?.chatgpt_account_id === "string" && idClaims.chatgpt_account_id) ||
    "";
  const planType =
    (typeof auth?.chatgpt_plan_type === "string" && auth.chatgpt_plan_type) ||
    (typeof record?.planType === "string" && record.planType) ||
    (typeof idAuth?.chatgpt_plan_type === "string" && idAuth.chatgpt_plan_type) ||
    "";
  return {
    type: "codex",
    email: String(record?.email || "").trim().toLowerCase(),
    access_token: String(record?.accessToken || ""),
    refresh_token: includeRefreshToken && typeof record?.refreshToken === "string" ? record.refreshToken : "",
    id_token: includeRefreshToken && typeof record?.idToken === "string" ? record.idToken : "",
    account_id: accountId,
    last_refresh: now.toISOString(),
    expired: exp && !Number.isNaN(exp.getTime()) ? exp.toISOString() : "",
    plan_type: planType,
  };
}

function readmeText(count, webOnly, includeRefreshToken = false) {
  return [
    "GPT号池 -> CLIProxyAPI (CPA) 导出",
    "",
    `账号数：${count}（另有 ${webOnly} 个 Platform Web token 未导出）`,
    "格式：每个 codex-<邮箱>.json 是一个 CPA Codex 认证文件。",
    "",
    "导入方式（二选一）：",
    "1. 管理页：CLI Proxy API Management Center -> Auth Files -> 上传这些 JSON；",
    "2. 命令行：POST /v0/management/auth-files?name=<文件名>，Body 为该 JSON。",
    "",
    "已验证的限制：",
    "- ChatGPT Web/Platform access_token 只能读取 /codex/models，",
    "  对 /codex/responses 实际生成请求返回 401 Unauthorized；",
    "  这类账号不会出现在本压缩包里。",
    includeRefreshToken
      ? "- 本压缩包包含 refresh_token（迁移模式）：请勿同时在两端对同一账号自动续期，以免轮换导致另一端失效。"
      : "- 默认导出不包含 refresh_token，避免两端同时轮换同一 RT 导致吊销；token 到期后需重新导出（或启用迁移模式导出）。",
    "- 文件含明文凭证，请只放在本机或可信的 CPA 实例，不要提交到仓库/网盘。",
    "",
  ].join("\n");
}

export function buildCpaExport(records, { now = new Date(), readme = true, includeRefreshToken = false } = {}) {
  const files = [];
  const seenEmails = new Set();
  const seenNames = new Set();
  let skipped = 0;
  let webOnly = 0;
  for (const record of Array.isArray(records) ? records : []) {
    if (!record || typeof record.email !== "string" || !record.email.includes("@") ||
        typeof record.accessToken !== "string" || !record.accessToken ||
        isTerminalVaultAccount(record)) {
      skipped++;
      continue;
    }
    const normEmail = record.email.trim().toLowerCase();
    if (seenEmails.has(normEmail)) {
      skipped++;
      continue;
    }
    // Verified 2026-11-17: Platform web tokens list /codex/models but get a
    // 401 from /codex/responses, so CPA's codex provider cannot serve them.
    if (isWebOnlyToken(record.accessToken)) {
      webOnly++;
      continue;
    }
    let name = cpaFileName(normEmail);
    if (seenNames.has(name)) {
      const tag = accountSlotTag(normEmail) || String(files.length + 1);
      name = name.replace(/\.json$/i, `-${tag}.json`);
    }
    if (seenNames.has(name)) {
      skipped++;
      continue;
    }
    seenEmails.add(normEmail);
    seenNames.add(name);
    files.push({
      name,
      data: JSON.stringify(cpaAuthFile(record, { now, includeRefreshToken }), null, 2) + "\n",
    });
  }
  if (readme) files.push({ name: "README.txt", data: readmeText(files.length, webOnly, includeRefreshToken) });
  return { files, skipped, webOnly };
}

export function buildCpaZip(records, options = {}) {
  const { files, skipped, webOnly } = buildCpaExport(records, options);
  return { zip: buildZip(files, { date: options.now || new Date() }), files, skipped, webOnly };
}
