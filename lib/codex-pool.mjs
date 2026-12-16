/**
 * Standalone temporary access-token pool for ChatGPT's Codex backend.
 * This does NOT modify Magpie's native Codex accounts, and does not
 * pretend that access-only tokens have a refresh token.
 *
 * An access token is only admitted after OpenAI's own /codex/models endpoint
 * returns a non-empty model list. JWT exp is just a preflight hint.
 */
import { accessTokenState } from "./credentials.mjs";
import { accountSlotTag } from "./pool-connection.mjs";
import { clearAccountTerminal, isTerminalVaultAccount, listPool, markAccountTerminal, poolDir, upsertPool } from "./pool-vault.mjs";
import { readSettings } from "./pool-settings.mjs";
import { join } from "node:path";
import { isTerminalAuthError, loginHTTPAccount } from "./dsh-http-auth.mjs";
import { proxyFetch } from "./http-proxy.mjs";
import { resolveAccountProxy } from "./proxy-pool.mjs";
import { refreshCodexToken } from "./web-oauth.mjs";
import {
  DEFAULT_WEB_TEXT_MODEL,
  WEB_TEXT_MODEL_SPECS,
  buildWebTextModelCatalog,
  executeWebTextGeneration,
} from "./chatgpt-web-text.mjs";
import { recordEvent } from "./quota-sweep.mjs";
import {
  ImageHttpError,
  buildImageModelCatalog,
  checkWebImageQuota,
  executeWebImageGeneration,
  isImageModelId,
  parseImageRequest,
} from "./chatgpt-web-image.mjs";
import {
  QUOTA_SOFT_CAP_RATIO,
  defaultStatsFile,
  effectiveAccountImageQuota,
  isAccountForbidden,
  isAccountImageSoftCapped,
  isAccountRateLimited,
  readPoolStats,
  recordImageCall,
  recordQuotaCheck,
  sanitizeStatsMessage,
} from "./pool-stats.mjs";
export const CODEX_BASE = "https://chatgpt.com/backend-api/codex";
export const CODEX_VERSION = "0.164.0";
const MODEL_URL = CODEX_BASE + "/models?client_version=" + encodeURIComponent(CODEX_VERSION);
const MODEL_ID = /^[a-zA-Z0-9._:-]{1,128}$/;
const AUTH_CONCURRENCY = 4;
const CODEX_USAGE_TTL_MS = 30 * 60 * 1000;
const CODEX_RATE_LIMIT_MS = 60 * 1000;
const MAX_CODEX_TOTAL_MS = 120 * 1000;
const MAX_CODEX_SLOW_FAILOVERS = 3;
const WEB_TEXT_MODEL_IDS = new Set(WEB_TEXT_MODEL_SPECS.map((s) => s.id));
const modelPrompts = new Map();

export function getKnownCodexModels() {
  return [...modelPrompts.keys()];
}
const pendingAuth = new Map();
const codexUsageBySlot = new Map();
const codexFaultCooldownBySlot = new Map();
const imageFaultCooldownBySlot = new Map();
let nextImageIndex = 0;
let nextCodexIndex = 0;
let activeAuthCount = 0;
const authWaiters = [];
let stickyImageSlot = "";
let stickyCodexSlot = "";

function markSlotFaultCooldown(map, email, durationMs = 60_000) {
  const tag = typeof email === "string" ? accountSlotTag(email) : "";
  if (!tag) return;
  map.set(tag, Date.now() + Math.max(5_000, durationMs));
}

function clearSlotFaultCooldown(map, email) {
  const tag = typeof email === "string" ? accountSlotTag(email) : "";
  if (tag) map.delete(tag);
}

function isSlotFaultCooled(map, email, now = Date.now()) {
  const tag = typeof email === "string" ? accountSlotTag(email) : "";
  if (!tag) return false;
  const until = map.get(tag) || 0;
  if (until > now) return true;
  if (until > 0) map.delete(tag);
  return false;
}

function withAuthConcurrency(fn) {
  return new Promise((resolve, reject) => {
    const runTask = () => {
      activeAuthCount++;
      Promise.resolve()
        .then(fn)
        .then(resolve, reject)
        .finally(() => {
          activeAuthCount--;
          const next = authWaiters.shift();
          if (next) next();
        });
    };
    if (activeAuthCount < AUTH_CONCURRENCY) runTask();
    else authWaiters.push(runTask);
  });
}

export function clearCodexRuntimeState() {
  codexUsageBySlot.clear();
  codexFaultCooldownBySlot.clear();
  imageFaultCooldownBySlot.clear();
  stickyImageSlot = "";
  stickyCodexSlot = "";
}

export function getPoolRuntimeSnapshot(now = Date.now()) {
  const codexSlots = {};
  for (const [tag, rec] of codexUsageBySlot) {
    if (!rec) continue;
    const isLimited = Boolean(rec.limitedUntil && rec.limitedUntil > now);
    if (!isLimited && now - rec.updatedAt > CODEX_USAGE_TTL_MS) continue;
    codexSlots[tag] = {
      usedPercent: Number.isFinite(rec.usedPercent) ? Math.max(0, Math.min(100, Math.round(rec.usedPercent))) : null,
      rateLimited: isLimited,
      limitedUntil: isLimited ? new Date(rec.limitedUntil).toISOString() : null,
      updatedAt: new Date(rec.updatedAt).toISOString(),
    };
  }
  return {
    stickyImageSlot: stickyImageSlot || "",
    stickyCodexSlot: stickyCodexSlot || "",
    codexSlots,
  };
}

function recordCodexResponseUsage(email, response) {
  const tag = typeof email === "string" ? accountSlotTag(email) : "";
  if (!tag || !response) return;
  const now = Date.now();
  const r1 = Number(response.headers?.get?.("x-codex-primary-reset-after-seconds"));
  const r2 = Number(response.headers?.get?.("x-codex-secondary-reset-after-seconds"));
  const resetAfterSec = Math.max(
    Number.isFinite(r1) && r1 > 0 ? r1 : 0,
    Number.isFinite(r2) && r2 > 0 ? r2 : 0,
  );
  const resetWaitMs = resetAfterSec > 0
    ? Math.min(resetAfterSec, 24 * 3600) * 1000
    : CODEX_RATE_LIMIT_MS;
  if (response.status === 429) {
    const ra = Number(response.headers?.get?.("retry-after") || 0);
    const waitMs = Number.isFinite(ra) && ra > 0
      ? Math.min(ra, 24 * 3600) * 1000
      : resetWaitMs;
    codexUsageBySlot.set(tag, {
      usedPercent: 100,
      limitedUntil: now + waitMs,
      updatedAt: now,
    });
    return;
  }
  const p1 = Number(response.headers?.get?.("x-codex-primary-used-percent"));
  const p2 = Number(response.headers?.get?.("x-codex-secondary-used-percent"));
  const usedPercent = Math.max(
    Number.isFinite(p1) ? p1 : -1,
    Number.isFinite(p2) ? p2 : -1,
  );
  if (usedPercent >= 0) {
    codexUsageBySlot.set(tag, {
      usedPercent,
      limitedUntil: usedPercent >= 100 ? now + resetWaitMs : 0,
      updatedAt: now,
    });
  }
}

function getCodexSlotState(email, softCapRatio = QUOTA_SOFT_CAP_RATIO, now = Date.now()) {
  const tag = typeof email === "string" ? accountSlotTag(email) : "";
  const rec = tag ? codexUsageBySlot.get(tag) : null;
  if (!rec) return { rateLimited: false, softCapped: false };
  if (rec.limitedUntil && rec.limitedUntil > now) {
    return { rateLimited: true, softCapped: true };
  }
  if (now - rec.updatedAt > CODEX_USAGE_TTL_MS) {
    codexUsageBySlot.delete(tag);
    return { rateLimited: false, softCapped: false };
  }
  const thresholdPct = softCapRatio * 100;
  return {
    rateLimited: false,
    softCapped: softCapRatio > 0 && softCapRatio < 1 && rec.usedPercent >= thresholdPct,
  };
}

const EVENTS_FILE = "pool-events.jsonl";
let eventsFileOverride;
let cachedRotation = null;
let cachedRotationAt = 0;
const ROTATION_CACHE_MS = 5000;

/**
 * Read the rotation settings, cached briefly so a burst of image requests does
 * not re-read the settings file for every call. Fails open to upstream's
 * original behaviour if the file is unreadable.
 */
async function resolveRotationSettings() {
  const nowMs = Date.now();
  if (cachedRotation && nowMs - cachedRotationAt < ROTATION_CACHE_MS) return cachedRotation;
  let settings;
  try { settings = await readSettings(); }
  catch {
    settings = {
      rotation: {
        strategy: "preferred",
        softCapPercent: 80,
        skipRateLimited: true,
        respectPreferredSlot: true,
        prioritySlots: [],
      },
    };
  }
  cachedRotation = settings.rotation;
  cachedRotationAt = nowMs;
  return cachedRotation;
}

export function invalidateRotationCache() {
  cachedRotation = null;
  cachedRotationAt = 0;
}

/**
 * Append one JSON line to `poolDir()/pool-events.jsonl`. The file is rotated
 * (old copy kept as `.1`) once it passes 2 MiB.
 *
 * It records slot tags and error codes only — never emails, tokens or URLs —
 * and every failure is swallowed, because logging must not break a request.
 *
 * Disabled under `node --test` unless a test points `setPoolEventsFile()` at a
 * temp file, so the suite never pollutes the real diagnostic log.
 */
function logPoolEvent(entry) {
  if (eventsFileOverride === undefined && process.env.NODE_TEST_CONTEXT) return Promise.resolve();
  const file = eventsFileOverride !== undefined
    ? eventsFileOverride
    : join(poolDir(), EVENTS_FILE);
  if (!file) return Promise.resolve();
  return recordEvent(entry, { file });
}

export function setPoolEventsFile(file) {
  eventsFileOverride = file === null ? null : file;
}

function accessClaims(token) {
  try {
    const payload = String(token).split(".")[1];
    if (!payload || payload.length > 65536) return {};
    return JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
  } catch { return {}; }
}

function getAccountID(token, idToken = "") {
  const c = accessClaims(token);
  const direct = c?.["https://api.openai.com/auth"]?.chatgpt_account_id ||
    c?.chatgpt_account_id || "";
  if (direct) return direct;
  if (idToken) {
    const ic = accessClaims(idToken);
    return ic?.["https://api.openai.com/auth"]?.chatgpt_account_id ||
      ic?.chatgpt_account_id || "";
  }
  return "";
}

export function isWebOnlyToken(token) {
  const claims = accessClaims(token);
  if (!claims) return false;
  const clientId = String(claims.client_id || "");
  if (clientId === "app_2SKx67EdpoN0G6j64rFvigXD") return true;
  if (clientId === "app_EMoamEEZ73f0CkXaXp7hrann") return false;
  if (getAccountID(token)) return false;
  return Boolean(claims["https://api.openai.com/auth"] || claims["https://api.openai.com/profile"]);
}

export function isCodexToken(token) {
  return !isWebOnlyToken(token);
}

function upstreamHeaders(token, accountID, streaming) {
  const h = new Headers({
    Authorization: "Bearer " + token,
    originator: "magpie_gptfree",
    "User-Agent": `MagpieGPTFree/${CODEX_VERSION}`,
    version: CODEX_VERSION,
    "OpenAI-Beta": "responses=experimental",
    Accept: streaming ? "text/event-stream" : "application/json",
  });
  if (accountID) h.set("chatgpt-account-id", accountID);
  if (streaming) h.set("Content-Type", "application/json");
  return h;
}

export function parseCodexCatalog(payload) {
  if (!Array.isArray(payload?.models)) throw new Error("Codex models response is invalid");
  const models = {};
  for (const item of payload.models.slice(0, 256)) {
    const id = item?.slug;
    if (typeof id !== "string" || !MODEL_ID.test(id) ||
        (item.visibility && item.visibility !== "list")) continue;
    const title = typeof item.display_name === "string" ? item.display_name : id;
    const prompt = item?.model_messages?.instructions_template || item?.base_instructions;
    if (typeof prompt === "string" && prompt.length <= 150000) modelPrompts.set(id, prompt);
    models[id] = {
      id, name: title,
      api: { id, url: CODEX_BASE, npm: "@ai-sdk/openai" },
      provider: { npm: "@ai-sdk/openai" },
      tool_call: true,
      free: true,
      cost: { input: 0, output: 0, cache: { read: 0, write: 0 } },
      limit: { context: Number(item.context_window) || 200000, output: 32000 },
    };
  }
  if (!Object.keys(models).length) throw new Error("Codex did not provide usable models");
  return models;
}

export async function verifyAccessToken(token, { fetcher, signal, expectedEmail = "", proxy = "" } = {}) {
  if (accessTokenState(token).state !== "unexpired_unverified")
    return { accepted: false, status: 0, reason: "expired_or_unverified" };
  const claims = accessClaims(token);
  const who = String(
    claims.email || claims["https://api.openai.com/profile"]?.email || "",
  ).trim().toLowerCase();
  if (who && expectedEmail && who !== expectedEmail.trim().toLowerCase())
    return { accepted: false, status: 0, reason: "identity_mismatch" };
  const h = upstreamHeaders(token, getAccountID(token), false);
  const timeoutSignal = AbortSignal.timeout(15000);
  const reqSignal = signal && typeof AbortSignal.any === "function"
    ? AbortSignal.any([signal, timeoutSignal])
    : (signal || timeoutSignal);
  const reqInit = {
    headers: h, method: "GET", redirect: "error",
    signal: reqSignal,
  };
  let response;
  try {
    response = typeof fetcher === "function" && fetcher !== fetch
      ? await fetcher(MODEL_URL, reqInit)
      : await proxyFetch(MODEL_URL, reqInit, { proxy, timeoutMs: 15000, maxBytes: 4 * 1024 * 1024 });
  } catch {
    return { accepted: false, status: 0, reason: "network_error" };
  }
  if (!response.ok) return { accepted: false, status: response.status, reason: "status_" + response.status };
  try {
    const models = parseCodexCatalog(await response.json());
    return { accepted: true, status: response.status, models };
  } catch {
    return { accepted: false, status: response.status, reason: "invalid_catalog" };
  }
}

export function prepareCodexBody(raw) {
  let b;
  try { b = typeof raw === "string" ? JSON.parse(raw) : structuredClone(raw); }
  catch { throw new Error("Cannot decode Responses request body"); }
  if (!b || typeof b !== "object" || Array.isArray(b))
    throw new Error("Responses request body is not an object");
  for (const key of [
    "max_output_tokens", "max_completion_tokens", "temperature", "top_p",
    "previous_response_id", "user", "safety_identifier", "prompt_cache_options",
  ]) delete b[key];
  if (!["priority", "ultrafast"].includes(b.service_tier)) delete b.service_tier;
  if (typeof b.input === "string")
    b.input = [{ type: "message", role: "user", content: [{ type: "input_text", text: b.input }] }];
  if (!Array.isArray(b.input)) b.input = [];
  b.input = b.input.filter((item) => item?.type !== "item_reference").map((item) => {
    if (!item || typeof item !== "object") return item;
    const copy = { ...item };
    delete copy.id;
    if (["message", "reasoning"].includes(copy.type)) delete copy.status;
    if (copy.role === "system") copy.role = "developer";
    return copy;
  });
  const own = typeof b.instructions === "string" ? b.instructions.trim() : "";
  const standard = modelPrompts.get(b.model);
  if (standard && own && standard !== own) {
    b.input.unshift({
      type: "message", role: "developer",
      content: [{ type: "input_text", text: own }],
    });
    b.instructions = standard;
  } else if (standard) b.instructions = standard;
  b.store = false;
  b.stream = true;
  b.tool_choice = "auto";
  if (b.parallel_tool_calls === undefined) b.parallel_tool_calls = true;
  if (!b.text) b.text = { verbosity: "medium" };
  if (b.reasoning?.effort === "ultra") b.reasoning.effort = "max";
  if (b.reasoning?.effort !== "none") {
    if (b.reasoning && !b.reasoning.summary) b.reasoning.summary = "auto";
    if (!Array.isArray(b.include)) b.include = [];
    if (!b.include.includes("reasoning.encrypted_content"))
      b.include.push("reasoning.encrypted_content");
  }
  return JSON.stringify(b);
}

export async function renewAccount(account, {
  authenticate = loginHTTPAccount,
  refreshOAuth = refreshCodexToken,
  verify = verifyAccessToken,
  save = upsertPool,
  load = undefined,
  proxy = "",
  allowTerminal = false,
} = {}) {
  const normEmail = String(account?.email || "").trim().toLowerCase();
  const authKey = normEmail || String(account?.email || "");
  const prior = pendingAuth.get(authKey);
  if (prior) return prior;
  // Bound concurrent reauthorizations (default 4) while deduplicating per email
  // so concurrent callers (auto-refresh, quota-sweep, poolFetch, GUI) never
  // replay a rotated OAuth refresh_token against Auth0's reuse detection.
  const task = withAuthConcurrency(async () => {
    let current = account;
    const reader = typeof load === "function" ? load : (save === upsertPool ? listPool : null);
    if (reader && normEmail) {
      try {
        const rows = await reader();
        const latest = Array.isArray(rows)
          ? rows.find((r) => String(r?.email || "").trim().toLowerCase() === normEmail)
          : null;
        if (latest) {
          if (
            latest.accessToken &&
            latest.accessToken !== account?.accessToken &&
            !isTerminalVaultAccount(latest) &&
            accessTokenState(latest.accessToken).state === "unexpired_unverified"
          ) {
            return latest;
          }
          // Build from latest vault record so deleted/rebound proxy fields from a
          // stale caller snapshot can NEVER resurrect or overwrite current bindings.
          current = {
            ...latest,
            password: latest.password || account?.password || "",
            totp: latest.totp || account?.totp || "",
            refreshToken: latest.refreshToken || account?.refreshToken || "",
            idToken: latest.idToken || account?.idToken || "",
            planType: latest.planType || account?.planType || "",
          };
        }
      } catch {
        // Proceed with caller snapshot if vault read fails transiently.
      }
    }
    if (!allowTerminal && isTerminalVaultAccount(current)) {
      const termErr = new Error(`账号已被 OpenAI 停用（${current.terminalError}），已停止自动续期`);
      termErr.errorCode = current.terminalError;
      termErr.errorKind = "terminal";
      termErr.terminal = true;
      throw termErr;
    }
    const persistTerminalIfNeeded = async (err) => {
      if (!isTerminalAuthError(err)) return;
      const code = String(err?.errorCode || "account_deactivated").trim().toLowerCase();
      if (save === upsertPool && normEmail) {
        await markAccountTerminal(normEmail, code).catch(() => {});
      }
    };
    const resolvedProxy = await resolveAccountProxy(current, proxy);
    if (!resolvedProxy.ok) {
      throw new Error(resolvedProxy.error || "账号专属代理不可用");
    }
    const effectiveProxy = resolvedProxy.proxy;
    const rt = typeof current?.refreshToken === "string" ? current.refreshToken.trim() : "";
    if (rt) {
      let refreshed = null;
      try {
        refreshed = await refreshOAuth({ refreshToken: rt, proxy: effectiveProxy });
      } catch (err) {
        await persistTerminalIfNeeded(err);
        if (isTerminalAuthError(err)) {
          const termErr = new Error(`账号已被 OpenAI 停用（${err.errorCode || "account_deactivated"}），已停止自动续期`);
          termErr.errorCode = err.errorCode || "account_deactivated";
          termErr.errorKind = "terminal";
          termErr.terminal = true;
          throw termErr;
        }
        if (!current?.password) {
          const errStatus = Number(err?.status || err?.httpStatus || 0);
          const errMsg = String(err?.message || "");
          const isPermanentAuthErr =
            [400, 401, 403].includes(errStatus) ||
            /invalid_grant|revoked|unauthorized|expired|refresh_token_reused|HTTP 40[013]/i.test(errMsg);
          if (isPermanentAuthErr) {
            throw new Error("网页 OAuth 授权已过期或失效，请在 GPT号池 重新进行网页登录授权");
          }
          throw new Error(`网页 OAuth 刷新遇到临时网络/代理错误：${sanitizeStatsMessage(errMsg, 120) || "请稍后重试"}`);
        }
      }
      if (refreshed?.accessToken) {
        // Persist the rotated refresh_token / access_token IMMEDIATELY before
        // online verification so a transient verify/proxy error never loses a
        // rotated refresh token and permanently bricks the OAuth account.
        // Omit proxy/proxyNode so concurrent GUI proxy rebinds are never overwritten.
        const { proxy: _dropP, proxyNode: _dropN, terminalError: _dropTe, terminalErrorAt: _dropTea, ...tokenBase } = current;
        const record = {
          ...tokenBase,
          accessToken: refreshed.accessToken,
          refreshToken: refreshed.refreshToken || rt,
          ...(refreshed.idToken ? { idToken: refreshed.idToken } : {}),
          clearTerminal: true,
          updatedAt: new Date().toISOString(),
        };
        const saved = await save(record);
        const authoritativeRecord = saved?.record && typeof saved.record === "object"
          ? saved.record
          : {
              ...record,
              ...(current.proxyNode ? { proxyNode: current.proxyNode } : (current.proxy ? { proxy: current.proxy } : {})),
            };
        delete authoritativeRecord.clearTerminal;
        const verified = await verify(refreshed.accessToken, {
          expectedEmail: current.email,
          ...(effectiveProxy ? { proxy: effectiveProxy } : {}),
        });
        if (verified.accepted) {
          return authoritativeRecord;
        }
        if (!current?.password) {
          throw new Error("网页 OAuth 刷新已保存新令牌，但当前模型接口校验失败，请检查网络/代理或稍后重试");
        }
      }
    }
    if (!current?.password) {
      throw new Error("该账号为网页 OAuth 授权且缺少 refresh_token，请在 GPT号池 重新进行网页登录授权");
    }
    // Same standalone DSH HTTP path for initial login and token expiry/401.
    // No browser/GUI popup is started by automatic reauthentication.
    let authOutcome;
    try {
      authOutcome = await authenticate(current, effectiveProxy ? { proxy: effectiveProxy } : undefined);
    } catch (err) {
      await persistTerminalIfNeeded(err);
      throw err;
    }
    const { tokens } = authOutcome;
    const verified = await verify(tokens.access, {
      expectedEmail: current.email,
      ...(effectiveProxy ? { proxy: effectiveProxy } : {}),
    });
    if (!verified.accepted)
      throw new Error("HTTP 登录返回的 Platform Token 不能用于当前 Magpie 模型接口");
    const { proxy: _dropP2, proxyNode: _dropN2, terminalError: _dropTe2, terminalErrorAt: _dropTea2, ...pwBase } = current;
    const record = {
      ...pwBase,
      accessToken: tokens.access,
      ...(tokens.refresh ? { refreshToken: tokens.refresh } : {}),
      ...(tokens.id ? { idToken: tokens.id } : {}),
      clearTerminal: true,
      updatedAt: new Date().toISOString(),
    };
    const saved = await save(record);
    const out = saved?.record && typeof saved.record === "object"
      ? saved.record
      : {
          ...record,
          ...(current.proxyNode ? { proxyNode: current.proxyNode } : (current.proxy ? { proxy: current.proxy } : {})),
        };
    delete out.clearTerminal;
    return out;
  });
  pendingAuth.set(authKey, task);
  try { return await task; }
  finally { pendingAuth.delete(authKey); }
}

async function candidate(account, { reauthenticate = renewAccount, proxy = "" } = {}) {
  if (accessTokenState(account.accessToken).state === "unexpired_unverified")
    return account;
  return reauthenticate(account, proxy ? { proxy } : undefined);
}

function orderAccountsForSlot(accounts, preferredSlot = "", rotate = false, options = {}) {
  if (!Array.isArray(accounts) || !accounts.length) return [];
  const { respectPreferredSlot = true, rotationStep = null } = options;
  const takeStep = () => (Number.isInteger(rotationStep) ? rotationStep : nextImageIndex++);
  if (respectPreferredSlot && typeof preferredSlot === "string" && preferredSlot) {
    const hit = accounts.findIndex((a) => typeof a?.email === "string" && accountSlotTag(a.email) === preferredSlot);
    if (hit >= 0) {
      const primary = accounts[hit];
      const others = accounts.filter((_, i) => i !== hit);
      if (rotate && others.length > 1) {
        const start = takeStep() % others.length;
        return [primary, ...others.slice(start), ...others.slice(0, start)];
      }
      return [primary, ...others];
    }
  }
  if (!rotate) return accounts.slice();
  const start = takeStep() % accounts.length;
  return [...accounts.slice(start), ...accounts.slice(0, start)];
}

/**
 * Reorder the pool according to the configured rotation strategy.
 *
 * `preferred`  upstream's behaviour: whatever order the caller produced.
 * `roundRobin` rotate the starting point every call so load spreads evenly.
 * `quotaFirst` accounts with the most remaining quota go first.
 *
 * Rate-limited accounts are always pushed to the back, in every strategy, so a
 * dead account can never lead the queue again.
 */
export function rotateAccountsForTest(accounts, stats, options = {}) {
  return applyRotationStrategy(accounts, stats, options);
}

function applyRotationStrategy(accounts, stats, options = {}) {
  const {
    strategy = "preferred",
    softCapPercent = 80,
    skipRateLimited = true,
    preferredSlot = "",
    respectPreferredSlot = true,
    prioritySlots = [],
    mode = "image",
  } = options;
  if (!Array.isArray(accounts) || accounts.length < 2) return accounts.slice();

  const nowMs = Date.now();
  const rawPct = Number(softCapPercent);
  const softCapRatio = Number.isFinite(rawPct) && rawPct > 0 && rawPct <= 100
    ? rawPct / 100
    : QUOTA_SOFT_CAP_RATIO;
  const stickyMode = strategy === "cacheFirst" ||
    (strategy === "preferred" && (mode === "codex" || Boolean(preferredSlot || stats)));

  const quotaOf = (account) => {
    if (typeof account?.email !== "string") return 0.5;
    if (mode === "codex") {
      const tag = accountSlotTag(account.email);
      const rec = tag ? codexUsageBySlot.get(tag) : null;
      if (rec && Number.isFinite(rec.usedPercent) && nowMs - rec.updatedAt <= CODEX_USAGE_TTL_MS) {
        return Math.max(0, 100 - rec.usedPercent);
      }
      return 0.5;
    }
    const eff = effectiveAccountImageQuota(account.email, stats, { nowMs });
    if (eff.remaining === null) {
      const tag = accountSlotTag(account.email);
      if (stats?.accounts?.[tag]?.hasImageLimit === false) return Number.MAX_SAFE_INTEGER;
      // Unknown quota ranks after known positive quotas (>= 1) but ahead of exhausted (0).
      return 0.5;
    }
    return typeof eff.remaining === "number" && Number.isFinite(eff.remaining) ? eff.remaining : 0.5;
  };
  const isLimited = (account) => {
    if (typeof account?.email !== "string") return false;
    if (isTerminalVaultAccount(account)) return true;
    if (mode === "codex") {
      if (getCodexSlotState(account.email, softCapRatio, nowMs).rateLimited) return true;
      if (isSlotFaultCooled(codexFaultCooldownBySlot, account.email, nowMs)) return true;
    } else {
      if (isSlotFaultCooled(imageFaultCooldownBySlot, account.email, nowMs)) return true;
      if (Boolean(stats) && isAccountForbidden(account.email, stats, { nowMs })) return true;
    }
    return Boolean(stats) && isAccountRateLimited(account.email, stats, { nowMs });
  };
  const isSoftCapped = (account) => {
    if (typeof account?.email !== "string" || !(softCapRatio > 0 && softCapRatio < 1)) return false;
    if (mode === "codex" && getCodexSlotState(account.email, softCapRatio, nowMs).softCapped) {
      return true;
    }
    return Boolean(stats) && isAccountImageSoftCapped(account.email, stats, { nowMs, ratio: softCapRatio });
  };

  const prioritySet = new Set(
    Array.isArray(prioritySlots)
      ? prioritySlots.filter((s) => typeof s === "string" && /^s[0-9a-f]{10}$/.test(s))
      : [],
  );
  const isPriority = (account) =>
    prioritySet.size > 0 && typeof account?.email === "string" && prioritySet.has(accountSlotTag(account.email));

  const rotationStep = mode === "codex" ? nextCodexIndex++ : nextImageIndex++;

  const getStickySlot = () => (mode === "codex" ? stickyCodexSlot : stickyImageSlot);
  const setStickySlot = (slot) => {
    if (mode === "codex") stickyCodexSlot = slot;
    else stickyImageSlot = slot;
  };

  const orderStickySubgroup = (group, updateGlobalSticky = false) => {
    if (group.length < 2) {
      if (updateGlobalSticky && group.length === 1 && typeof group[0]?.email === "string") {
        setStickySlot(accountSlotTag(group[0].email));
      }
      return group.slice();
    }
    const slotOf = (acc) => (typeof acc?.email === "string" ? accountSlotTag(acc.email) : "");
    const currentSticky = getStickySlot();

    // Cache-first pin:
    // 1. If the user explicitly selected a `preferredSlot` AND that slot is
    //    still in this healthy `<80%` group, honor it (and update sticky to it)
    //    so manual account switching in Magpie is never hijacked by an older slot.
    // 2. Once `preferredSlot` crosses 80% quota (leaves this group), `prefIdx`
    //    is -1, so we fall through to `currentSticky` (keeping cache warm on the
    //    promoted backup slot until IT crosses 80%).
    let chosenIdx = -1;
    if (respectPreferredSlot && preferredSlot) {
      const prefIdx = group.findIndex((a) => slotOf(a) === preferredSlot);
      if (prefIdx >= 0) {
        chosenIdx = prefIdx;
      }
    }
    if (chosenIdx < 0 && currentSticky) {
      chosenIdx = group.findIndex((a) => slotOf(a) === currentSticky);
    }
    if (chosenIdx < 0) {
      chosenIdx = 0;
    }
    if (updateGlobalSticky) {
      setStickySlot(slotOf(group[chosenIdx]));
    }
    return [...group.slice(chosenIdx), ...group.slice(0, chosenIdx)];
  };

  const orderGroup = (group, allowStickyUpdate = false) => {
    if (group.length < 2) {
      if (stickyMode && allowStickyUpdate && group.length === 1 && typeof group[0]?.email === "string") {
        setStickySlot(accountSlotTag(group[0].email));
      }
      return group.slice();
    }
    if (strategy === "roundRobin") {
      return orderAccountsForSlot(group, preferredSlot, true, {
        respectPreferredSlot: false,
        rotationStep,
      });
    }
    if (strategy === "quotaFirst") {
      const base = orderAccountsForSlot(group, preferredSlot, true, {
        respectPreferredSlot,
        rotationStep,
      });
      let sorted = [...base].sort((a, b) => quotaOf(b) - quotaOf(a));
      const preferred = respectPreferredSlot && preferredSlot
        ? base.find((a) => typeof a?.email === "string" && accountSlotTag(a.email) === preferredSlot)
        : null;
      if (preferred && !isLimited(preferred) && !isSoftCapped(preferred)) {
        sorted = [preferred, ...sorted.filter((a) => a !== preferred)];
      }
      return sorted;
    }
    if (stickyMode) {
      return orderStickySubgroup(group, allowStickyUpdate);
    }
    return orderAccountsForSlot(group, preferredSlot, true, {
      respectPreferredSlot,
      rotationStep,
    });
  };

  const splitBySoftCap = (group, isPrimaryTier = false) => {
    const applySoftThreshold = strategy === "preferred" || strategy === "cacheFirst";
    if (!applySoftThreshold || !skipRateLimited || (!stats && mode !== "codex") || !(softCapRatio > 0 && softCapRatio < 1)) {
      return orderGroup(group, isPrimaryTier);
    }
    const underCap = [];
    const overCap = [];
    for (const account of group) {
      (isSoftCapped(account) ? overCap : underCap).push(account);
    }
    if (!underCap.length) {
      return orderGroup(overCap, isPrimaryTier);
    }
    return [
      ...orderGroup(underCap, isPrimaryTier),
      ...orderGroup(overCap, false),
    ];
  };

  const splitByPriority = (group, isAvailableTier = false) => {
    if (!prioritySet.size) return splitBySoftCap(group, isAvailableTier);
    const high = [];
    const normal = [];
    for (const account of group) (isPriority(account) ? high : normal).push(account);
    return [
      ...splitBySoftCap(high, isAvailableTier && high.length > 0),
      ...splitBySoftCap(normal, isAvailableTier && high.length === 0),
    ];
  };

  if (!skipRateLimited || (!stats && mode !== "codex")) return splitByPriority(accounts, true);
  const available = [];
  const parked = [];
  for (const account of accounts) (isLimited(account) ? parked : available).push(account);
  return [...splitByPriority(available, true), ...orderAccountsForSlot(parked, "", true, { respectPreferredSlot: false, rotationStep })];
}

function mergeDiscoveredModels(models, token, includeWebText = false) {
  return {
    ...(includeWebText || isWebOnlyToken(token) ? buildWebTextModelCatalog(CODEX_BASE) : {}),
    ...(models || {}),
    ...buildImageModelCatalog(CODEX_BASE),
  };
}

const MAX_DISCOVER_REAUTH = 3;

export async function discoverPoolModels({
  read = listPool, fetcher, reauthenticate = renewAccount, preferredSlot = "", proxy = "",
} = {}) {
  const accounts = orderAccountsForSlot((await read()).filter((a) => !isTerminalVaultAccount(a)), preferredSlot, false);
  if (!accounts.length) return {};
  const hasWebOnlyAccount = accounts.some((a) => isWebOnlyToken(a?.accessToken));
  const hasCodexAccount = accounts.some((a) => !isWebOnlyToken(a?.accessToken));
  let fallbackWebOnly = false;
  for (const account of accounts) {
    if (accessTokenState(account.accessToken).state !== "unexpired_unverified")
      continue;
    const acctProxyRes = await resolveAccountProxy(account, proxy);
    if (!acctProxyRes.ok) continue;
    const probe = await verifyAccessToken(account.accessToken, { fetcher, proxy: acctProxyRes.proxy });
    if (probe.accepted) return mergeDiscoveredModels(probe.models, account.accessToken, hasWebOnlyAccount);
    if (isWebOnlyToken(account.accessToken) && probe.status !== 401) {
      fallbackWebOnly = true;
    }
  }
  // If the pool has only Web-only accounts and at least one unexpired account
  // was not rejected with 401, return the Web + image catalog immediately
  // instead of triggering a sequential re-login storm across the whole pool.
  if (fallbackWebOnly && !hasCodexAccount) {
    return { ...buildWebTextModelCatalog(CODEX_BASE), ...buildImageModelCatalog(CODEX_BASE) };
  }
  let reauthAttempts = 0;
  for (const account of accounts) {
    if (reauthAttempts >= MAX_DISCOVER_REAUTH) break;
    // Skip re-logging healthy Web-only accounts when fallbackWebOnly is already confirmed.
    if (fallbackWebOnly && isWebOnlyToken(account.accessToken) &&
        accessTokenState(account.accessToken).state === "unexpired_unverified") {
      continue;
    }
    reauthAttempts++;
    try {
      if (reauthenticate === renewAccount) {
        let models = null;
        let acceptedToken = "";
        await renewAccount(account, {
          proxy,
          verify: async (token, opts) => {
            const res = await verifyAccessToken(token, { fetcher, proxy, ...opts });
            if (res.accepted) {
              models = res.models;
              acceptedToken = token;
            }
            return res;
          },
        });
        if (models) return mergeDiscoveredModels(models, acceptedToken, hasWebOnlyAccount);
      } else {
        const acctProxyRes = await resolveAccountProxy(account, proxy);
        if (!acctProxyRes.ok) continue;
        const acctProxy = acctProxyRes.proxy;
        const renewed = await reauthenticate(account, acctProxy ? { proxy: acctProxy } : undefined);
        if (renewed?.accessToken) {
          const probe = await verifyAccessToken(renewed.accessToken, { fetcher, proxy: acctProxy });
          if (probe.accepted) return mergeDiscoveredModels(probe.models, renewed.accessToken, hasWebOnlyAccount);
          if (isWebOnlyToken(renewed.accessToken) && probe.status !== 401) {
            fallbackWebOnly = true;
          }
        }
      }
    } catch {
      // Try the next pooled account before giving up on discovery.
    }
  }
  if (fallbackWebOnly) {
    return { ...buildWebTextModelCatalog(CODEX_BASE), ...buildImageModelCatalog(CODEX_BASE) };
  }
  return {};
}

function friendlyRefreshReason(err) {
  const message = String(err?.message || "");
  const known = /DSH HTTP|Platform Token|没有返回可用|未找到可用 Python|HTTP 登录|认证后端|不能用于当前 Magpie|网页 OAuth|订阅节点|手动代理|专属代理|阻止直连|已被 OpenAI 停用|account_deactivated|user_deactivated|account_banned|account_suspended/.test(message);
  return known ? sanitizeStatsMessage(message, 180) :
    "检测或刷新授权失败；请检查账号、TOTP、网络或代理";
}

function friendlyQuotaError(res) {
  const status = Number(res?.http_status || 502);
  const code = String(res?.error_code || "");
  if (status === 401 || code === "unauthorized") {
    return "网页鉴权 401（Token 无 chatgpt.com 网页权限或已失效）";
  }
  if (status === 403 || code === "forbidden") {
    return "Cloudflare / 网页端拒绝访问 (403)，请尝试配置或更换代理";
  }
  if (status === 504 || code === "worker_timeout" || code === "timeout") {
    return "查询生图额度超时，请检查网络或 HTTP(S) 代理";
  }
  if (code === "dependencies_missing" || code === "worker_start_failed") {
    return "Python 生图 Worker 环境不可用";
  }
  return sanitizeStatsMessage(res?.error) || "查询生图额度失败，请检查网络或代理";
}

export async function probeAccountImageQuota(account, {
  proxy = "",
  timezoneOffsetMin = -480,
  runWorker,
  reauthenticate = renewAccount,
  statsFile,
  statsStore,
  signal,
} = {}) {
  const targetStats = {
    ...(statsFile !== undefined ? { statsFile } : {}),
    ...(statsStore !== undefined ? { statsStore } : {}),
  };
  if (!account || typeof account.email !== "string" || !account.email.includes("@")) {
    return {
      ok: false,
      imageQuota: null,
      restoreAt: null,
      hasImageLimit: null,
      planType: null,
      rateLimited: false,
      error: "账号记录无效",
      httpStatus: 400,
      errorCode: "invalid_account",
      renewed: false,
      account,
    };
  }

  let current = account;
  let renewed = false;
  const resolvedProxy = await resolveAccountProxy(current, proxy);
  if (!resolvedProxy.ok) {
    const msg = resolvedProxy.error || "账号专属代理不可用";
    await recordQuotaCheck({ email: account.email, error: msg }, targetStats);
    return {
      ok: false,
      imageQuota: null,
      restoreAt: null,
      hasImageLimit: null,
      planType: null,
      rateLimited: false,
      error: msg,
      httpStatus: 502,
      errorCode: "proxy_unavailable",
      renewed: false,
      account,
    };
  }
  const effectiveProxy = resolvedProxy.proxy;
  if (accessTokenState(current?.accessToken).state !== "unexpired_unverified") {
    if (typeof reauthenticate === "function") {
      try {
        current = await reauthenticate(current, { proxy: effectiveProxy });
        renewed = true;
      } catch (err) {
        const msg = friendlyRefreshReason(err);
        await recordQuotaCheck({ email: account.email, error: msg }, targetStats);
        return {
          ok: false,
          imageQuota: null,
          restoreAt: null,
          hasImageLimit: null,
          planType: null,
          rateLimited: false,
          error: msg,
          httpStatus: 401,
          errorCode: "unauthorized",
          renewed: false,
          account,
        };
      }
    } else {
      const msg = "Token 已过期或缺失，需要重新授权";
      await recordQuotaCheck({ email: account.email, error: msg }, targetStats);
      return {
        ok: false,
        imageQuota: null,
        restoreAt: null,
        hasImageLimit: null,
        planType: null,
        rateLimited: false,
        error: msg,
        httpStatus: 401,
        errorCode: "unauthorized",
        renewed: false,
        account,
      };
    }
  }

  let res = await checkWebImageQuota({
    accessToken: current.accessToken,
    proxy: effectiveProxy,
    timezoneOffsetMin,
    signal,
    ...(runWorker ? { runWorker } : {}),
  });

  const isPureCodexOAuth = Boolean(!current?.password && current?.accessToken && !isWebOnlyToken(current.accessToken));
  const tokenCurrentlyUnexpired = Boolean(
    current?.accessToken && accessTokenState(current.accessToken).state === "unexpired_unverified",
  );
  if (
    res?.ok !== true &&
    Number(res?.http_status) === 401 &&
    typeof reauthenticate === "function" &&
    !(isPureCodexOAuth && tokenCurrentlyUnexpired)
  ) {
    try {
      const updated = await reauthenticate(current, { proxy: effectiveProxy });
      if (updated?.accessToken) {
        current = updated;
        renewed = true;
        res = await checkWebImageQuota({
          accessToken: current.accessToken,
          proxy: effectiveProxy,
          timezoneOffsetMin,
          signal,
          ...(runWorker ? { runWorker } : {}),
        });
      }
    } catch (err) {
      const msg = friendlyRefreshReason(err);
      await recordQuotaCheck({ email: account.email, error: msg }, targetStats);
      return {
        ok: false,
        imageQuota: null,
        restoreAt: null,
        hasImageLimit: null,
        planType: null,
        rateLimited: false,
        error: msg,
        httpStatus: 401,
        errorCode: "unauthorized",
        renewed,
        account: current,
      };
    }
  }

  if (res?.ok === true) {
    if (isTerminalVaultAccount(current) && reauthenticate === renewAccount) {
      await clearAccountTerminal(account.email).catch(() => {});
    }
    const hasImageLimit = typeof res.has_image_limit === "boolean" ? res.has_image_limit : null;
    const isUnlimited = hasImageLimit === false && (res.quota === null || res.quota === undefined || Number(res.quota) === 0);
    const imageQuota = isUnlimited ? null : Math.max(0, Math.trunc(Number(res.quota ?? 0) || 0));
    const restoreAt = res.restore_at || null;
    const planType = res.plan_type || null;
    await recordQuotaCheck({
      email: account.email,
      quota: imageQuota,
      restoreAt,
      hasImageLimit,
      planType,
    }, targetStats);
    return {
      ok: true,
      imageQuota,
      restoreAt,
      hasImageLimit,
      planType,
      rateLimited: !isUnlimited && imageQuota === 0,
      error: null,
      httpStatus: 200,
      errorCode: "",
      renewed,
      account: current,
    };
  }

  if (Number(res?.http_status) === 429 || res?.error_code === "rate_limited") {
    const updatedStats = await recordQuotaCheck({
      email: account.email,
      rateLimited: true,
      retryAfter: res?.retry_after ?? null,
      restoreAt: res?.restore_at ?? null,
    }, targetStats);
    const slotRec = updatedStats?.accounts?.[accountSlotTag(account.email)];
    return {
      ok: true,
      imageQuota: 0,
      restoreAt: slotRec?.limitedUntil || slotRec?.restoreAt || res?.restore_at || null,
      hasImageLimit: true,
      planType: slotRec?.planType || null,
      rateLimited: true,
      error: null,
      httpStatus: 429,
      errorCode: "rate_limited",
      renewed,
      account: current,
    };
  }

  const stillPureCodexOAuth = !current?.password && current?.accessToken && !isWebOnlyToken(current.accessToken);
  if (stillPureCodexOAuth && [401, 403].includes(Number(res?.http_status))) {
    // Pure Codex OAuth tokens may not carry ChatGPT Web image endpoint cookies/scopes;
    // record quotaCheckedAt (codexOnly) so quota-sweep respects staleAfterMinutes
    // without poisoning imageQuota or rotating refresh_token on every sweep.
    await recordQuotaCheck({
      email: account.email,
      planType: current.planType || null,
      codexOnly: true,
    }, targetStats).catch(() => {});
    return {
      ok: true,
      imageQuota: null,
      restoreAt: null,
      hasImageLimit: null,
      planType: current.planType || null,
      rateLimited: false,
      error: null,
      httpStatus: Number(res?.http_status),
      errorCode: "codex_only_no_web_quota",
      codexOnly: true,
      renewed,
      account: current,
    };
  }

  const errMsg = friendlyQuotaError(res);
  await recordQuotaCheck({ email: account.email, error: errMsg }, targetStats);
  return {
    ok: false,
    imageQuota: null,
    restoreAt: null,
    hasImageLimit: null,
    planType: null,
    rateLimited: false,
    error: errMsg,
    httpStatus: Number(res?.http_status || 502),
    errorCode: String(res?.error_code || "quota_check_failed"),
    renewed,
    account: current,
  };
}

export async function refreshPoolAccount(account, {
  fetcher, verify = verifyAccessToken, reauthenticate = renewAccount,
  proxy = "", forceRenew = false,
  includeQuota = false, quotaOnly = false, timezoneOffsetMin = -480,
  runWorker, statsFile, statsStore, signal,
} = {}) {
  if (!account || typeof account.email !== "string")
    return { ok: false, status: "failed", renewed: false, reason: "账号记录无效" };

  const acctProxyRes = await resolveAccountProxy(account, proxy);
  if (!acctProxyRes.ok) {
    return {
      ok: false,
      status: "failed",
      renewed: false,
      reason: acctProxyRes.error || "账号专属代理不可用",
      ...(includeQuota || quotaOnly ? { quotaOk: false, quotaError: acctProxyRes.error || "账号专属代理不可用" } : {}),
    };
  }
  const effectiveProxy = acctProxyRes.proxy;

  if (!includeQuota && !quotaOnly) {
    try {
      if (!forceRenew && accessTokenState(account.accessToken).state === "unexpired_unverified") {
        const probe = await verify(account.accessToken, {
          fetcher, expectedEmail: account.email, ...(effectiveProxy ? { proxy: effectiveProxy } : {}),
        });
        if (probe.accepted) {
          if (isTerminalVaultAccount(account) && reauthenticate === renewAccount) {
            await clearAccountTerminal(account.email).catch(() => {});
          }
          return {
            ok: true,
            status: "valid",
            renewed: false,
            tokenState: "unexpired_unverified",
            modelCount: Object.keys(probe.models || {}).length,
          };
        }
      }
      const updated = await reauthenticate(account, { proxy: effectiveProxy, allowTerminal: true });
      return {
        ok: true,
        status: "renewed",
        renewed: true,
        tokenState: accessTokenState(updated?.accessToken || "").state,
      };
    } catch (err) {
      return { ok: false, status: "failed", renewed: false, reason: friendlyRefreshReason(err) };
    }
  }

  const resolvedStats = (statsFile !== undefined || statsStore !== undefined)
    ? {
        ...(statsFile !== undefined ? { statsFile } : {}),
        ...(statsStore !== undefined ? { statsStore } : {}),
      }
    : (verify === verifyAccessToken && reauthenticate === renewAccount
      ? { statsFile: defaultStatsFile() }
      : { statsFile: null });

    if (quotaOnly) {
    let targetAccount = account;
    let forcedRenew = false;
    try {
      if (forceRenew && typeof reauthenticate === "function") {
        targetAccount = await reauthenticate(account, { proxy: effectiveProxy, allowTerminal: true });
        forcedRenew = true;
      }
      const quotaProbe = await probeAccountImageQuota(targetAccount, {
        proxy,
        timezoneOffsetMin,
        runWorker,
        reauthenticate: typeof reauthenticate === "function"
          ? (acc, opts) => reauthenticate(acc, { ...opts, allowTerminal: true })
          : reauthenticate,
        ...resolvedStats,
        signal,
      });
      const wasRenewed = forcedRenew || quotaProbe.renewed;
      const tokenState = accessTokenState(quotaProbe.account?.accessToken || targetAccount?.accessToken || "").state;
      if (quotaProbe.ok) {
        return {
          ok: true,
          status: wasRenewed ? "renewed" : "valid",
          renewed: wasRenewed,
          tokenState,
          quotaOk: true,
          imageQuota: quotaProbe.imageQuota,
          quotaResetAt: quotaProbe.restoreAt,
          hasImageLimit: quotaProbe.hasImageLimit,
          planType: quotaProbe.planType,
          quotaError: null,
        };
      }
      return {
        ok: false,
        status: "failed",
        renewed: wasRenewed,
        tokenState,
        reason: quotaProbe.error || "生图额度查询失败",
        quotaOk: false,
        imageQuota: null,
        quotaResetAt: null,
        hasImageLimit: null,
        planType: null,
        quotaError: quotaProbe.error || "生图额度查询失败",
      };
    } catch (err) {
      return {
        ok: false,
        status: "failed",
        renewed: false,
        reason: friendlyRefreshReason(err),
        quotaOk: false,
        quotaError: friendlyRefreshReason(err),
      };
    }
  }

  let baseResult;
  let currentAccount = account;
  try {
    let acceptedLive = false;
    if (!forceRenew && accessTokenState(account.accessToken).state === "unexpired_unverified") {
      const probe = await verify(account.accessToken, {
        fetcher, expectedEmail: account.email, ...(effectiveProxy ? { proxy: effectiveProxy } : {}),
      });
      if (probe.accepted) {
        if (isTerminalVaultAccount(account) && reauthenticate === renewAccount) {
          await clearAccountTerminal(account.email).catch(() => {});
        }
        acceptedLive = true;
        baseResult = {
          ok: true,
          status: "valid",
          renewed: false,
          tokenState: "unexpired_unverified",
          modelCount: Object.keys(probe.models || {}).length,
        };
      }
    }
    if (!acceptedLive) {
      currentAccount = await reauthenticate(account, { proxy: effectiveProxy, allowTerminal: true });
      baseResult = {
        ok: true,
        status: "renewed",
        renewed: true,
        tokenState: accessTokenState(currentAccount?.accessToken || "").state,
      };
    }
  } catch (err) {
    return { ok: false, status: "failed", renewed: false, reason: friendlyRefreshReason(err) };
  }

  // Already verified live or just renewed above: pass reauthenticate=null so a
  // web-only 401 on /backend-api/conversation/init never burns a valid Codex RT.
  const quotaProbe = await probeAccountImageQuota(currentAccount, {
    proxy,
    timezoneOffsetMin,
    runWorker,
    reauthenticate: null,
    ...resolvedStats,
    signal,
  });
  return {
    ...baseResult,
    renewed: Boolean(baseResult.renewed || quotaProbe.renewed),
    status: quotaProbe.renewed ? "renewed" : baseResult.status,
    tokenState: accessTokenState(quotaProbe.account?.accessToken || currentAccount?.accessToken || "").state,
    quotaOk: quotaProbe.ok,
    imageQuota: quotaProbe.imageQuota,
    quotaResetAt: quotaProbe.restoreAt,
    hasImageLimit: quotaProbe.hasImageLimit,
    planType: quotaProbe.planType,
    quotaError: quotaProbe.error || null,
  };
}

function jsonResponse(payload, status = 200) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function handleChatProbe(rawBody) {
  let model = "";
  try {
    const text = rawBody instanceof Uint8Array ? Buffer.from(rawBody).toString("utf8") :
      rawBody instanceof ArrayBuffer ? Buffer.from(rawBody).toString("utf8") :
      String(rawBody || "");
    const parsed = text ? JSON.parse(text) : {};
    model = String(parsed?.model || "").trim();
  } catch {}
  if (isImageModelId(model)) {
    return jsonResponse({
      error: {
        message: "This image model does not support /v1/chat/completions; use /v1/images/generations or /v1/images/edits instead.",
        type: "invalid_request_error",
      },
    }, 400);
  }
  return jsonResponse({
    error: {
      message: "Codex models on this provider require /v1/responses instead of /v1/chat/completions.",
      type: "invalid_request_error",
    },
  }, 400);
}

export async function poolFetch(input, init, {
  read = listPool, fetcher, reauthenticate = renewAccount, preferredSlot = "",
  runWorker, webTextRunner, proxy = "", statsFile, statsStore,
  respectPoolRotation = false,
} = {}) {
  let dest;
  try { dest = new URL(String(input)); }
  catch { throw new Error("Invalid Magpie request URL"); }
  if (dest.origin !== "https://chatgpt.com" || dest.username || dest.password || dest.hash)
    throw new Error("GPTFree plugin only forwards Codex /responses and /images endpoints");

  if (dest.pathname === "/backend-api/codex/chat/completions") {
    return handleChatProbe(init?.body);
  }

  if (dest.pathname === "/backend-api/codex/images/generations" ||
      dest.pathname === "/backend-api/codex/images/edits") {
    let parsedReq;
    try {
      parsedReq = await parseImageRequest(dest.pathname, init?.body, init?.headers);
    } catch (err) {
      if (err instanceof ImageHttpError) {
        return jsonResponse({
          error: {
            message: err.message,
            type: "invalid_request_error",
            ...(err.code ? { code: err.code } : {}),
          },
        }, err.status);
      }
      return jsonResponse({ error: { message: "Invalid image request", type: "invalid_request_error" } }, 400);
    }

    const allAccounts = await read();
    if (!allAccounts.length) {
      return jsonResponse({ error: { message: "GPTFree pool is empty; import accounts first" } }, 503);
    }
    const accounts = allAccounts.filter((a) => !isTerminalVaultAccount(a));
    if (!accounts.length) {
      return jsonResponse({
        error: {
          message: "所有 GPTFree 账号均已被 OpenAI 停用或失效，请清理死号并重新导入有效账号。",
          type: "server_error",
          code: "pool_accounts_deactivated",
        },
      }, 503);
    }

    const resolvedStats = (statsFile !== undefined || statsStore !== undefined)
      ? {
          ...(statsFile !== undefined ? { statsFile } : {}),
          ...(statsStore !== undefined ? { statsStore } : {}),
        }
      : (read === listPool ? { statsFile: defaultStatsFile() } : { statsFile: null });

    const stats = await readPoolStats(resolvedStats).catch(() => null);
    const rotation = await resolveRotationSettings();
    const rawOrdered = applyRotationStrategy(accounts, stats, {
      ...rotation,
      preferredSlot,
    });
    // Prefer Web-capable accounts ahead of pure Codex OAuth accounts for Web image gen.
    const isPureCodexAcc = (a) => Boolean(!a?.password && a?.accessToken && !isWebOnlyToken(a.accessToken));
    const ordered = [
      ...rawOrdered.filter((a) => !isPureCodexAcc(a)),
      ...rawOrdered.filter((a) => isPureCodexAcc(a)),
    ];
    const webCapableOrdered = ordered.filter((a) => !isPureCodexAcc(a));
    const rateLimitedAccounts = stats
      ? ordered.filter((acc) => isAccountRateLimited(acc.email, stats))
      : [];
    const webCapableNonLimited = (rotation.skipRateLimited !== false && stats)
      ? webCapableOrdered.filter((acc) => !isAccountRateLimited(acc.email, stats))
      : webCapableOrdered;
    const allWebCapableExhausted = Boolean(
      rotation.skipRateLimited !== false &&
      stats &&
      webCapableOrdered.length > 0 &&
      webCapableNonLimited.length === 0,
    );
    const dispatchAccounts = (rotation.skipRateLimited !== false && stats)
      ? ordered.filter((acc) => !isAccountRateLimited(acc.email, stats))
      : ordered;
    if (allWebCapableExhausted || (rotation.skipRateLimited !== false && stats && !dispatchAccounts.length)) {
      let earliestResetMs = Infinity;
      const limitedSet = allWebCapableExhausted ? webCapableOrdered : rateLimitedAccounts;
      for (const acc of limitedSet) {
        const tag = accountSlotTag(acc.email);
        const rec = stats?.accounts?.[tag];
        const iso = rec?.limitedUntil || rec?.restoreAt;
        const ms = iso ? Date.parse(iso) : NaN;
        if (Number.isFinite(ms) && ms > Date.now()) {
          earliestResetMs = Math.min(earliestResetMs, ms);
        }
      }
      const retryAfterSec = Number.isFinite(earliestResetMs)
        ? Math.max(1, Math.ceil((earliestResetMs - Date.now()) / 1000))
        : null;
      const headers = { "content-type": "application/json" };
      if (retryAfterSec) headers["retry-after"] = String(retryAfterSec);
      const hint = retryAfterSec
        ? `（预计最早约 ${Math.ceil(retryAfterSec / 60)} 分钟后恢复）`
        : "";
      return new Response(JSON.stringify({
        error: {
          message: `号池内所有账号的生图额度均已耗尽或处于冷却中${hint}，请稍后再试或补充新账号。`,
          type: "rate_limit_error",
          code: "pool_quota_exhausted",
        },
      }), { status: 429, headers });
    }

    try {
      const result = await executeWebImageGeneration({
        accounts: dispatchAccounts,
        request: parsedReq,
        signal: init?.signal,
        reauthenticate,
        ...(runWorker ? { runWorker } : {}),
        proxy,
        accountConcurrency: rotation.accountConcurrency || 1,
        onAccountResult: async (evt) => {
          if (evt.internalError === true) {
            await logPoolEvent({
              event: "image_call",
              slot: "",
              ok: false,
              status: 500,
              code: "internal_error",
              rateLimited: false,
              retryAfter: null,
              pooled: rateLimitedAccounts.length,
              tried: dispatchAccounts.length,
            });
            return;
          }
          if (evt.success === true && evt.account?.email) {
            clearSlotFaultCooldown(imageFaultCooldownBySlot, evt.account.email);
            stickyImageSlot = accountSlotTag(evt.account.email);
          } else if (evt.success === false && !evt.rateLimited && evt.account?.email) {
            const st = Number(evt.httpStatus || 0);
            if (evt.errorCode === "proxy_unavailable" || [502, 503, 504].includes(st)) {
              markSlotFaultCooldown(imageFaultCooldownBySlot, evt.account.email, 60_000);
            } else if ([401, 403].includes(st)) {
              markSlotFaultCooldown(imageFaultCooldownBySlot, evt.account.email, 120_000);
            }
          }
          // One structured line per account attempt, so a future "which account
          // and why" question is answerable from the plugin's own log instead
          // of being reverse-engineered from Magpie's usage ledger.
          await logPoolEvent({
            event: "image_call",
            slot: accountSlotTag(evt.account?.email || ""),
            ok: evt.success === true,
            status: evt.httpStatus ?? null,
            code: evt.errorCode || "",
            rateLimited: evt.rateLimited === true,
            retryAfter: evt.retryAfter ?? null,
            pooled: rateLimitedAccounts.length,
            tried: dispatchAccounts.length,
          });
          if (!resolvedStats.statsStore && !resolvedStats.statsFile) return;
          return recordImageCall({
            email: evt.account?.email,
            success: evt.success === true,
            count: evt.count || 1,
            rateLimited: evt.rateLimited === true,
            forbidden: evt.success === false && Number(evt.httpStatus) === 403 && evt.rateLimited !== true,
            retryAfter: evt.retryAfter ?? null,
            error: evt.errorCode || "",
          }, resolvedStats);
        },
      });
      return jsonResponse(result, 200);
    } catch (err) {
      if (err?.name === "AbortError") throw err;
      if (err instanceof ImageHttpError) {
        const headers = { "content-type": "application/json" };
        if (err.status === 429 && err.retryAfter) {
          headers["retry-after"] = String(err.retryAfter);
        }
        return new Response(JSON.stringify({
          error: {
            message: err.message,
            type: err.status === 400
              ? "invalid_request_error"
              : (err.status === 429 ? "rate_limit_error" : "server_error"),
            ...(err.code ? { code: err.code } : {}),
          },
        }), { status: err.status, headers });
      }
      return jsonResponse({ error: { message: "Image generation failed", type: "server_error" } }, 503);
    }
  }

  if (dest.pathname !== "/backend-api/codex/responses")
    throw new Error("GPTFree plugin only forwards Codex /responses and /images endpoints");
  let rawParsed;
  try {
    rawParsed = JSON.parse(String(init?.body || "{}"));
    if (!rawParsed || typeof rawParsed !== "object" || Array.isArray(rawParsed)) {
      throw new Error("invalid body");
    }
  } catch {
    return new Response('{"error":{"message":"Invalid Responses request"}}', {
      status: 400, headers: { "content-type": "application/json" },
    });
  }
  const allTextAccounts = await read();
  if (!allTextAccounts.length) return new Response('{"error":{"message":"GPTFree pool is empty; import accounts first"}}', {
    status: 503, headers: { "content-type": "application/json" },
  });
  const accounts = allTextAccounts.filter((a) => !isTerminalVaultAccount(a));
  if (!accounts.length) return new Response('{"error":{"message":"所有 GPTFree 账号均已被 OpenAI 停用或失效，请清理死号并重新导入有效账号。"}}', {
    status: 503, headers: { "content-type": "application/json" },
  });
  const usePoolRotation = read === listPool || respectPoolRotation;
  const rotation = usePoolRotation
    ? await resolveRotationSettings()
    : {
        strategy: "preferred",
        softCapPercent: 80,
        skipRateLimited: true,
        respectPreferredSlot: true,
        prioritySlots: [],
      };
  const webTextAccountsRaw = accounts.filter((a) => isWebOnlyToken(a?.accessToken));
  const webTextRouting = {
    preferredSlot: rotation.respectPreferredSlot !== false ? preferredSlot : "",
    strategy: rotation.strategy,
    softCapPercent: rotation.softCapPercent ?? 80,
    prioritySlots: rotation.prioritySlots || [],
    skipRateLimited: rotation.skipRateLimited !== false,
  };

  if (typeof webTextRunner === "function") {
    return executeWebTextGeneration(
      init?.body,
      webTextAccountsRaw.length ? webTextAccountsRaw : accounts,
      { reauthenticate, signal: init?.signal, worker: webTextRunner, proxy, ...webTextRouting },
    );
  }

  const requestedModel = String(rawParsed?.model || "").replace(/^gptfree-pool\//, "").trim();
  const isExplicitWebModel = Boolean(requestedModel && WEB_TEXT_MODEL_IDS.has(requestedModel) && !modelPrompts.has(requestedModel));
  const isExplicitCodexModel = Boolean(requestedModel && !WEB_TEXT_MODEL_IDS.has(requestedModel));
  const preferredAccountRaw = preferredSlot
    ? accounts.find((a) => typeof a?.email === "string" && accountSlotTag(a.email) === preferredSlot)
    : null;
  const codexAccountsRaw = accounts.filter((a) => !isWebOnlyToken(a?.accessToken));
  const preferWebChannel = Boolean(
    webTextAccountsRaw.length && (
      isExplicitWebModel ||
      (
        !isExplicitCodexModel &&
        rotation.respectPreferredSlot !== false &&
        preferredAccountRaw &&
        isWebOnlyToken(preferredAccountRaw.accessToken)
      )
    ),
  );
  const buildWebFallbackBody = () => {
    if (!requestedModel || WEB_TEXT_MODEL_IDS.has(requestedModel)) return init?.body;
    try {
      return JSON.stringify({ ...rawParsed, model: DEFAULT_WEB_TEXT_MODEL });
    } catch {
      return init?.body;
    }
  };
  if (preferWebChannel || !codexAccountsRaw.length) {
    return executeWebTextGeneration(
      buildWebFallbackBody(),
      webTextAccountsRaw.length ? webTextAccountsRaw : accounts,
      {
        reauthenticate,
        signal: init?.signal,
        proxy,
        ...webTextRouting,
      },
    );
  }

  const codexAccounts = applyRotationStrategy(codexAccountsRaw, null, {
    ...rotation,
    preferredSlot,
    mode: usePoolRotation || preferredSlot ? "codex" : "plain",
    skipRateLimited: rotation.skipRateLimited !== false && Boolean(usePoolRotation || preferredSlot),
  });
  const webTextAccounts = webTextAccountsRaw;

  let body;
  try { body = prepareCodexBody(init?.body); }
  catch { return new Response('{"error":{"message":"Invalid Responses request"}}', { status: 400, headers: { "content-type": "application/json" } }); }

  const codexStartedAt = Date.now();
  let codexSlowFailovers = 0;
  let lastProxyError = "";

  for (let idx = 0; idx < codexAccounts.length; idx++) {
    if (init?.signal?.aborted) {
      const err = new Error("Aborted");
      err.name = "AbortError";
      throw err;
    }
    if (idx > 0 && (Date.now() - codexStartedAt >= MAX_CODEX_TOTAL_MS || codexSlowFailovers >= MAX_CODEX_SLOW_FAILOVERS)) {
      break;
    }
    const original = codexAccounts[idx];
    const acctProxyRes = await resolveAccountProxy(original, proxy);
    if (!acctProxyRes.ok) {
      lastProxyError = sanitizeStatsMessage(acctProxyRes.error, 180) || "账号专属代理不可用";
      markSlotFaultCooldown(codexFaultCooldownBySlot, original.email, 60_000);
      continue;
    }
    const accountProxy = acctProxyRes.proxy;
    let account;
    try { account = await candidate(original, { reauthenticate, proxy: accountProxy }); }
    catch {
      markSlotFaultCooldown(codexFaultCooldownBySlot, original.email, 120_000);
      continue;
    }
    if (isWebOnlyToken(account.accessToken)) {
      return executeWebTextGeneration(
        buildWebFallbackBody(),
        [account, ...codexAccounts.slice(idx + 1), ...webTextAccounts],
        { reauthenticate, signal: init?.signal, proxy, ...webTextRouting },
      );
    }
    for (let attempt = 0; attempt < 2; attempt++) {
      const headers = upstreamHeaders(account.accessToken, getAccountID(account.accessToken, account.idToken), true);
      const key = rawParsed?.prompt_cache_key;
      if (typeof key === "string" && key.length < 256) {
        headers.set("session-id", key);
        headers.set("thread-id", key);
      }
      const attemptStartedAt = Date.now();
      // Header-only 45s timeout: cleared immediately once HTTP response headers
      // arrive so long streaming responses (>45s) are never killed mid-stream.
      const headerAbort = new AbortController();
      const headerTimer = setTimeout(() => {
        headerAbort.abort(new Error("Codex response header timeout"));
      }, 45_000);
      headerTimer?.unref?.();
      const reqSignal = init?.signal && typeof AbortSignal.any === "function"
        ? AbortSignal.any([init.signal, headerAbort.signal])
        : headerAbort.signal;
      const onCallerAbort = () => headerAbort.abort(init?.signal?.reason || new Error("Aborted"));
      if (init?.signal && typeof AbortSignal.any !== "function") {
        init.signal.addEventListener("abort", onCallerAbort, { once: true });
      }
      const reqInit = {
        method: "POST", body, headers, redirect: "error", signal: reqSignal,
      };
      let r;
      try {
        r = typeof fetcher === "function" && fetcher !== fetch
          ? await fetcher(CODEX_BASE + "/responses", reqInit)
          : await proxyFetch(CODEX_BASE + "/responses", reqInit, { proxy: accountProxy, timeoutMs: 45_000 });
        clearTimeout(headerTimer);
      } catch (err) {
        clearTimeout(headerTimer);
        if (init?.signal?.aborted) throw err;
        markSlotFaultCooldown(codexFaultCooldownBySlot, account.email, 60_000);
        if (Date.now() - attemptStartedAt >= 10_000) codexSlowFailovers++;
        break;
      } finally {
        clearTimeout(headerTimer);
        if (init?.signal && typeof AbortSignal.any !== "function") {
          init.signal.removeEventListener("abort", onCallerAbort);
        }
      }
      recordCodexResponseUsage(account.email, r);
      if (r.ok) {
        clearSlotFaultCooldown(codexFaultCooldownBySlot, account.email);
        if (usePoolRotation || preferredSlot) {
          stickyCodexSlot = accountSlotTag(account.email);
        }
        await logPoolEvent({
          event: "text_call",
          channel: "codex",
          slot: accountSlotTag(account.email),
          ok: true,
          status: r.status,
          code: "",
        });
        return r;
      }
      if (r.status === 401 && attempt === 0) {
        try {
          account = await reauthenticate(account, accountProxy ? { proxy: accountProxy } : undefined);
          if (isWebOnlyToken(account.accessToken)) {
            return executeWebTextGeneration(
              buildWebFallbackBody(),
              [account, ...codexAccounts.slice(idx + 1), ...webTextAccounts],
              { reauthenticate, signal: init?.signal, proxy, ...webTextRouting },
            );
          }
          continue;
        }
        catch {
          markSlotFaultCooldown(codexFaultCooldownBySlot, account.email, 120_000);
          break;
        }
      }
      if ((r.status === 400 || r.status === 404) && idx + 1 < codexAccounts.length) {
        // Cross-tier failover (e.g. Free account rejected a Plus/Team-only model):
        // inspect cloned error text and try remaining Codex accounts.
        let errPreview = "";
        try { errPreview = (await r.clone().text()).slice(0, 512); } catch {}
        if (/model_not_found|does not exist|not supported|unsupported|not available|plan|subscription|permission/i.test(errPreview)) {
          break;
        }
      }
      if (![401, 403, 429, 500, 502, 503, 504].includes(r.status)) return r;
      await logPoolEvent({
        event: "text_call",
        channel: "codex",
        slot: accountSlotTag(account.email),
        ok: false,
        status: r.status,
        code: r.status === 429 ? "rate_limited" : `http_${r.status}`,
      });
      if ([401, 403].includes(r.status)) {
        markSlotFaultCooldown(codexFaultCooldownBySlot, account.email, 120_000);
      } else if ([500, 502, 503, 504].includes(r.status)) {
        markSlotFaultCooldown(codexFaultCooldownBySlot, account.email, 60_000);
      }
      if ([500, 502, 504].includes(r.status) && Date.now() - attemptStartedAt >= 10_000) {
        codexSlowFailovers++;
      }
      break;
    }
  }
  if (webTextAccounts.length) {
    return executeWebTextGeneration(buildWebFallbackBody(), webTextAccounts, {
      reauthenticate,
      signal: init?.signal,
      proxy,
      ...webTextRouting,
    });
  }
  const fallbackMsg = lastProxyError
    ? `所有 GPT号池 账号均不可用（${lastProxyError}）。`
    : "所有 GPT号池 账号均不可用；请检查后台 HTTP 登录、目标模型授权及账号权限。";
  return new Response(JSON.stringify({ error: { message: fallbackMsg } }), {
    status: 503, headers: { "content-type": "application/json" },
  });
}
