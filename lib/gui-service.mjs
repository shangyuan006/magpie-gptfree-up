/**
 * Magpie GPTFree GUI backend.
 *
 * Page CSP forbids fetch(); the entry page navigates its own sandboxed
 * frame to this plugin-owned loopback service.  The service serves its
 * own UI and only accepts API calls bearing a one-page random capability.
 *
 * Magpie web tunnels this service under its per-page URL token. Desktop
 * Magpie uses 127.0.0.1; neither path uses plugins.json for secrets.
 */
import { createServer } from "node:http";
import { createHmac, randomBytes } from "node:crypto";
import { mkdir, readdir, readFile, rename, rm, stat, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { basename, join, dirname } from "node:path";
import {
  extractCredentialTextFromZip,
  parseAccounts, safeAccountName, validateProxyUrl, MAX_BYTES, MAX_ZIP_BYTES,
} from "./credentials.mjs";
import { runBatch } from "./importer.mjs";
import {
  CODEX_BASE,
  getKnownCodexModels,
  getPoolRuntimeSnapshot,
  invalidateRotationCache as resetRotationCache,
  isWebOnlyToken,
  poolFetch,
  probeAccountImageQuota,
  refreshPoolAccount,
} from "./codex-pool.mjs";
import { DEFAULT_WEB_TEXT_MODEL, closeTextWorkerPool, getWebTextRuntimeSnapshot, reapIdleTextWorkers } from "./chatgpt-web-text.mjs";
import { isDockerContainer, isHeadlessLinux, sanitizeProxyForDisplay } from "./http-proxy.mjs";
import { closeImageWorkerPool, reapIdleImageWorkers } from "./chatgpt-web-image.mjs";
import {
  createInMemoryStatsStore,
  defaultStatsFile,
  readPoolStats,
  removeAccountStats,
  sanitizeStatsMessage,
  summarizePoolStats,
} from "./pool-stats.mjs";
import { listPool, poolDir, removeManyPool, removePool, updateManyAccountProxies, upsertPool } from "./pool-vault.mjs";
import { buildCpaZip } from "./cpa-export.mjs";
import {
  buildAutoAssignPlan,
  defaultProxyPoolConfig,
  describeAccountProxyBinding,
  maskSubscriptionUrl,
  normalizeProxyPoolConfig,
  parseManualProxyLines,
  readProxyPoolConfig,
  testProxyEndpoints,
  validateMirrorPrefixUrl,
  validateSubscriptionUrl,
  writeProxyPoolConfig,
} from "./proxy-pool.mjs";
import {
  downloadMihomoBinary,
  findMihomoBinary,
  getMihomoRuntimeState,
  refreshSubscription,
  sanitizeMihomoLog,
  startOrReloadMihomo,
  stopMihomo,
  validateMihomoBinPath,
} from "./mihomo-manager.mjs";
import { readAutoRefreshSettings, writeAutoRefreshSettings } from "./auto-refresh.mjs";
import { accountSlotTag } from "./pool-connection.mjs";
import { createWebOAuthFlow, openExternalUrl } from "./web-oauth.mjs";
import {
  ROTATION_STRATEGIES,
  defaultSettingsFile,
  mergeSettings,
  normalizeSettings,
  readSettings,
  togglePrioritySlot,
  writeSettings,
} from "./pool-settings.mjs";
import { startQuotaSweep, recordEvent } from "./quota-sweep.mjs";

const STRATEGY_LABELS = {
  preferred: {
    name: "保缓存优先（默认 · 80% 换号）",
    detail: "黏住当前活跃账号以最大化命中上下文与热连接缓存，单号消耗达 80% 额度后自动平滑切到下一个健康账号。",
  },
  cacheFirst: {
    name: "粘性保缓存（80% 阈值）",
    detail: "严格缓存优先模式：连续复用同一热会话直到消耗 80% 额度再切换，兼顾首字延迟与防限流。",
  },
  roundRobin: {
    name: "均匀轮转",
    detail: "每次请求从不同账号开始，把并发和额度消耗摊到整个号池。",
  },
  quotaFirst: {
    name: "额度优先",
    detail: "剩余生图额度多的账号优先使用，额度耗尽的自动排到最后。",
  },
};

const REFRESH_CONCURRENCY = 3;

function createCoalescedCaller(fn) {
  let inFlight = null;
  let dirty = false;
  let lastResult = undefined;
  const pump = async () => {
    while (dirty) {
      dirty = false;
      try {
        lastResult = await fn();
      } catch {
        // Keep coalescer alive across transient sync errors.
      }
    }
    inFlight = null;
    return lastResult;
  };
  return {
    trigger() {
      if (typeof fn !== "function") return Promise.resolve();
      dirty = true;
      if (!inFlight) inFlight = pump();
      return inFlight;
    },
    wait() {
      return inFlight || Promise.resolve(lastResult);
    },
  };
}

async function runBoundedOrdered(items, concurrency, worker, signal = null) {
  const list = Array.isArray(items) ? items : [];
  if (!list.length) return [];
  const results = new Array(list.length);
  let cursor = 0;
  const limit = Math.max(1, Math.min(concurrency, list.length));
  const runners = Array.from({ length: limit }, async () => {
    while (cursor < list.length) {
      if (signal?.aborted) break;
      const idx = cursor++;
      results[idx] = await worker(list[idx], idx);
    }
  });
  await Promise.all(runners);
  return results.filter((item) => item !== undefined);
}

const LOG_LINE_LIMIT = 500;
function clampLogLimit(raw) {
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) return 100;
  return Math.min(Math.trunc(n), LOG_LINE_LIMIT);
}

export const GUI_PORT = 37986;
/**
 * The page capability used to live for one hour, in memory only, so every
 * Magpie plugin-host restart (Magpie reloads community plugins roughly hourly)
 * and every long-lived page turned into "GUI session expired". It now lives for
 * a day and is persisted 0600 next to the encrypted vault, so an open page keeps
 * working across a host restart. The token is only a CSRF capability: requests
 * must still come from Magpie's sandboxed frame (Origin: null) to this exact
 * loopback port, and losing the file merely costs one page reload.
 */
const SESSION_LIFETIME = 24 * 60 * 60 * 1000;
const SESSION_FILE = "gui-sessions.json";
const MAX_SESSIONS = 200;
const DRAFT_LIFETIME = 15 * 60 * 1000;
const MAX_POST_BYTES = MAX_BYTES + 8192;
const MAX_ZIP_POST_BYTES = Math.ceil(MAX_ZIP_BYTES * 4 / 3) + 16384;
const root = join(dirname(fileURLToPath(import.meta.url)), "../gui");

const now = () => Date.now();
function json(response, status, obj) {
  response.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  response.end(JSON.stringify(obj));
}
function deny(response, status = 403, reason = "Access denied") {
  json(response, status, { error: reason });
}
function setHeaders(response, origin, route = "") {
  response.setHeader("Cache-Control", "no-store");
  response.setHeader("X-Content-Type-Options", "nosniff");
  response.setHeader("Referrer-Policy", "no-referrer");
  response.setHeader("Cross-Origin-Resource-Policy", "cross-origin");
  // Only API endpoints need CORS for Magpie's sandboxed opaque-origin frame.
  // Never emit ACAO: null or PNA on /ui or /assets/* so untrusted browser
  // pages cannot fetch /ui from a sandboxed iframe and read the session token.
  if (origin === "null" && route.startsWith("/api/")) {
    response.setHeader("Access-Control-Allow-Origin", "null");
    response.setHeader("Access-Control-Allow-Headers", "Content-Type, X-GPTFree-Session");
    response.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    response.setHeader("Access-Control-Allow-Private-Network", "true");
    response.setHeader("Vary", "Origin");
  }
}
async function bodyJSON(request, maxBytes = MAX_POST_BYTES, sizeError = "账号文件超过 1 MiB") {
  if (Number(request.headers["content-length"] || 0) > maxBytes)
    throw Object.assign(new Error(sizeError), { status: 413 });
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > maxBytes)
      throw Object.assign(new Error(sizeError), { status: 413 });
    chunks.push(chunk);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw Object.assign(new Error("请求 JSON 无效"), { status: 400 });
  }
}
function publicAccount(a, id, idx) {
  return {
    id, line: a.line ?? idx + 1,
    email: safeAccountName(a.email),
    format: a.kind || "standard",
    sourceFormat: a.sourceFormat || null,
    has2FA: !!a.totp,
    hasRefreshToken: !!a.refreshToken,
    tokenState: (a.kind === "access_token" || a.kind === "oauth_json") ? a.tokenState : null,
  };
}
function previewOf(parsed) {
  return {
    count: parsed.accounts.length,
    duplicates: parsed.duplicates,
    errors: parsed.errors.slice(0, 100),
    rows: parsed.accounts.map((a, i) => publicAccount(a, "row-" + i, i)),
  };
}

export function createGuiService({
  parse = parseAccounts, batch = runBatch,
  poolRead = listPool, poolWrite = upsertPool, poolRemove = removePool, poolRemoveMany = null,
  poolUpdateProxies = null,
  refreshAccount = refreshPoolAccount,
  onPoolChange = null,
  statsFile, statsStore, runWorker, webTextRunner, fetcher,
  clock = now, port = GUI_PORT, bind = "127.0.0.1",
  sessionFile = undefined,
  exportDir = undefined,
  settingsFile = undefined,
  eventsFile = undefined,
  proxyPoolRoot = undefined,
  proxyPoolTestFetcher = null,
  subscriptionFetcher = null,
  mihomoSpawn = undefined,
  startSweep = startQuotaSweep,
  probeQuota = probeAccountImageQuota,
  recordPoolEvent = recordEvent,
  invalidateRotationCache = resetRotationCache,
  oauthStart = createWebOAuthFlow,
  openUrl = openExternalUrl,
} = {}) {
  const sessions = new Map();
  const refreshJobs = new Map();
  // Persisting the capability keeps this page usable after Magpie restarts the
  // plugin host. Tests and embedders that inject their own stores stay
  // in-memory, so no file is written for them.
  const resolvedSessionFile = sessionFile === false ? null :
    sessionFile !== undefined ? sessionFile :
    (poolRead === listPool ? join(poolDir(), SESSION_FILE) : null);
  const resolvedExportDir = exportDir !== undefined ? exportDir : join(poolDir(), "exports");
  const resolvedProxyPoolRoot = proxyPoolRoot !== undefined
    ? proxyPoolRoot
    : (poolRead === listPool ? poolDir() : null);
  let memoryProxyPoolCfg = defaultProxyPoolConfig();
  async function readProxyPoolForGui() {
    if (!resolvedProxyPoolRoot) return structuredClone(memoryProxyPoolCfg);
    return readProxyPoolConfig({ root: resolvedProxyPoolRoot });
  }
  async function writeProxyPoolForGui(patch) {
    if (!resolvedProxyPoolRoot) {
      memoryProxyPoolCfg = normalizeProxyPoolConfig({
        ...memoryProxyPoolCfg,
        ...(patch && typeof patch === "object" ? patch : {}),
        subscription: {
          ...memoryProxyPoolCfg.subscription,
          ...(patch?.subscription && typeof patch.subscription === "object" ? patch.subscription : {}),
        },
        updatedAt: new Date(clock()).toISOString(),
      });
      return structuredClone(memoryProxyPoolCfg);
    }
    return writeProxyPoolConfig(patch, { root: resolvedProxyPoolRoot });
  }
  async function updateProxiesInPool(updates) {
    if (typeof poolUpdateProxies === "function") return poolUpdateProxies(updates);
    if (resolvedProxyPoolRoot) return updateManyAccountProxies(updates, { root: resolvedProxyPoolRoot });
    return { updated: 0 };
  }
  async function buildProxyPoolSnapshot() {
    const cfg = await readProxyPoolForGui();
    const rows = await poolRead();
    const runtime = resolvedProxyPoolRoot
      ? getMihomoRuntimeState({ root: resolvedProxyPoolRoot })
      : { running: false, pid: null, startedAt: null, nodes: [], lastStderr: "" };
    const binInfo = resolvedProxyPoolRoot
      ? await findMihomoBinary({ root: resolvedProxyPoolRoot, configuredPath: cfg.subscription.mihomoBin })
      : { found: false, path: "", source: "missing" };

    const manualBindCount = new Map();
    const nodeBindCount = new Map();
    let unassignedCount = 0;
    for (const r of rows) {
      if (r?.proxyNode) {
        nodeBindCount.set(r.proxyNode, (nodeBindCount.get(r.proxyNode) || 0) + 1);
      } else if (r?.proxy) {
        manualBindCount.set(r.proxy, (manualBindCount.get(r.proxy) || 0) + 1);
      } else {
        unassignedCount++;
      }
    }

    const activeNodes = runtime.running && runtime.nodes.length ? runtime.nodes : cfg.subscription.nodes;
    const liveNodeMap = new Map((runtime.running ? runtime.nodes : []).map((n) => [n.name, n]));

    return {
      enabled: cfg.enabled === true,
      manualProxies: cfg.manualProxies.map((m) => ({
        id: m.id,
        label: m.label,
        displayUrl: sanitizeProxyForDisplay(m.url),
        hasAuth: /\/\/[^/@]+@/.test(m.url),
        assignedCount: manualBindCount.get(m.url) || 0,
      })),
      subscription: {
        enabled: cfg.subscription.enabled === true,
        hasUrl: Boolean(cfg.subscription.url),
        maskedUrl: maskSubscriptionUrl(cfg.subscription.url),
        userAgent: cfg.subscription.userAgent,
        fetchProxyDisplay: sanitizeProxyForDisplay(cfg.subscription.fetchProxy),
        hasFetchProxy: Boolean(cfg.subscription.fetchProxy),
        includePattern: cfg.subscription.includePattern,
        excludePattern: cfg.subscription.excludePattern,
        maxNodes: cfg.subscription.maxNodes,
        basePort: cfg.subscription.basePort,
        mihomoBin: cfg.subscription.mihomoBin,
        downloadMirror: cfg.subscription.downloadMirror,
        lastUpdatedAt: cfg.subscription.lastUpdatedAt,
        lastError: cfg.subscription.lastError,
        mihomoFound: binInfo.found,
        mihomoPath: binInfo.path,
        mihomoSource: binInfo.source,
        running: runtime.running,
        pid: runtime.pid,
        startedAt: runtime.startedAt,
        lastStderr: runtime.lastStderr,
        nodes: activeNodes.map((n) => ({
          name: n.name,
          type: n.type,
          port: n.port,
          live: liveNodeMap.has(n.name),
          assignedCount: nodeBindCount.get(n.name) || 0,
        })),
      },
      summary: {
        totalAccounts: rows.length,
        unassignedCount,
        manualCount: cfg.manualProxies.length,
        subscriptionNodeCount: activeNodes.length,
      },
      updatedAt: cfg.updatedAt,
    };
  }
  let sessionsLoaded = false;
  let savingSessions = Promise.resolve();
  let poolChange = onPoolChange;
  const accountIds = new Map();
  const idKey = randomBytes(32);
  let activeJob = null;
  let recentJob = null;
  let pendingDraft = null;
  const pendingDownloads = new Map();
  const DOWNLOAD_TOKEN_TTL_MS = 5 * 60 * 1000;
  const EXPORT_RETENTION_MS = 24 * 60 * 60 * 1000;
  const EXPORT_MAX_KEEP = 5;

  function pruneDownloads() {
    const t = clock();
    for (const [tok, item] of pendingDownloads) {
      if (!item || item.expires <= t) pendingDownloads.delete(tok);
    }
  }

  async function cleanupOldExports(dir) {
    try {
      const names = (await readdir(dir)).filter((n) => /^gptfree-cpa-.*\.zip$/.test(n));
      if (names.length <= EXPORT_MAX_KEEP) return;
      const stats = [];
      for (const name of names) {
        try {
          const st = await stat(join(dir, name));
          stats.push({ name, mtimeMs: st.mtimeMs });
        } catch {}
      }
      stats.sort((a, b) => b.mtimeMs - a.mtimeMs);
      const cutoff = clock() - EXPORT_RETENTION_MS;
      for (let i = EXPORT_MAX_KEEP; i < stats.length; i++) {
        if (stats[i].mtimeMs < cutoff) {
          await rm(join(dir, stats[i].name), { force: true }).catch(() => {});
        }
      }
    } catch {}
  }
  const resolvedStatsTarget = (statsFile !== undefined || statsStore !== undefined)
    ? {
        ...(statsFile !== undefined ? { statsFile } : {}),
        ...(statsStore !== undefined ? { statsStore } : {}),
      }
    : (poolRead === listPool
      ? { statsFile: defaultStatsFile() }
      : { statsStore: createInMemoryStatsStore() });
  async function buildAccountsSnapshot() {
    const nowMs = clock();
    const rows = await poolRead();
    const stats = await readPoolStats(resolvedStatsTarget);
    const settings = await readSettingsForGui();
    const proxyPoolCfg = await readProxyPoolForGui();
    const runtimeNodes = resolvedProxyPoolRoot
      ? (getMihomoRuntimeState({ root: resolvedProxyPoolRoot }).nodes || [])
      : [];
    const softCapPercent = Number(settings.rotation.softCapPercent ?? 80);
    const softCapRatio = softCapPercent / 100;
    const prioritySet = new Set(settings.rotation.prioritySlots || []);
    const poolRuntime = getPoolRuntimeSnapshot(nowMs);
    const textRuntime = getWebTextRuntimeSnapshot({ now: nowMs });
    const rowByTag = new Map();
    accountIds.clear();
    for (const a of rows) {
      if (typeof a?.email === "string") {
        accountIds.set(who(a.email), a.email);
        rowByTag.set(accountSlotTag(a.email), a);
      }
    }
    const { accounts: rawAccounts, quotaStats } = summarizePoolStats(rows, stats, {
      nowMs,
      resolveId: who,
    });
    const mapped = rawAccounts.map((a) => {
      const raw = rowByTag.get(a.slotTag);
      const authType = raw?.authType || (raw?.refreshToken && !raw?.password ? "oauth" : "http");
      const hasToken = typeof raw?.accessToken === "string" && raw.accessToken.length > 0;
      const channel = hasToken
        ? (isWebOnlyToken(raw.accessToken) ? "web" : "codex")
        : (authType === "oauth" ? "codex" : "web");
      const codexRec = poolRuntime.codexSlots?.[a.slotTag] || null;
      const textRec = textRuntime.slots?.[a.slotTag] || null;

      let imageUsedPercent = null;
      if (typeof a.imageQuota === "number" && typeof a.imageQuotaMax === "number" && a.imageQuotaMax > 0) {
        const used = Math.max(0, a.imageQuotaMax - a.imageQuota);
        imageUsedPercent = Math.min(100, Math.round((used / a.imageQuotaMax) * 100));
      }
      const codexUsedPercent = typeof codexRec?.usedPercent === "number" ? codexRec.usedPercent : null;
      const textWindowCalls = textRec?.windowCalls || 0;
      const textWindowMaxCalls = textRec?.windowMaxCalls || textRuntime.windowMaxCalls || 10;
      const textUsedPercent = typeof textRec?.windowUsedPercent === "number" ? textRec.windowUsedPercent : 0;

      const stickyRoles = [];
      if (poolRuntime.stickyCodexSlot === a.slotTag) stickyRoles.push("codex");
      if (textRuntime.stickyTextSlot === a.slotTag) stickyRoles.push("text");
      if (poolRuntime.stickyImageSlot === a.slotTag) stickyRoles.push("image");

      const softCapped = Boolean(
        softCapRatio > 0 && softCapRatio < 1 && (
          (imageUsedPercent !== null && imageUsedPercent >= softCapPercent) ||
          (codexUsedPercent !== null && codexUsedPercent >= softCapPercent) ||
          (textUsedPercent >= softCapPercent)
        ),
      );

      const proxyInfo = describeAccountProxyBinding(raw, proxyPoolCfg, runtimeNodes);

      return {
        ...a,
        priority: prioritySet.has(a.slotTag),
        authType,
        channel,
        cpaReady: channel === "codex" && a.tokenState === "unexpired_unverified",
        stickyActive: stickyRoles.length > 0,
        stickyRoles,
        softCapped,
        imageUsedPercent,
        codexUsedPercent,
        codexRateLimited: Boolean(codexRec?.rateLimited),
        textWindowCalls,
        textWindowMaxCalls,
        textUsedPercent,
        textCooldownUntil: textRec?.cooldownUntil || null,
        ...proxyInfo,
      };
    });
    // Priority accounts automatically sort to the top of the pool list,
    // preserving relative order within priority and non-priority groups.
    const accounts = [
      ...mapped.filter((a) => a.priority),
      ...mapped.filter((a) => !a.priority),
    ];
    let valid = 0;
    let needsRenew = 0;
    let priorityCount = 0;
    let codexTotal = 0;
    let codexActive = 0;
    let webTotal = 0;
    let webActive = 0;
    let cpaReadyCount = 0;
    let softCappedCount = 0;
    for (const a of accounts) {
      const isOk = a.tokenState === "unexpired_unverified";
      if (isOk) valid++;
      else needsRenew++;
      if (a.priority) priorityCount++;
      if (a.channel === "codex") {
        codexTotal++;
        if (isOk && !a.codexRateLimited) codexActive++;
      } else {
        webTotal++;
        if (isOk && !a.textCooldownUntil) webActive++;
      }
      if (a.cpaReady) cpaReadyCount++;
      if (a.softCapped) softCappedCount++;
    }
    return {
      total: accounts.length,
      priorityCount,
      softCapPercent,
      sweepRunning: Boolean(sweepController?.isRunning?.()),
      stickySlots: {
        codex: poolRuntime.stickyCodexSlot || null,
        text: textRuntime.stickyTextSlot || null,
        image: poolRuntime.stickyImageSlot || null,
      },
      channelStats: {
        codexTotal,
        codexActive,
        webTotal,
        webActive,
        cpaReady: cpaReadyCount,
        softCapped: softCappedCount,
      },
      summary: { total: accounts.length, valid, needsRenew },
      proxyPoolEnabled: proxyPoolCfg.enabled === true,
      quotaStats,
      accounts,
    };
  }
  /**
   * Reload the page capabilities written by a previous host process. Only the
   * opaque token and its expiry are stored: no draft, job, account or secret.
   * A missing/corrupt file is not an error; the page just opens a new session.
   */
  async function loadSessions() {
    if (sessionsLoaded || !resolvedSessionFile) {
      sessionsLoaded = true;
      return;
    }
    sessionsLoaded = true;
    let parsed;
    try { parsed = JSON.parse(await readFile(resolvedSessionFile, "utf8")); }
    catch { return; }
    const entries = Array.isArray(parsed?.sessions) ? parsed.sessions : [];
    const t = clock();
    for (const entry of entries) {
      const id = typeof entry?.id === "string" && /^[0-9a-f]{64}$/.test(entry.id) ? entry.id : "";
      const expires = Number(entry?.expires);
      if (!id || !Number.isFinite(expires) || expires <= t || sessions.has(id)) continue;
      sessions.set(id, { expires, draft: null, job: null });
    }
  }
  function persistSessions() {
    if (!resolvedSessionFile) return Promise.resolve();
    // Serialize writes: several requests may open or refresh a session at once.
    const snapshot = JSON.stringify({
      version: 1,
      sessions: [...sessions.entries()]
        .map(([id, s]) => ({ id, expires: s.expires }))
        .sort((a, b) => b.expires - a.expires)
        .slice(0, MAX_SESSIONS),
    }, null, 2);
    const write = async () => {
      const tmp = `${resolvedSessionFile}.${randomBytes(6).toString("hex")}.tmp`;
      try {
        await mkdir(join(resolvedSessionFile, ".."), { recursive: true, mode: 0o700 });
        await writeFile(tmp, snapshot, { mode: 0o600, flag: "wx" });
        await rename(tmp, resolvedSessionFile);
      } catch {
        // An unwritable home only loses cross-restart continuity, never access.
      } finally {
        await rm(tmp, { force: true }).catch(() => {});
      }
    };
    savingSessions = savingSessions.then(write, write);
    return savingSessions;
  }
  function prune() {
    const t = clock();
    if (pendingDraft && pendingDraft.expires <= t) pendingDraft = null;
    let dropped = false;
    for (const [id, s] of sessions) {
      if (s.expires < t) {
        s.job?.controller?.abort();
        sessions.delete(id);
        dropped = true;
      } else if (s.draft && s.draft.expires < t) {
        s.draft = null;
      }
    }
    if (dropped) void persistSessions();
  }
  function stagePendingDraft(source, { filename = "accounts.txt", parsed = null } = {}) {
    let summary = parsed;
    if (!summary) {
      try { summary = parse(source); } catch { summary = { accounts: [], errors: [] }; }
    }
    pendingDraft = {
      source,
      filename: String(filename || "accounts.txt").slice(0, 120),
      validCount: summary?.accounts?.length || 0,
      errorCount: summary?.errors?.length || 0,
      expires: clock() + DRAFT_LIFETIME,
    };
    return pendingDraft;
  }
  function who(email) {
    return createHmac("sha256", idKey).update(email).digest("hex").slice(0, 32);
  }

  // --- settings / sweep / logs -------------------------------------------
  const resolvedSettingsFile = settingsFile === false ? null :
    settingsFile !== undefined ? settingsFile :
    (poolRead === listPool ? defaultSettingsFile() : false);
  const resolvedEventsFile = eventsFile === false ? null :
    eventsFile !== undefined ? eventsFile :
    (poolRead === listPool ? join(poolDir(), "pool-events.jsonl") : false);

  async function readSettingsForGui() {
    return normalizeSettings(await readSettings({ file: resolvedSettingsFile }));
  }
  async function writeSettingsForGui(next) {
    return writeSettings(next, { file: resolvedSettingsFile });
  }

  let sweepController = null;
  let activeOAuth = null;
  function cancelActiveOAuth() {
    if (!activeOAuth) return;
    try { activeOAuth.cancel(); } catch {}
    activeOAuth = null;
  }
  function sweepStatus() {
    return {
      running: Boolean(sweepController?.isRunning?.()),
      scheduled: Boolean(sweepController),
    };
  }

  /** Tail of the JSONL event log, newest last. Never throws. */
  async function readEventLog(limit) {
    if (!resolvedEventsFile) return [];
    let raw;
    try { raw = await readFile(resolvedEventsFile, "utf8"); }
    catch { return []; }
    return raw.split("\n")
      .filter((line) => line.trim())
      .slice(-limit)
      .map((line) => {
        try { return JSON.parse(line); } catch { return null; }
      })
      .filter(Boolean);
  }

  async function readSavedProxyForGui() {
    if (poolRead !== listPool) return "";
    try {
      const cfg = await readAutoRefreshSettings();
      return typeof cfg?.proxy === "string" ? cfg.proxy : "";
    } catch {
      return "";
    }
  }

  async function resolveRequestProxy(rawProxy, { persist = false, clear = false } = {}) {
    const check = validateProxyUrl(rawProxy);
    if (check.error) return check;
    if (clear) {
      if (poolRead === listPool) {
        await writeAutoRefreshSettings({ proxy: "" }).catch(() => {});
      }
      return { ok: true, proxy: "" };
    }
    if (check.proxy) {
      if (persist && poolRead === listPool) {
        await writeAutoRefreshSettings({ proxy: check.proxy }).catch(() => {});
      }
      return check;
    }
    // Empty input does NOT wipe a previously saved proxy; fall back to it.
    const saved = await readSavedProxyForGui();
    return { ok: true, proxy: saved };
  }

  function startSweeper() {
    if (!startSweep) return;
    sweepController = startQuotaSweep({
      readSettings: readSettingsForGui,
      poolRead,
      probe: probeQuota,
      record: (entry) => recordPoolEvent(entry, { file: resolvedEventsFile }),
      statsTarget: resolvedStatsTarget,
      getProxy: () => readSavedProxyForGui(),
      // Offset from autoRefresh's 120s initial delay to avoid T+120s renewal contention.
      initialDelayMs: 180_000,
      isBusy: () => activeJob?.state === "running",
      onSweepComplete: () => reapIdleImageWorkers(),
    });
  }
  function stopSweeper() {
    sweepController?.stop?.();
    sweepController = null;
  }

  function openSession() {
    prune();
    while (sessions.size >= MAX_SESSIONS) {
      // Never evict a session carrying a running job, and never abort activeJob
      // on eviction (cross-site /ui probes must not terminate a live import).
      let evictKey = null;
      for (const [key, item] of sessions) {
        if (item?.job?.state !== "running") {
          evictKey = key;
          break;
        }
      }
      if (!evictKey) evictKey = sessions.keys().next().value;
      if (!evictKey) break;
      sessions.delete(evictKey);
    }
    const id = randomBytes(32).toString("hex");
    const s = { expires: clock() + SESSION_LIFETIME, draft: null, job: null };
    sessions.set(id, s);
    void persistSessions();
    return id;
  }
  function session(request) {
    const id = request.headers["x-gptfree-session"];
    if (typeof id !== "string" || id.length !== 64) return null;
    const s = sessions.get(id);
    if (!s || s.expires <= clock()) return null;
    s.expires = clock() + SESSION_LIFETIME;
    return s;
  }
  const server = createServer(async (req, res) => {
    const origin = req.headers.origin;
    // The import GUI only lives in Magpie's sandboxed plugin frame.
    // Its requests have Origin: null; never trust a regular website.
    const local = "http://127.0.0.1:" + server.address()?.port;
    const allowedOrigin = !origin || origin === "null";
    if (req.headers.host !== new URL(local).host) {
      setHeaders(res, origin, "");
      return deny(res, 403, "Invalid local service host");
    }
    const uri = new URL(req.url || "/", local);
    const route = uri.pathname;
    setHeaders(res, origin, route);
    if (req.method === "OPTIONS") {
      if (!allowedOrigin || !route.startsWith("/api/")) return deny(res);
      res.writeHead(204); res.end(); return;
    }
    if (!allowedOrigin) return deny(res);
    if ((route === "/ui" || route === "/") && req.method === "GET") {
      const fetchMode = String(req.headers["sec-fetch-mode"] || "").trim().toLowerCase();
      const fetchDest = String(req.headers["sec-fetch-dest"] || "").trim().toLowerCase();
      // Reject browser cross-origin fetch/XHR attempts to read /ui (Origin present + non-navigate)
      // and reject subresource loads (<img src>, <script src>, etc.) that could churn sessions.
      if ((origin && fetchMode && fetchMode !== "navigate") ||
          (fetchDest && !["document", "iframe", "empty"].includes(fetchDest)) ||
          (fetchDest === "empty" && origin)) {
        return deny(res, 403, "Direct frame navigation required");
      }
      // Never expose a provider-login ticket URL: native Providers uses
      // the OS file picker instead of navigating to a browser.
      if (uri.searchParams.has("ticket"))
        return deny(res, 410, "浏览器导入入口已废弃，请在 Magpie 内选择文件");
      const id = openSession();
      const source = await readFile(join(root, "dashboard.html"), "utf8");
      const html = source.replace("__GPTFREE_SESSION__", id)
        .replace("__GPTFREE_ENTRY_MODE__", "sidebar");
      // A sandboxed page has an opaque origin. Safari/WebKit does not
      // reliably resolve 'self' from one, so explicitly name the loopback
      // server as well. Magpie web expands 'self' to its protected page
      // service proxy URL in its own response policy.
      const local = "http://127.0.0.1:" + server.address().port;
      res.setHeader("Content-Security-Policy",
        "default-src 'none'; script-src 'self' " + local + "; " +
        "style-src 'self' " + local + " 'unsafe-inline'; " +
        "connect-src 'self' " + local + "; img-src 'self' " + local + " data:; " +
        "font-src 'self' " + local + "; base-uri 'none'; object-src 'none'; form-action 'none'");
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(html);
      return;
    }
    if (route === "/assets/app.js" || route === "/assets/style.css") {
      if (req.method !== "GET") return deny(res, 405, "Method not allowed");
      const file = route === "/assets/app.js" ? "app.js" : "style.css";
      res.writeHead(200, {
        "Content-Type": file.endsWith(".js") ?
          "text/javascript; charset=utf-8" : "text/css; charset=utf-8",
      });
      res.end(await readFile(join(root, file)));
      return;
    }
    if (!route.startsWith("/api/")) return deny(res, 404, "Not found");
    await loadSessions();
    const s = session(req);
    // A page open across a plugin-host restart resumes with a fresh session
    // instead of dead-ending on an error banner for the rest of the hour.
    if (!s) return deny(res, 403, "GUI session expired; reopen the plugin page");
    if (req.method === "POST" &&
        (!req.headers["content-type"]?.startsWith("application/json") ||
         origin !== "null"))
      return deny(res, 403, "Secure GUI request required");
    try {
      if (route === "/api/draft" && req.method === "GET") {
        prune();
        if (!pendingDraft || pendingDraft.expires <= clock()) {
          pendingDraft = null;
          return json(res, 200, { hasDraft: false });
        }
        const draft = pendingDraft;
        pendingDraft = null;
        return json(res, 200, {
          hasDraft: true,
          filename: draft.filename,
          text: draft.source,
          validCount: draft.validCount,
          errorCount: draft.errorCount,
        });
      }
      if (route === "/api/sync" && req.method === "POST") {
        if (!poolChange) return json(res, 200, { synced: false, connected: false, count: 0 });
        const updated = await poolChange({ force: true });
        return json(res, 200, {
          synced: true,
          connected: updated?.connected === true,
          count: Number(updated?.count || 0),
        });
      }
      if (route === "/api/preview" && req.method === "POST") {
        if (activeJob?.state === "running") return deny(res, 409, "An import is in progress");
        const data = await bodyJSON(req);
        if (typeof data?.text !== "string") return deny(res, 400, "请选择账号文件或输入账号列表");
        const parsed = parse(data.text);
        const summary = previewOf(parsed);
        s.draft = {
          source: data.text,
          expires: clock() + DRAFT_LIFETIME,
          count: parsed.accounts.length,
          invalid: parsed.errors.length,
        };
        s.job = null;
        return json(res, 200, { ...summary, expiresIn: DRAFT_LIFETIME / 1000 });
      }
      if (route === "/api/preview-zip" && req.method === "POST") {
        if (activeJob?.state === "running") return deny(res, 409, "An import is in progress");
        const data = await bodyJSON(req, MAX_ZIP_POST_BYTES, "ZIP 压缩包超过 2 MiB，请分批打包（单批最多 100 个）");
        const b64 = typeof data?.zipBase64 === "string" ? data.zipBase64.trim() : "";
        if (!b64 || !/^[A-Za-z0-9+/=\r\n]+$/.test(b64)) {
          return deny(res, 400, "无效的 ZIP 文件数据");
        }
        const zipBuf = Buffer.from(b64, "base64");
        let extracted;
        try {
          extracted = extractCredentialTextFromZip(zipBuf);
        } catch (err) {
          return deny(res, 422, String(err?.message || "ZIP 解压失败"));
        }
        const parsed = parse(extracted.text);
        const summary = previewOf(parsed);
        s.draft = {
          source: extracted.text,
          expires: clock() + DRAFT_LIFETIME,
          count: parsed.accounts.length,
          invalid: parsed.errors.length,
        };
        s.job = null;
        return json(res, 200, {
          ...summary,
          expiresIn: DRAFT_LIFETIME / 1000,
          extractedFiles: extracted.extractedFiles,
          skippedFiles: extracted.skippedFiles,
          skippedTxtFiles: extracted.skippedTxtFiles || 0,
          sourceKind: extracted.kind,
          sourceMode: "zip",
        });
      }
      if (route === "/api/start" && req.method === "POST") {
        const data = await bodyJSON(req);
        if (!s.draft || s.draft.expires <= clock())
          return deny(res, 410, "预览已过期，请重新选择账号文件或点击「检查账号格式」");
        const skipInvalid = data?.skipInvalid === true;
        if (!s.draft.count || (s.draft.invalid > 0 && !skipInvalid))
          return deny(res, 422, "请先修正账号格式错误，或勾选「跳过格式错误行，仅导入有效账号」");
        if (data?.consent !== true) return deny(res, 403, "Account ownership confirmation required");
        if ((data?.mode ?? "pool") !== "pool")
          return deny(res, 400, "已移除 Codex CLI 导入模式，请使用 GPT号池");
        const proxyCheck = await resolveRequestProxy(data?.proxy, { persist: true });
        if (proxyCheck.error) return deny(res, 400, proxyCheck.error);
        if (activeJob?.state === "running") return deny(res, 409, "Another import is running");
        const draft = s.draft;
        s.draft = null;
        pendingDraft = null;
        const controller = new AbortController();
        const job = {
          id: randomBytes(16).toString("hex"),
          state: "running", mode: "pool", started: clock(),
          total: draft.count, done: 0, added: 0, reused: 0,
          failed: 0, events: [], eventSeq: 0, controller, result: null,
          providerConnected: null, providerCount: null,
        };
        activeJob = job;
        recentJob = job;
        s.job = job;
        // Respond immediately. Account OAuth and browser work asynchronously.
        queueMicrotask(async () => {
          const coalescedSync = createCoalescedCaller(() => poolChange?.());
          try {
            const answer = await batch({
              file: "gui-upload",
              read: async () => draft.source,
              mode: job.mode,
              consent: true,
              skipInvalid,
              proxy: proxyCheck.proxy,
              signal: controller.signal,
              ...(statsStore !== undefined ? { statsStore: resolvedStatsTarget.statsStore } : {}),
              ...(statsFile !== undefined ? { statsFile: resolvedStatsTarget.statsFile } : {}),
              onProgress: (event) => {
                if (job.state !== "running" || controller.signal.aborted) return;
                if (["added", "token_reused", "failed"].includes(event.state)) job.done++;
                if (event.state === "added" || event.state === "token_reused") {
                  job.added++;
                  if (draft.count > 1 && job.added > 1 && poolChange) {
                    void coalescedSync.trigger();
                  }
                }
                if (event.state === "token_reused") job.reused++;
                if (event.state === "failed") job.failed++;
                job.events.push({ ...event, seq: ++job.eventSeq, at: clock() });
                if (job.events.length > 250) job.events.shift();
              },
            });
            await coalescedSync.wait();
            job.result = {
              total: answer.total,
              added: answer.added, reused: answer.reused,
              failed: answer.failed?.length || 0,
              duplicates: answer.duplicates || 0,
              invalid: answer.invalid?.length || 0,
            };
            job.added = answer.added;
            job.reused = answer.reused;
            job.failed = answer.failed?.length || 0;
            // Successful pool imports (or OAuth RT rotations persisted before verify)
            // must automatically connect all pooled accounts in Magpie Providers.
            if (job.mode === "pool" && (answer.added > 0 || answer.persistedCount > 0) && poolChange) {
              try {
                const updated = await poolChange();
                job.providerConnected = updated?.connected === true;
                job.providerCount = Number(updated?.count ?? answer.added);
                if (!job.providerConnected)
                  job.message = "账号已导入，但 Magpie 本地号池暂未连接，请检查本地存储状态";
              } catch {
                job.providerConnected = false;
                job.message = "账号已入池，但 Magpie Provider 状态同步失败；请重新打开插件查看";
              }
            }
            job.state = controller.signal.aborted ? "canceled" : "completed";
          } catch {
            await coalescedSync.wait();
            if (job.added > 0 && poolChange) {
              try {
                const partial = await poolChange();
                job.providerConnected = partial?.connected === true;
                job.providerCount = Number(partial?.count ?? job.added);
              } catch {}
            }
            job.state = controller.signal.aborted ? "canceled" : "error";
            job.message = controller.signal.aborted ?
              "导入已取消" : "导入进程遇到错误；请检查本机 Magpie 与网络/代理配置";
          } finally {
            if (activeJob === job) activeJob = null;
          }
        });
        return json(res, 202, { jobId: job.id, state: "running" });
      }
      if (route === "/api/status" && req.method === "GET") {
        // A new Magpie page session can resume the currently running job.
        // No secrets are in progress events, and the endpoint still requires
        // the page's random capability.
        if (!s.job && activeJob?.state === "running") s.job = activeJob;
        else if (!s.job && recentJob && clock() - recentJob.started < 30 * 60 * 1000)
          s.job = recentJob;
        const job = s.job;
        if (!job) return json(res, 200, { state: "idle" });
        return json(res, 200, {
          id: job.id, state: job.state, mode: job.mode,
          total: job.total, done: job.done, added: job.added,
          reused: job.reused, failed: job.failed,
          result: job.result, message: job.message || "",
          providerConnected: job.providerConnected, providerCount: job.providerCount ?? null,
          events: job.events,
        });
      }
      if (route === "/api/cancel" && req.method === "POST") {
        if (s.job?.state !== "running") return deny(res, 409, "No import in progress");
        s.job.controller.abort();
        return json(res, 200, { cancelRequested: true });
      }
      if (route === "/api/accounts" && req.method === "GET") {
        return json(res, 200, await buildAccountsSnapshot());
      }
      if (route === "/api/export/cpa" && req.method === "POST") {
        // The archive holds plaintext access tokens: write it atomically 0600
        // next to the vault, prune stale exports, and issue a one-shot download
        // token for remote/Docker browsers without putting credentials in JSON.
        let exportOpts = {};
        try { exportOpts = await bodyJSON(req); } catch {}
        const includeRefreshToken = exportOpts?.includeRefreshToken === true;
        const rows = await poolRead();
        const { zip, files, skipped, webOnly } = buildCpaZip(rows, {
          now: new Date(clock()),
          includeRefreshToken,
        });
        const dir = resolvedExportDir;
        await mkdir(dir, { recursive: true, mode: 0o700 });
        await cleanupOldExports(dir);
        const stamp = new Date(clock()).toISOString().replace(/[:.]/g, "-").slice(0, 19);
        const filename = `gptfree-cpa-${stamp}.zip`;
        const file = join(dir, filename);
        const tmp = join(dir, `.${filename}.${randomBytes(6).toString("hex")}.tmp`);
        try {
          await writeFile(tmp, zip, { mode: 0o600, flag: "wx" });
          await rename(tmp, file);
        } finally {
          await rm(tmp, { force: true }).catch(() => {});
        }
        const accounts = files.length - 1;
        pruneDownloads();
        let downloadToken = "";
        if (accounts > 0) {
          downloadToken = randomBytes(32).toString("hex");
          pendingDownloads.set(downloadToken, {
            file,
            filename,
            expires: clock() + DOWNLOAD_TOKEN_TTL_MS,
          });
        }
        return json(res, 200, {
          ok: true, path: file, filename, downloadToken, inDocker: isDockerContainer(),
          accounts, skipped, webOnly, bytes: zip.length,
          ...(accounts === 0 ? {
            warning: "号池里没有 CPA Codex 可用的账号：" +
              webOnly + " 个 Platform Web token 对 /codex/responses 返回 401，未导出",
          } : {}),
        });
      }
      if (route === "/api/export/cpa/download" && req.method === "GET") {
        pruneDownloads();
        const tok = String(uri.searchParams.get("token") || "").trim();
        if (!/^[0-9a-f]{64}$/.test(tok)) return deny(res, 404, "下载链接无效或已过期");
        const entry = pendingDownloads.get(tok);
        if (!entry || entry.expires <= clock()) {
          pendingDownloads.delete(tok);
          return deny(res, 404, "下载链接无效或已过期");
        }
        pendingDownloads.delete(tok);
        let data;
        try { data = await readFile(entry.file); }
        catch { return deny(res, 404, "导出文件不存在，请重新导出"); }
        res.writeHead(200, {
          "Content-Type": "application/zip",
          "Content-Disposition": `attachment; filename="${entry.filename}"`,
          "Content-Length": String(data.length),
        });
        res.end(data);
        return;
      }
      if (route === "/api/stats" && req.method === "GET") {
        const snap = await buildAccountsSnapshot();
        return json(res, 200, {
          total: snap.total,
          softCapPercent: snap.softCapPercent,
          stickySlots: snap.stickySlots,
          channelStats: snap.channelStats,
          proxyPoolEnabled: snap.proxyPoolEnabled,
          summary: snap.quotaStats,
          quotaStats: snap.quotaStats,
          accounts: snap.accounts,
        });
      }
      if (route === "/api/accounts/refresh" && req.method === "POST") {
        if (activeJob?.state === "running")
          return deny(res, 409, "批量导入正在运行，请等待完成后再检测刷新");
        const input = await bodyJSON(req);
        const proxyCheck = await resolveRequestProxy(input?.proxy, {
          persist: Boolean(typeof input?.proxy === "string" && input.proxy.trim()),
          clear: input?.clearProxy === true,
        });
        if (proxyCheck.error) return deny(res, 400, proxyCheck.error);
        const rows = await poolRead();
        const rowById = new Map();
        for (const r of rows) {
          const id = who(r.email);
          accountIds.set(id, r.email);
          rowById.set(id, r);
        }
        let targets;
        if (input?.abnormalOnly === true) {
          const preSnap = await buildAccountsSnapshot();
          const abnormalSlots = new Set(
            preSnap.accounts
              .filter((a) => a.tokenState !== "unexpired_unverified" || a.quotaStatus === "error" || a.quotaStatus === "unavailable" || a.quotaStatus === "needs_renew" || a.cooldownExpired)
              .map((a) => a.slotTag),
          );
          targets = rows.filter((r) => typeof r?.email === "string" && abnormalSlots.has(accountSlotTag(r.email)));
        } else if (input?.all === true) {
          targets = rows;
        } else if (Array.isArray(input?.ids) && input.ids.length > 0) {
          targets = input.ids.map((id) => rowById.get(String(id || ""))).filter(Boolean);
          if (!targets.length) return deny(res, 404, "Account not found; refresh list");
        } else if (typeof input?.id === "string" && input.id) {
          const target = rowById.get(input.id);
          if (!target) return deny(res, 404, "Account not found; refresh list");
          targets = [target];
        } else {
          return deny(res, 400, "请指定要检测刷新的账号");
        }
        const quotaOnly = input?.quotaOnly === true;
        const asyncMode = input?.async === true;
        // Do NOT abort bulk refresh when the HTTP response closes (e.g. Docker
        // reverse proxy 60s timeout or user switching sidebar tabs with keepAlive=false):
        // let the detached refresh run to completion and persist every result.
        const runRefreshWork = async () => {
          const results = await runBoundedOrdered(targets, REFRESH_CONCURRENCY, async (row) => {
            const refreshOpts = {
              proxy: proxyCheck.proxy,
              forceRenew: input?.force === true,
              allowTerminal: true,
            };
            if (refreshAccount === refreshPoolAccount) {
              refreshOpts.includeQuota = true;
              refreshOpts.quotaOnly = quotaOnly;
              if (resolvedStatsTarget.statsStore) refreshOpts.statsStore = resolvedStatsTarget.statsStore;
              if (resolvedStatsTarget.statsFile !== undefined) refreshOpts.statsFile = resolvedStatsTarget.statsFile;
              if (runWorker) refreshOpts.runWorker = runWorker;
            }
            const outcome = await refreshAccount(row, refreshOpts);
            return {
              id: who(row.email),
              email: safeAccountName(row.email),
              ok: outcome?.ok === true,
              status: outcome?.status || "failed",
              renewed: outcome?.renewed === true,
              tokenState: outcome?.tokenState || null,
              reason: outcome?.reason ? String(outcome.reason).slice(0, 180) : "",
              ...(outcome?.quotaOk !== undefined ? { quotaOk: outcome.quotaOk === true } : {}),
              ...(outcome?.imageQuota !== undefined ? { imageQuota: outcome.imageQuota } : {}),
              ...(outcome?.quotaResetAt !== undefined ? { quotaResetAt: outcome.quotaResetAt } : {}),
              ...(outcome?.planType !== undefined ? { planType: outcome.planType } : {}),
              ...(outcome?.quotaError ? { quotaError: sanitizeStatsMessage(outcome.quotaError) } : {}),
            };
          });
          let valid = 0, renewed = 0, failed = 0, quotaChecked = 0, quotaFailed = 0;
          for (const r of results) {
            if (r.status === "valid") valid++;
            else if (r.status === "renewed") renewed++;
            else failed++;
            if (r.quotaOk === true) quotaChecked++;
            else if (r.quotaOk === false) quotaFailed++;
          }
          let providerConnected = null;
          if ((renewed > 0 || (valid > 0 && !quotaOnly)) && poolChange) {
            try {
              const sync = await poolChange();
              providerConnected = sync?.connected === true;
            } catch {
              providerConnected = null;
            }
          }
          const snap = await buildAccountsSnapshot();
          return {
            total: results.length,
            valid, renewed, failed,
            quotaChecked, quotaFailed,
            providerConnected,
            quotaStats: snap.quotaStats,
            accounts: snap.accounts,
            results,
          };
        };
        if (asyncMode) {
          const jobId = randomBytes(8).toString("hex");
          const entry = {
            id: jobId,
            status: "running",
            total: targets.length,
            startedAt: new Date().toISOString(),
            finishedAt: null,
            result: null,
            error: null,
          };
          refreshJobs.set(jobId, entry);
          if (refreshJobs.size > 20) {
            const oldestKey = refreshJobs.keys().next().value;
            if (oldestKey) refreshJobs.delete(oldestKey);
          }
          runRefreshWork()
            .then((out) => {
              entry.status = "done";
              entry.finishedAt = new Date().toISOString();
              entry.result = out;
            })
            .catch((err) => {
              entry.status = "failed";
              entry.finishedAt = new Date().toISOString();
              entry.error = sanitizeStatsMessage(err?.message || "刷新任务失败");
            });
          return json(res, 202, { jobId, status: "running", total: targets.length });
        }
        const payload = await runRefreshWork();
        if (res.writableEnded) return;
        return json(res, 200, payload);
      }
      if (route === "/api/accounts/refresh/status" && req.method === "GET") {
        const jobId = String(uri.searchParams.get("jobId") || "").trim();
        const entry = jobId ? refreshJobs.get(jobId) : null;
        if (!entry) return deny(res, 404, "刷新任务不存在或已过期");
        return json(res, 200, {
          jobId: entry.id,
          status: entry.status,
          total: entry.total,
          startedAt: entry.startedAt,
          finishedAt: entry.finishedAt,
          ...(entry.result ? { result: entry.result } : {}),
          ...(entry.error ? { error: entry.error } : {}),
        });
      }
      if (route === "/api/settings" && req.method === "GET") {
        const settings = await readSettingsForGui();
        const savedProxy = await readSavedProxyForGui();
        return json(res, 200, {
          settings,
          strategies: ROTATION_STRATEGIES.map((id) => ({ id, ...STRATEGY_LABELS[id] })),
          sweep: sweepStatus(),
          proxyDisplay: sanitizeProxyForDisplay(savedProxy),
          hasSavedProxy: Boolean(savedProxy),
          headless: isHeadlessLinux(),
          inDocker: isDockerContainer(),
        });
      }
      if (route === "/api/settings" && req.method === "POST") {
        const input = await bodyJSON(req);
        if (input?.proxy !== undefined || input?.clearProxy === true) {
          const pCheck = await resolveRequestProxy(input?.proxy, {
            persist: true,
            clear: input?.clearProxy === true || input?.proxy === "",
          });
          if (pCheck.error) return deny(res, 400, pCheck.error);
        }
        const next = mergeSettings(await readSettingsForGui(), input);
        await writeSettingsForGui(next);
        // The rotation cache in codex-pool uses a short TTL; drop it so the
        // very next image request follows the new strategy.
        try { invalidateRotationCache?.(); } catch {}
        const savedProxy = await readSavedProxyForGui();
        return json(res, 200, {
          saved: true,
          settings: next,
          strategies: ROTATION_STRATEGIES.map((id) => ({ id, ...STRATEGY_LABELS[id] })),
          sweep: sweepStatus(),
          proxyDisplay: sanitizeProxyForDisplay(savedProxy),
          hasSavedProxy: Boolean(savedProxy),
          headless: isHeadlessLinux(),
          inDocker: isDockerContainer(),
        });
      }
      if (route === "/api/sweep/run" && req.method === "POST") {
        if (!sweepController) return deny(res, 409, "定时巡检未启动");
        if (sweepController.isRunning()) return deny(res, 409, "巡检正在进行中");
        const summary = await sweepController.runNow();
        const snap = await buildAccountsSnapshot();
        return json(res, 200, { ...summary, quotaStats: snap.quotaStats, accounts: snap.accounts });
      }
      if (route === "/api/logs" && req.method === "GET") {
        const limit = clampLogLimit(uri.searchParams.get("limit"));
        const events = await readEventLog(limit);
        return json(res, 200, { events, limit });
      }
      if (route === "/api/priority" && req.method === "POST") {
        const input = await bodyJSON(req);
        const email = accountIds.get(input?.id);
        if (!email) return deny(res, 404, "Account not found; refresh list");
        if (typeof input?.priority !== "boolean") return deny(res, 400, "缺少 priority 布尔参数");
        const slotTag = accountSlotTag(email);
        const current = await readSettingsForGui();
        const next = togglePrioritySlot(current, slotTag, input.priority);
        await writeSettingsForGui(next);
        try { invalidateRotationCache?.(); } catch {}
        return json(res, 200, {
          ok: true,
          id: input.id,
          slotTag,
          priority: input.priority,
          prioritySlots: next.rotation.prioritySlots,
          priorityCount: next.rotation.prioritySlots.length,
        });
      }
      if (route === "/api/oauth/start" && req.method === "POST") {
        const input = await bodyJSON(req);
        const proxyCheck = await resolveRequestProxy(input?.proxy, { persist: true });
        if (proxyCheck.error) return deny(res, 400, proxyCheck.error);
        cancelActiveOAuth();
        const flow = await oauthStart({
          proxy: proxyCheck.proxy,
          save: poolWrite,
          onComplete: async ({ record, planType } = {}) => {
            if (poolChange) {
              try { await poolChange(); } catch {}
            }
            if (record && typeof probeQuota === "function") {
              try {
                const probe = await probeQuota(record, {
                  proxy: proxyCheck.proxy,
                  ...resolvedStatsTarget,
                  signal: AbortSignal.timeout(12_000),
                });
                if (probe?.ok) {
                  return {
                    imageQuota: typeof probe.imageQuota === "number" ? probe.imageQuota : (probe.rateLimited ? 0 : null),
                    planType: probe.planType || planType || null,
                    quotaChecked: true,
                  };
                }
              } catch {}
            }
            return {};
          },
        });
        activeOAuth = flow;
        return json(res, 200, {
          active: true,
          headless: isHeadlessLinux(),
          inDocker: isDockerContainer(),
          ...flow.status(),
        });
      }
      if (route === "/api/oauth/status" && req.method === "GET") {
        const envFlags = { headless: isHeadlessLinux(), inDocker: isDockerContainer() };
        if (!activeOAuth) return json(res, 200, { active: false, state: "idle", ...envFlags });
        const st = activeOAuth.status();
        return json(res, 200, { active: st.state === "waiting" || st.state === "exchanging", ...envFlags, ...st });
      }
      if (route === "/api/oauth/open" && req.method === "POST") {
        if (!activeOAuth) return deny(res, 409, "当前没有进行中的网页授权会话，请先生成授权链接");
        const st = activeOAuth.status();
        if (st.state !== "waiting") return deny(res, 409, "当前网页授权会话已结束，请重新生成授权链接");
        try {
          openUrl(st.url);
          return json(res, 200, { opened: true });
        } catch (err) {
          return deny(res, 400, err?.message || "无法自动打开浏览器，请复制链接手动打开");
        }
      }
      if (route === "/api/oauth/callback" && req.method === "POST") {
        if (!activeOAuth) return deny(res, 409, "当前没有等待回调的网页授权会话，请先生成授权链接");
        const input = await bodyJSON(req);
        const raw = typeof input?.callbackUrl === "string" ? input.callbackUrl : "";
        const result = await activeOAuth.submitCallback(raw);
        return json(res, 200, { active: false, ...result });
      }
      if (route === "/api/oauth/cancel" && req.method === "POST") {
        cancelActiveOAuth();
        return json(res, 200, { active: false, state: "canceled" });
      }
      if (route === "/api/accounts/ping" && req.method === "POST") {
        const input = await bodyJSON(req);
        const proxyCheck = await resolveRequestProxy(input?.proxy);
        if (proxyCheck.error) return deny(res, 400, proxyCheck.error);
        const rows = await poolRead();
        if (!rows.length) return deny(res, 409, "号池暂无账号，请先导入账号后再测速");
        let preferredSlot = "";
        let targetChannel = "auto";
        let targetRows = rows;
        if (typeof input?.id === "string" && input.id) {
          const found = rows.find((r) => typeof r?.email === "string" && who(r.email) === input.id);
          if (!found) return deny(res, 404, "Account not found; refresh list");
          preferredSlot = accountSlotTag(found.email);
          targetChannel = isWebOnlyToken(found.accessToken) ? "web" : "codex";
          // Single-account ping MUST isolate that exact account so a broken slot
          // never silently fails over to a healthy sibling and reports a false pass.
          targetRows = [found];
        } else {
          const hasCodex = rows.some((r) => r?.accessToken && !isWebOnlyToken(r.accessToken));
          targetChannel = hasCodex ? "codex" : "web";
        }
        const discoveredCodex = getKnownCodexModels();
        const model = targetChannel === "codex"
          ? (discoveredCodex[0] || "gpt-5.4")
          : DEFAULT_WEB_TEXT_MODEL;
        const startedAt = Date.now();
        let ttftMs = null;
        let previewText = "";
        const pingAbort = AbortSignal.timeout(25_000);
        const pingRes = await poolFetch(`${CODEX_BASE}/responses`, {
          method: "POST",
          signal: pingAbort,
          body: JSON.stringify({
            model,
            input: "Reply with the single word Pong.",
            stream: true,
          }),
        }, {
          read: async () => targetRows,
          preferredSlot,
          respectPoolRotation: !input?.id,
          proxy: proxyCheck.proxy,
          ...(fetcher ? { fetcher } : {}),
          ...(webTextRunner ? { webTextRunner } : {}),
          ...(statsStore !== undefined ? { statsStore: resolvedStatsTarget.statsStore } : {}),
          ...(statsFile !== undefined ? { statsFile: resolvedStatsTarget.statsFile } : {}),
        });
        if (!pingRes.ok) {
          let errMsg = `HTTP ${pingRes.status}`;
          try {
            const errJson = await pingRes.json();
            if (errJson?.error?.message) errMsg = sanitizeStatsMessage(errJson.error.message, 140);
          } catch {}
          return json(res, 200, {
            ok: false,
            status: pingRes.status,
            channel: targetChannel,
            model,
            totalMs: Date.now() - startedAt,
            error: errMsg,
          });
        }
        if (pingRes.body && typeof pingRes.body.getReader === "function") {
          const reader = pingRes.body.getReader();
          const decoder = new TextDecoder();
          let buf = "";
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            buf += decoder.decode(value, { stream: true });
            if (ttftMs === null && buf.includes("output_text.delta")) {
              ttftMs = Date.now() - startedAt;
            }
            const deltaMatches = buf.matchAll(/"delta":"([^"]*)"/g);
            let combined = "";
            for (const m of deltaMatches) combined += m[1];
            if (combined) previewText = combined.slice(0, 32);
            if (ttftMs !== null && (previewText.length >= 4 || buf.includes("response.completed"))) {
              try { await reader.cancel(); } catch {}
              break;
            }
          }
        }
        const totalMs = Date.now() - startedAt;
        if (ttftMs === null) ttftMs = totalMs;
        const snap = await buildAccountsSnapshot();
        return json(res, 200, {
          ok: true,
          channel: targetChannel,
          model,
          ttftMs,
          totalMs,
          reply: sanitizeStatsMessage(previewText || "Pong", 32),
          stickySlots: snap.stickySlots,
        });
      }
      if (route === "/api/remove-batch" && req.method === "POST") {
        const input = await bodyJSON(req);
        const snap = await buildAccountsSnapshot();
        const rows = await poolRead();
        const emailById = new Map();
        const rowById = new Map();
        for (const r of rows) {
          if (typeof r?.email === "string") {
            const id = who(r.email);
            emailById.set(id, r.email);
            rowById.set(id, r);
          }
        }
        const toRemoveEmails = [];
        if (input?.mode === "invalid") {
          for (const a of snap.accounts) {
            const rawRow = rowById.get(a.id);
            const unrenewableExpired = a.tokenState === "expired" && !rawRow?.password && !rawRow?.refreshToken;
            const permanentAuthFail = a.tokenState === "expired" &&
              /授权已过期或失效|invalid_grant|缺少 refresh_token/i.test(String(a.quotaError || ""));
            const terminalDead = Boolean(rawRow?.terminalError || a.terminalError);
            if (
              terminalDead ||
              a.tokenState === "missing" ||
              a.tokenState === "invalid" ||
              a.quotaStatus === "unavailable" ||
              unrenewableExpired ||
              permanentAuthFail
            ) {
              const email = emailById.get(a.id);
              if (email) toRemoveEmails.push(email);
            }
          }
        } else if (Array.isArray(input?.ids)) {
          for (const rawId of input.ids) {
            const email = emailById.get(String(rawId || ""));
            if (email) toRemoveEmails.push(email);
          }
        } else {
          return deny(res, 400, "请指定要批量移除的账号或清理模式");
        }
        if (!toRemoveEmails.length) {
          return json(res, 200, { removed: 0, remaining: rows.length, providerConnected: rows.length > 0 });
        }
        if (typeof poolRemoveMany === "function") {
          await poolRemoveMany(toRemoveEmails);
        } else if (poolRemove === removePool && poolRead === listPool) {
          await removeManyPool(toRemoveEmails);
        } else {
          for (const email of toRemoveEmails) await poolRemove(email);
        }
        let curSettings = await readSettingsForGui();
        let priorityChanged = false;
        for (const email of toRemoveEmails) {
          const slotTag = accountSlotTag(email);
          await removeAccountStats(email, resolvedStatsTarget).catch(() => {});
          if (curSettings.rotation.prioritySlots.includes(slotTag)) {
            curSettings = togglePrioritySlot(curSettings, slotTag, false);
            priorityChanged = true;
          }
        }
        if (priorityChanged) {
          await writeSettingsForGui(curSettings).catch(() => {});
          try { invalidateRotationCache?.(); } catch {}
        }
        let providerConnected = null;
        let connectionError = false;
        if (poolChange) {
          try {
            const sync = await poolChange();
            providerConnected = sync?.connected === true;
          } catch {
            connectionError = true;
          }
        }
        const afterSnap = await buildAccountsSnapshot();
        return json(res, 200, {
          removed: toRemoveEmails.length,
          remaining: afterSnap.total,
          providerConnected,
          connectionError,
          accounts: afterSnap.accounts,
          channelStats: afterSnap.channelStats,
          quotaStats: afterSnap.quotaStats,
        });
      }
      if (route === "/api/proxy-pool" && req.method === "GET") {
        return json(res, 200, await buildProxyPoolSnapshot());
      }
      if (route === "/api/proxy-pool/settings" && req.method === "POST") {
        const input = await bodyJSON(req);
        const cur = await readProxyPoolForGui();
        const nextEnabled = typeof input?.enabled === "boolean" ? input.enabled : cur.enabled;
        let manualProxies = cur.manualProxies;
        if (typeof input?.removeManualId === "string" && input.removeManualId.trim()) {
          const targetId = input.removeManualId.trim();
          manualProxies = cur.manualProxies.filter((m) => m.id !== targetId);
        } else if (typeof input?.manualText === "string") {
          const isAppend = input?.manualMode === "append";
          const parsed = parseManualProxyLines(input.manualText, {
            startIndex: isAppend ? cur.manualProxies.length : 0,
          });
          if (parsed.errors.length > 0) {
            return deny(res, 400, `手动代理列表第 ${parsed.errors[0].line} 行有误：${parsed.errors[0].reason}`);
          }
          if (isAppend) {
            const seenUrls = new Set(cur.manualProxies.map((m) => m.url));
            manualProxies = [...cur.manualProxies];
            for (const entry of parsed.entries) {
              if (!seenUrls.has(entry.url)) {
                seenUrls.add(entry.url);
                manualProxies.push(entry);
              }
            }
          } else {
            manualProxies = parsed.entries;
          }
        } else if (Array.isArray(input?.manualProxies)) {
          manualProxies = input.manualProxies;
        }

        const subIn = input?.subscription && typeof input.subscription === "object" ? input.subscription : {};
        const nextSubEnabled = typeof subIn.enabled === "boolean" ? subIn.enabled : cur.subscription.enabled;
        let nextSubUrl = cur.subscription.url;
        if (subIn.clearUrl === true) {
          nextSubUrl = "";
        } else if (typeof subIn.url === "string") {
          const trimmed = subIn.url.trim();
          if (trimmed) {
            const urlCheck = validateSubscriptionUrl(trimmed);
            if (urlCheck.error) return deny(res, 400, urlCheck.error);
            nextSubUrl = urlCheck.url;
          }
        }
        let nextFetchProxy = cur.subscription.fetchProxy;
        if (subIn.clearFetchProxy === true) {
          nextFetchProxy = "";
        } else if (typeof subIn.fetchProxy === "string") {
          const fp = subIn.fetchProxy.trim();
          if (fp) {
            const check = validateProxyUrl(fp);
            if (check.error) return deny(res, 400, `拉取订阅用代理无效：${check.error}`);
            nextFetchProxy = check.proxy;
          }
        }
        let nextMihomoBin = cur.subscription.mihomoBin;
        if (typeof subIn.mihomoBin === "string") {
          const binCheck = validateMihomoBinPath(subIn.mihomoBin);
          if (binCheck.error) return deny(res, 400, binCheck.error);
          nextMihomoBin = binCheck.path;
        }
        let nextDownloadMirror = cur.subscription.downloadMirror;
        if (typeof subIn.downloadMirror === "string") {
          const mirrorCheck = validateMirrorPrefixUrl(subIn.downloadMirror);
          if (mirrorCheck.error) return deny(res, 400, mirrorCheck.error);
          nextDownloadMirror = mirrorCheck.url;
        }

        const saved = await writeProxyPoolForGui({
          enabled: nextEnabled,
          manualProxies,
          subscription: {
            enabled: nextSubEnabled,
            url: nextSubUrl,
            ...(typeof subIn.userAgent === "string" ? { userAgent: subIn.userAgent } : {}),
            fetchProxy: nextFetchProxy,
            ...(typeof subIn.includePattern === "string" ? { includePattern: subIn.includePattern } : {}),
            ...(typeof subIn.excludePattern === "string" ? { excludePattern: subIn.excludePattern } : {}),
            ...(subIn.maxNodes !== undefined ? { maxNodes: subIn.maxNodes } : {}),
            ...(subIn.basePort !== undefined ? { basePort: subIn.basePort } : {}),
            mihomoBin: nextMihomoBin,
            downloadMirror: nextDownloadMirror,
          },
        });

        let warning = "";
        if (resolvedProxyPoolRoot) {
          if (!saved.enabled || !saved.subscription.enabled) {
            await stopMihomo({ root: resolvedProxyPoolRoot });
          } else if (saved.subscription.nodes.length > 0) {
            try {
              await startOrReloadMihomo({
                root: resolvedProxyPoolRoot,
                config: saved,
                ...(mihomoSpawn ? { spawnImpl: mihomoSpawn } : {}),
              });
            } catch (err) {
              warning = sanitizeMihomoLog(err?.message || "Mihomo 启动失败");
              await writeProxyPoolForGui({ subscription: { lastError: warning.slice(0, 220) } });
            }
          }
        }
        return json(res, 200, {
          ok: true,
          ...(warning ? { warning } : {}),
          ...(await buildProxyPoolSnapshot()),
        });
      }
      if (route === "/api/proxy-pool/mihomo/download" && req.method === "POST") {
        if (!resolvedProxyPoolRoot) return deny(res, 400, "内存测试模式不支持下载 Mihomo 二进制");
        const input = await bodyJSON(req);
        const cur = await readProxyPoolForGui();
        const rawMirror = typeof input?.mirror === "string" ? input.mirror.trim() : cur.subscription.downloadMirror;
        const mirrorCheck = validateMirrorPrefixUrl(rawMirror);
        if (mirrorCheck.error) return deny(res, 400, mirrorCheck.error);
        const rawProxy = typeof input?.proxy === "string" && input.proxy.trim()
          ? input.proxy.trim()
          : cur.subscription.fetchProxy;
        const proxyCheck = validateProxyUrl(rawProxy);
        if (proxyCheck.error) return deny(res, 400, proxyCheck.error);
        try {
          const dl = await downloadMihomoBinary({
            root: resolvedProxyPoolRoot,
            mirror: mirrorCheck.url,
            proxy: proxyCheck.proxy,
          });
          return json(res, 200, {
            ok: true,
            download: dl,
            ...(await buildProxyPoolSnapshot()),
          });
        } catch (err) {
          return deny(res, 422, sanitizeMihomoLog(err?.message || "下载 Mihomo 核心失败"));
        }
      }
      if (route === "/api/proxy-pool/subscription/refresh" && req.method === "POST") {
        if (!resolvedProxyPoolRoot) return deny(res, 400, "内存测试模式不支持托管订阅刷新");
        const input = await bodyJSON(req);
        const subPatch = {};
        if (typeof input?.url === "string" && input.url.trim()) {
          const check = validateSubscriptionUrl(input.url.trim());
          if (check.error) return deny(res, 400, check.error);
          subPatch.url = check.url;
        }
        if (input?.clearFetchProxy === true) {
          subPatch.fetchProxy = "";
        } else if (typeof input?.fetchProxy === "string" && input.fetchProxy.trim()) {
          const fpCheck = validateProxyUrl(input.fetchProxy.trim());
          if (fpCheck.error) return deny(res, 400, `拉取订阅用代理无效：${fpCheck.error}`);
          subPatch.fetchProxy = fpCheck.proxy;
        }
        if (typeof input?.mihomoBin === "string") {
          const binCheck = validateMihomoBinPath(input.mihomoBin);
          if (binCheck.error) return deny(res, 400, binCheck.error);
          subPatch.mihomoBin = binCheck.path;
        }
        if (typeof input?.downloadMirror === "string") {
          const mirrorCheck = validateMirrorPrefixUrl(input.downloadMirror);
          if (mirrorCheck.error) return deny(res, 400, mirrorCheck.error);
          subPatch.downloadMirror = mirrorCheck.url;
        }
        if (typeof input?.includePattern === "string") subPatch.includePattern = input.includePattern;
        if (typeof input?.excludePattern === "string") subPatch.excludePattern = input.excludePattern;
        if (input?.maxNodes !== undefined) subPatch.maxNodes = input.maxNodes;
        if (Object.keys(subPatch).length > 0) {
          await writeProxyPoolForGui({ subscription: subPatch });
        }
        try {
          const refreshed = await refreshSubscription({
            root: resolvedProxyPoolRoot,
            ...(subscriptionFetcher ? { fetcher: subscriptionFetcher } : {}),
            ...(mihomoSpawn ? { spawnImpl: mihomoSpawn } : {}),
          });
          return json(res, 200, {
            ok: true,
            refreshed,
            ...(await buildProxyPoolSnapshot()),
          });
        } catch (err) {
          return deny(res, 422, sanitizeMihomoLog(err?.message || "刷新订阅失败"));
        }
      }
      if (route === "/api/proxy-pool/test" && req.method === "POST") {
        const input = await bodyJSON(req);
        const cfg = await readProxyPoolForGui();
        const runtime = resolvedProxyPoolRoot
          ? getMihomoRuntimeState({ root: resolvedProxyPoolRoot })
          : { running: false, nodes: [] };
        const scope = String(input?.scope || "all");
        const endpoints = [];
        if (scope === "all" || scope === "manual") {
          for (const m of cfg.manualProxies) {
            endpoints.push({ key: `manual:${m.id}`, label: m.label, kind: "manual", proxyUrl: m.url });
          }
        }
        if ((scope === "all" || scope === "subscription") && runtime.running) {
          for (const n of runtime.nodes) {
            endpoints.push({ key: `node:${n.name}`, label: n.name, kind: "subscription", proxyUrl: n.proxyUrl });
          }
        }
        if (!endpoints.length) {
          return deny(res, 400, "当前没有可测活的代理出口（请先添加手动代理或启动订阅转换）");
        }
        const results = await testProxyEndpoints(endpoints, {
          ...(proxyPoolTestFetcher ? { fetcher: proxyPoolTestFetcher } : {}),
        });
        const uniqueIps = new Set(results.filter((r) => r.ok && r.ipHash).map((r) => r.ipHash)).size;
        return json(res, 200, {
          ok: true,
          tested: results.length,
          passed: results.filter((r) => r.ok).length,
          uniqueExitIps: uniqueIps,
          results,
        });
      }
      if (route === "/api/proxy-pool/assign" && req.method === "POST") {
        const input = await bodyJSON(req);
        const cfg = await readProxyPoolForGui();
        const rows = await poolRead();

        // Single-account manual rebind
        if (typeof input?.id === "string" && input.id) {
          let email = accountIds.get(input.id);
          if (!email) {
            const hit = rows.find((r) => typeof r?.email === "string" && who(r.email) === input.id);
            email = hit?.email || "";
          }
          if (!email) return deny(res, 404, "Account not found; refresh list");
          const mode = String(input.mode || "global");
          let patch;
          if (mode === "global") {
            patch = { email, proxy: "", proxyNode: "" };
          } else if (mode === "subscription") {
            const nodeName = String(input.node || "").trim();
            if (!nodeName) return deny(res, 400, "请选择要绑定的订阅节点");
            patch = { email, proxy: "", proxyNode: nodeName };
          } else if (mode === "manual") {
            let proxyUrl = "";
            if (typeof input.manualId === "string" && input.manualId) {
              const found = cfg.manualProxies.find((m) => m.id === input.manualId);
              if (!found) return deny(res, 404, "未找到指定的手动代理条目");
              proxyUrl = found.url;
            } else if (typeof input.proxy === "string" && input.proxy.trim()) {
              const check = validateProxyUrl(input.proxy);
              if (check.error) return deny(res, 400, check.error);
              proxyUrl = check.proxy;
            } else {
              return deny(res, 400, "请指定要绑定的手动代理");
            }
            patch = { email, proxy: proxyUrl, proxyNode: "" };
          } else {
            return deny(res, 400, "无效的代理绑定模式");
          }
          const resUp = await updateProxiesInPool([patch]);
          return json(res, 200, {
            ok: true,
            updated: resUp.updated,
            ...(await buildProxyPoolSnapshot()),
          });
        }

        // Batch clear bindings
        if (input?.clearAll === true) {
          const patches = rows
            .filter((r) => typeof r?.email === "string")
            .map((r) => ({ email: r.email, proxy: "", proxyNode: "" }));
          const resUp = await updateProxiesInPool(patches);
          return json(res, 200, {
            ok: true,
            updated: resUp.updated,
            ...(await buildProxyPoolSnapshot()),
          });
        }

        // Batch balanced auto-assignment
        if (input?.autoAssign === true) {
          const source = String(input.source || "all");
          const onlyUnassigned = input.onlyUnassigned !== false;
          const runtime = resolvedProxyPoolRoot
            ? getMihomoRuntimeState({ root: resolvedProxyPoolRoot })
            : { running: false, nodes: [] };
          const candidates = [];
          if (source === "all" || source === "manual") {
            for (const m of cfg.manualProxies) {
              candidates.push({ kind: "manual", url: m.url });
            }
          }
          if (source === "all" || source === "subscription") {
            if (cfg.subscription?.enabled) {
              const subNodes = runtime.running && runtime.nodes.length ? runtime.nodes : cfg.subscription.nodes;
              for (const n of subNodes) {
                candidates.push({ kind: "subscription", node: n.name });
              }
            } else if (source === "subscription") {
              return deny(res, 400, "请先开启「订阅转换」开关并拉取节点后再分配订阅节点");
            }
          }
          if (!candidates.length) {
            return deny(res, 400, "所选代理池为空，请先添加手动代理或拉取订阅节点");
          }
          const plan = buildAutoAssignPlan(rows, candidates, { onlyUnassigned });
          const resUp = await updateProxiesInPool(plan);
          return json(res, 200, {
            ok: true,
            updated: resUp.updated,
            candidateCount: candidates.length,
            ...(await buildProxyPoolSnapshot()),
          });
        }

        return deny(res, 400, "请指定要执行的代理分配操作");
      }
      if (route === "/api/remove" && req.method === "POST") {
        const input = await bodyJSON(req);
        const email = accountIds.get(input?.id);
        if (!email) return deny(res, 404, "Account not found; refresh list");
        const slotTag = accountSlotTag(email);
        await poolRemove(email);
        await removeAccountStats(email, resolvedStatsTarget).catch(() => {});
        const curSettings = await readSettingsForGui();
        if (curSettings.rotation.prioritySlots.includes(slotTag)) {
          await writeSettingsForGui(togglePrioritySlot(curSettings, slotTag, false)).catch(() => {});
          try { invalidateRotationCache?.(); } catch {}
        }
        accountIds.delete(input.id);
        // Removing the last account must sign out the linked provider too;
        // removing one of several must leave the pool connected.
        let providerConnected = null;
        let connectionError = false;
        if (poolChange) {
          try {
            const sync = await poolChange();
            providerConnected = sync?.connected === true;
          } catch {
            connectionError = true;
          }
        }
        return json(res, 200, { removed: true, providerConnected, connectionError });
      }
      return deny(res, 404, "Not found");
    } catch (err) {
      const status = Number.isInteger(err?.status) ? err.status : 422;
      // Never relay raw upstream/FS exceptions: they may expose credentials.
      const message = err?.status ? err.message :
        (route === "/api/preview" || route === "/api/preview-zip")
          ? "账号校验失败；请检查 TXT/JSON/ZIP 格式、大小和账号数量（单批最多 100 个）"
          : "操作失败；请检查账号池文件权限或本地服务";
      json(res, status, { error: message });
    }
  });
  return {
    server, sessions,
    setOnPoolChange(callback) { poolChange = callback; },
    async stageDraft(file) {
      let source;
      try {
        if (/\.zip$/i.test(file)) {
          source = extractCredentialTextFromZip(await readFile(file)).text;
        } else {
          source = await readFile(file, "utf8");
        }
      } catch (err) {
        if (/\.zip$/i.test(file) && err?.message) throw err;
        throw new Error("无法读取选中的账号文件");
      }
      const parsed = parse(source);
      const filename = basename(file);
      stagePendingDraft(source, { filename, parsed });
      return {
        filename,
        count: parsed.accounts.length,
        errors: parsed.errors.length,
        firstError: parsed.errors[0] || null,
      };
    },
    /**
     * Providers -> GPTFree calls an OS-native file dialog, then imports in
     * the plugin host. No web page is opened. The progress is visible in
     * the SAME Magpie sidebar GUI, through /api/status.
     *
     * The sign-in returns on FIRST successful account; the rest can keep
     * importing in the background. The hook never returns a credential.
     */
    async startNativeImport(file, { signal, mode = "pool", skipInvalid = false, onFirstAccount = null } = {}) {
      if (mode !== "pool") throw new Error("Providers 入口仅支持独立 Token 号池");
      if (activeJob?.state === "running") throw new Error("已有批量导入任务正在运行，请在左侧菜单「GPT号池」页面查看进度");
      // Validate before launching any browser or calling upstream.
      let source;
      try {
        if (/\.zip$/i.test(file)) {
          source = extractCredentialTextFromZip(await readFile(file)).text;
        } else {
          source = await readFile(file, "utf8");
        }
      } catch (err) {
        if (/\.zip$/i.test(file) && err?.message) throw err;
        throw new Error("无法读取选中的账号文件");
      }
      const parsed = parse(source);
      const filename = basename(file);
      if (parsed.accounts.length === 0 || (parsed.errors.length > 0 && !skipInvalid)) {
        stagePendingDraft(source, { filename, parsed });
        const firstErr = parsed.errors[0];
        const detail = firstErr ? `（第 ${firstErr.line} 行：${firstErr.reason}）` : "";
        throw new Error(
          parsed.errors.length > 0
            ? `账号 TXT 格式不正确，共 ${parsed.errors.length} 行错误${detail}；已自动暂存到左侧菜单「GPT号池」文本框，打开即可编辑或跳过错误行导入`
            : "账号 TXT 格式无效或为空，已预加载到左侧菜单「GPT号池」文本框检查"
        );
      }
      pendingDraft = null;
      const controller = new AbortController();
      const onAbort = () => controller.abort();
      signal?.addEventListener("abort", onAbort, { once: true });
      if (signal?.aborted) controller.abort();
      const job = {
        id: randomBytes(16).toString("hex"),
        state: "running", mode: "pool", started: clock(),
        total: parsed.accounts.length, done: 0, added: 0,
        reused: 0, failed: 0, events: [], eventSeq: 0,
        controller, result: null, providerConnected: null, providerCount: null,
      };
      activeJob = job;
      recentJob = job;
      let resolveFirst;
      const first = new Promise(resolve => { resolveFirst = resolve; });
      let settled = false;
      const settleFirst = (result) => {
        if (settled) return;
        settled = true;
        resolveFirst(result);
      };
      queueMicrotask(async () => {
        const coalescedSync = createCoalescedCaller(() => poolChange?.());
        try {
          const savedProxy = await readSavedProxyForGui();
          const answer = await batch({
            file, mode: "pool", consent: true, skipInvalid,
            ...(savedProxy ? { proxy: savedProxy } : {}),
            signal: controller.signal, read: async () => source,
            ...(statsStore !== undefined ? { statsStore: resolvedStatsTarget.statsStore } : {}),
            ...(statsFile !== undefined ? { statsFile: resolvedStatsTarget.statsFile } : {}),
            onProgress: (event) => {
              if (job.state !== "running") return;
              if (["added", "token_reused", "failed"].includes(event.state)) job.done++;
              if (["added", "token_reused"].includes(event.state)) {
                job.added++;
                const slotTag = typeof event.slotTag === "string" ? event.slotTag : "";
                const label = typeof event.accountLabel === "string" ? event.accountLabel :
                  typeof event.email === "string" ? event.email : "";
                if (!settled) {
                  try { onFirstAccount?.({ slotTag, label }); } catch {}
                  // The provider can be signed in now; no second login step.
                  settleFirst({ ok: true, slotTag, label });
                } else if (parsed.accounts.length > 1 && poolChange) {
                  void coalescedSync.trigger();
                }
              }
              if (event.state === "token_reused") job.reused++;
              if (event.state === "failed") job.failed++;
              job.events.push({ ...event, seq: ++job.eventSeq, at: clock() });
              if (job.events.length > 250) job.events.shift();
            },
          });
          await coalescedSync.wait();
          job.result = {
            total: answer.total, added: answer.added, reused: answer.reused,
            failed: answer.failed?.length || 0, duplicates: answer.duplicates || 0,
            invalid: answer.invalid?.length || 0,
          };
          job.added = answer.added;
          job.reused = answer.reused;
          job.failed = answer.failed?.length || 0;
          if ((answer.added > 0 || answer.persistedCount > 0) && poolChange) {
            try {
              const linked = await poolChange();
              job.providerConnected = linked?.connected === true;
              job.providerCount = Number(linked?.count ?? answer.added);
            } catch { job.providerConnected = false; }
          }
          settleFirst(answer.added ? { ok: true } : {
            ok: false, error: "没有账号成功入池；请在左侧菜单「GPT号池」页面查看失败原因",
          });
          job.state = controller.signal.aborted ? "canceled" : "completed";
        } catch {
          await coalescedSync.wait();
          if (job.added > 0 && poolChange) {
            try {
              const linked = await poolChange();
              job.providerConnected = linked?.connected === true;
              job.providerCount = Number(linked?.count ?? job.added);
            } catch {}
          }
          settleFirst({ ok: false, error: controller.signal.aborted ?
            "批量导入已取消" : "导入失败，请在左侧菜单「GPT号池」页面查看详情" });
          job.state = controller.signal.aborted ? "canceled" : "error";
          job.message = controller.signal.aborted ? "已取消" : "账号导入任务失败";
        } finally {
          signal?.removeEventListener("abort", onAbort);
          source = "";
          if (activeJob === job) activeJob = null;
        }
      });
      return { jobId: job.id, first, cancel: () => controller.abort() };
    },
    async listen() {
      // A non-loopback bind would expose password/TOTP import to the LAN.
      if (bind !== "127.0.0.1") throw new Error("GUI service can only bind 127.0.0.1");
      await new Promise((resolve, reject) => {
        const onListening = () => { server.off("error", failed); resolve(); };
        const failed = (e) => { server.off("listening", onListening); reject(e); };
        server.once("error", failed);
        server.once("listening", onListening);
        server.listen(port, bind);
      });
      // The sweep only starts once the service is actually serving, so a host
      // restart that fails to bind does not leave a timer behind.
      startSweeper();
      // Opt-in Mihomo sidecar auto-resume only when the user explicitly enabled
      // both switches and saved a subscription (never in unit tests).
      if (resolvedProxyPoolRoot && !process.env.NODE_TEST_CONTEXT) {
        void (async () => {
          try {
            const cfg = await readProxyPoolConfig({ root: resolvedProxyPoolRoot });
            if (cfg.enabled && cfg.subscription.enabled && cfg.subscription.nodes.length > 0) {
              await startOrReloadMihomo({ root: resolvedProxyPoolRoot, config: cfg });
            } else {
              await stopMihomo({ root: resolvedProxyPoolRoot });
            }
          } catch (err) {
            await writeProxyPoolConfig({
              subscription: { lastError: String(err?.message || "启动 Mihomo 失败").slice(0, 220) },
            }, { root: resolvedProxyPoolRoot }).catch(() => {});
          }
        })();
      }
      return server.address();
    },
    async close() {
      stopSweeper();
      cancelActiveOAuth();
      pendingDownloads.clear();
      for (const s of sessions.values()) s.job?.controller?.abort();
      closeImageWorkerPool();
      closeTextWorkerPool();
      if (resolvedProxyPoolRoot) {
        await stopMihomo({ root: resolvedProxyPoolRoot }).catch(() => {});
      }
      if (server.listening) {
        await new Promise((resolve) => server.close(resolve));
      }
      await savingSessions.catch(() => {});
    },
    get listening() { return server.listening; },
  };
}

/**
 * A Magpie plugin-host restart starts the new host while the previous one is
 * still shutting down, so the GUI port is briefly held by the old host. A
 * single bind attempt lost that race and left the sidebar page answering
 * "connection refused" (502) until the next restart. Keep retrying a busy
 * port for a bounded window; every caller shares the one attempt in flight.
 */
export const GUI_BIND_RETRY_MS = 30_000;
const GUI_BIND_RETRY_EVERY_MS = 250;

let activeService;
let starting;
let startingPort = null;
export async function startGuiServer({
  port = GUI_PORT, onPoolChange = null,
  retryFor = GUI_BIND_RETRY_MS, retryEvery = GUI_BIND_RETRY_EVERY_MS,
} = {}) {
  if (activeService?.listening && activeService.server.address()?.port === port) {
    if (onPoolChange) activeService.setOnPoolChange(onPoolChange);
    return activeService;
  }
  if (starting && startingPort === port) {
    const service = await starting;
    if (onPoolChange) service.setOnPoolChange(onPoolChange);
    return service;
  }
  startingPort = port;
  const currentAttempt = (async () => {
    const service = createGuiService({ port, onPoolChange });
    const deadline = Date.now() + retryFor;
    for (;;) {
      try {
        await service.listen();
        activeService = service;
        return service;
      } catch (err) {
        if (err?.code === "EADDRINUSE" && Date.now() < deadline) {
          await new Promise((resolve) => setTimeout(resolve, retryEvery));
          continue;
        }
        throw new Error("GPT号池 GUI service could not bind to 127.0.0.1:" + port + " (" +
          (err?.code === "EADDRINUSE" ? "port already in use" : "startup failure") + ")");
      }
    }
  })();
  starting = currentAttempt;
  try { return await currentAttempt; }
  finally {
    if (starting === currentAttempt) {
      starting = undefined;
      startingPort = null;
    }
  }
}

/**
 * Start the GUI service, retrying in the background while the port is held.
 *
 * The port is usually held by the previous plugin host, which frees it
 * once it finishes shutting down; an older Magpie instance can also keep it
 * for hours. Retrying with backoff (capped at maxDelay) brings the page
 * back as soon as the port is free instead of leaving it dead until the
 * next restart. Never blocks or fails the caller.
 */
export function startGuiServerWithRetry({
  port = GUI_PORT, onPoolChange = null, onStarted = null, onWaiting = null,
  start = startGuiServer, initialDelay = 2000, maxDelay = 60_000,
} = {}) {
  let delay = initialDelay;
  let timer = null;
  let stopped = false;
  const attempt = async () => {
    timer = null;
    if (stopped) return;
    try {
      const service = await start({ port, onPoolChange });
      if (!stopped) onStarted?.(service);
    } catch (error) {
      if (stopped) return;
      onWaiting?.(error, delay);
      timer = setTimeout(attempt, delay);
      timer.unref?.();
      delay = Math.min(maxDelay, delay * 2);
    }
  };
  const first = attempt();
  return {
    first,
    stop() {
      stopped = true;
      if (timer) clearTimeout(timer);
      timer = null;
    },
  };
}
