/**
 * Background token renewal for the local pool.
 *
 * The request path already re-logs in an account when a call gets a 401 or the
 * stored token is expired. That is lazy: a token that expires while nobody is
 * using the pool stays dead until the next request. This scheduler closes that
 * gap by scanning the vault, renewing tokens that are expired or about to
 * expire (password + TOTP, same worker as the importer), and syncing the
 * renewed accounts back to Magpie's providers.
 *
 * It is deliberately small: a few accounts per tick, a retry backoff per
 * account, and no work at all when every token is still fresh.
 */
import { randomBytes } from "node:crypto";
import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";

import { accessTokenExpiryMs, accessTokenState, safeAccountName } from "./credentials.mjs";
import { renewAccount } from "./codex-pool.mjs";
import { isTerminalAuthError } from "./dsh-http-auth.mjs";
import { isTerminalVaultAccount, listPool, poolDir } from "./pool-vault.mjs";

const SETTINGS = "auto-refresh.json";
const SETTINGS_CACHE_TTL_MS = 5_000;
const settingsCache = new Map();

function jwtIssuedAtMs(token) {
  try {
    const raw = String(token || "").split(".")[1];
    if (!raw || raw.length > 65536) return 0;
    const payload = JSON.parse(Buffer.from(raw, "base64url").toString("utf8"));
    if (payload && typeof payload.iat === "number" && Number.isFinite(payload.iat) && payload.iat > 0) {
      return payload.iat * 1000;
    }
  } catch {}
  return 0;
}

export async function readAutoRefreshSettings({ root = poolDir() } = {}) {
  const key = String(root || "");
  const cached = settingsCache.get(key);
  const nowMs = Date.now();
  if (cached && nowMs - cached.at < SETTINGS_CACHE_TTL_MS) {
    return { ...cached.value };
  }
  let value;
  try {
    const parsed = JSON.parse(await readFile(join(root, SETTINGS), "utf8"));
    value = {
      proxy: typeof parsed?.proxy === "string" ? parsed.proxy : "",
      enabled: parsed?.enabled !== false,
      intervalMinutes: Number.isFinite(parsed?.intervalMinutes) && parsed.intervalMinutes >= 5
        ? Math.min(24 * 60, Math.trunc(parsed.intervalMinutes))
        : 60,
      leadHours: Number.isFinite(parsed?.leadHours) && parsed.leadHours >= 1
        ? Math.min(24 * 7, Math.trunc(parsed.leadHours))
        : 48,
    };
  } catch {
    value = { proxy: "", enabled: true, intervalMinutes: 60, leadHours: 48 };
  }
  settingsCache.set(key, { at: nowMs, value });
  return { ...value };
}

let pendingWrite = Promise.resolve();

export async function writeAutoRefreshSettings({ proxy, enabled, intervalMinutes, leadHours } = {}, { root = poolDir() } = {}) {
  const work = async () => {
    settingsCache.delete(String(root || ""));
    const current = await readAutoRefreshSettings({ root });
    const next = {
      proxy: typeof proxy === "string" ? proxy : current.proxy,
      enabled: typeof enabled === "boolean" ? enabled : current.enabled,
      intervalMinutes: Number.isFinite(intervalMinutes) ? Math.trunc(intervalMinutes) : current.intervalMinutes,
      leadHours: Number.isFinite(leadHours) ? Math.trunc(leadHours) : current.leadHours,
    };
    await mkdir(root, { recursive: true, mode: 0o700 });
    const target = join(root, SETTINGS);
    const tmp = `${target}.${randomBytes(6).toString("hex")}.tmp`;
    try {
      await writeFile(tmp, JSON.stringify(next, null, 2) + "\n", { mode: 0o600, flag: "wx" });
      await rename(tmp, target);
    } finally {
      await rm(tmp, { force: true }).catch(() => {});
    }
    settingsCache.set(String(root || ""), { at: Date.now(), value: { ...next } });
    return next;
  };
  const run = pendingWrite.then(work, work);
  pendingWrite = run.catch(() => {});
  return run;
}

function canRenewRow(row) {
  if (isTerminalVaultAccount(row)) return false;
  return Boolean(
    (typeof row?.refreshToken === "string" && row.refreshToken.trim()) ||
    (typeof row?.password === "string" && row.password.length > 0),
  );
}

function isDue(row, now, leadMs) {
  const state = accessTokenState(row.accessToken, now).state;
  if (state !== "unexpired_unverified") return true;
  const exp = accessTokenExpiryMs(row.accessToken);
  if (exp <= 0) return false;
  // Scale lead time down for short-lived tokens (e.g. 8h/24h Auth0 JWTs) using
  // `iat` so a freshly renewed 24h token never triggers hourly re-login storms.
  let effectiveLeadMs = leadMs;
  const iat = jwtIssuedAtMs(row.accessToken);
  if (iat > 0 && exp > iat) {
    const lifetime = exp - iat;
    effectiveLeadMs = Math.min(leadMs, Math.max(15 * 60 * 1000, Math.floor(lifetime * 0.25)));
  }
  return exp - now <= effectiveLeadMs;
}

/**
 * Start the scheduler. Returns a handle with `tick()` (for tests/one-off runs)
 * and `stop()`. The interval timer is unref'd so it never keeps a CLI alive.
 */
export function startAutoRefresh({
  read = listPool,
  renew = renewAccount,
  onRenewed = null,
  log = null,
  now = Date.now,
  intervalMs = 60 * 60 * 1000,
  leadMs = 48 * 60 * 60 * 1000,
  maxPerTick = 100,
  concurrency = 3,
  catchUpMs = 5 * 60 * 1000,
  retryMs = 30 * 60 * 1000,
  getProxy = async () => "",
  immediate = true,
  initialDelayMs = 0,
} = {}) {
  let timer = null;
  let running = false;
  let stopped = false;
  const retryAt = new Map();
  const failCount = new Map();
  const stats = { renewed: 0, failed: 0, lastRun: 0, lastError: "", remaining: 0 };

  function dueRows(rows) {
    const due = [];
    for (const row of Array.isArray(rows) ? rows : []) {
      if (!row || typeof row.email !== "string" || typeof row.accessToken !== "string") continue;
      if (!canRenewRow(row)) continue;
      if (!isDue(row, now(), leadMs)) continue;
      if ((retryAt.get(row.email) || 0) > now()) continue;
      const exp = accessTokenExpiryMs(row.accessToken);
      due.push({ row, exp });
    }
    due.sort((a, b) => (a.exp || 0) - (b.exp || 0));
    return due.map((item) => item.row);
  }

  async function tick() {
    if (running || stopped) return stats;
    running = true;
    stats.lastRun = now();
    try {
      const proxy = String((await getProxy()) || "");
      const rows = await read();
      const due = dueRows(rows);
      if (!due.length) return stats;
      // Size the batch from the backlog and the time left before the earliest
      // expiry, so a clustered pool drains instead of trickling 6 per tick.
      const earliest = due.reduce((min, row) => {
        const exp = accessTokenExpiryMs(row.accessToken);
        return exp > 0 ? Math.min(min, exp) : min;
      }, Infinity);
      const ticksLeft = Number.isFinite(earliest)
        ? Math.max(1, Math.floor((earliest - now()) / intervalMs))
        : 1;
      const budget = Math.max(1, Math.min(maxPerTick, Math.ceil(due.length / ticksLeft)));
      const batch = due.slice(0, budget);
      // The per-tick cap can be smaller than what the configured interval and
      // lead allow. Keep the remainder visible so the timer can come back in
      // minutes instead of waiting a whole interval and missing the deadline.
      stats.remaining = due.length - batch.length;
      if (stats.remaining > 0) {
        try {
          await log?.("warn", `自动续期本轮处理 ${batch.length} 个，仍有 ${stats.remaining} 个待续期，${Math.round(catchUpMs / 60000)} 分钟后继续`);
        } catch {}
      }
      let cursor = 0;
      const limit = Math.max(1, Math.min(Math.trunc(Number(concurrency) || 3), batch.length));
      const runners = Array.from({ length: limit }, async () => {
        while (cursor < batch.length && !stopped) {
          const account = batch[cursor++];
          try {
            const updated = await renew(account, proxy ? { proxy } : undefined);
            stats.renewed++;
            retryAt.delete(account.email);
            failCount.delete(account.email);
            try { await onRenewed?.(updated, account); } catch {}
          } catch (error) {
            stats.failed++;
            const errMsg = String(error?.message || error).slice(0, 160);
            const strikes = (failCount.get(account.email) || 0) + 1;
            failCount.set(account.email, strikes);
            const terminalFailure = isTerminalAuthError(error);
            const permanentAuthFailure = terminalFailure || /invalid_grant|授权已过期或失效|缺少 refresh_token|账号被封|banned|account_deactivated/i.test(errMsg);
            const multipliers = [1, 4, 12, 48];
            const backoffMs = terminalFailure
              ? Math.max(retryMs, 7 * 24 * 60 * 60 * 1000)
              : permanentAuthFailure
                ? Math.max(retryMs, 24 * 60 * 60 * 1000)
                : Math.min(24 * 60 * 60 * 1000, retryMs * multipliers[Math.min(strikes - 1, multipliers.length - 1)]);
            retryAt.set(account.email, now() + backoffMs);
            stats.lastError = errMsg;
            try {
              await log?.("warn", `自动续期失败：${safeAccountName(account.email)}（${stats.lastError}）`);
            } catch {}
          }
        }
      });
      await Promise.all(runners);
      return stats;
    } catch (error) {
      stats.lastError = String(error?.message || error).slice(0, 160);
      return stats;
    } finally {
      running = false;
    }
  }

  function schedule(delay) {
    if (stopped) return;
    timer = setTimeout(async () => {
      const result = await tick();
      // Backlog left after hitting the cap: retry soon, not after a full
      // interval that may be longer than the remaining token lifetime.
      schedule(result.remaining > 0 ? Math.min(catchUpMs, intervalMs) : intervalMs);
    }, delay);
    timer.unref?.();
  }

  const firstDelay = immediate
    ? (Number.isFinite(Number(initialDelayMs)) && Number(initialDelayMs) > 0 ? Math.trunc(Number(initialDelayMs)) : 0)
    : intervalMs;
  schedule(firstDelay);

  return {
    tick,
    stats,
    stop() {
      stopped = true;
      if (timer) clearTimeout(timer);
      timer = null;
    },
  };
}
