import { readFile } from "node:fs/promises";
import {
  extractCredentialTextFromZip,
  parseAccounts,
  safeAccountName,
  validateProxyUrl,
} from "./credentials.mjs";
import { loginHTTPAccount } from "./dsh-http-auth.mjs";
import { probeAccountImageQuota, verifyAccessToken } from "./codex-pool.mjs";
import { accountSlotTag, formatAccountSlotLabel } from "./pool-connection.mjs";
import { defaultStatsFile } from "./pool-stats.mjs";
import { listPool, upsertPool } from "./pool-vault.mjs";
import { resolveAccountProxy } from "./proxy-pool.mjs";
import { refreshCodexToken } from "./web-oauth.mjs";

/**
 * DSH-style HTTP authentication + CPA/Sub2API Codex OAuth JSON batch importer.
 * No Codex CLI command, no browser launch, no DSH service dependency.
 */
export async function runBatch({
  file, consent = false, dryRun = false, proxy = "", skipInvalid = false,
  mode = "pool", onProgress = () => {}, signal,
  read = readFile, login = loginHTTPAccount,
  refreshOAuth = refreshCodexToken,
  verifyToken = verifyAccessToken, savePool = upsertPool,
  checkQuota, statsFile, statsStore, concurrency = login === loginHTTPAccount ? 4 : 1,
} = {}) {
  if (!file || typeof file !== "string") throw new Error("请指定账号文件（TXT / JSON / ZIP）的完整路径");
  if (mode !== "pool") throw new Error("已移除 Codex CLI 原生导入，请使用 GPT号池");
  let raw;
  if (read === readFile && /\.zip$/i.test(file)) {
    const zipBuf = await readFile(file);
    raw = extractCredentialTextFromZip(zipBuf).text;
  } else {
    raw = await read(file, "utf8");
  }
  const parsed = parseAccounts(raw);
  if (dryRun) {
    return {
      total: parsed.accounts.length, duplicates: parsed.duplicates,
      invalid: parsed.errors, added: 0, failed: [], mode,
      ready: parsed.accounts.map((a) => ({
        line: a.line, email: safeAccountName(a.email),
        has2FA: !!a.totp, kind: a.kind,
        ...(a.sourceFormat ? { sourceFormat: a.sourceFormat } : {}),
        ...(a.kind === "oauth_json" ? { hasRefreshToken: Boolean(a.refreshToken) } : {}),
        tokenState: (a.kind === "access_token" || a.kind === "oauth_json") ? a.tokenState : undefined,
      })),
    };
  }
  if (!consent) throw new Error("导入真实账号前必须确认账号的使用授权");
  if (!parsed.accounts.length) throw new Error("导入文件中没有有效账号");
  if (parsed.errors.length && !skipInvalid) throw new Error("账号列表存在格式错误，请先检查导入预览");
  const proxyCheck = validateProxyUrl(proxy);
  if (proxyCheck.error) throw new Error(proxyCheck.error);
  const safeProxy = proxyCheck.proxy;
  const quotaChecker = checkQuota !== undefined
    ? checkQuota
    : (savePool === upsertPool && verifyToken === verifyAccessToken && login === loginHTTPAccount
      ? probeAccountImageQuota
      : null);
  const quotaTarget = (statsFile !== undefined || statsStore !== undefined)
    ? {
        ...(statsFile !== undefined ? { statsFile } : {}),
        ...(statsStore !== undefined ? { statsStore } : {}),
      }
    : (savePool === upsertPool ? { statsFile: defaultStatsFile() } : { statsFile: null });
  const result = {
    total: parsed.accounts.length, added: 0, reused: 0, persistedCount: 0,
    mode, failed: [], duplicates: parsed.duplicates,
    invalid: skipInvalid ? parsed.errors.slice(0, 100).map(({ line, reason }) => ({ line, reason })) : [],
    formats: { standard: 0, mail_link: 0, access_token: 0 },
    tokenNeedsOAuth: 0,
  };
  // Preload existing vault proxy bindings so re-importing an existing account
  // honors its bound proxy/proxyNode (fail-closed) instead of leaking direct IP.
  const existingProxyByEmail = new Map();
  if (savePool === upsertPool) {
    try {
      const existingRows = await listPool();
      for (const row of existingRows) {
        const key = String(row?.email || "").trim().toLowerCase();
        if (key && (row.proxy || row.proxyNode)) {
          existingProxyByEmail.set(key, { proxy: row.proxy || "", proxyNode: row.proxyNode || "" });
        }
      }
    } catch {}
  }
  // Concurrent network login/probe with strictly in-order vault commit so
  // multi-account imports run up to 4x faster without scrambling row order.
  const prepareAccount = async (account) => {
    if (signal?.aborted) throw new Error("批量导入已取消");
    const safe = { email: safeAccountName(account.email), line: account.line };
    const slotMeta = { slotTag: accountSlotTag(account.email), accountLabel: formatAccountSlotLabel(account.email) };
    const preEvents = [];
    if (account.kind === "mail_link") {
      preEvents.push({ state: "mail_link_ignored", ...safe });
    }
    let effectiveProxy = safeProxy;
    let persistedBeforeFail = false;
    try {
      const existingBinding = existingProxyByEmail.get(String(account.email || "").trim().toLowerCase());
      if (existingBinding) {
        const resolvedProxy = await resolveAccountProxy(existingBinding, safeProxy);
        if (!resolvedProxy.ok) {
          throw new Error(resolvedProxy.error || "账号专属代理不可用");
        }
        effectiveProxy = resolvedProxy.proxy;
      }
      if (account.kind === "oauth_json") {
        if (account.accessToken && account.tokenState === "unexpired_unverified") {
          const probe = await verifyToken(account.accessToken, {
            expectedEmail: account.email, signal, ...(effectiveProxy ? { proxy: effectiveProxy } : {}),
          });
          if (probe.accepted) {
            return {
              kind: "reused",
              account,
              safe,
              slotMeta,
              preEvents,
              effectiveProxy,
              savedRecord: {
                email: account.email,
                password: "",
                totp: "",
                accessToken: account.accessToken,
                authType: "oauth",
                kind: "oauth",
                ...(account.refreshToken ? { refreshToken: account.refreshToken } : {}),
                ...(account.idToken ? { idToken: account.idToken } : {}),
                ...(account.planType ? { planType: account.planType } : {}),
              },
            };
          }
          // Only burn/rotate refresh_token when the existing access_token is
          // actually expired or auth-rejected (401/403). On transient network,
          // 429 or 5xx errors, fail cleanly without consuming the refresh_token.
          const needsRefresh = probe.status === 401 || probe.status === 403 || probe.reason === "expired_or_unverified";
          if (!needsRefresh) {
            throw new Error(
              probe.reason === "identity_mismatch"
                ? "OAuth access_token 令牌邮箱与账号邮箱不一致，请检查导入文件"
                : `OAuth access_token 校验遇到临时网络/上游错误（${probe.reason || probe.status || "network"}），已保留原 refresh_token，请稍后重试`,
            );
          }
        }
        if (!account.refreshToken) {
          throw new Error(
            account.tokenState === "expired"
              ? "OAuth access_token 已过期且缺少 refresh_token，无法自动续期"
              : "OAuth access_token 未通过验证且缺少 refresh_token，无法自动续期",
          );
        }
        if (signal?.aborted) throw new Error("批量导入已取消");
        if (account.accessToken) {
          preEvents.push({
            state: account.tokenState === "expired" ? "token_expired" : "token_needs_oauth",
            ...safe,
            needsOAuth: true,
          });
        }
        preEvents.push({ state: "authorizing", ...safe });
        // Do not pass the batch abort signal into the one-shot refresh_token
        // rotation call: once OpenAI rotates RT, the old RT is invalidated, so
        // we must receive and persist the new RT even if the user cancels mid-flight.
        const refreshed = await refreshOAuth({
          refreshToken: account.refreshToken,
          proxy: effectiveProxy,
        });
        const nextAccess = String(refreshed?.accessToken || "").trim();
        if (!nextAccess) throw new Error("OAuth 刷新未返回有效的 access_token");
        const nextRefresh = String(refreshed?.refreshToken || "").trim() || account.refreshToken;
        const nextId = String(refreshed?.idToken || "").trim() || account.idToken || "";
        const savedRecord = {
          email: account.email,
          password: "",
          totp: "",
          accessToken: nextAccess,
          refreshToken: nextRefresh,
          authType: "oauth",
          kind: "oauth",
          ...(nextId ? { idToken: nextId } : {}),
          ...(account.planType ? { planType: account.planType } : {}),
        };
        // Persist rotated RT immediately BEFORE online verification so a transient
        // verify failure or batch cancel never loses the rotated refresh_token.
        await savePool({ ...savedRecord, clearTerminal: true });
        persistedBeforeFail = true;
        const probe = await verifyToken(nextAccess, {
          expectedEmail: account.email, signal, ...(effectiveProxy ? { proxy: effectiveProxy } : {}),
        });
        if (!probe.accepted) {
          throw new Error("OAuth refresh_token 已轮换并安全保存到号池，但当前 Codex 模型访问验证未通过，请检查网络或代理后重试");
        }
        return {
          kind: "added",
          alreadySaved: true,
          account,
          safe,
          slotMeta,
          preEvents,
          effectiveProxy,
          savedRecord,
        };
      }
      if (account.kind === "access_token") {
        if (account.tokenState === "unexpired_unverified") {
          const probe = await verifyToken(account.accessToken, {
            expectedEmail: account.email, signal, ...(effectiveProxy ? { proxy: effectiveProxy } : {}),
          });
          if (probe.accepted) {
            return {
              kind: "reused",
              account,
              safe,
              slotMeta,
              preEvents,
              effectiveProxy,
              savedRecord: {
                email: account.email, password: account.password,
                totp: account.totp, accessToken: account.accessToken,
                ...(account.refreshToken ? { refreshToken: account.refreshToken } : {}),
              },
            };
          }
        }
        preEvents.push({
          state: account.tokenState === "expired" ? "token_expired" : "token_needs_oauth",
          ...safe,
          needsOAuth: true,
        });
      }
      preEvents.push({ state: "authorizing", ...safe });
      const { tokens } = await login(account, { signal, proxy: effectiveProxy });
      const probe = await verifyToken(tokens.access, {
        expectedEmail: account.email, signal, ...(effectiveProxy ? { proxy: effectiveProxy } : {}),
      });
      if (!probe.accepted) throw new Error("DSH HTTP 登录成功，但 Platform Token 未通过 Magpie 模型访问验证");
      return {
        kind: "added",
        account,
        safe,
        slotMeta,
        preEvents,
        effectiveProxy,
        savedRecord: {
          email: account.email, password: account.password,
          totp: account.totp, accessToken: tokens.access,
          ...(tokens.refresh ? { refreshToken: tokens.refresh } : {}),
          ...(tokens.id ? { idToken: tokens.id } : {}),
        },
      };
    } catch (err) {
      if (signal?.aborted) throw new Error("批量导入已取消");
      const message = String(err?.message || "");
      const hasSecretLike = /(?:eyJ[A-Za-z0-9_-]{10,}|rt_[A-Za-z0-9._-]{6,}|Bearer\s+\S+)/.test(message);
      const known = !hasSecretLike && /DSH HTTP|Platform Token|没有返回可用|未找到可用 Python|Python 运行环境|python3-venv|HTTP 登录|认证后端|OAuth|refresh_token|Codex 模型访问验证|自动续期|令牌|access_token|订阅节点|手动代理|专属代理|阻止直连/.test(message);
      const reason = known ? message.slice(0, 180) :
        (account.kind === "oauth_json"
          ? "OAuth 令牌验证或续期失败；请检查 refresh_token、网络或代理配置"
          : "后台 HTTP 授权失败；请检查账号、TOTP、网络或代理。不会自动打开登录网页");
      return {
        kind: "failed",
        persistedBeforeFail,
        account,
        safe,
        preEvents,
        reason,
      };
    }
  };

  const commitPrepared = async (outcome) => {
    if (signal?.aborted) throw new Error("批量导入已取消");
    result.formats[outcome.account.kind] = (result.formats[outcome.account.kind] || 0) + 1;
    for (const ev of outcome.preEvents) {
      if (ev.needsOAuth) {
        result.tokenNeedsOAuth++;
        const { needsOAuth: _, ...cleanEv } = ev;
        onProgress(cleanEv);
      } else {
        onProgress(ev);
      }
    }
    const existingBinding = existingProxyByEmail.get(String(outcome.account?.email || "").trim().toLowerCase());
    const quotaRecord = existingBinding && outcome.savedRecord
      ? { ...outcome.savedRecord, ...existingBinding }
      : outcome.savedRecord;
    const quotaProxy = outcome.effectiveProxy ?? safeProxy;
    if (outcome.kind === "reused") {
      await savePool({ ...outcome.savedRecord, clearTerminal: true });
      result.added++;
      result.reused++;
      result.persistedCount++;
      onProgress({ state: "token_reused", ...outcome.safe, ...outcome.slotMeta });
      if (typeof quotaChecker === "function" && outcome.account.kind !== "oauth_json") {
        await quotaChecker(quotaRecord, {
          proxy: quotaProxy, signal, ...quotaTarget, reauthenticate: null,
        }).catch(() => {});
      }
      return;
    }
    if (outcome.kind === "added") {
      if (!outcome.alreadySaved) await savePool({ ...outcome.savedRecord, clearTerminal: true });
      result.added++;
      result.persistedCount++;
      onProgress({ state: "added", ...outcome.safe, ...outcome.slotMeta });
      if (typeof quotaChecker === "function" && outcome.account.kind !== "oauth_json") {
        await quotaChecker(quotaRecord, {
          proxy: quotaProxy, signal, ...quotaTarget, reauthenticate: null,
        }).catch(() => {});
      }
      return;
    }
    if (outcome.persistedBeforeFail) result.persistedCount++;
    result.failed.push({ line: outcome.account.line, email: outcome.safe.email, reason: outcome.reason });
    onProgress({ state: "failed", ...outcome.safe, reason: outcome.reason });
  };

  if (parsed.accounts.length > 0) {
    // Settle the first account immediately for fast native sign-in & early abort.
    const firstOutcome = await prepareAccount(parsed.accounts[0]);
    await commitPrepared(firstOutcome);

    if (parsed.accounts.length > 1) {
      if (signal?.aborted) throw new Error("批量导入已取消");
      const total = parsed.accounts.length;
      const readyOutcomes = new Array(total);
      let fetchCursor = 1;
      let commitCursor = 1;
      let committing = false;

      const drainCommits = async () => {
        if (committing) return;
        committing = true;
        try {
          while (commitCursor < total && readyOutcomes[commitCursor] !== undefined) {
            const item = readyOutcomes[commitCursor];
            readyOutcomes[commitCursor] = undefined;
            commitCursor++;
            await commitPrepared(item);
          }
        } finally {
          committing = false;
        }
      };

      const limit = Math.max(1, Math.min(Math.trunc(Number(concurrency) || 4), total - 1));
      const workers = Array.from({ length: limit }, async () => {
        while (fetchCursor < total) {
          if (signal?.aborted) throw new Error("批量导入已取消");
          const idx = fetchCursor++;
          readyOutcomes[idx] = await prepareAccount(parsed.accounts[idx]);
          await drainCommits();
        }
      });
      await Promise.all(workers);
      await drainCommits();
    }
  }
  return result;
}
