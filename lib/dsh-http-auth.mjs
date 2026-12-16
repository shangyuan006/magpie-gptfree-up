/**
 * Standalone DSH-compatible HTTP password + TOTP authentication adapter.
 * No DSH service, no Playwright and no Codex CLI process.
 *
 * The Python worker was adapted from yang0/chatgpt2api-dsh and retains the
 * Platform OAuth client and curl_cffi request flow. Platform tokens are NOT
 * assumed to be accepted by the Codex backend: callers must validate them
 * against the actual model endpoint before placing accounts in the pool.
 */
import { spawn } from "node:child_process";
import { mkdir, access, rm } from "node:fs/promises";
import { homedir, platform } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { resolveEffectiveProxy } from "./http-proxy.mjs";

const PYDIR = join(dirname(fileURLToPath(import.meta.url)), "../python");
const WORKER = join(PYDIR, "auth_worker.py");
const REQUIREMENTS = join(PYDIR, "requirements.txt");
const ROOT = process.env.MAGPIE_GPTFREE_HOME || join(homedir(), ".magpie-gptfree");
const VENV = join(ROOT, "python-venv");
const VENV_BIN = platform() === "win32" ? join(VENV, "Scripts", "python.exe") : join(VENV, "bin", "python");
let setup = null;

async function exists(path) {
  try { await access(path); return true; } catch { return false; }
}

function sanitizeStderrSnippet(stderr) {
  const cleaned = String(stderr || "")
    .replace(/([a-z][a-z0-9+.-]*:\/\/)[^/\s@]+@/gi, "$1***@")
    .replace(/eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]+)?/g, "[redacted]")
    .replace(/[\r\n\0\t]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  return cleaned.slice(-160);
}

function run(command, args, { input = "", timeout = 120000, signal, extraEnv = null } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      stdio: ["pipe", "pipe", "pipe"], shell: false, windowsHide: true,
      signal, env: { ...process.env, ...(extraEnv || {}), PYTHONDONTWRITEBYTECODE: "1", PYTHONUNBUFFERED: "1" },
    });
    let stdout = "", stderr = "", ended = false;
    const timer = setTimeout(() => {
      try { child.kill("SIGTERM"); } catch {}
      const killTimer = setTimeout(() => { try { child.kill("SIGKILL"); } catch {} }, 2000);
      killTimer.unref?.();
    }, timeout);
    timer.unref?.();
    function finish(err, output) {
      if (ended) return;
      ended = true;
      clearTimeout(timer);
      if (err) reject(err);
      else resolve(output);
    }
    child.once("error", (err) => finish(new Error(`Python 运行环境无法启动（${err?.code || "spawn_error"}）`)));
    child.stdout.on("data", (part) => {
      stdout += String(part);
      if (stdout.length > 1024 * 1024) child.kill();
    });
    child.stderr.on("data", (part) => {
      stderr += String(part);
      if (stderr.length > 1024 * 1024) child.kill();
    });
    child.once("close", (code) => {
      if (code !== 0) {
        const snippet = sanitizeStderrSnippet(stderr);
        finish(new Error(snippet
          ? `Python 运行环境初始化或执行失败 (code ${code})：${snippet}`
          : `Python authentication worker stopped (code ${code})`));
      } else {
        finish(null, stdout);
      }
    });
    child.stdin.on("error", () => {});
    child.stdin.end(input);
  });
}

async function locatePython() {
  if (process.env.MAGPIE_GPTFREE_PYTHON) {
    const python = process.env.MAGPIE_GPTFREE_PYTHON;
    await run(python, ["-c", "import sys;print(sys.version_info.major)"], { timeout: 15000 });
    return { python, prefix: [] };
  }
  const candidates = platform() === "win32" ?
    [{ python: "py", prefix: ["-3"] }, { python: "python", prefix: [] }] :
    [{ python: "python3", prefix: [] }, { python: "python", prefix: [] }];
  for (const candidate of candidates) {
    try {
      const out = await run(candidate.python, [...candidate.prefix, "-c", "import sys;print(sys.version_info.major)"], { timeout: 15000 });
      if (out.trim() === "3") return candidate;
    } catch {}
  }
  throw new Error("未找到可用 Python 3，GPTFree 的 HTTP 登录运行环境无法初始化");
}

async function ensureWorkerPython(explicitProxy = "") {
  // If the operator pre-installed curl_cffi into MAGPIE_GPTFREE_PYTHON (ideal
  // for Docker images), reuse that interpreter directly without creating a venv.
  if (process.env.MAGPIE_GPTFREE_PYTHON) {
    const preinstalled = process.env.MAGPIE_GPTFREE_PYTHON.trim();
    if (preinstalled) {
      try {
        await run(preinstalled, ["-c", "import curl_cffi"], { timeout: 15000 });
        return preinstalled;
      } catch {}
    }
  }
  if (await exists(VENV_BIN)) {
    try {
      await run(VENV_BIN, ["-c", "import curl_cffi"], { timeout: 15000 });
      return VENV_BIN;
    } catch {}
  }
  await mkdir(ROOT, { recursive: true, mode: 0o700 });
  const base = await locatePython();
  // Verify existing venv actually has pip; a failed earlier `python -m venv`
  // (e.g. missing python3-venv on Debian/Ubuntu) leaves a half-built venv
  // without pip that would otherwise stay permanently broken.
  let needsVenv = !(await exists(VENV_BIN));
  if (!needsVenv) {
    try {
      await run(VENV_BIN, ["-m", "pip", "--version"], { timeout: 15000 });
    } catch {
      needsVenv = true;
    }
  }
  if (needsVenv) {
    await rm(VENV, { recursive: true, force: true }).catch(() => {});
    try {
      await run(base.python, [...base.prefix, "-m", "venv", VENV], { timeout: 180000 });
    } catch (err) {
      await rm(VENV, { recursive: true, force: true }).catch(() => {});
      throw new Error(`未找到可用 Python venv（Debian/Ubuntu 容器请先安装 python3-venv）：${err.message}`);
    }
  }
  const effectiveProxy = resolveEffectiveProxy(explicitProxy, "https://pypi.org/simple/");
  const pipEnv = effectiveProxy
    ? { HTTP_PROXY: effectiveProxy, HTTPS_PROXY: effectiveProxy, ALL_PROXY: effectiveProxy }
    : null;
  // Installer writes only to GPTFree's own isolated Python environment.
  // No DSH instance, global pip configuration or parent app is modified.
  await run(VENV_BIN, ["-m", "pip", "install", "--disable-pip-version-check",
    "-r", REQUIREMENTS], { timeout: 300000, extraEnv: pipEnv });
  await run(VENV_BIN, ["-c", "import curl_cffi"], { timeout: 15000 });
  return VENV_BIN;
}

export async function workerPython(proxy = "") {
  if (!setup) setup = ensureWorkerPython(proxy).catch((error) => {
    setup = null;
    throw error;
  });
  return setup;
}

export const TERMINAL_AUTH_ERROR_CODES = new Set([
  "account_deactivated",
  "user_deactivated",
  "account_not_found",
  "user_not_found",
  "account_disabled",
  "user_disabled",
  "account_banned",
  "user_banned",
  "account_suspended",
  "user_suspended",
]);

export function isTerminalAuthError(err) {
  if (!err || typeof err !== "object") return false;
  if (err.terminal === true || err.errorKind === "terminal") return true;
  const code = String(err.errorCode || "").trim().toLowerCase();
  if (code && TERMINAL_AUTH_ERROR_CODES.has(code)) return true;
  const msg = String(err.message || "").toLowerCase();
  for (const termCode of TERMINAL_AUTH_ERROR_CODES) {
    if (msg.includes(termCode)) return true;
  }
  return false;
}

export function normalizeWorkerResult(raw) {
  let parsed;
  try { parsed = JSON.parse(String(raw)); }
  catch { throw new Error("DSH HTTP 登录后端返回无效数据"); }
  if (parsed?.ok !== true) {
    const rawErr = String(parsed?.error || "auth_failed").slice(0, 80);
    const code = typeof parsed?.error_code === "string" && /^[a-z][a-z0-9_]{2,63}$/.test(parsed.error_code)
      ? parsed.error_code
      : "";
    const isTerminal = parsed?.error_kind === "terminal" || (code ? TERMINAL_AUTH_ERROR_CODES.has(code) : false);
    const suffix = code && !rawErr.includes(code) ? `${rawErr}: ${code}` : rawErr;
    const err = new Error("DSH HTTP 授权未完成（" + suffix.slice(0, 100) + "）");
    if (code) err.errorCode = code;
    if (isTerminal) {
      err.errorKind = "terminal";
      err.terminal = true;
    }
    throw err;
  }
  const accessToken = String(parsed.access_token || "");
  if (!accessToken || accessToken.length > 16384)
    throw new Error("HTTP 登录成功，但没有返回可用 access_token");
  return {
    access: accessToken,
    refresh: String(parsed.refresh_token || ""),
    id: String(parsed.id_token || ""),
  };
}

export async function loginHTTPAccount(account, { signal, proxy = "",
  worker = run, python = workerPython } = {}) {
  if (!account?.email || !account?.password)
    throw new Error("HTTP 登录需要邮箱和密码");
  if (signal?.aborted) throw new Error("HTTP 登录已取消");
  const command = await python(proxy);
  // One account per isolated worker so a failed account does not invalidate
  // a whole TXT batch. Input is never an argv argument or a log message.
  const output = await worker(command, [WORKER], {
    input: JSON.stringify({
      action: "authenticate", email: account.email, password: account.password,
      totp_secret: account.totp || "", proxy,
    }),
    timeout: 180000, signal,
  });
  const tokens = normalizeWorkerResult(output);
  return { tokens, email: account.email };
}
