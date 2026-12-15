/**
 * Managed Mihomo (Clash Meta) loopback sidecar for Clash YAML & V2Ray/Base64
 * subscription multi-port forwarding (v0.8.x).
 *
 * Design guarantees:
 * - Zero npm dependencies (uses only `node:child_process`, `node:net`,
 *   `node:zlib`, `node:crypto`, and existing `lib/zip.mjs` + `lib/http-proxy.mjs`).
 * - Strictly opt-in: never starts or downloads anything unless the user
 *   explicitly enables multi-proxy + subscription mode or clicks download.
 * - Loopback-only (`127.0.0.1`), `allow-lan: false`, `empty-fallback: "REJECT"`,
 *   `MATCH,REJECT`, and per-instance random listener credentials so no traffic
 *   can leak to DIRECT host IP or be hijacked on `--network=host`.
 */
import { spawn } from "node:child_process";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { access, chmod, mkdir, readFile, rename, rm, stat, writeFile } from "node:fs/promises";
import { constants as fsConstants } from "node:fs";
import { createServer as createNetServer } from "node:net";
import { basename, join, resolve } from "node:path";
import { gunzipSync } from "node:zlib";

import { proxyFetch } from "./http-proxy.mjs";
import { poolDir } from "./pool-vault.mjs";
import {
  assertSafeRemoteUrl,
  filterSubscriptionNodes,
  parseSubscriptionContent,
  readProxyPoolConfig,
  registerRuntimeEnsureProvider,
  registerRuntimeNodeProvider,
  validateMirrorPrefixUrl,
  validateSubscriptionUrl,
  writeProxyPoolConfig,
} from "./proxy-pool.mjs";
import { extractZipFiles } from "./zip.mjs";

const MIHOMO_RELEASE_API = "https://api.github.com/repos/MetaCubeX/mihomo/releases/latest";
const MAX_SUBSCRIPTION_BYTES = 8 * 1024 * 1024;
const MAX_BINARY_ARCHIVE_BYTES = 45 * 1024 * 1024;
const ENSURE_COOLDOWN_MS = 15_000;

const runningManagers = new Map(); // resolvedRoot -> manager state
const rootLocks = new Map();       // resolvedRoot -> tail Promise
const ensureInFlight = new Map();  // resolvedRoot -> Promise<nodes[]>
const ensureLastFail = new Map();  // resolvedRoot -> { at: number, error: string }
let exitHookInstalled = false;

function withRootLock(key, fn) {
  const prev = rootLocks.get(key) || Promise.resolve();
  const next = prev.then(fn, fn);
  const cleanup = next.finally(() => {
    if (rootLocks.get(key) === cleanup) rootLocks.delete(key);
  });
  rootLocks.set(key, cleanup);
  return next;
}

function installExitHook() {
  if (exitHookInstalled) return;
  exitHookInstalled = true;
  process.once("exit", () => {
    for (const st of runningManagers.values()) {
      try { st.child?.kill?.("SIGKILL"); } catch {}
    }
    runningManagers.clear();
  });
}

export function sanitizeMihomoLog(raw) {
  let text = String(raw || "").trim();
  if (!text) return "";
  // Mask bearer tokens, query parameters, embedded URL credentials, and secrets.
  text = text.replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, "Bearer ***");
  text = text.replace(/([a-z][a-z0-9+.-]*:\/\/)([^@\s/]+)@/gi, "$1***@");
  text = text.replace(/(\?[A-Za-z0-9_=&%.-]+)/g, "?***");
  text = text.replace(/\b(secret|password|token)\s*[:=]\s*[^\s,;]+/gi, "$1=***");
  return text.slice(-400).trim();
}

function getManagedBinaryPath(root = poolDir()) {
  const exe = process.platform === "win32" ? "mihomo.exe" : "mihomo";
  return join(resolve(root), "bin", exe);
}

export function validateMihomoBinPath(raw) {
  const value = typeof raw === "string" ? raw.trim() : "";
  if (!value) return { ok: true, path: "" };
  if (value.length > 512 || /[\r\n\0]/.test(value)) {
    return { error: "Mihomo 路径格式不正确" };
  }
  const base = basename(value);
  if (!/^(?:mihomo|clash-meta)(?:-[a-z0-9._-]+)?(?:\.exe)?$/i.test(base)) {
    return { error: "自定义二进制文件名仅允许 mihomo / clash-meta 可执行程序" };
  }
  return { ok: true, path: value };
}

async function isExecutableFile(filepath) {
  if (!filepath || typeof filepath !== "string") return false;
  try {
    const st = await stat(filepath);
    if (!st.isFile()) return false;
    const mode = process.platform === "win32" ? fsConstants.F_OK : fsConstants.X_OK;
    await access(filepath, mode);
    return true;
  } catch {
    return false;
  }
}

async function findInPath(names) {
  const pathEnv = process.env.PATH || "";
  const sep = process.platform === "win32" ? ";" : ":";
  const dirs = pathEnv.split(sep).map((s) => s.trim()).filter(Boolean);
  for (const dir of dirs) {
    for (const name of names) {
      const candidate = join(dir, name);
      if (await isExecutableFile(candidate)) return candidate;
    }
  }
  return "";
}

/**
 * Locate an existing Mihomo binary in priority order:
 * 1. Explicit config path (`subscription.mihomoBin`, validated filename)
 * 2. Environment variable `MAGPIE_GPTFREE_MIHOMO_BIN`
 * 3. Plugin data volume `<root>/bin/mihomo(.exe)`
 * 4. System PATH (`mihomo`, `clash-meta`)
 */
export async function findMihomoBinary({ root = poolDir(), configuredPath = "" } = {}) {
  const configuredCheck = validateMihomoBinPath(configuredPath);
  const candidates = [
    { path: configuredCheck.ok ? configuredCheck.path : "", source: "config" },
    { path: String(process.env.MAGPIE_GPTFREE_MIHOMO_BIN || "").trim(), source: "env" },
    { path: getManagedBinaryPath(root), source: "managed" },
  ];
  for (const c of candidates) {
    if (c.path && await isExecutableFile(c.path)) {
      return { found: true, path: c.path, source: c.source };
    }
  }
  const pathNames = process.platform === "win32"
    ? ["mihomo.exe", "clash-meta.exe"]
    : ["mihomo", "clash-meta"];
  const inPath = await findInPath(pathNames);
  if (inPath) return { found: true, path: inPath, source: "path" };
  return { found: false, path: getManagedBinaryPath(root), source: "missing" };
}

export function mihomoAssetPattern(platform = process.platform, arch = process.arch) {
  const osPart = platform === "win32" ? "windows" : (platform === "darwin" ? "darwin" : "linux");
  const archMap = {
    x64: "amd64",
    arm64: "arm64",
    ia32: "386",
    arm: "armv7",
  };
  const archPart = archMap[arch];
  if (!archPart) throw new Error(`暂不支持当前 CPU 架构自动下载 Mihomo: ${platform}/${arch}`);
  const ext = osPart === "windows" ? "zip" : "gz";
  return { osPart, archPart, ext };
}

export function selectMihomoReleaseAsset(assets, { platform = process.platform, arch = process.arch } = {}) {
  const { osPart, archPart, ext } = mihomoAssetPattern(platform, arch);
  const list = Array.isArray(assets) ? assets : [];
  // Prefer compatible/standard build (avoid alpha/beta mismatches on older CPUs).
  const prefix = `mihomo-${osPart}-${archPart}`;
  const matching = list.filter((a) => {
    const name = String(a?.name || "");
    return name.startsWith(prefix) && name.endsWith("." + ext) && !/alpha|beta/i.test(name);
  });
  const preferred =
    matching.find((a) => new RegExp(`^${prefix}-compatible-v[0-9]`).test(a.name)) ||
    matching.find((a) => new RegExp(`^${prefix}-v[0-9]`).test(a.name)) ||
    matching[0];
  if (!preferred || !preferred.browser_download_url) {
    throw new Error(`未在官方 Release 中找到适用于 ${osPart}/${archPart} 的 Mihomo 安装包`);
  }
  const digest = typeof preferred.digest === "string" ? preferred.digest.trim() : "";
  return {
    name: preferred.name,
    url: preferred.browser_download_url,
    ext,
    digest,
  };
}

function applyMirrorPrefix(url, mirror = "") {
  const check = validateMirrorPrefixUrl(mirror);
  if (check.error) throw new Error(check.error);
  if (!check.url) return url;
  return check.url + url;
}

function verifyAssetDigestIfPresent(archiveBuf, digest) {
  const raw = String(digest || "").trim();
  if (!raw) return;
  const match = /^sha256:([0-9a-f]{64})$/i.exec(raw);
  if (!match) return;
  const expected = Buffer.from(match[1].toLowerCase(), "hex");
  const actual = createHash("sha256").update(archiveBuf).digest();
  if (expected.length !== actual.length || !timingSafeEqual(expected, actual)) {
    throw new Error("Mihomo 安装包 SHA256 校验失败，已中止安装");
  }
}

/**
 * Download the official Mihomo single binary into `<root>/bin/mihomo(.exe)`.
 * Invoked ONLY on explicit user action.
 */
export async function downloadMihomoBinary({
  root = poolDir(),
  proxy = "",
  mirror = "",
  platform = process.platform,
  arch = process.arch,
  fetcher = null,
} = {}) {
  const key = resolve(root);
  return withRootLock(key, async () => {
    const apiUrl = applyMirrorPrefix(MIHOMO_RELEASE_API, mirror);
    const validateDownloadHop = async (hopUrl, { viaProxy } = {}) => {
      await assertSafeRemoteUrl(hopUrl, {
        requireHttps: true,
        checkDns: !viaProxy,
        label: "Mihomo 下载地址",
      });
    };

    const metaRes = typeof fetcher === "function"
      ? await fetcher(apiUrl, { headers: { "User-Agent": "magpie-gptfree/0.8.2", Accept: "application/vnd.github+json" } })
      : await proxyFetch(apiUrl, {
          method: "GET",
          headers: { "User-Agent": "magpie-gptfree/0.8.2", Accept: "application/vnd.github+json" },
          signal: AbortSignal.timeout(25_000),
        }, {
          proxy,
          timeoutMs: 25_000,
          maxBytes: 2 * 1024 * 1024,
          validateUrl: validateDownloadHop,
        });
    if (!metaRes.ok) {
      throw new Error(`查询 Mihomo 最新版本失败（HTTP ${metaRes.status}）；如容器直连 GitHub 不通，请配置下载镜像/代理或手动放入 bin 目录`);
    }
    const release = await metaRes.json();
    const asset = selectMihomoReleaseAsset(release?.assets, { platform, arch });
    const downloadUrl = applyMirrorPrefix(asset.url, mirror);

    const binRes = typeof fetcher === "function"
      ? await fetcher(downloadUrl, { headers: { "User-Agent": "magpie-gptfree/0.8.2" } })
      : await proxyFetch(downloadUrl, {
          method: "GET",
          headers: { "User-Agent": "magpie-gptfree/0.8.2" },
          signal: AbortSignal.timeout(120_000),
        }, {
          proxy,
          timeoutMs: 120_000,
          maxBytes: MAX_BINARY_ARCHIVE_BYTES,
          validateUrl: validateDownloadHop,
        });
    if (!binRes.ok) {
      throw new Error(`下载 Mihomo 失败（HTTP ${binRes.status}）`);
    }
    const archiveBuf = Buffer.from(await binRes.arrayBuffer());
    verifyAssetDigestIfPresent(archiveBuf, asset.digest);

    let binaryBuf;
    if (asset.ext === "gz") {
      binaryBuf = gunzipSync(archiveBuf);
    } else {
      const files = extractZipFiles(archiveBuf, {
        maxFiles: 10,
        maxFileBytes: 60 * 1024 * 1024,
        maxTotalBytes: 80 * 1024 * 1024,
      });
      const exeEntry = files.find((f) => /mihomo.*\.exe$/i.test(f.name)) || files[0];
      if (!exeEntry) throw new Error("Mihomo ZIP 安装包中未找到可执行文件");
      binaryBuf = exeEntry.data;
    }
    if (!binaryBuf || binaryBuf.length < 1024) {
      throw new Error("下载的 Mihomo 二进制文件不完整");
    }

    const target = getManagedBinaryPath(key);
    await mkdir(join(key, "bin"), { recursive: true, mode: 0o700 });
    const tmp = `${target}.${randomBytes(6).toString("hex")}.tmp`;
    try {
      await writeFile(tmp, binaryBuf, { mode: 0o755, flag: "wx" });
      await rename(tmp, target);
      if (process.platform !== "win32") {
        await chmod(target, 0o755).catch(() => {});
      }
    } finally {
      await rm(tmp, { force: true }).catch(() => {});
    }
    return {
      ok: true,
      path: target,
      version: String(release?.tag_name || ""),
      asset: asset.name,
      bytes: binaryBuf.length,
    };
  });
}

async function isPortFree(port) {
  return new Promise((resolvePort) => {
    const srv = createNetServer();
    srv.unref();
    srv.once("error", () => resolvePort(false));
    srv.listen(port, "127.0.0.1", () => {
      srv.close(() => resolvePort(true));
    });
  });
}

async function allocateFreePort(preferred = 0, usedSet = new Set()) {
  if (preferred >= 1024 && preferred <= 65500) {
    for (let offset = 0; offset < 400; offset++) {
      const candidate = preferred + offset;
      if (candidate > 65535) break;
      if (usedSet.has(candidate)) continue;
      if (await isPortFree(candidate)) {
        usedSet.add(candidate);
        return candidate;
      }
    }
  }
  return new Promise((resolvePort, rejectPort) => {
    const srv = createNetServer();
    srv.unref();
    srv.once("error", rejectPort);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      srv.close(() => {
        if (port > 0) {
          usedSet.add(port);
          resolvePort(port);
        } else {
          rejectPort(new Error("无法分配本地空闲端口"));
        }
      });
    });
  });
}

/**
 * Generate a loopback-only Mihomo YAML config mapping each selected node to
 * its own `127.0.0.1` mixed (HTTP + SOCKS5) inbound port via a dedicated
 * `select` proxy-group backed by `proxy-providers.sub` with fail-closed
 * `empty-fallback: "REJECT"`.
 *
 * NOTE: Mihomo's `tunnel.resolveMetadata` only resolves `listeners[].proxy`
 * against top-level `proxies` / `proxy-groups` (never directly against raw
 * `proxy-providers` children), so each listener MUST point to `grp-${i}` and
 * the controller locks `PUT /proxies/grp-${i}` to the exact node name after
 * startup.
 */
export function buildMihomoConfigYaml({
  controllerPort,
  secret,
  providerFile = "./subscription.raw",
  nodePorts = [],
  listenerAuth = null,
}) {
  const lines = [
    "# Auto-generated by magpie-gptfree v0.8.2 (loopback-only multi-inbound)",
    "bind-address: 127.0.0.1",
    "allow-lan: false",
    "mode: rule",
    "log-level: warning",
    `external-controller: ${JSON.stringify(`127.0.0.1:${controllerPort}`)}`,
    `secret: ${JSON.stringify(secret)}`,
    "ipv6: false",
    "find-process-mode: off",
    "proxy-providers:",
    "  sub:",
    "    type: file",
    `    path: ${JSON.stringify(providerFile)}`,
  ];

  if (nodePorts.length > 0) {
    lines.push("proxy-groups:");
    for (let i = 0; i < nodePorts.length; i++) {
      const groupName = `grp-${i}`;
      lines.push(`  - name: ${JSON.stringify(groupName)}`);
      lines.push("    type: select");
      lines.push("    use:");
      lines.push("      - sub");
      lines.push('    empty-fallback: "REJECT"');
    }

    lines.push("listeners:");
    for (let i = 0; i < nodePorts.length; i++) {
      const item = nodePorts[i];
      const groupName = `grp-${i}`;
      lines.push(`  - name: ${JSON.stringify(`in-${i}`)}`);
      lines.push("    type: mixed");
      lines.push(`    port: ${item.port}`);
      lines.push('    listen: "127.0.0.1"');
      lines.push(`    proxy: ${JSON.stringify(groupName)}`);
      if (listenerAuth?.username && listenerAuth?.password) {
        lines.push("    users:");
        lines.push(`      - username: ${JSON.stringify(listenerAuth.username)}`);
        lines.push(`        password: ${JSON.stringify(listenerAuth.password)}`);
      }
    }
  }

  lines.push("rules:");
  lines.push("  - MATCH,REJECT");
  return lines.join("\n") + "\n";
}

async function queryMihomoController(controllerPort, secret, path, {
  method = "GET",
  body = undefined,
  timeoutMs = 4000,
} = {}) {
  const res = await fetch(`http://127.0.0.1:${controllerPort}${path}`, {
    method,
    headers: {
      Authorization: `Bearer ${secret}`,
      ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!res.ok) throw new Error(`Mihomo controller HTTP ${res.status}`);
  if (res.status === 204) return null;
  const text = await res.text();
  if (!text) return null;
  try { return JSON.parse(text); } catch { return text; }
}

async function lockMihomoListenerGroups(controllerPort, secret, nodePorts) {
  for (let i = 0; i < nodePorts.length; i++) {
    const groupName = `grp-${i}`;
    const targetName = nodePorts[i].name;
    try {
      await queryMihomoController(
        controllerPort,
        secret,
        `/proxies/${encodeURIComponent(groupName)}`,
        { method: "PUT", body: { name: targetName }, timeoutMs: 4000 },
      );
    } catch (err) {
      throw new Error(`绑定 Mihomo 监听端口到节点「${targetName}」失败：${err?.message || err}`);
    }
  }
}

async function waitForMihomoReady(controllerPort, secret, child, getSpawnError, timeoutMs = 8000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const spErr = typeof getSpawnError === "function" ? getSpawnError() : null;
    if (spErr) {
      throw new Error(`启动 Mihomo 失败：${spErr.message || spErr.code || "无法执行"}`);
    }
    if (child.exitCode !== null || child.signalCode !== null) {
      throw new Error(`Mihomo 进程提前退出（code=${child.exitCode ?? child.signalCode}）`);
    }
    try {
      await queryMihomoController(controllerPort, secret, "/version", { timeoutMs: 1200 });
      return;
    } catch {
      await new Promise((r) => setTimeout(r, 150));
    }
  }
  const spErr = typeof getSpawnError === "function" ? getSpawnError() : null;
  if (spErr) {
    throw new Error(`启动 Mihomo 失败：${spErr.message || spErr.code || "无法执行"}`);
  }
  throw new Error("等待 Mihomo 本地控制接口就绪超时");
}

function killChildProcess(child) {
  if (!child) return;
  try {
    if (child.exitCode === null && child.signalCode === null) {
      child.kill("SIGTERM");
      const force = setTimeout(() => {
        try {
          if (child.exitCode === null && child.signalCode === null) {
            child.kill("SIGKILL");
          }
        } catch {}
      }, 2000);
      force.unref?.();
    }
  } catch {}
}

async function killChildProcessAndWait(child, timeoutMs = 2600) {
  if (!child) return;
  if (child.exitCode !== null || child.signalCode !== null) return;
  await new Promise((done) => {
    let settled = false;
    let sigkillTimer = null;
    let giveUpTimer = null;
    const finish = () => {
      if (settled) return;
      settled = true;
      if (sigkillTimer) clearTimeout(sigkillTimer);
      if (giveUpTimer) clearTimeout(giveUpTimer);
      child.off?.("exit", finish);
      child.off?.("close", finish);
      done();
    };
    child.once?.("exit", finish);
    child.once?.("close", finish);
    try { child.kill("SIGTERM"); } catch { finish(); return; }
    if (settled) return;
    sigkillTimer = setTimeout(() => {
      try {
        if (child.exitCode === null && child.signalCode === null) {
          child.kill("SIGKILL");
        }
      } catch {}
    }, Math.min(1800, Math.max(400, timeoutMs - 500)));
    sigkillTimer.unref?.();
    giveUpTimer = setTimeout(finish, timeoutMs);
    giveUpTimer.unref?.();
  });
}

function pidFilePath(key) {
  return join(key, "mihomo", "mihomo.pid");
}

async function writePidFile(key, pid) {
  if (!Number.isInteger(pid) || pid <= 1) return;
  const target = pidFilePath(key);
  await mkdir(join(key, "mihomo"), { recursive: true, mode: 0o700 });
  const tmp = `${target}.${randomBytes(4).toString("hex")}.tmp`;
  try {
    await writeFile(tmp, `${pid}\n`, { mode: 0o600, flag: "wx" });
    await rename(tmp, target);
  } finally {
    await rm(tmp, { force: true }).catch(() => {});
  }
}

async function removePidFile(key) {
  await rm(pidFilePath(key), { force: true }).catch(() => {});
}

async function isOurMihomoPid(pid, workDir) {
  if (!Number.isInteger(pid) || pid <= 1 || pid === process.pid) return false;
  if (process.platform === "linux") {
    try {
      const cmdline = (await readFile(`/proc/${pid}/cmdline`, "utf8")).replace(/\0/g, " ");
      return /(?:mihomo|clash-meta)/i.test(cmdline) && cmdline.includes(workDir);
    } catch {
      return false;
    }
  }
  return false;
}

/**
 * Reclaim any orphan Mihomo process persisted in `mihomo.pid` across plugin-host
 * reloads (especially in long-running Docker containers).
 */
async function reclaimOrphanMihomoPid(key) {
  const workDir = join(key, "mihomo");
  let pid = 0;
  try {
    pid = Number.parseInt((await readFile(pidFilePath(key), "utf8")).trim(), 10);
  } catch {
    return;
  }
  if (!Number.isInteger(pid) || pid <= 1) {
    await removePidFile(key);
    return;
  }
  // Never kill our own tracked active process via orphan path
  const current = runningManagers.get(key);
  if (current?.child?.pid === pid) return;

  if (await isOurMihomoPid(pid, workDir)) {
    try { process.kill(pid, "SIGTERM"); } catch {}
    const deadline = Date.now() + 2000;
    while (Date.now() < deadline) {
      try {
        process.kill(pid, 0);
        await new Promise((r) => setTimeout(r, 120));
      } catch {
        break;
      }
    }
    try {
      process.kill(pid, 0);
      process.kill(pid, "SIGKILL");
    } catch {}
  }
  await removePidFile(key);
}

async function stopMihomoUnlocked(key) {
  const st = runningManagers.get(key);
  if (!st) {
    await reclaimOrphanMihomoPid(key);
    return { stopped: false };
  }
  st.stopping = true;
  runningManagers.delete(key);
  await killChildProcessAndWait(st.child);
  await removePidFile(key);
  return { stopped: true };
}

export async function stopMihomo({ root = poolDir() } = {}) {
  const key = resolve(root);
  return withRootLock(key, () => stopMihomoUnlocked(key));
}

export async function stopAllMihomo() {
  const keys = [...runningManagers.keys()];
  await Promise.all(keys.map((k) => stopMihomo({ root: k }).catch(() => {})));
}

export function getMihomoRuntimeState({ root = poolDir() } = {}) {
  const key = resolve(root);
  const st = runningManagers.get(key);
  if (!st || st.crashed || !st.child || st.child.exitCode !== null || st.child.signalCode !== null) {
    return {
      running: false,
      pid: null,
      startedAt: null,
      nodes: [],
      lastStderr: sanitizeMihomoLog(st?.lastStderr || ""),
    };
  }
  return {
    running: true,
    pid: st.child.pid || null,
    startedAt: st.startedAt,
    nodes: st.nodes.map((n) => ({ ...n })),
    lastStderr: sanitizeMihomoLog(st.lastStderr || ""),
  };
}

// Wire live runtime nodes into `lib/proxy-pool.mjs` so `resolveAccountProxy`
// always sees the active local listener ports for bound subscription nodes.
registerRuntimeNodeProvider((root) => {
  const st = getMihomoRuntimeState({ root });
  return st.running ? st.nodes : [];
});

async function spawnMihomoProcess(binPath, workDir, cfgFile, controllerPort, secret) {
  installExitHook();
  const child = spawn(binPath, ["-d", workDir, "-f", cfgFile], {
    stdio: ["ignore", "pipe", "pipe"],
    shell: false,
    windowsHide: true,
  });
  let spawnErr = null;
  let lastStderr = "";
  const appendLog = (chunk) => {
    const text = String(chunk || "").trim();
    if (!text) return;
    lastStderr = (lastStderr + "\n" + text).slice(-600).trim();
  };
  // Always attach `error` immediately so ENOENT/EACCES/ENOEXEC never crash host.
  child.once("error", (err) => {
    spawnErr = err;
    appendLog(err?.message || err?.code || "spawn error");
  });
  child.stderr?.on("data", appendLog);
  child.stdout?.on("data", appendLog);
  child.unref?.();
  try {
    await waitForMihomoReady(controllerPort, secret, child, () => spawnErr);
    return { child, getLastStderr: () => lastStderr, realController: true };
  } catch (err) {
    await killChildProcessAndWait(child, 1500);
    const tail = sanitizeMihomoLog(lastStderr);
    throw new Error(`${err.message}${tail ? `：${tail.slice(-180)}` : ""}`);
  }
}

async function probeNodesWithMihomo(binPath, workDir, usedPorts, spawnImpl) {
  const probeCtrlPort = await allocateFreePort(0, usedPorts);
  const probeSecret = randomBytes(24).toString("hex");
  const probeCfgFile = join(workDir, `probe-${randomBytes(4).toString("hex")}.yaml`);
  await mkdir(workDir, { recursive: true, mode: 0o700 });
  await writeFile(
    probeCfgFile,
    buildMihomoConfigYaml({
      controllerPort: probeCtrlPort,
      secret: probeSecret,
      providerFile: "./subscription.raw",
      nodePorts: [],
    }),
    { mode: 0o600 },
  );
  const probeProc = await spawnImpl(binPath, workDir, probeCfgFile, probeCtrlPort, probeSecret);
  try {
    const prov = await queryMihomoController(probeCtrlPort, probeSecret, "/providers/proxies/sub");
    return Array.isArray(prov?.proxies)
      ? prov.proxies.map((p) => ({ name: p?.name, type: p?.type }))
      : [];
  } finally {
    await killChildProcessAndWait(probeProc.child, 1500);
    await rm(probeCfgFile, { force: true }).catch(() => {});
  }
}

async function startOrReloadMihomoUnlocked({
  key,
  config = null,
  spawnImpl = spawnMihomoProcess,
}) {
  const cfg = config || await readProxyPoolConfig({ root: key });
  if (!cfg.enabled || !cfg.subscription?.enabled) {
    await stopMihomoUnlocked(key);
    return { running: false, nodes: [] };
  }

  const binInfo = await findMihomoBinary({ root: key, configuredPath: cfg.subscription.mihomoBin });
  if (!binInfo.found) {
    throw new Error("未检测到 Mihomo 核心二进制：请点击「一键下载 Mihomo 核心」或通过 MAGPIE_GPTFREE_MIHOMO_BIN 指定路径");
  }

  const workDir = join(key, "mihomo");
  const subFile = join(workDir, "subscription.raw");
  let rawSub = "";
  try {
    rawSub = await readFile(subFile, "utf8");
  } catch {
    throw new Error("尚未拉取订阅内容，请先点击「拉取订阅并启动」");
  }

  const filterOpts = {
    includePattern: cfg.subscription.includePattern,
    excludePattern: cfg.subscription.excludePattern,
    maxNodes: cfg.subscription.maxNodes,
  };
  const parsed = parseSubscriptionContent(rawSub, filterOpts);

  await stopMihomoUnlocked(key);

  const usedPorts = new Set();
  const basePort = cfg.subscription.basePort || 18400;
  let candidateNodes = parsed.nodes;
  let effectiveFormat = parsed.format;
  let effectiveTotalRaw = parsed.totalRaw;
  let effectiveFilteredOut = parsed.filteredOut;

  // When running real Mihomo, query its authoritative `/providers/proxies/sub`
  // list whenever static parsing returned nothing OR the subscription is V2Ray/URI
  // (where Mihomo's ConvertsV2Ray generates canonical/deduplicated node names).
  const needsAuthoritativeProbe = spawnImpl === spawnMihomoProcess && (
    !candidateNodes.length ||
    parsed.format === "v2ray_base64" ||
    parsed.format === "uri_list" ||
    parsed.format === "unknown"
  );
  if (needsAuthoritativeProbe) {
    try {
      const rawList = await probeNodesWithMihomo(binInfo.path, workDir, usedPorts, spawnImpl);
      if (rawList.length > 0) {
        const filtered = filterSubscriptionNodes(rawList, filterOpts);
        candidateNodes = filtered.nodes;
        effectiveTotalRaw = filtered.totalRaw;
        effectiveFilteredOut = filtered.filteredOut;
        if (effectiveFormat === "unknown") effectiveFormat = "mihomo_provider";
      }
    } catch (err) {
      if (!candidateNodes.length) throw err;
    }
  }

  if (!candidateNodes.length) {
    throw new Error("订阅中未筛选出可用节点（请检查订阅内容或包含/排除关键词）");
  }

  const controllerPort = await allocateFreePort(0, usedPorts);
  const secret = randomBytes(24).toString("hex");
  const listenerAuth = {
    username: "magpie",
    password: randomBytes(16).toString("hex"),
  };
  const runtimeNodePorts = [];
  const persistedNodePorts = [];
  for (let i = 0; i < candidateNodes.length; i++) {
    const port = await allocateFreePort(basePort + i, usedPorts);
    runtimeNodePorts.push({
      name: candidateNodes[i].name,
      type: candidateNodes[i].type,
      port,
      proxyUrl: `http://${listenerAuth.username}:${listenerAuth.password}@127.0.0.1:${port}`,
    });
    persistedNodePorts.push({
      name: candidateNodes[i].name,
      type: candidateNodes[i].type,
      port,
      proxyUrl: `http://127.0.0.1:${port}`,
    });
  }

  const cfgFile = join(workDir, "config.yaml");
  const yaml = buildMihomoConfigYaml({
    controllerPort,
    secret,
    providerFile: "./subscription.raw",
    nodePorts: runtimeNodePorts,
    listenerAuth,
  });
  await mkdir(workDir, { recursive: true, mode: 0o700 });
  const tmpCfg = `${cfgFile}.${randomBytes(4).toString("hex")}.tmp`;
  try {
    await writeFile(tmpCfg, yaml, { mode: 0o600, flag: "wx" });
    await rename(tmpCfg, cfgFile);
  } finally {
    await rm(tmpCfg, { force: true }).catch(() => {});
  }

  const proc = await spawnImpl(binInfo.path, workDir, cfgFile, controllerPort, secret);
  try {
    // Lock each select group (`grp-${i}`) to its exact target proxy name.
    if (proc.realController === true) {
      await lockMihomoListenerGroups(controllerPort, secret, runtimeNodePorts);
    }
  } catch (err) {
    await killChildProcessAndWait(proc.child, 1500);
    throw err;
  }

  const state = {
    child: proc.child,
    startedAt: new Date().toISOString(),
    controllerPort,
    nodes: runtimeNodePorts,
    stopping: false,
    crashed: false,
    exitedAt: null,
    cachedStderr: "",
    get lastStderr() {
      return proc.getLastStderr?.() || this.cachedStderr || "";
    },
  };
  runningManagers.set(key, state);
  ensureLastFail.delete(key);
  if (proc.child?.pid) {
    await writePidFile(key, proc.child.pid).catch(() => {});
  }

  proc.child?.once?.("exit", () => {
    if (runningManagers.get(key) === state && !state.stopping) {
      state.crashed = true;
      state.exitedAt = Date.now();
      state.cachedStderr = sanitizeMihomoLog(proc.getLastStderr?.() || "");
      removePidFile(key).catch(() => {});
    }
  });

  await writeProxyPoolConfig({
    subscription: {
      nodes: persistedNodePorts,
      lastError: "",
    },
  }, { root: key });

  return {
    running: true,
    pid: proc.child?.pid || null,
    nodes: runtimeNodePorts,
    format: effectiveFormat,
    totalRaw: effectiveTotalRaw,
    filteredOut: effectiveFilteredOut,
  };
}

/**
 * Start or reload Mihomo for the saved `subscription.raw` file using the
 * current proxy-pool configuration. Serialized per `root`.
 */
export async function startOrReloadMihomo({
  root = poolDir(),
  config = null,
  spawnImpl = spawnMihomoProcess,
} = {}) {
  const key = resolve(root);
  return withRootLock(key, () => startOrReloadMihomoUnlocked({ key, config, spawnImpl }));
}

/**
 * Single-flight lazy starter / crash self-healer used by `resolveAccountProxy`
 * and plugin cold-start paths. Respects a short error cooldown so broken
 * setups do not storm-spawn Mihomo on every request.
 */
export async function ensureMihomoRunning({
  root = poolDir(),
  spawnImpl = spawnMihomoProcess,
} = {}) {
  const key = resolve(root);
  const current = getMihomoRuntimeState({ root: key });
  if (current.running && current.nodes.length > 0) {
    return current.nodes;
  }
  const existingPromise = ensureInFlight.get(key);
  if (existingPromise) return existingPromise;

  const lastFail = ensureLastFail.get(key);
  if (lastFail && Date.now() - lastFail.at < ENSURE_COOLDOWN_MS) {
    return [];
  }

  const work = (async () => {
    try {
      const cfg = await readProxyPoolConfig({ root: key });
      if (!cfg.enabled || !cfg.subscription?.enabled) return [];
      const started = await startOrReloadMihomo({ root: key, config: cfg, spawnImpl });
      return started.running ? started.nodes : [];
    } catch (err) {
      ensureLastFail.set(key, { at: Date.now(), error: String(err?.message || err) });
      return [];
    } finally {
      ensureInFlight.delete(key);
    }
  })();

  ensureInFlight.set(key, work);
  return work;
}

registerRuntimeEnsureProvider((root) => ensureMihomoRunning({ root }));

/**
 * Fetch the configured remote Clash/V2Ray subscription URL, persist it as
 * `0600` under `<root>/mihomo/subscription.raw`, parse preview nodes, and
 * start/reload Mihomo if both switches are still enabled and binary is available.
 */
export async function refreshSubscription({
  root = poolDir(),
  fetcher = null,
  startIfEnabled = true,
  spawnImpl = spawnMihomoProcess,
} = {}) {
  const key = resolve(root);
  return withRootLock(key, async () => {
    const cfg = await readProxyPoolConfig({ root: key });
    const urlCheck = validateSubscriptionUrl(cfg.subscription?.url || "");
    if (urlCheck.error || !urlCheck.url) {
      throw new Error(urlCheck.error || "请先填写有效的订阅链接");
    }

    const ua = cfg.subscription.userAgent || "clash.meta";
    const fetchProxy = cfg.subscription.fetchProxy || "";
    const validateSubHop = async (hopUrl, { viaProxy } = {}) => {
      await assertSafeRemoteUrl(hopUrl, {
        requireHttps: false,
        checkDns: !viaProxy,
        label: "订阅链接",
      });
    };

    const res = typeof fetcher === "function"
      ? await fetcher(urlCheck.url, { method: "GET", headers: { "User-Agent": ua }, proxy: fetchProxy })
      : await proxyFetch(urlCheck.url, {
          method: "GET",
          headers: { "User-Agent": ua, Accept: "*/*" },
          signal: AbortSignal.timeout(25_000),
        }, {
          proxy: fetchProxy,
          timeoutMs: 25_000,
          maxBytes: MAX_SUBSCRIPTION_BYTES,
          validateUrl: validateSubHop,
        });
    if (!res.ok) {
      const errMsg = `拉取订阅失败（HTTP ${res.status}）`;
      await writeProxyPoolConfig({ subscription: { lastError: errMsg } }, { root: key });
      throw new Error(errMsg);
    }
    const rawText = await res.text();
    if (!rawText || !rawText.trim()) {
      const errMsg = "订阅链接返回内容为空";
      await writeProxyPoolConfig({ subscription: { lastError: errMsg } }, { root: key });
      throw new Error(errMsg);
    }

    const workDir = join(key, "mihomo");
    await mkdir(workDir, { recursive: true, mode: 0o700 });
    const subFile = join(workDir, "subscription.raw");
    const tmpSub = `${subFile}.${randomBytes(4).toString("hex")}.tmp`;
    try {
      await writeFile(tmpSub, rawText, { mode: 0o600, flag: "wx" });
      await rename(tmpSub, subFile);
    } finally {
      await rm(tmpSub, { force: true }).catch(() => {});
    }

    // Re-read config after network fetch so a user toggle-off during fetch is honored.
    const latestCfg = await readProxyPoolConfig({ root: key });
    const parsed = parseSubscriptionContent(rawText, {
      includePattern: latestCfg.subscription.includePattern,
      excludePattern: latestCfg.subscription.excludePattern,
      maxNodes: latestCfg.subscription.maxNodes,
    });

    const basePort = latestCfg.subscription.basePort || 18400;
    const previewNodes = parsed.nodes.map((n, i) => ({
      name: n.name,
      type: n.type,
      port: basePort + i,
      proxyUrl: `http://127.0.0.1:${basePort + i}`,
    }));

    const updated = await writeProxyPoolConfig({
      subscription: {
        nodes: previewNodes,
        lastUpdatedAt: new Date().toISOString(),
        lastError: "",
      },
    }, { root: key });

    let runtime = {
      running: false,
      nodes: previewNodes,
      format: parsed.format,
      totalRaw: parsed.totalRaw,
      filteredOut: parsed.filteredOut,
    };
    if (startIfEnabled && updated.enabled && updated.subscription.enabled) {
      try {
        runtime = await startOrReloadMihomoUnlocked({ key, config: updated, spawnImpl });
      } catch (err) {
        const cleanErr = sanitizeMihomoLog(err?.message || err).slice(0, 220);
        await writeProxyPoolConfig({
          subscription: { lastError: cleanErr },
        }, { root: key });
        throw err;
      }
    }

    return {
      ok: true,
      format: runtime.format || parsed.format,
      totalRaw: typeof runtime.totalRaw === "number" ? runtime.totalRaw : parsed.totalRaw,
      filteredOut: typeof runtime.filteredOut === "number" ? runtime.filteredOut : parsed.filteredOut,
      running: runtime.running,
      nodes: runtime.nodes,
    };
  });
}
