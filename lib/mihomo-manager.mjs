/**
 * Managed Mihomo (Clash Meta) loopback sidecar for Clash YAML & V2Ray/Base64
 * subscription multi-port forwarding (v0.8.0).
 *
 * Design guarantees:
 * - Zero npm dependencies (uses only `node:child_process`, `node:net`,
 *   `node:zlib`, and existing `lib/zip.mjs` + `lib/http-proxy.mjs`).
 * - Strictly opt-in: never starts or downloads anything unless the user
 *   explicitly enables multi-proxy + subscription mode or clicks download.
 * - Loopback-only (`127.0.0.1`), `allow-lan: false`, `MATCH,REJECT` fallback
 *   so no traffic can silently leak to DIRECT host IP.
 */
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { access, chmod, mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { constants as fsConstants } from "node:fs";
import { createServer as createNetServer } from "node:net";
import { join, resolve } from "node:path";
import { gunzipSync } from "node:zlib";

import { proxyFetch } from "./http-proxy.mjs";
import { poolDir } from "./pool-vault.mjs";
import {
  filterSubscriptionNodes,
  parseSubscriptionContent,
  readProxyPoolConfig,
  registerRuntimeNodeProvider,
  validateSubscriptionUrl,
  writeProxyPoolConfig,
} from "./proxy-pool.mjs";
import { extractZipFiles } from "./zip.mjs";

const MIHOMO_RELEASE_API = "https://api.github.com/repos/MetaCubeX/mihomo/releases/latest";
const MAX_SUBSCRIPTION_BYTES = 8 * 1024 * 1024;
const MAX_BINARY_ARCHIVE_BYTES = 45 * 1024 * 1024;

const runningManagers = new Map(); // resolvedRoot -> manager state
let exitHookInstalled = false;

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

function getManagedBinaryPath(root = poolDir()) {
  const exe = process.platform === "win32" ? "mihomo.exe" : "mihomo";
  return join(resolve(root), "bin", exe);
}

async function isExecutableFile(filepath) {
  if (!filepath || typeof filepath !== "string") return false;
  try {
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
 * 1. Explicit config path (`subscription.mihomoBin`)
 * 2. Environment variable `MAGPIE_GPTFREE_MIHOMO_BIN`
 * 3. Plugin data volume `<root>/bin/mihomo(.exe)`
 * 4. System PATH (`mihomo`, `clash-meta`)
 */
export async function findMihomoBinary({ root = poolDir(), configuredPath = "" } = {}) {
  const candidates = [
    { path: String(configuredPath || "").trim(), source: "config" },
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
  // Prefer compatible/standard build (avoid alpha/go120/v3-only mismatches on older CPUs).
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
  return {
    name: preferred.name,
    url: preferred.browser_download_url,
    ext,
  };
}

function applyMirrorPrefix(url, mirror = "") {
  const m = String(mirror || "").trim();
  if (!m) return url;
  let u;
  try { u = new URL(m); } catch {
    throw new Error("下载镜像地址不是合法的 http(s) URL");
  }
  if (!["http:", "https:"].includes(u.protocol)) {
    throw new Error("下载镜像地址只允许 http:// 或 https://");
  }
  const base = m.endsWith("/") ? m : m + "/";
  return base + url;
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
  const apiUrl = applyMirrorPrefix(MIHOMO_RELEASE_API, mirror);
  const metaRes = typeof fetcher === "function"
    ? await fetcher(apiUrl, { headers: { "User-Agent": "magpie-gptfree/0.8.0", Accept: "application/vnd.github+json" } })
    : await proxyFetch(apiUrl, {
        method: "GET",
        headers: { "User-Agent": "magpie-gptfree/0.8.0", Accept: "application/vnd.github+json" },
      }, { proxy, timeoutMs: 25_000, maxBytes: 2 * 1024 * 1024 });
  if (!metaRes.ok) {
    throw new Error(`查询 Mihomo 最新版本失败（HTTP ${metaRes.status}）；如容器直连 GitHub 不通，请配置下载镜像/代理或手动放入 bin 目录`);
  }
  const release = await metaRes.json();
  const asset = selectMihomoReleaseAsset(release?.assets, { platform, arch });
  const downloadUrl = applyMirrorPrefix(asset.url, mirror);

  const binRes = typeof fetcher === "function"
    ? await fetcher(downloadUrl, { headers: { "User-Agent": "magpie-gptfree/0.8.0" } })
    : await proxyFetch(downloadUrl, {
        method: "GET",
        headers: { "User-Agent": "magpie-gptfree/0.8.0" },
      }, { proxy, timeoutMs: 120_000, maxBytes: MAX_BINARY_ARCHIVE_BYTES });
  if (!binRes.ok) {
    throw new Error(`下载 Mihomo 失败（HTTP ${binRes.status}）`);
  }
  const archiveBuf = Buffer.from(await binRes.arrayBuffer());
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

  const target = getManagedBinaryPath(root);
  await mkdir(join(resolve(root), "bin"), { recursive: true, mode: 0o700 });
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
 * its own `127.0.0.1` mixed (HTTP + SOCKS5) inbound port.
 */
export function buildMihomoConfigYaml({
  controllerPort,
  secret,
  providerFile = "./subscription.raw",
  nodePorts = [],
}) {
  const lines = [
    "# Auto-generated by magpie-gptfree v0.8.0 (loopback-only multi-inbound)",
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
    lines.push("listeners:");
    for (let i = 0; i < nodePorts.length; i++) {
      const item = nodePorts[i];
      lines.push(`  - name: ${JSON.stringify(`in-${i}`)}`);
      lines.push("    type: mixed");
      lines.push(`    port: ${item.port}`);
      lines.push('    listen: "127.0.0.1"');
      lines.push(`    proxy: ${JSON.stringify(item.name)}`);
    }
  }

  lines.push("rules:");
  lines.push("  - MATCH,REJECT");
  return lines.join("\n") + "\n";
}

async function queryMihomoController(controllerPort, secret, path, { timeoutMs = 4000 } = {}) {
  const res = await fetch(`http://127.0.0.1:${controllerPort}${path}`, {
    method: "GET",
    headers: { Authorization: `Bearer ${secret}` },
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!res.ok) throw new Error(`Mihomo controller HTTP ${res.status}`);
  return res.json();
}

async function waitForMihomoReady(controllerPort, secret, child, timeoutMs = 8000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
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

export async function stopMihomo({ root = poolDir() } = {}) {
  const key = resolve(root);
  const st = runningManagers.get(key);
  if (!st) return { stopped: false };
  runningManagers.delete(key);
  killChildProcess(st.child);
  return { stopped: true };
}

export function getMihomoRuntimeState({ root = poolDir() } = {}) {
  const key = resolve(root);
  const st = runningManagers.get(key);
  if (!st || !st.child || st.child.exitCode !== null || st.child.signalCode !== null) {
    return {
      running: false,
      pid: null,
      startedAt: null,
      nodes: [],
      lastStderr: st?.lastStderr || "",
    };
  }
  return {
    running: true,
    pid: st.child.pid || null,
    startedAt: st.startedAt,
    nodes: st.nodes.map((n) => ({ ...n })),
    lastStderr: st.lastStderr || "",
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
  let lastStderr = "";
  const appendLog = (chunk) => {
    const text = String(chunk || "").trim();
    if (!text) return;
    lastStderr = (lastStderr + "\n" + text).slice(-600).trim();
  };
  child.stderr?.on("data", appendLog);
  child.stdout?.on("data", appendLog);
  child.unref?.();
  try {
    await waitForMihomoReady(controllerPort, secret, child);
    return { child, getLastStderr: () => lastStderr };
  } catch (err) {
    killChildProcess(child);
    throw new Error(`${err.message}${lastStderr ? `：${lastStderr.slice(-180)}` : ""}`);
  }
}

/**
 * Start or reload Mihomo for the saved `subscription.raw` file using the
 * current proxy-pool configuration.
 */
export async function startOrReloadMihomo({
  root = poolDir(),
  config = null,
  spawnImpl = spawnMihomoProcess,
} = {}) {
  const key = resolve(root);
  const cfg = config || await readProxyPoolConfig({ root: key });
  if (!cfg.enabled || !cfg.subscription?.enabled) {
    await stopMihomo({ root: key });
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

  const parsed = parseSubscriptionContent(rawSub, {
    includePattern: cfg.subscription.includePattern,
    excludePattern: cfg.subscription.excludePattern,
    maxNodes: cfg.subscription.maxNodes,
  });

  await stopMihomo({ root: key });

  const usedPorts = new Set();
  const basePort = cfg.subscription.basePort || 18400;
  let candidateNodes = parsed.nodes;

  // If static parser found nothing (e.g. exotic provider encoding), probe once
  // via Mihomo's own native proxy-provider parser before allocating listeners.
  if (!candidateNodes.length && spawnImpl === spawnMihomoProcess) {
    const probeCtrlPort = await allocateFreePort(0, usedPorts);
    const probeSecret = randomBytes(24).toString("hex");
    const probeCfgFile = join(workDir, "probe.yaml");
    await writeFile(
      probeCfgFile,
      buildMihomoConfigYaml({ controllerPort: probeCtrlPort, secret: probeSecret, providerFile: "./subscription.raw", nodePorts: [] }),
      { mode: 0o600 },
    );
    const probeProc = await spawnImpl(binInfo.path, workDir, probeCfgFile, probeCtrlPort, probeSecret);
    try {
      const prov = await queryMihomoController(probeCtrlPort, probeSecret, "/providers/proxies/sub");
      const rawList = Array.isArray(prov?.proxies)
        ? prov.proxies.map((p) => ({ name: p?.name, type: p?.type }))
        : [];
      candidateNodes = filterSubscriptionNodes(rawList, {
        includePattern: cfg.subscription.includePattern,
        excludePattern: cfg.subscription.excludePattern,
        maxNodes: cfg.subscription.maxNodes,
      }).nodes;
    } finally {
      killChildProcess(probeProc.child);
      await rm(probeCfgFile, { force: true }).catch(() => {});
    }
  }

  if (!candidateNodes.length) {
    throw new Error("订阅中未筛选出可用节点（请检查订阅内容或包含/排除关键词）");
  }

  const controllerPort = await allocateFreePort(0, usedPorts);
  const secret = randomBytes(24).toString("hex");
  const nodePorts = [];
  for (let i = 0; i < candidateNodes.length; i++) {
    const port = await allocateFreePort(basePort + i, usedPorts);
    nodePorts.push({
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
    nodePorts,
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
  const state = {
    child: proc.child,
    startedAt: new Date().toISOString(),
    controllerPort,
    nodes: nodePorts,
    get lastStderr() { return proc.getLastStderr?.() || ""; },
  };
  runningManagers.set(key, state);
  proc.child?.once?.("exit", () => {
    if (runningManagers.get(key) === state) {
      runningManagers.delete(key);
    }
  });

  await writeProxyPoolConfig({
    subscription: {
      nodes: nodePorts,
      lastError: "",
    },
  }, { root: key });

  return {
    running: true,
    pid: proc.child?.pid || null,
    nodes: nodePorts,
  };
}

/**
 * Fetch the configured remote Clash/V2Ray subscription URL, persist it as
 * `0600` under `<root>/mihomo/subscription.raw`, parse preview nodes, and
 * start/reload Mihomo if both switches are enabled and binary is available.
 */
export async function refreshSubscription({
  root = poolDir(),
  fetcher = null,
  startIfEnabled = true,
  spawnImpl = spawnMihomoProcess,
} = {}) {
  const key = resolve(root);
  const cfg = await readProxyPoolConfig({ root: key });
  const urlCheck = validateSubscriptionUrl(cfg.subscription?.url || "");
  if (urlCheck.error || !urlCheck.url) {
    throw new Error(urlCheck.error || "请先填写有效的订阅链接");
  }

  const ua = cfg.subscription.userAgent || "clash.meta";
  const fetchProxy = cfg.subscription.fetchProxy || "";
  const res = typeof fetcher === "function"
    ? await fetcher(urlCheck.url, { method: "GET", headers: { "User-Agent": ua }, proxy: fetchProxy })
    : await proxyFetch(urlCheck.url, {
        method: "GET",
        headers: { "User-Agent": ua, Accept: "*/*" },
      }, { proxy: fetchProxy, timeoutMs: 25_000, maxBytes: MAX_SUBSCRIPTION_BYTES });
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

  const parsed = parseSubscriptionContent(rawText, {
    includePattern: cfg.subscription.includePattern,
    excludePattern: cfg.subscription.excludePattern,
    maxNodes: cfg.subscription.maxNodes,
  });

  const basePort = cfg.subscription.basePort || 18400;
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

  let runtime = { running: false, nodes: previewNodes };
  if (startIfEnabled && updated.enabled && updated.subscription.enabled) {
    try {
      runtime = await startOrReloadMihomo({ root: key, config: updated, spawnImpl });
    } catch (err) {
      await writeProxyPoolConfig({
        subscription: { lastError: String(err?.message || err).slice(0, 220) },
      }, { root: key });
      throw err;
    }
  }

  return {
    ok: true,
    format: parsed.format,
    totalRaw: parsed.totalRaw,
    filteredOut: parsed.filteredOut,
    running: runtime.running,
    nodes: runtime.nodes,
  };
}
