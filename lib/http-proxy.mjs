/**
 * Zero-dependency HTTP/HTTPS/SOCKS5 proxy transport and environment helpers for
 * Node.js requests (Codex verify/models, Codex /responses SSE, OAuth token exchange).
 *
 * Respects explicit proxy URLs, `MAGPIE_GPTFREE_PROXY`, standard proxy environment
 * variables (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`), and `NO_PROXY` bypass rules.
 */
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import { connect as netConnect, isIP } from "node:net";
import { connect as tlsConnect } from "node:tls";
import { existsSync } from "node:fs";

function stripHostBrackets(host) {
  return String(host || "").trim().replace(/^\[|\]$/g, "");
}

function encodeSocks5TargetAddress(rawHost) {
  const bare = stripHostBrackets(rawHost);
  const ipKind = isIP(bare);
  if (ipKind === 4) {
    const octets = bare.split(".").map((n) => Number(n));
    return Buffer.from([0x01, ...octets]);
  }
  if (ipKind === 6) {
    // Expand IPv6 into 16 raw bytes for SOCKS5 ATYP=0x04
    let s = bare.toLowerCase().split("%")[0];
    const lastColon = s.lastIndexOf(":");
    if (lastColon >= 0 && s.slice(lastColon + 1).includes(".")) {
      const v4 = s.slice(lastColon + 1).split(".").map((n) => Number(n));
      s = `${s.slice(0, lastColon)}:${((v4[0] << 8) | v4[1]).toString(16)}:${((v4[2] << 8) | v4[3]).toString(16)}`;
    }
    const halves = s.split("::");
    const left = halves[0] ? halves[0].split(":").filter(Boolean) : [];
    const right = halves.length === 2 && halves[1] ? halves[1].split(":").filter(Boolean) : [];
    const fill = halves.length === 2 ? Math.max(0, 8 - left.length - right.length) : 0;
    const groups = [...left, ...new Array(fill).fill("0"), ...right];
    const buf = Buffer.alloc(17);
    buf[0] = 0x04;
    for (let i = 0; i < 8; i++) {
      buf.writeUInt16BE(parseInt(groups[i] || "0", 16), 1 + i * 2);
    }
    return buf;
  }
  const hostBuf = Buffer.from(bare, "utf8");
  if (hostBuf.length > 255) throw new Error("目标主机名过长");
  return Buffer.concat([Buffer.from([0x03, hostBuf.length]), hostBuf]);
}

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);
const SUPPORTED_PROXY_PROTOCOLS = new Set(["http:", "https:", "socks5:", "socks5h:"]);

function abortError(message = "Request aborted") {
  const err = new Error(message);
  err.name = "AbortError";
  return err;
}

export function isDockerContainer() {
  if (process.env.MAGPIE_GPTFREE_DOCKER === "1") return true;
  if (process.env.MAGPIE_GPTFREE_DOCKER === "0") return false;
  if (process.platform !== "linux") return false;
  try {
    return existsSync("/.dockerenv") || existsSync("/run/.containerenv");
  } catch {
    return false;
  }
}

export function isHeadlessLinux(platform = process.platform, env = process.env) {
  if (platform !== "linux") return false;
  return !String(env?.DISPLAY || "").trim() && !String(env?.WAYLAND_DISPLAY || "").trim();
}

export function normalizeProxyInput(raw) {
  const trimmed = String(raw || "").trim();
  if (!trimmed) return "";
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed)) return trimmed;
  return `http://${trimmed}`;
}

/**
 * Strip embedded username/password from a proxy URL before logging or showing in UI.
 */
export function sanitizeProxyForDisplay(raw) {
  const value = String(raw || "").trim();
  if (!value) return "";
  try {
    const u = new URL(normalizeProxyInput(value));
    const hasCreds = Boolean(u.username || u.password);
    const path = u.pathname === "/" ? "" : u.pathname;
    const query = u.search ? "?***" : "";
    return `${u.protocol}//${hasCreds ? "***@" : ""}${u.host}${path}${query}`;
  } catch {
    return "[invalid-proxy]";
  }
}

export function matchesNoProxy(targetUrl, noProxyEnv = process.env.NO_PROXY || process.env.no_proxy || "") {
  let target;
  try { target = new URL(String(targetUrl)); }
  catch { return false; }
  const hostname = target.hostname.toLowerCase();
  if (LOOPBACK_HOSTS.has(hostname)) return true;
  const targetPort = target.port || (target.protocol === "https:" ? "443" : "80");
  const raw = String(noProxyEnv || "").trim();
  if (!raw) return false;
  for (const part of raw.split(",")) {
    const rule = part.trim().toLowerCase();
    if (!rule) continue;
    if (rule === "*") return true;
    let ruleHost = rule;
    let rulePort = "";
    const colonIdx = rule.lastIndexOf(":");
    if (colonIdx > 0 && !rule.includes("]")) {
      ruleHost = rule.slice(0, colonIdx);
      rulePort = rule.slice(colonIdx + 1);
    }
    if (rulePort && rulePort !== targetPort) continue;
    if (ruleHost.startsWith(".")) {
      const bare = ruleHost.slice(1);
      if (hostname === bare || hostname.endsWith(ruleHost)) return true;
    } else if (hostname === ruleHost || hostname.endsWith(`.${ruleHost}`)) {
      return true;
    }
  }
  return false;
}

function isLoopbackTarget(targetUrl) {
  if (!targetUrl) return false;
  try {
    const hostname = new URL(String(targetUrl)).hostname.toLowerCase();
    return LOOPBACK_HOSTS.has(hostname);
  } catch {
    return false;
  }
}

export function resolveEffectiveProxy(explicitProxy = "", targetUrl = "", env = process.env) {
  if (isLoopbackTarget(targetUrl)) {
    return "";
  }
  const direct = String(explicitProxy || "").trim();
  if (direct) return normalizeProxyInput(direct);

  if (targetUrl && matchesNoProxy(targetUrl, env.NO_PROXY || env.no_proxy || "")) {
    return "";
  }

  const pluginEnv = String(env.MAGPIE_GPTFREE_PROXY || "").trim();
  if (pluginEnv) return normalizeProxyInput(pluginEnv);

  let isHttps = true;
  if (targetUrl) {
    try { isHttps = new URL(String(targetUrl)).protocol === "https:"; } catch {}
  }
  const keys = isHttps
    ? ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy"]
    : ["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy", "HTTPS_PROXY", "https_proxy"];
  for (const key of keys) {
    const val = String(env[key] || "").trim();
    if (val) return normalizeProxyInput(val);
  }
  return "";
}

function normalizeHeaders(inputHeaders) {
  const out = {};
  if (!inputHeaders) return out;
  if (typeof inputHeaders.forEach === "function") {
    inputHeaders.forEach((value, key) => { out[key] = value; });
    return out;
  }
  if (Array.isArray(inputHeaders)) {
    for (const pair of inputHeaders) {
      if (Array.isArray(pair) && pair[0]) out[String(pair[0])] = String(pair[1] ?? "");
    }
    return out;
  }
  if (typeof inputHeaders === "object") {
    for (const [k, v] of Object.entries(inputHeaders)) {
      if (v !== undefined && v !== null) out[k] = String(v);
    }
  }
  return out;
}

function hasHeader(headersObj, name) {
  const needle = name.toLowerCase();
  return Object.keys(headersObj).some((k) => k.toLowerCase() === needle);
}

function toBufferBody(body) {
  if (body === undefined || body === null) return null;
  if (Buffer.isBuffer(body)) return body;
  if (body instanceof Uint8Array) return Buffer.from(body.buffer, body.byteOffset, body.byteLength);
  if (body instanceof ArrayBuffer) return Buffer.from(body);
  if (typeof body === "string") return Buffer.from(body, "utf8");
  return Buffer.from(String(body), "utf8");
}

function proxyAuthHeader(proxyUrlObj) {
  if (!proxyUrlObj.username && !proxyUrlObj.password) return null;
  const creds = Buffer.from(
    `${decodeURIComponent(proxyUrlObj.username)}:${decodeURIComponent(proxyUrlObj.password)}`,
    "utf8",
  ).toString("base64");
  return `Basic ${creds}`;
}

function openHttpConnectTunnel({ proxy, targetHost, targetPort, timeoutMs, registerCloser }) {
  return new Promise((resolve, reject) => {
    const proxyHeaders = { Host: `${targetHost}:${targetPort}` };
    const auth = proxyAuthHeader(proxy);
    if (auth) proxyHeaders["Proxy-Authorization"] = auth;
    const isHttpsProxy = proxy.protocol === "https:";
    const proxyHostBare = stripHostBrackets(proxy.hostname);
    const requester = isHttpsProxy ? httpsRequest : httpRequest;
    const req = requester({
      host: proxyHostBare,
      port: Number(proxy.port) || (isHttpsProxy ? 443 : 80),
      method: "CONNECT",
      path: `${targetHost}:${targetPort}`,
      headers: proxyHeaders,
      ...(isHttpsProxy && !isIP(proxyHostBare) ? { servername: proxyHostBare } : {}),
    });
    const dispose = registerCloser(() => {
      try { req.destroy(); } catch {}
    });
    let done = false;
    const finish = (err, sock) => {
      if (done) return;
      done = true;
      dispose();
      if (err) reject(err);
      else resolve(sock);
    };
    req.once("connect", (res, sock) => {
      if (res.statusCode !== 200) {
        try { sock.destroy(); } catch {}
        finish(new Error(`代理握手失败 (${res.statusCode})`));
        return;
      }
      finish(null, sock);
    });
    req.once("error", (err) => finish(err));
    req.setTimeout(timeoutMs, () => {
      const err = new Error("代理连接超时");
      try { req.destroy(err); } catch {}
      finish(err);
    });
    req.end();
  });
}

function readExact(socket, count) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    const cleanup = () => {
      socket.off("data", onData);
      socket.off("error", onErr);
      socket.off("close", onClose);
      socket.off("end", onClose);
    };
    const onErr = (err) => { cleanup(); reject(err); };
    const onClose = () => { cleanup(); reject(new Error("SOCKS5 代理连接提前关闭")); };
    const onData = (chunk) => {
      chunks.push(chunk);
      total += chunk.length;
      if (total >= count) {
        cleanup();
        const combined = Buffer.concat(chunks, total);
        const result = combined.subarray(0, count);
        const leftover = combined.subarray(count);
        if (leftover.length > 0) socket.unshift(leftover);
        resolve(result);
      }
    };
    socket.on("data", onData);
    socket.once("error", onErr);
    socket.once("close", onClose);
    socket.once("end", onClose);
  });
}

async function openSocks5Tunnel({ proxy, targetHost, targetPort, timeoutMs, registerCloser }) {
  const proxyPort = Number(proxy.port) || 1080;
  const deadline = Date.now() + Math.max(1000, Number(timeoutMs) || 30_000);
  const socket = await new Promise((resolve, reject) => {
    const sock = netConnect({ host: proxy.hostname, port: proxyPort });
    const dispose = registerCloser(() => { try { sock.destroy(); } catch {} });
    let done = false;
    const finish = (err) => {
      if (done) return;
      done = true;
      dispose();
      sock.setTimeout(0);
      sock.removeAllListeners("timeout");
      if (err) {
        try { sock.destroy(); } catch {}
        reject(err);
      } else {
        resolve(sock);
      }
    };
    sock.setTimeout(Math.max(200, deadline - Date.now()), () => finish(new Error("SOCKS5 代理连接超时")));
    sock.once("connect", () => finish(null));
    sock.once("error", (err) => finish(err));
  });

  const disposeSocket = registerCloser(() => { try { socket.destroy(); } catch {} });
  const onHandshakeTimeout = () => {
    try { socket.destroy(new Error("SOCKS5 代理握手超时")); } catch {}
  };
  socket.setTimeout(Math.max(200, deadline - Date.now()), onHandshakeTimeout);
  try {
    const hasAuth = Boolean(proxy.username || proxy.password);
    socket.write(hasAuth ? Buffer.from([0x05, 0x02, 0x00, 0x02]) : Buffer.from([0x05, 0x01, 0x00]));
    const greeting = await readExact(socket, 2);
    if (greeting[0] !== 0x05 || greeting[1] === 0xff) {
      throw new Error("SOCKS5 代理不支持当前认证方式");
    }
    if (greeting[1] === 0x02) {
      const user = Buffer.from(decodeURIComponent(proxy.username || ""), "utf8");
      const pass = Buffer.from(decodeURIComponent(proxy.password || ""), "utf8");
      if (user.length > 255 || pass.length > 255) {
        throw new Error("SOCKS5 代理用户名或密码过长");
      }
      socket.write(Buffer.concat([
        Buffer.from([0x01, user.length]),
        user,
        Buffer.from([pass.length]),
        pass,
      ]));
      const authResp = await readExact(socket, 2);
      if (authResp[1] !== 0x00) {
        throw new Error("SOCKS5 代理认证失败");
      }
    }

    const addrBuf = encodeSocks5TargetAddress(targetHost);
    const portBuf = Buffer.alloc(2);
    portBuf.writeUInt16BE(targetPort, 0);
    socket.write(Buffer.concat([
      Buffer.from([0x05, 0x01, 0x00]),
      addrBuf,
      portBuf,
    ]));

    const head = await readExact(socket, 4);
    if (head[0] !== 0x05 || head[1] !== 0x00) {
      throw new Error(`SOCKS5 代理建连失败 (code ${head[1]})`);
    }
    const atyp = head[3];
    if (atyp === 0x01) {
      await readExact(socket, 6);
    } else if (atyp === 0x03) {
      const lenBuf = await readExact(socket, 1);
      await readExact(socket, lenBuf[0] + 2);
    } else if (atyp === 0x04) {
      await readExact(socket, 18);
    } else {
      throw new Error("SOCKS5 代理返回未知地址类型");
    }
    socket.setTimeout(0);
    socket.off("timeout", onHandshakeTimeout);
    disposeSocket();
    return socket;
  } catch (err) {
    socket.setTimeout(0);
    socket.off("timeout", onHandshakeTimeout);
    disposeSocket();
    try { socket.destroy(); } catch {}
    throw err;
  }
}

function buildResponseFromIncoming(res, { maxBytes = 0, abortCleanup, destroyTransport, isAborted }) {
  const status = res.statusCode || 502;
  const headers = new Headers();
  for (const [key, val] of Object.entries(res.headers || {})) {
    if (val === undefined) continue;
    if (Array.isArray(val)) {
      for (const item of val) headers.append(key, String(item));
    } else {
      headers.set(key, String(val));
    }
  }
  const hasNoBody = status === 204 || status === 304 || status === 205;
  if (hasNoBody) {
    res.resume();
    abortCleanup();
    return new Response(null, { status, headers });
  }

  let received = 0;
  let settled = false;
  const stream = new ReadableStream({
    start(controller) {
      const finishClose = () => {
        if (settled) return;
        settled = true;
        abortCleanup();
        try { controller.close(); } catch {}
      };
      const finishError = (err) => {
        if (settled) return;
        settled = true;
        abortCleanup();
        try { controller.error(err); } catch {}
      };
      res.on("data", (chunk) => {
        if (settled) return;
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        received += buf.length;
        if (maxBytes > 0 && received > maxBytes) {
          const err = new Error("代理响应体超过最大长度限制");
          destroyTransport();
          finishError(err);
          return;
        }
        try {
          controller.enqueue(new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength));
        } catch {}
      });
      res.once("end", finishClose);
      res.once("error", finishError);
      res.once("close", () => {
        if (settled) return;
        if (res.complete) {
          finishClose();
        } else {
          finishError(isAborted?.() ? abortError() : new Error("代理上游连接意外中断"));
        }
      });
    },
    cancel() {
      settled = true;
      destroyTransport();
      abortCleanup();
    },
  });
  return new Response(stream, { status, headers });
}

function wrapMaxBytesResponse(response, maxBytes) {
  if (!maxBytes || maxBytes <= 0 || !response?.body) return response;
  const contentLength = Number(response.headers.get("content-length") || 0);
  if (Number.isFinite(contentLength) && contentLength > maxBytes) {
    try { response.body.cancel(); } catch {}
    throw new Error("响应体超过最大长度限制");
  }
  let received = 0;
  const reader = response.body.getReader();
  const limited = new ReadableStream({
    async pull(controller) {
      const { done, value } = await reader.read();
      if (done) {
        controller.close();
        return;
      }
      received += value.byteLength;
      if (received > maxBytes) {
        await reader.cancel().catch(() => {});
        controller.error(new Error("响应体超过最大长度限制"));
        return;
      }
      controller.enqueue(value);
    },
    cancel(reason) {
      return reader.cancel(reason).catch(() => {});
    },
  });
  return new Response(limited, {
    status: response.status,
    statusText: response.statusText,
    headers: response.headers,
  });
}

function deleteHeaderCaseInsensitive(headersObj, name) {
  const needle = name.toLowerCase();
  for (const key of Object.keys(headersObj)) {
    if (key.toLowerCase() === needle) delete headersObj[key];
  }
}

async function proxyFetchSingleHop(targetUrl, init, {
  effectiveProxy = "",
  timeoutMs = 30_000,
  maxBytes = 0,
} = {}) {
  const signal = init?.signal;
  if (signal?.aborted) throw abortError();

  if (!effectiveProxy) {
    const fetchInit = { ...init, redirect: "manual" };
    if (!timeoutMs || timeoutMs <= 0) {
      const directRes = await fetch(targetUrl, fetchInit);
      return wrapMaxBytesResponse(directRes, maxBytes);
    }
    const headerAbort = new AbortController();
    const timer = setTimeout(() => {
      headerAbort.abort(new Error("请求超时"));
    }, timeoutMs);
    timer?.unref?.();
    const directSignal = signal && typeof AbortSignal.any === "function"
      ? AbortSignal.any([signal, headerAbort.signal])
      : headerAbort.signal;
    const onCallerAbort = () => headerAbort.abort(signal?.reason || abortError());
    if (signal && typeof AbortSignal.any !== "function") {
      signal.addEventListener("abort", onCallerAbort, { once: true });
    }
    try {
      const directRes = await fetch(targetUrl, { ...fetchInit, signal: directSignal });
      clearTimeout(timer);
      return wrapMaxBytesResponse(directRes, maxBytes);
    } finally {
      clearTimeout(timer);
      if (signal && typeof AbortSignal.any !== "function") {
        signal.removeEventListener("abort", onCallerAbort);
      }
    }
  }

  let target;
  let proxyObj;
  try {
    target = new URL(targetUrl);
    proxyObj = new URL(effectiveProxy);
  } catch {
    throw new Error("无效的请求或代理地址");
  }
  if (!SUPPORTED_PROXY_PROTOCOLS.has(proxyObj.protocol)) {
    throw new Error(`不支持的代理协议: ${proxyObj.protocol}`);
  }

  const method = String(init?.method || "GET").toUpperCase();
  const headers = normalizeHeaders(init?.headers);
  const bodyBuf = toBufferBody(init?.body);
  if (bodyBuf && !hasHeader(headers, "content-length")) {
    headers["Content-Length"] = String(bodyBuf.length);
  }
  if (!hasHeader(headers, "host")) {
    headers.Host = target.host;
  }
  if (!hasHeader(headers, "connection")) {
    headers.Connection = "close";
  }

  const closers = new Set();
  const registerCloser = (fn) => {
    closers.add(fn);
    return () => { closers.delete(fn); };
  };
  const destroyAll = () => {
    for (const fn of [...closers]) {
      try { fn(); } catch {}
    }
    closers.clear();
  };

  let aborted = false;
  const onAbort = () => {
    aborted = true;
    destroyAll();
  };
  if (signal) {
    signal.addEventListener("abort", onAbort, { once: true });
  }
  const cleanupAbort = () => {
    if (signal) signal.removeEventListener("abort", onAbort);
  };

  try {
    const targetHost = target.hostname;
    const targetPort = Number(target.port) || (target.protocol === "https:" ? 443 : 80);
    const isSocks = proxyObj.protocol === "socks5:" || proxyObj.protocol === "socks5h:";

    // Plain HTTP target via HTTP/HTTPS forward proxy
    if (target.protocol === "http:" && !isSocks) {
      const isHttpsProxy = proxyObj.protocol === "https:";
      const proxyHostBare = stripHostBrackets(proxyObj.hostname);
      const requester = isHttpsProxy ? httpsRequest : httpRequest;
      const auth = proxyAuthHeader(proxyObj);
      if (auth) headers["Proxy-Authorization"] = auth;
      return await new Promise((resolve, reject) => {
        const req = requester({
          host: proxyHostBare,
          port: Number(proxyObj.port) || (isHttpsProxy ? 443 : 80),
          method,
          path: `${target.origin}${target.pathname}${target.search}`,
          headers,
          ...(isHttpsProxy && !isIP(proxyHostBare) ? { servername: proxyHostBare } : {}),
        }, (res) => {
          // Clear first-byte header timeout once headers arrive so long SSE streams never abort.
          req.setTimeout(0);
          resolve(buildResponseFromIncoming(res, {
            maxBytes,
            abortCleanup: cleanupAbort,
            destroyTransport: destroyAll,
            isAborted: () => aborted,
          }));
        });
        registerCloser(() => { try { req.destroy(); } catch {} });
        req.once("error", (err) => {
          cleanupAbort();
          reject(aborted ? abortError() : err);
        });
        req.setTimeout(timeoutMs, () => {
          const err = new Error("代理请求超时");
          try { req.destroy(err); } catch {}
        });
        if (bodyBuf) req.end(bodyBuf);
        else req.end();
      });
    }

    // Tunnelled connection (CONNECT for HTTP/HTTPS proxy, or SOCKS5 handshake)
    const rawSocket = isSocks
      ? await openSocks5Tunnel({ proxy: proxyObj, targetHost, targetPort, timeoutMs, registerCloser })
      : await openHttpConnectTunnel({ proxy: proxyObj, targetHost, targetPort, timeoutMs, registerCloser });

    if (aborted) {
      try { rawSocket.destroy(); } catch {}
      throw abortError();
    }
    registerCloser(() => { try { rawSocket.destroy(); } catch {} });

    const isHttpsTarget = target.protocol === "https:";
    const targetHostBare = stripHostBrackets(targetHost);
    const transportSocket = isHttpsTarget
      ? tlsConnect({
          socket: rawSocket,
          ...(!isIP(targetHostBare) ? { servername: targetHostBare } : {}),
        })
      : rawSocket;
    if (isHttpsTarget) {
      registerCloser(() => { try { transportSocket.destroy(); } catch {} });
    }

    const requester = isHttpsTarget ? httpsRequest : httpRequest;
    return await new Promise((resolve, reject) => {
      const req = requester({
        host: targetHostBare,
        port: targetPort,
        path: target.pathname + target.search,
        method,
        createConnection: () => transportSocket,
        headers,
      }, (res) => {
        // Clear first-byte header timeout once headers arrive so long-thinking SSE streams (>45s) survive.
        req.setTimeout(0);
        resolve(buildResponseFromIncoming(res, {
          maxBytes,
          abortCleanup: cleanupAbort,
          destroyTransport: destroyAll,
          isAborted: () => aborted,
        }));
      });
      registerCloser(() => { try { req.destroy(); } catch {} });
      req.once("error", (err) => {
        cleanupAbort();
        reject(aborted ? abortError() : err);
      });
      req.setTimeout(timeoutMs, () => {
        const err = new Error("代理目标请求超时");
        try { req.destroy(err); } catch {}
      });
      if (bodyBuf) req.end(bodyBuf);
      else req.end();
    });
  } catch (err) {
    destroyAll();
    cleanupAbort();
    if (aborted) throw abortError();
    throw err;
  }
}

/**
 * Fetch compatible with standard `fetch(input, init)` that routes through an
 * explicit or environment HTTP/HTTPS/SOCKS5 proxy when configured, and supports
 * controlled 3xx redirects + per-hop URL validation (SSRF protection).
 */
export async function proxyFetch(input, init = {}, {
  proxy = "",
  timeoutMs = 30_000,
  maxBytes = 0,
  env = process.env,
  maxRedirects = 5,
  validateUrl = null,
} = {}) {
  const redirectMode = init?.redirect || "follow";
  let currentUrl = String(input);
  let currentMethod = String(init?.method || "GET").toUpperCase();
  let currentHeaders = normalizeHeaders(init?.headers);
  let currentBody = init?.body;
  const signal = init?.signal;

  for (let hop = 0; hop <= maxRedirects; hop++) {
    if (signal?.aborted) throw abortError();
    const effectiveProxy = resolveEffectiveProxy(proxy, currentUrl, env);
    if (typeof validateUrl === "function") {
      await validateUrl(currentUrl, { hop, viaProxy: Boolean(effectiveProxy) });
    }

    const hopInit = {
      ...init,
      method: currentMethod,
      headers: { ...currentHeaders },
      body: currentBody,
      redirect: "manual",
    };
    const res = await proxyFetchSingleHop(currentUrl, hopInit, {
      effectiveProxy,
      timeoutMs,
      maxBytes,
    });

    const isRedirect = res.status >= 300 && res.status < 400;
    const location = isRedirect ? res.headers.get("location") : null;
    if (!isRedirect || !location) {
      return res;
    }
    if (redirectMode === "manual") {
      return res;
    }
    if (redirectMode === "error") {
      try { await res.body?.cancel(); } catch {}
      throw new TypeError("Unexpected redirect");
    }
    if (hop >= maxRedirects) {
      try { await res.body?.cancel(); } catch {}
      throw new Error("重定向次数过多");
    }

    let nextUrlObj;
    let prevUrlObj;
    try {
      prevUrlObj = new URL(currentUrl);
      nextUrlObj = new URL(location, prevUrlObj);
    } catch {
      try { await res.body?.cancel(); } catch {}
      throw new Error("重定向目标地址无效");
    }
    if (!["http:", "https:"].includes(nextUrlObj.protocol)) {
      try { await res.body?.cancel(); } catch {}
      throw new Error(`不允许重定向到协议: ${nextUrlObj.protocol}`);
    }

    try { await res.body?.cancel(); } catch {}

    // Strip sensitive headers on cross-origin redirect and drop stale Host header.
    deleteHeaderCaseInsensitive(currentHeaders, "host");
    deleteHeaderCaseInsensitive(currentHeaders, "proxy-authorization");
    if (nextUrlObj.origin !== prevUrlObj.origin) {
      deleteHeaderCaseInsensitive(currentHeaders, "authorization");
      deleteHeaderCaseInsensitive(currentHeaders, "cookie");
    }

    if (res.status === 303 || ((res.status === 301 || res.status === 302) && currentMethod === "POST")) {
      currentMethod = "GET";
      currentBody = undefined;
      deleteHeaderCaseInsensitive(currentHeaders, "content-length");
      deleteHeaderCaseInsensitive(currentHeaders, "content-type");
    }
    currentUrl = nextUrlObj.toString();
  }
  throw new Error("重定向次数过多");
}

export function createProxyAwareFetcher(proxy = "", opts = {}) {
  return (input, init) => proxyFetch(input, init, { ...opts, proxy });
}
