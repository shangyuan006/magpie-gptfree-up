/**
 * ChatGPT Web `picture_v2` image generation & editing adapter for Magpie GPTFree.
 *
 * Exposes `gpt-image-2` under Magpie's `@ai-sdk/openai-compatible` plugin model schema
 * (required by host.js / draw.go / TestModels) while keeping Codex text models on
 * `@ai-sdk/openai` (/responses). Dispatches isolated Python worker processes using
 * pooled ChatGPT access tokens with 401 reauthentication and multi-account failover.
 */
import { spawn } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { accessTokenState } from "./credentials.mjs";
import { workerPython } from "./dsh-http-auth.mjs";
import { estimateTokens } from "./chatgpt-web-text.mjs";
import { isDockerContainer } from "./http-proxy.mjs";
import { createPythonDaemonPool } from "./python-daemon-pool.mjs";
import { isTerminalVaultAccount } from "./pool-vault.mjs";
import { resolveAccountProxy } from "./proxy-pool.mjs";

const PYDIR = join(dirname(fileURLToPath(import.meta.url)), "../python");
export const IMAGE_WORKER = join(PYDIR, "image_worker.py");
export const IMAGE_MODEL_ID = "gpt-image-2";

function isPureCodexOAuthAccount(account, token) {
  if (!account || account.password || !token) return false;
  try {
    const part = String(token).split(".")[1];
    if (!part) return false;
    const claims = JSON.parse(Buffer.from(part, "base64url").toString("utf8"));
    const cid = String(claims?.client_id || "");
    if (cid === "app_2SKx67EdpoN0G6j64rFvigXD") return false;
    if (cid === "app_EMoamEEZ73f0CkXaXp7hrann") return true;
    const auth = claims?.["https://api.openai.com/auth"];
    return Boolean(auth?.chatgpt_account_id);
  } catch {
    return false;
  }
}

function parseWorkerLimit(envName, fallback = 1, max = 4) {
  const n = Number(process.env[envName]);
  if (!Number.isFinite(n) || n < 1) return fallback;
  return Math.min(max, Math.trunc(n));
}

const imageDaemonPool = createPythonDaemonPool({
  maxWorkers: parseWorkerLimit("MAGPIE_GPTFREE_IMAGE_WORKERS", isDockerContainer() ? 2 : 1, 4),
  maxLineBytes: 64 * 1024 * 1024,
  maxRequestsPerWorker: 50,
});
// Dedicated lightweight worker pool for quota sweeps so background checks
// never head-of-line block real image generation requests.
const quotaDaemonPool = createPythonDaemonPool({
  maxWorkers: 1,
  idleMs: 60 * 1000,
  maxLineBytes: 4 * 1024 * 1024,
  maxRequestsPerWorker: 100,
});
export function reapIdleImageWorkers() {
  return imageDaemonPool.reapIdle() + quotaDaemonPool.reapIdle();
}
export function closeImageWorkerPool() {
  imageDaemonPool.closeAll();
  quotaDaemonPool.closeAll();
}

/**
 * Image models supported through the ChatGPT Web `picture_v2` pipeline.
 * The 2.6 family is the newer generation also used for animated GIF output,
 * mirroring https://github.com/yang0/chatgpt2api-dsh.
 */
export const IMAGE_MODEL_IDS = Object.freeze([
  "gpt-image-2",
  "gpt-image-2.6",
  "gpt-image-2.6-flare",
  "gpt-image-2.6-sunburst",
]);

const IMAGE_MODEL_NAMES = {
  "gpt-image-2": "GPT Image 2",
  "gpt-image-2.6": "GPT Image 2.6",
  "gpt-image-2.6-flare": "GPT Image 2.6 Flare",
  "gpt-image-2.6-sunburst": "GPT Image 2.6 Sunburst",
};

const GIF_CAPABLE_MODELS = new Set([
  "gpt-image-2.6",
  "gpt-image-2.6-flare",
  "gpt-image-2.6-sunburst",
]);

const MAX_STDOUT_BYTES = 64 * 1024 * 1024;
const MAX_STDERR_BYTES = 256 * 1024;
const MAX_INPUT_FILES = 10;
const MAX_INPUT_FILE_BYTES = 10 * 1024 * 1024;
const ALLOWED_FORMATS = new Set(["", "auto", "png", "webp", "jpeg", "jpg", "gif"]);

/**
 * 400 codes that describe the request itself rather than one account's ability
 * to serve it.
 */

/**
 * Belt-and-braces for the Free-plan image cap. The python worker already maps
 * it to 429, but if an older/other worker still surfaces it as a 400 body we
 * must not let it masquerade as a content-policy rejection (which the pool
 * treats as fatal) nor keep hitting the same dead account.
 */
const QUOTA_EXHAUSTED_PATTERNS = [
  /图像生成请求上限|图像生成上限|图片生成请求上限|已达到\s*(?:free|plus|pro|team)?\s*套餐/i,
  /(?:你的套餐)?目前额度不足[，,]?\s*(?:暂时)?无法(?:创建|生成)图像/i,
  /图像生成(?:请求)?(?:已达|达到|超出).{0,16}上限/i,
  /(?:生图|图像|图片)额度(?:已)?(?:用完|耗尽)|额度(?:已)?(?:用完|耗尽)/i,
  /(?:you(?:'ve| have)\s+reached|hit)\s+(?:your\s+|the\s+)?(?:(?:free|plus|pro|team)\s+)?(?:plan\s+)?(?:limit\s+for\s+)?image\s+(?:generation|creation)/i,
  /image\s+(?:generation|creation)\s+(?:request\s+)?limit\s+(?:has\s+been\s+)?reached/i,
  /your\s+plan\s+(?:currently\s+)?(?:doesn't|does\s+not)\s+have\s+enough.{0,40}(?:image|quota|limit|(?:create|generate)\s+images?)/i,
  /reached your image|image generations left/i,
];
const RESET_AFTER_COMPOUND_ZH_RE =
  /(?:(?:上限)?将在\s*)?(?:(\d{1,2})\s*天(?:\s*(?:零|又)?\s*(\d{1,2})\s*(?:小时|钟头))?(?:\s*(?:零|又)?\s*(\d{1,2})\s*分钟?)?|(\d{1,3})\s*(?:小时|钟头)(?:\s*(?:零|又)?\s*(\d{1,3})\s*分钟?)?|(\d{1,3})\s*分钟?)\s*后(?:重置|恢复|可用|会有更多额度|再试)/;
const RESET_AFTER_RE = /(\d+)\s*(天|小时|分钟|秒)\s*后(?:重置|恢复|可用|会有更多额度|再试)/;
const RESET_UNIT_SECONDS = { 天: 86400, 小时: 3600, 分钟: 60, 秒: 1 };
const RESET_AFTER_COMPOUND_EN_RE =
  /(?:resets?|available|try\s+again)\s+in\s+(?:(\d{1,2})\s*days?(?:\s*(?:and|,)?\s*(\d{1,2})\s*(?:hours?|hrs?))?(?:\s*(?:and|,)?\s*(\d{1,2})\s*(?:minutes?|mins?))?|(\d{1,3})\s*(?:hours?|hrs?)(?:\s*(?:and|,)?\s*(\d{1,3})\s*(?:minutes?|mins?))?|(\d{1,3})\s*(?:minutes?|mins?)|(\d{1,4})\s*(?:seconds?|secs?))/i;
const RESET_CLOCK_ZH_RE =
  /(?<![0-9-])(?:(今天|明天|后天)\s*)?(?:(凌晨|早上|上午|中午|下午|晚上)\s*)?([01]?\d|2[0-3]):([0-5]\d)\s*(?:后|之后)?\s*(?:会有更多额度|可用|重置|恢复|再试)/;

export function looksLikeQuotaExhausted(message) {
  const text = String(message || "");
  if (!text) return false;
  return QUOTA_EXHAUSTED_PATTERNS.some((re) => re.test(text));
}

export function parseResetAfterSeconds(message, { nowMs = Date.now() } = {}) {
  const text = String(message || "");
  if (!text) return null;
  const zhComp = RESET_AFTER_COMPOUND_ZH_RE.exec(text);
  if (zhComp) {
    let total = 0;
    if (zhComp[1]) {
      total += Number(zhComp[1]) * 86400 +
        (zhComp[2] ? Number(zhComp[2]) * 3600 : 0) +
        (zhComp[3] ? Number(zhComp[3]) * 60 : 0);
    } else if (zhComp[4]) {
      total += Number(zhComp[4]) * 3600 + (zhComp[5] ? Number(zhComp[5]) * 60 : 0);
    } else if (zhComp[6]) {
      total += Number(zhComp[6]) * 60;
    }
    if (total > 0) return total;
  }
  const match = RESET_AFTER_RE.exec(text);
  if (match) {
    const seconds = Number(match[1]) * (RESET_UNIT_SECONDS[match[2]] || 0);
    if (seconds > 0) return seconds;
  }
  const enComp = RESET_AFTER_COMPOUND_EN_RE.exec(text);
  if (enComp) {
    let total = 0;
    if (enComp[1]) {
      total += Number(enComp[1]) * 86400 +
        (enComp[2] ? Number(enComp[2]) * 3600 : 0) +
        (enComp[3] ? Number(enComp[3]) * 60 : 0);
    } else if (enComp[4]) {
      total += Number(enComp[4]) * 3600 + (enComp[5] ? Number(enComp[5]) * 60 : 0);
    } else if (enComp[6]) {
      total += Number(enComp[6]) * 60;
    } else if (enComp[7]) {
      total += Number(enComp[7]);
    }
    if (total > 0) return total;
  }
  const clock = RESET_CLOCK_ZH_RE.exec(text);
  if (clock) {
    const dayWord = clock[1] || "";
    const periodWord = clock[2] || "";
    let hh = Number(clock[3]);
    const mm = Number(clock[4]);
    if ((periodWord === "下午" || periodWord === "晚上") && hh >= 1 && hh <= 11) {
      hh += 12;
    } else if (periodWord === "凌晨" && hh === 12) {
      hh = 0;
    }
    // Upstream Chinese clock times use Asia/Shanghai (UTC+8).
    const offsetMs = 8 * 3600 * 1000;
    const shNow = new Date(nowMs + offsetMs);
    const targetShMs = Date.UTC(
      shNow.getUTCFullYear(),
      shNow.getUTCMonth(),
      shNow.getUTCDate(),
      hh,
      mm,
      0,
      0,
    );
    let targetUtcMs = targetShMs - offsetMs;
    if (dayWord === "明天") {
      targetUtcMs += 86400 * 1000;
    } else if (dayWord === "后天") {
      targetUtcMs += 2 * 86400 * 1000;
    } else if (targetUtcMs <= nowMs) {
      targetUtcMs += 86400 * 1000;
    }
    const delta = Math.floor((targetUtcMs - nowMs) / 1000);
    if (delta > 0) return delta;
  }
  return null;
}

const activeImageSlotCounts = new Map();
const slotReleaseWaiters = new Set();

function slotConcurrencyKey(account) {
  return String(account?.email || "").trim().toLowerCase();
}

function tryAcquireImageSlot(account, maxPerAccount) {
  const key = slotConcurrencyKey(account);
  if (!key) return true;
  const cur = activeImageSlotCounts.get(key) || 0;
  if (cur >= maxPerAccount) return false;
  activeImageSlotCounts.set(key, cur + 1);
  return true;
}

function releaseImageSlot(account) {
  const key = slotConcurrencyKey(account);
  if (!key) return;
  const cur = activeImageSlotCounts.get(key) || 0;
  if (cur <= 1) activeImageSlotCounts.delete(key);
  else activeImageSlotCounts.set(key, cur - 1);
  if (slotReleaseWaiters.size > 0) {
    const waiters = [...slotReleaseWaiters];
    slotReleaseWaiters.clear();
    for (const wake of waiters) {
      try { wake(); } catch {}
    }
  }
}

function waitForImageSlotRelease(signal, maxWaitMs) {
  if (signal?.aborted) return Promise.reject(abortError());
  const ms = Math.max(20, Math.min(5000, Number(maxWaitMs) || 500));
  return new Promise((resolve, reject) => {
    let settled = false;
    const done = (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      slotReleaseWaiters.delete(onWake);
      signal?.removeEventListener("abort", onAbort);
      if (err) reject(err);
      else resolve();
    };
    const onWake = () => done(null);
    const onAbort = () => done(abortError());
    const timer = setTimeout(() => done(null), ms);
    timer.unref?.();
    slotReleaseWaiters.add(onWake);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

export class ImageHttpError extends Error {
  constructor(status, message, code = "", retryAfter = null) {
    super(message);
    this.name = "ImageHttpError";
    this.status = status;
    this.code = code;
    this.retryAfter = Number.isFinite(Number(retryAfter)) && Number(retryAfter) > 0
      ? Math.trunc(Number(retryAfter))
      : null;
  }
}

function abortError(message = "Image generation aborted") {
  const err = new Error(message);
  err.name = "AbortError";
  return err;
}

export function normalizeImageModelId(modelId) {
  const raw = String(modelId || "").trim();
  if (!raw) return IMAGE_MODEL_ID;
  const lower = raw.toLowerCase();
  const hit = IMAGE_MODEL_IDS.find((id) => id === lower);
  if (hit) return hit;
  // Accept plan-prefixed aliases such as `plus-gpt-image-2.6`.
  const suffix = IMAGE_MODEL_IDS.find((id) => lower.endsWith("-" + id));
  return suffix || "";
}

export function isImageModelId(modelId) {
  // An explicitly empty model is not an image model (it defaults to a text model
  // request in the caller); only real ids or plan-prefixed aliases match.
  if (!String(modelId || "").trim()) return false;
  return normalizeImageModelId(modelId) !== "";
}

export function supportsGifOutput(modelId) {
  return GIF_CAPABLE_MODELS.has(normalizeImageModelId(modelId));
}

export function buildImageModelCatalog(baseURL = "https://chatgpt.com/backend-api/codex") {
  const catalog = {};
  for (const id of IMAGE_MODEL_IDS) {
    const gif = GIF_CAPABLE_MODELS.has(id);
    catalog[id] = {
      id,
      name: IMAGE_MODEL_NAMES[id],
      api: {
        id,
        url: baseURL,
        npm: "@ai-sdk/openai-compatible",
      },
      provider: {
        npm: "@ai-sdk/openai-compatible",
      },
      attachment: true,
      tool_call: false,
      temperature: false,
      free: true,
      cost: { input: 0, output: 0, cache: { read: 0, write: 0 } },
      limit: { context: 32000, output: 4096 },
      capabilities: {
        temperature: false,
        reasoning: false,
        attachment: true,
        toolcall: false,
        input: { text: true, image: true, audio: false, video: false, pdf: false },
        output: { text: false, image: true, audio: false, video: false, pdf: false },
        ...(gif ? { animated: true } : {}),
      },
    };
  }
  return catalog;
}

function headerValue(headers, targetName) {
  if (!headers) return "";
  const needle = targetName.toLowerCase();
  if (typeof headers.get === "function") {
    return String(headers.get(targetName) || headers.get(needle) || "").trim();
  }
  if (Array.isArray(headers)) {
    for (const pair of headers) {
      if (Array.isArray(pair) && String(pair[0] || "").toLowerCase() === needle) {
        return String(pair[1] || "").trim();
      }
    }
    return "";
  }
  if (typeof headers === "object") {
    for (const [k, v] of Object.entries(headers)) {
      if (k.toLowerCase() === needle) return String(v || "").trim();
    }
  }
  return "";
}

function parseN(raw) {
  if (raw === undefined || raw === null || raw === "") return 1;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 1 || n > 4) {
    throw new ImageHttpError(400, "n must be an integer between 1 and 4", "invalid_request");
  }
  return n;
}

function normalizeOutputFormat(raw) {
  const fmt = String(raw || "").trim().toLowerCase();
  if (!ALLOWED_FORMATS.has(fmt)) {
    throw new ImageHttpError(400, "Unsupported image output_format", "invalid_request");
  }
  return fmt;
}

function parseFrameCount(raw) {
  if (raw === undefined || raw === null || String(raw).trim() === "") return undefined;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 2 || n > 120) {
    throw new ImageHttpError(400, "frame_count must be an integer between 2 and 120", "invalid_request");
  }
  return n;
}

function parseFrameDuration(raw) {
  if (raw === undefined || raw === null || String(raw).trim() === "") return undefined;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 20 || n > 5000) {
    throw new ImageHttpError(400, "frame_duration_ms must be between 20 and 5000", "invalid_request");
  }
  return Math.trunc(n);
}

async function extractFormBlobs(form, keys) {
  const items = [];
  for (const key of keys) {
    for (const entry of form.getAll(key)) {
      if (!entry) continue;
      if (typeof entry !== "string" && typeof entry.arrayBuffer === "function") {
        const size = Number(entry.size || 0);
        if (size <= 0) {
          throw new ImageHttpError(400, `Uploaded file in "${key}" is empty`, "invalid_image");
        }
        if (size > MAX_INPUT_FILE_BYTES) {
          throw new ImageHttpError(400, `Uploaded file in "${key}" exceeds 10MB limit`, "invalid_image");
        }
        const buf = Buffer.from(await entry.arrayBuffer());
        if (!buf.length) {
          throw new ImageHttpError(400, `Uploaded file in "${key}" is empty`, "invalid_image");
        }
        items.push({
          b64: buf.toString("base64"),
          mime_type: String(entry.type || "").trim().toLowerCase(),
          filename: String(entry.name || "image.png").trim() || "image.png",
        });
      }
    }
  }
  return items;
}

function decodeJsonImageItem(entry, index) {
  let raw = "";
  let filename = `image_${index}.png`;
  let mimeType = "";
  if (typeof entry === "string") {
    raw = entry.trim();
  } else if (entry && typeof entry === "object") {
    filename = String(entry.filename || entry.file_name || filename).trim() || filename;
    mimeType = String(entry.mime_type || entry.mimeType || "").trim().toLowerCase();
    const candidate = entry.b64_json || entry.base64 || entry.image_url || entry.url;
    if (candidate && typeof candidate === "object") {
      raw = String(candidate.url || candidate.image_url || "").trim();
      mimeType = mimeType || String(candidate.mime_type || candidate.mimeType || "").trim().toLowerCase();
    } else if (typeof candidate === "string") {
      raw = candidate.trim();
    }
  } else {
    throw new ImageHttpError(400, "image entry must be a base64 string or object", "invalid_image");
  }

  if (!raw) throw new ImageHttpError(400, "image entry must include image data", "invalid_image");
  if (/^https?:\/\//i.test(raw)) {
    throw new ImageHttpError(400, "Remote image URLs are not supported; supply base64 or multipart file", "invalid_image");
  }

  const dataUrl = /^data:([^;]+);base64,([\s\S]*)$/i.exec(raw);
  let b64 = raw;
  if (dataUrl) {
    mimeType = mimeType || dataUrl[1].trim().toLowerCase();
    b64 = dataUrl[2].trim();
  }
  if (!b64) throw new ImageHttpError(400, "image file is empty", "invalid_image");

  let decoded;
  try {
    decoded = Buffer.from(b64, "base64");
  } catch {
    throw new ImageHttpError(400, "Invalid base64 image payload", "invalid_image");
  }
  if (!decoded.length) throw new ImageHttpError(400, "image file is empty", "invalid_image");
  if (decoded.length > MAX_INPUT_FILE_BYTES) {
    throw new ImageHttpError(400, "image file exceeds 10MB limit", "invalid_image");
  }
  return { b64: decoded.toString("base64"), mime_type: mimeType, filename };
}

function normalizeJsonImageList(rawValue, fieldName) {
  if (rawValue === undefined || rawValue === null) return [];
  const list = Array.isArray(rawValue) ? rawValue : [rawValue];
  if (list.length > MAX_INPUT_FILES) {
    throw new ImageHttpError(400, `${fieldName} supports at most ${MAX_INPUT_FILES} files`, "invalid_request");
  }
  return list.map((item, idx) => decodeJsonImageItem(item, idx + 1));
}

function parseJsonBody(rawBody) {
  if (rawBody && typeof rawBody === "object" && !(rawBody instanceof Uint8Array) && !ArrayBuffer.isView(rawBody) && !(rawBody instanceof ArrayBuffer)) {
    return rawBody;
  }
  const text = rawBody instanceof Uint8Array ? Buffer.from(rawBody).toString("utf8") :
    rawBody instanceof ArrayBuffer ? Buffer.from(rawBody).toString("utf8") :
    String(rawBody || "");
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new ImageHttpError(400, "Invalid JSON image request body", "invalid_request");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new ImageHttpError(400, "Image request body must be a JSON object", "invalid_request");
  }
  return parsed;
}

export async function parseImageRequest(pathname, rawBody, headers) {
  const isEdit = pathname.endsWith("/images/edits");
  const contentType = headerValue(headers, "content-type");

  if (isEdit && (rawBody instanceof FormData || /^multipart\/form-data\b/i.test(contentType))) {
    let form;
    if (rawBody instanceof FormData) {
      form = rawBody;
    } else {
      try {
        form = await new Response(rawBody, { headers: { "content-type": contentType } }).formData();
      } catch {
        throw new ImageHttpError(400, "Cannot parse multipart/form-data image edit request", "invalid_request");
      }
    }
    const textField = (k) => {
      const v = form.get(k);
      return typeof v === "string" ? v.trim() : "";
    };
    const prompt = textField("prompt");
    if (!prompt) throw new ImageHttpError(400, "prompt is required", "invalid_request");
    const requestedModel = textField("model");
    const model = normalizeImageModelId(requestedModel);
    if (!model) {
      throw new ImageHttpError(400, `Unsupported image model: ${requestedModel}`, "model_not_found");
    }
    const outputFormat = normalizeOutputFormat(textField("output_format"));
    if (outputFormat === "gif" && !supportsGifOutput(model)) {
      throw new ImageHttpError(400, "GIF 动图需要 gpt-image-2.6 系列模型", "invalid_request");
    }
    const images = await extractFormBlobs(form, ["image", "image[]"]);
    const markupImages = await extractFormBlobs(form, ["markup", "markup[]"]);
    const masks = await extractFormBlobs(form, ["mask", "mask[]"]);
    const combinedImages = [...images, ...markupImages];
    if (!combinedImages.length) {
      throw new ImageHttpError(400, "image file is required", "invalid_image");
    }
    if (combinedImages.length > MAX_INPUT_FILES) {
      throw new ImageHttpError(400, `images supports at most ${MAX_INPUT_FILES} files`, "invalid_request");
    }
    if (masks.length > MAX_INPUT_FILES) {
      throw new ImageHttpError(400, `masks supports at most ${MAX_INPUT_FILES} files`, "invalid_request");
    }
    enforceTotalInputBytes(combinedImages, masks);
    return {
      model,
      prompt,
      n: parseN(textField("n")),
      size: textField("size"),
      quality: textField("quality") || "auto",
      background: textField("background") || "auto",
      output_format: outputFormat,
      frame_count: parseFrameCount(textField("frame_count")),
      frame_duration_ms: parseFrameDuration(textField("frame_duration_ms")),
      images: combinedImages,
      masks,
    };
  }

  const b = parseJsonBody(rawBody);
  const prompt = String(b.prompt || "").trim();
  if (!prompt) throw new ImageHttpError(400, "prompt is required", "invalid_request");
  const requestedModel = String(b.model || IMAGE_MODEL_ID).trim();
  const model = normalizeImageModelId(requestedModel);
  if (!model) {
    throw new ImageHttpError(400, `Unsupported image model: ${requestedModel}`, "model_not_found");
  }
  const outputFormat = normalizeOutputFormat(b.output_format);
  if (outputFormat === "gif" && !supportsGifOutput(model)) {
    throw new ImageHttpError(400, "GIF 动图需要 gpt-image-2.6 系列模型", "invalid_request");
  }

  let images = [];
  let masks = [];
  if (isEdit) {
    images = normalizeJsonImageList(b.images !== undefined ? b.images : b.image, "images");
    const markupImages = normalizeJsonImageList(b.markup, "markup");
    images = [...images, ...markupImages];
    if (!images.length) {
      throw new ImageHttpError(400, "image is required for edits", "invalid_image");
    }
    if (images.length > MAX_INPUT_FILES) {
      throw new ImageHttpError(400, `images supports at most ${MAX_INPUT_FILES} files`, "invalid_request");
    }
    masks = normalizeJsonImageList(b.masks !== undefined ? b.masks : b.mask, "mask");
    enforceTotalInputBytes(images, masks);
  }

  return {
    model,
    prompt,
    n: parseN(b.n),
    size: String(b.size || "").trim(),
    quality: String(b.quality || "auto").trim() || "auto",
    background: String(b.background || "auto").trim() || "auto",
    output_format: outputFormat,
    frame_count: parseFrameCount(b.frame_count),
    frame_duration_ms: parseFrameDuration(b.frame_duration_ms),
    images,
    masks,
  };
}

const MAX_TOTAL_INPUT_B64_CHARS = 36 * 1024 * 1024; // ~27 MiB raw -> safely under Python's 48 MiB stdin cap

function enforceTotalInputBytes(images, masks) {
  let total = 0;
  for (const item of [...(images || []), ...(masks || [])]) {
    total += typeof item?.b64 === "string" ? item.b64.length : 0;
  }
  if (total > MAX_TOTAL_INPUT_B64_CHARS) {
    throw new ImageHttpError(413, "上传图片总大小超过限制（总计最多约 24 MiB），请减少图片数量或压缩后重试", "payload_too_large");
  }
}

export async function runWebImageWorker(payload, {
  python = workerPython,
  signal,
  timeout = 240_000,
  workerPath = IMAGE_WORKER,
  daemon = workerPath === IMAGE_WORKER,
} = {}) {
  if (signal?.aborted) throw abortError();
  const command = await python(payload?.proxy || "");
  if (daemon) {
    const targetPool = payload?.action === "check_image_quota" ? quotaDaemonPool : imageDaemonPool;
    return targetPool.execute(command, workerPath, payload, {
      signal,
      timeout,
      mode: "single",
    });
  }
  const serialized = JSON.stringify(payload);

  return new Promise((resolve, reject) => {
    const child = spawn(command, [workerPath], {
      stdio: ["pipe", "pipe", "pipe"],
      shell: false,
      windowsHide: true,
      env: {
        ...process.env,
        PYTHONDONTWRITEBYTECODE: "1",
        PYTHONUNBUFFERED: "1",
        PYTHONIOENCODING: "utf-8",
        PYTHONUTF8: "1",
      },
    });

    const stdoutChunks = [];
    let stdoutBytes = 0;
    let stderr = "";
    let ended = false;
    let aborted = false;

    const cleanup = () => {
      clearTimeout(timer);
      if (signal && onAbort) {
        signal.removeEventListener("abort", onAbort);
      }
    };

    const finish = (err, output) => {
      if (ended) return;
      ended = true;
      cleanup();
      if (err) reject(err);
      else resolve(output);
    };

    const onAbort = () => {
      aborted = true;
      try { child.kill(); } catch {}
      finish(abortError());
    };

    if (signal) {
      signal.addEventListener("abort", onAbort, { once: true });
    }

    const timer = setTimeout(() => {
      try { child.kill(); } catch {}
      finish(null, {
        ok: false,
        http_status: 504,
        error_code: "worker_timeout",
        error: "Image generation worker timed out",
      });
    }, timeout);
    timer.unref?.();

    child.once("error", () => {
      finish(null, {
        ok: false,
        http_status: 502,
        error_code: "worker_start_failed",
        error: "Python image worker could not start",
      });
    });

    child.stdout.on("data", (chunk) => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      stdoutBytes += buf.length;
      if (stdoutBytes > MAX_STDOUT_BYTES) {
        try { child.kill(); } catch {}
        finish(null, {
          ok: false,
          http_status: 502,
          error_code: "output_too_large",
          error: "Image worker output exceeded maximum size",
        });
        return;
      }
      stdoutChunks.push(buf);
    });

    child.stderr.on("data", (chunk) => {
      if (stderr.length < MAX_STDERR_BYTES) {
        stderr += String(chunk).slice(0, MAX_STDERR_BYTES - stderr.length);
      }
    });

    child.once("close", (code) => {
      if (ended) return;
      if (aborted) {
        finish(abortError());
        return;
      }
      const text = Buffer.concat(stdoutChunks).toString("utf8").trim();
      if (text) {
        try {
          finish(null, JSON.parse(text));
          return;
        } catch {}
      }
      finish(null, {
        ok: false,
        http_status: 502,
        error_code: code === 0 ? "invalid_worker_output" : "worker_crashed",
        error: "Image generation worker did not return valid JSON",
      });
    });

    child.stdin.on("error", () => {});
    child.stdin.end(serialized);
  });
}

function estimateUsage(request, dataItems) {
  const promptTokens = Math.max(1, estimateTokens(request.prompt));
  const imageInputTokens = (request.images?.length || 0) * 512;
  const outputTokens = Math.max(1, dataItems.length) * 1024;
  return {
    input_tokens: promptTokens + imageInputTokens,
    output_tokens: outputTokens,
  };
}

export async function checkWebImageQuota({
  accessToken,
  proxy = "",
  timezoneOffsetMin = -480,
  signal,
  runWorker = runWebImageWorker,
} = {}) {
  if (!accessToken || typeof accessToken !== "string") {
    return {
      ok: false,
      http_status: 401,
      error_code: "unauthorized",
      error: "Missing access_token",
    };
  }
  return runWorker(
    {
      action: "check_image_quota",
      access_token: accessToken,
      proxy: proxy || "",
      timezone_offset_min: timezoneOffsetMin,
    },
    { signal, timeout: 45_000 },
  );
}

export async function executeWebImageGeneration({
  accounts,
  request,
  signal,
  reauthenticate,
  runWorker = runWebImageWorker,
  proxy = "",
  workerOptions = {},
  maxTotalMs = 240_000,
  maxSlowFailovers = 3,
  accountConcurrency = 1,
  onAccountResult = null,
} = {}) {
  if (!Array.isArray(accounts) || !accounts.length) {
    throw new ImageHttpError(503, "GPTFree pool is empty; import accounts first", "pool_empty");
  }
  if (signal?.aborted) throw abortError();

  async function reportResult(payload) {
    if (typeof onAccountResult !== "function") return;
    try {
      await onAccountResult(payload);
    } catch {}
  }

  const count = Math.max(1, Math.min(4, Number(request.n || 1)));
  const perAccountLimit = Math.max(1, Math.min(4, Math.trunc(Number(accountConcurrency) || 1)));
  const effectiveMaxTotalMs = count > 1 ? maxTotalMs * count : maxTotalMs;
  const startedAt = Date.now();
  const poolAccounts = accounts.map((a) => ({ ...a }));
  const inflightReauth = new Map();
  const timedOutSlots = new Set();

  async function reauthSlot(acctIdx, attemptedToken, effectiveProxy = proxy) {
    const current = poolAccounts[acctIdx];
    if (current?.accessToken && attemptedToken && current.accessToken !== attemptedToken &&
        accessTokenState(current.accessToken).state === "unexpired_unverified") {
      return current;
    }
    const key = current?.email || String(acctIdx);
    if (!inflightReauth.has(key)) {
      const p = Promise.resolve()
        .then(() => reauthenticate(current, effectiveProxy ? { proxy: effectiveProxy } : undefined))
        .then((updated) => {
          if (updated?.accessToken) {
            poolAccounts[acctIdx] = { ...current, ...updated };
          }
          return poolAccounts[acctIdx];
        })
        .finally(() => {
          inflightReauth.delete(key);
        });
      inflightReauth.set(key, p);
    }
    return inflightReauth.get(key);
  }

  async function generateSingle(startOffset, taskSignal) {
    let lastError = null;
    let slowFailures = 0;
    let sawQuotaExhausted = false;
    let sawOtherFailure = false;
    let minRetryAfter = null;
    const triedIndices = new Set();

    const noteRetryAfter = (sec) => {
      const n = Number(sec);
      if (Number.isFinite(n) && n > 0) {
        const t = Math.trunc(n);
        minRetryAfter = minRetryAfter === null ? t : Math.min(minRetryAfter, t);
      }
    };

    while (triedIndices.size < poolAccounts.length) {
      if (taskSignal?.aborted) throw abortError();
      if (triedIndices.size > 0 && (Date.now() - startedAt >= effectiveMaxTotalMs || slowFailures >= maxSlowFailovers)) {
        break;
      }

      let pickedIdx = -1;
      let busySkipped = 0;
      for (let offset = 0; offset < poolAccounts.length; offset++) {
        const idx = (startOffset + offset) % poolAccounts.length;
        if (triedIndices.has(idx)) continue;
        const candidateAcc = poolAccounts[idx];
        const key = slotConcurrencyKey(candidateAcc);
        if (isTerminalVaultAccount(candidateAcc)) {
          triedIndices.add(idx);
          continue;
        }
        if (key && timedOutSlots.has(key)) {
          triedIndices.add(idx);
          continue;
        }
        if (!tryAcquireImageSlot(candidateAcc, perAccountLimit)) {
          busySkipped++;
          continue;
        }
        pickedIdx = idx;
        break;
      }

      if (pickedIdx < 0) {
        if (busySkipped > 0) {
          const remainingMs = effectiveMaxTotalMs - (Date.now() - startedAt);
          if (remainingMs <= 0) {
            lastError = new ImageHttpError(503, "所有可用账号均在并发出图中，等待超时", "pool_busy");
            sawOtherFailure = true;
            break;
          }
          await waitForImageSlotRelease(taskSignal, Math.min(remainingMs, 1000));
          continue;
        }
        break;
      }

      triedIndices.add(pickedIdx);
      const acctIdx = pickedIdx;
      // Keep the exact snapshot used to acquire the slot so releaseImageSlot
      // in finally can NEVER leak even if reauth returns a partial object.
      const lockedAccount = poolAccounts[acctIdx];
      let account = lockedAccount;
      try {
        const acctProxyRes = await resolveAccountProxy(account, proxy);
        if (!acctProxyRes.ok) {
          lastError = new ImageHttpError(502, String(acctProxyRes.error || "账号专属代理不可用").slice(0, 180), "proxy_unavailable");
          sawOtherFailure = true;
          await reportResult({
            account,
            success: false,
            httpStatus: 502,
            errorCode: "proxy_unavailable",
            rateLimited: false,
            retryAfter: null,
          });
          continue;
        }
        const accountProxy = acctProxyRes.proxy;
        if (accessTokenState(account.accessToken).state !== "unexpired_unverified") {
          try {
            account = await reauthSlot(acctIdx, account.accessToken, accountProxy);
          } catch (err) {
            if (err?.name === "AbortError" || taskSignal?.aborted) throw abortError();
            lastError = new ImageHttpError(401, String(err?.message || "Account reauthentication failed").slice(0, 180), "unauthorized");
            sawOtherFailure = true;
            await reportResult({
              account,
              success: false,
              httpStatus: 401,
              errorCode: "unauthorized",
              rateLimited: false,
              retryAfter: null,
            });
            continue;
          }
        }

        for (let attempt = 0; attempt < 2; attempt++) {
          if (taskSignal?.aborted) throw abortError();
          const attemptStart = Date.now();
          const tokenUsed = account.accessToken;
          // Cap per-attempt execution budget at <=225s so it stays strictly inside
          // the Node worker timeout (budget + 15s <= 240s), preventing Node from
          // killing a Python worker mid-recovery. When sibling accounts remain,
          // keep the first attempt bounded to <=115s so failover still has room.
          const rawBudgetSecs = Math.max(
            15,
            Math.min(225, Math.floor((effectiveMaxTotalMs - (Date.now() - startedAt)) / 1000)),
          );
          const hasBackupAccounts = triedIndices.size < poolAccounts.length;
          const attemptBudgetSecs = hasBackupAccounts ? Math.min(115, rawBudgetSecs) : rawBudgetSecs;
          const workerTimeoutMs = Math.max(30_000, Math.min(240_000, (attemptBudgetSecs + 15) * 1000));
          let res;
          try {
            res = await runWorker(
              {
                action: "generate_image",
                access_token: tokenUsed,
                prompt: request.prompt,
                model: request.model,
                model_id: request.model,
                size: request.size || "",
                quality: request.quality || "auto",
                output_format: request.output_format || "",
                background: request.background || "auto",
                frame_count: request.frame_count,
                frame_duration_ms: request.frame_duration_ms,
                images: request.images || [],
                masks: request.masks || [],
                proxy: accountProxy || "",
                ...(workerOptions.poll_timeout_secs === undefined
                  ? { execution_budget_secs: attemptBudgetSecs }
                  : {}),
                ...workerOptions,
              },
              { signal: taskSignal, timeout: workerTimeoutMs },
            );
          } catch (err) {
            if (err?.name === "AbortError" || taskSignal?.aborted) throw abortError();
            // Local worker crash / missing interpreter / pip failure is our own
            // host-side error: abort immediately instead of hammering every slot
            // in the pool with repeated workerPython()/pip retries.
            lastError = new ImageHttpError(
              500,
              String(err?.message || "Local image worker failed").slice(0, 180),
              "internal_error",
            );
            await reportResult({
              account,
              success: false,
              httpStatus: 500,
              errorCode: "internal_error",
              internalError: true,
              rateLimited: false,
              retryAfter: null,
            });
            throw lastError;
          }

          if (res?.ok === true && Array.isArray(res.data) && res.data.length) {
            await reportResult({
              account,
              success: true,
              count: 1,
              httpStatus: 200,
            });
            return res;
          }

          const status = Number(res?.http_status || 502);
          const message = String(res?.error || "Upstream image generation failed").slice(0, 240);
          const code = String(res?.error_code || "upstream_error");

          if (code === "dependencies_missing" || code === "worker_start_failed") {
            lastError = new ImageHttpError(500, message, "internal_error");
            await reportResult({
              account,
              success: false,
              httpStatus: 500,
              errorCode: "internal_error",
              internalError: true,
              rateLimited: false,
              retryAfter: null,
            });
            throw lastError;
          }

          if (status === 400) {
            // A quota cap disguised as a 400 is a rate condition: hand it to the
            // pool as 429 so this account is parked and the next one is tried.
            if (looksLikeQuotaExhausted(message)) {
              const retryAfter = parseResetAfterSeconds(message);
              sawQuotaExhausted = true;
              noteRetryAfter(retryAfter);
              await reportResult({
                account,
                success: false,
                httpStatus: 429,
                errorCode: "rate_limited",
                rateLimited: true,
                retryAfter,
              });
              lastError = new ImageHttpError(429, message, "rate_limited", retryAfter);
              break;
            }
            await reportResult({
              account,
              success: false,
              httpStatus: 400,
              errorCode: code || "invalid_request",
              rateLimited: false,
              retryAfter: null,
            });
            throw new ImageHttpError(400, message, code || "invalid_request");
          }

          if (status === 401 && attempt === 0) {
            // Pure Codex OAuth tokens that are still unexpired do not hold Web image
            // scopes; do NOT burn their single-use refresh_token on a Web 401.
            if (
              isPureCodexOAuthAccount(account, tokenUsed) &&
              accessTokenState(tokenUsed).state === "unexpired_unverified"
            ) {
              lastError = new ImageHttpError(401, "纯 Codex OAuth 账号无 Web 生图权限，已跳过续期并尝试其他账号", "codex_only_no_web_quota");
              sawOtherFailure = true;
              break;
            }
            try {
              account = await reauthSlot(acctIdx, tokenUsed, accountProxy);
              continue;
            } catch (err) {
              if (err?.name === "AbortError" || taskSignal?.aborted) throw abortError();
              lastError = new ImageHttpError(401, String(err?.message || message).slice(0, 180), "unauthorized");
              sawOtherFailure = true;
              await reportResult({
                account,
                success: false,
                httpStatus: 401,
                errorCode: "unauthorized",
                rateLimited: false,
                retryAfter: null,
              });
              break;
            }
          }

          const isRateLimit = status === 429 || code === "rate_limited";
          const retryAfter = isRateLimit ? (res?.retry_after ?? parseResetAfterSeconds(message)) : null;
          lastError = new ImageHttpError(status, message, code, retryAfter);
          if (isRateLimit) {
            sawQuotaExhausted = true;
            noteRetryAfter(retryAfter);
          } else {
            sawOtherFailure = true;
          }
          // Client/request-level errors (400/413/422) are not account failures:
          // surface immediately without poisoning a healthy account's stats/quotaError.
          if ([400, 413, 422].includes(status)) {
            throw lastError;
          }
          if (status === 504 || code === "timeout" || code === "stream_timeout") {
            const key = slotConcurrencyKey(lockedAccount);
            if (key) timedOutSlots.add(key);
          }
          await reportResult({
            account,
            success: false,
            httpStatus: status,
            errorCode: code,
            rateLimited: isRateLimit,
            retryAfter,
          });
          if (![401, 403, 429, 500, 502, 503, 504].includes(status)) {
            throw lastError;
          }
          if ([500, 502, 504].includes(status) && (Date.now() - attemptStart >= 10_000)) {
            slowFailures++;
          }
          break;
        }
      } finally {
        releaseImageSlot(lockedAccount);
      }
    }

    if (lastError && (lastError.status === 400 || lastError.code === "internal_error")) throw lastError;
    if (sawQuotaExhausted && !sawOtherFailure) {
      const hint = minRetryAfter
        ? `（预计最早约 ${Math.ceil(minRetryAfter / 60)} 分钟后恢复）`
        : "";
      throw new ImageHttpError(
        429,
        `号池内可用账号的生图额度均已耗尽${hint}，请稍后再试或补充新账号。`,
        "pool_quota_exhausted",
        minRetryAfter,
      );
    }
    throw new ImageHttpError(
      503,
      lastError?.message ? `所有 GPTFree 账号生图失败（最近原因：${lastError.message}）` :
        "所有 GPTFree 账号均不可用于当前生图请求；请检查账号状态、额度或网络代理。",
      lastError?.code || "pool_exhausted",
    );
  }

  if (count === 1) {
    const single = await generateSingle(0, signal);
    const data = single.data.slice(0, 1);
    return {
      created: Number(single.created) || Math.floor(Date.now() / 1000),
      data,
      usage: estimateUsage(request, data),
    };
  }

  const groupAbort = new AbortController();
  const forwardAbort = () => groupAbort.abort();
  signal?.addEventListener("abort", forwardAbort, { once: true });

  try {
    const settled = await Promise.all(
      Array.from({ length: count }, (_, idx) => generateSingle(idx % accounts.length, groupAbort.signal)),
    );
    const data = [];
    for (const item of settled) {
      if (Array.isArray(item?.data) && item.data.length) {
        data.push(item.data[0]);
      }
    }
    const finalData = data.slice(0, count);
    if (!finalData.length) {
      throw new ImageHttpError(502, "No images were returned by upstream", "no_image_generated");
    }
    return {
      created: Number(settled[0]?.created) || Math.floor(Date.now() / 1000),
      data: finalData,
      usage: estimateUsage(request, finalData),
    };
  } catch (err) {
    groupAbort.abort();
    throw err;
  } finally {
    signal?.removeEventListener("abort", forwardAbort);
  }
}
