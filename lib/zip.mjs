/**
 * Minimal dependency-free ZIP writer (store-only) and reader (store + deflate).
 *
 * Uses only Node's built-in `node:zlib` for reading deflate-compressed entries,
 * keeping the plugin completely dependency-free while safely enforcing entry
 * count, path traversal, CRC32, and decompressed byte bounds.
 */
import { inflateRawSync } from "node:zlib";

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[i] = c >>> 0;
  }
  return table;
})();

export function crc32(buffer) {
  const bytes = Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer);
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) crc = CRC_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

function dosDateTime(date) {
  const d = date instanceof Date && !Number.isNaN(date.getTime()) ? date : new Date();
  const year = Math.max(1980, d.getFullYear());
  const time = ((d.getHours() & 0x1f) << 11) | ((d.getMinutes() & 0x3f) << 5) | ((d.getSeconds() / 2) & 0x1f);
  const day = (((year - 1980) & 0x7f) << 9) | (((d.getMonth() + 1) & 0x0f) << 5) | (d.getDate() & 0x1f);
  return { time, day };
}

/**
 * Build a ZIP archive from `[{ name, data }]` entries.
 * `data` may be a Buffer, Uint8Array or string (UTF-8).
 */
export function buildZip(entries, { date = new Date() } = {}) {
  const { time, day } = dosDateTime(date);
  const locals = [];
  const centrals = [];
  let offset = 0;

  for (const entry of entries) {
    const name = Buffer.from(String(entry.name || ""), "utf8");
    if (!name.length || name.length > 0xffff) throw new Error("ZIP entry name is invalid");
    const data = Buffer.isBuffer(entry.data)
      ? entry.data
      : Buffer.from(entry.data == null ? "" : String(entry.data), "utf8");
    if (data.length > 0xffffffff) throw new Error("ZIP entry is too large");
    const crc = crc32(data);

    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);          // version needed
    local.writeUInt16LE(0x0800, 6);      // UTF-8 names
    local.writeUInt16LE(0, 8);           // stored
    local.writeUInt16LE(time, 10);
    local.writeUInt16LE(day, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(data.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(name.length, 26);
    local.writeUInt16LE(0, 28);
    locals.push(local, name, data);

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);        // version made by
    central.writeUInt16LE(20, 6);        // version needed
    central.writeUInt16LE(0x0800, 8);
    central.writeUInt16LE(0, 10);
    central.writeUInt16LE(time, 12);
    central.writeUInt16LE(day, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(data.length, 20);
    central.writeUInt32LE(data.length, 24);
    central.writeUInt16LE(name.length, 28);
    central.writeUInt16LE(0, 30);        // extra
    central.writeUInt16LE(0, 32);        // comment
    central.writeUInt16LE(0, 34);        // disk
    central.writeUInt16LE(0, 36);        // internal attrs
    central.writeUInt32LE(0, 38);        // external attrs
    central.writeUInt32LE(offset, 42);
    centrals.push(central, name);

    offset += local.length + name.length + data.length;
  }

  const centralSize = centrals.reduce((sum, part) => sum + part.length, 0);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(0, 4);
  end.writeUInt16LE(0, 6);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(centralSize, 12);
  end.writeUInt32LE(offset, 16);
  end.writeUInt16LE(0, 20);

  return Buffer.concat([...locals, ...centrals, end]);
}

const DEFAULT_MAX_ZIP_FILES = 300;
const DEFAULT_MAX_ZIP_FILE_BYTES = 1024 * 1024;      // 1 MiB per entry
const DEFAULT_MAX_ZIP_TOTAL_BYTES = 4 * 1024 * 1024; // 4 MiB total uncompressed

function findEocdOffset(buf) {
  const minOffset = Math.max(0, buf.length - 22 - 65535);
  for (let i = buf.length - 22; i >= minOffset; i--) {
    if (buf.readUInt32LE(i) !== 0x06054b50) continue;
    const commentLen = buf.readUInt16LE(i + 20);
    if (i + 22 + commentLen === buf.length) return i;
  }
  return -1;
}

function sanitizeZipEntryName(rawName) {
  const normalized = String(rawName || "").replace(/\\/g, "/");
  if (!normalized || normalized.includes("\0")) return null;
  if (normalized.startsWith("/") || /^[A-Za-z]:/.test(normalized)) {
    throw new Error("ZIP 压缩包包含不安全的绝对路径");
  }
  const parts = normalized.split("/");
  for (const part of parts) {
    if (part === "..") throw new Error("ZIP 压缩包包含不安全的相对路径");
  }
  return normalized;
}

/**
 * Extract regular file entries from a ZIP buffer (supports Store method 0 and
 * Deflate method 8). Skips directories and macOS resource forks (`__MACOSX/`).
 */
export function extractZipFiles(
  input,
  {
    maxFiles = DEFAULT_MAX_ZIP_FILES,
    maxFileBytes = DEFAULT_MAX_ZIP_FILE_BYTES,
    maxTotalBytes = DEFAULT_MAX_ZIP_TOTAL_BYTES,
  } = {},
) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input || "");
  if (buf.length < 22) throw new Error("ZIP 文件不完整或格式无效");

  const eocdOffset = findEocdOffset(buf);
  if (eocdOffset < 0) throw new Error("不是有效的 ZIP 压缩包");

  const diskNum = buf.readUInt16LE(eocdOffset + 4);
  const cdDisk = buf.readUInt16LE(eocdOffset + 6);
  const entryCount = buf.readUInt16LE(eocdOffset + 10);
  const cdSize = buf.readUInt32LE(eocdOffset + 12);
  const cdOffset = buf.readUInt32LE(eocdOffset + 16);

  if (diskNum !== 0 || cdDisk !== 0) {
    throw new Error("不支持分卷 ZIP 压缩包");
  }
  if (entryCount === 0xffff || cdOffset === 0xffffffff || cdSize === 0xffffffff) {
    throw new Error("不支持 ZIP64 大文件压缩包，请分批打包（单批最多 100 个账号）");
  }
  if (cdOffset + cdSize > eocdOffset) {
    throw new Error("ZIP 中央目录损坏");
  }

  const files = [];
  let cursor = cdOffset;
  let totalUncompressed = 0;

  for (let i = 0; i < entryCount; i++) {
    if (cursor + 46 > cdOffset + cdSize) throw new Error("ZIP 条目头越界");
    if (buf.readUInt32LE(cursor) !== 0x02014b50) throw new Error("ZIP 中央目录签名无效");

    const flags = buf.readUInt16LE(cursor + 8);
    const method = buf.readUInt16LE(cursor + 10);
    const expectedCrc = buf.readUInt32LE(cursor + 16);
    const compressedSize = buf.readUInt32LE(cursor + 20);
    const uncompressedSize = buf.readUInt32LE(cursor + 24);
    const nameLen = buf.readUInt16LE(cursor + 28);
    const extraLen = buf.readUInt16LE(cursor + 30);
    const commentLen = buf.readUInt16LE(cursor + 32);
    const localHeaderOffset = buf.readUInt32LE(cursor + 42);

    const nameEnd = cursor + 46 + nameLen;
    if (nameEnd + extraLen + commentLen > cdOffset + cdSize) {
      throw new Error("ZIP 文件名长度越界");
    }
    const rawName = buf.subarray(cursor + 46, nameEnd).toString("utf8");
    cursor = nameEnd + extraLen + commentLen;

    const safeName = sanitizeZipEntryName(rawName);
    if (!safeName || safeName.endsWith("/")) continue;
    if (safeName.startsWith("__MACOSX/") || safeName.split("/").pop() === ".DS_Store") continue;

    if (files.length >= maxFiles) {
      throw new Error(`ZIP 内文件数量超过上限（最多 ${maxFiles} 个文件）`);
    }
    if (flags & 0x01) {
      throw new Error("不支持加密 ZIP 压缩包，请先在本地解压或取消密码保护");
    }
    if (method !== 0 && method !== 8) {
      throw new Error(`ZIP 使用了不支持的压缩算法（method ${method}）`);
    }
    if (compressedSize === 0xffffffff || uncompressedSize === 0xffffffff || localHeaderOffset === 0xffffffff) {
      throw new Error("不支持 ZIP64 大文件条目，请分批打包（单批最多 100 个账号）");
    }
    if (uncompressedSize > maxFileBytes) {
      throw new Error(`ZIP 内单个文件过大（超过 ${Math.ceil(maxFileBytes / 1024)} KiB）`);
    }
    if (totalUncompressed + uncompressedSize > maxTotalBytes) {
      throw new Error(`ZIP 解压后总大小超过限制（最多 ${Math.ceil(maxTotalBytes / (1024 * 1024))} MiB）`);
    }

    if (localHeaderOffset + 30 > buf.length || buf.readUInt32LE(localHeaderOffset) !== 0x04034b50) {
      throw new Error("ZIP 本地文件头损坏");
    }
    const localNameLen = buf.readUInt16LE(localHeaderOffset + 26);
    const localExtraLen = buf.readUInt16LE(localHeaderOffset + 28);
    const dataStart = localHeaderOffset + 30 + localNameLen + localExtraLen;
    const dataEnd = dataStart + compressedSize;
    if (dataEnd > buf.length) throw new Error("ZIP 压缩数据截断");

    const compressed = buf.subarray(dataStart, dataEnd);
    let data;
    if (method === 0) {
      if (compressed.length > maxFileBytes) {
        throw new Error("ZIP 内单个文件过大（超过 1 MiB）");
      }
      data = Buffer.from(compressed);
    } else {
      const remaining = Math.min(maxFileBytes, maxTotalBytes - totalUncompressed);
      try {
        data = inflateRawSync(compressed, { maxOutputLength: remaining });
      } catch (err) {
        if (err?.code === "ERR_BUFFER_TOO_LARGE" || /maxOutputLength/i.test(String(err?.message || ""))) {
          throw new Error("ZIP 解压后体积超过安全限制");
        }
        throw new Error("ZIP 解压失败，文件可能已损坏");
      }
    }

    totalUncompressed += data.length;
    if (totalUncompressed > maxTotalBytes) {
      throw new Error("ZIP 解压后总大小超过限制（最多 4 MiB）");
    }
    if (crc32(data) !== expectedCrc) {
      throw new Error("ZIP 文件校验和（CRC32）不匹配，文件可能已损坏");
    }
    files.push({ name: safeName, data });
  }

  return files;
}
