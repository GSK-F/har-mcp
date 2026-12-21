import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { randomUUID } from "node:crypto";
import { URL } from "node:url";

const HAR_CACHE_DIR = path.join(os.homedir(), ".cache", "har");
const BACKUP_DIR = path.join(HAR_CACHE_DIR, "backups");
const REPORTS_DIR = path.join(HAR_CACHE_DIR, "reports");
const INDEX_PATH = path.join(HAR_CACHE_DIR, "index.json");

let cacheDirsEnsured = false;

function ensureCacheDirs() {
  if (cacheDirsEnsured) return;
  for (const dir of [BACKUP_DIR, REPORTS_DIR]) {
    fs.mkdirSync(dir, { recursive: true });
  }
  cacheDirsEnsured = true;
}

const harCache = new Map();
let indexCache = null;

function loadIndex() {
  if (indexCache !== null) return indexCache;
  try {
    if (fs.existsSync(INDEX_PATH)) {
      indexCache = JSON.parse(fs.readFileSync(INDEX_PATH, "utf-8"));
    } else {
      indexCache = {};
    }
  } catch {
    indexCache = {};
  }
  return indexCache;
}

function saveIndex() {
  ensureCacheDirs();
  const temporary = `${INDEX_PATH}.${randomUUID()}.tmp`;
  try {
    fs.writeFileSync(temporary, JSON.stringify(indexCache, null, 2), { encoding: "utf-8", mode: 0o600, flag: "wx" });
    fs.renameSync(temporary, INDEX_PATH);
  } catch {
    if (fs.existsSync(temporary)) fs.rmSync(temporary, { force: true });
  }
}

export function getCacheDir(sub) {
  ensureCacheDirs();
  const dir = sub === "backups" ? BACKUP_DIR : sub === "reports" ? REPORTS_DIR : HAR_CACHE_DIR;
  return dir;
}

export class HarError extends Error {
  constructor(message) {
    super(message);
    this.name = "HarError";
  }
}

export function clearHarCache() {
  harCache.clear();
}

function isWithinDirectory(directory, target) {
  const relative = path.relative(directory, target);
  return relative === "" || (relative !== ".." && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative));
}

function resolveHarPath(filePath) {
  if (typeof filePath !== "string" || !filePath.trim()) throw new HarError("HAR path is required");
  let resolved;
  try {
    resolved = fs.realpathSync(filePath);
  } catch {
    throw new HarError(`HAR file not found: ${filePath}`);
  }
  const roots = [
    process.cwd(),
    os.tmpdir(),
    ...(process.env.HAR_ALLOWED_DIRS || "").split(path.delimiter).filter(Boolean),
  ];
  const allowed = roots.some((root) => {
    try {
      return isWithinDirectory(fs.realpathSync(root), resolved);
    } catch {
      return false;
    }
  });
  if (!allowed) {
    throw new HarError("HAR path is outside the allowed directories. Set HAR_ALLOWED_DIRS to permit additional locations.");
  }
  return resolved;
}

export function loadHar(filePath) {
  const resolved = resolveHarPath(filePath);
  const stat = fs.statSync(resolved);
  if (!stat.isFile()) throw new HarError(`HAR path is not a file: ${filePath}`);
  const key = `${resolved}:${stat.size}:${stat.mtimeMs}`;
  const cached = harCache.get(key);
  if (cached) return cached;

  if (stat.size === 0) {
    throw new HarError(`HAR file is empty: ${filePath}`);
  }
  let data;
  try {
    data = JSON.parse(fs.readFileSync(resolved, "utf-8"));
  } catch (err) {
    throw new HarError(`Invalid JSON in HAR file: ${err.message}`);
  }
  if (!data || typeof data !== "object" || !data.log) {
    throw new HarError("Not a valid HAR file (missing top-level 'log' object)");
  }
  harCache.set(key, data);
  return data;
}

function schemeOf(url) {
  try {
    return new URL(url).protocol.replace(":", "");
  } catch {
    return "";
  }
}

function isWebSocket(entry) {
  const up = (getHeaderValue(entry, "request", "upgrade") || "").toLowerCase();
  if (up.includes("websocket")) return true;
  const s = schemeOf(urlOf(entry));
  return s === "ws" || s === "wss";
}

function isSse(entry) {
  return (getHeaderValue(entry, "response", "content-type") || "").toLowerCase().includes("text/event-stream");
}

export function loadHarWithIndex(filePath) {
  const data = loadHar(filePath);
  const stat = fs.statSync(filePath);
  const idx = loadIndex();
  const entry = idx[filePath];
  const fresh = entry && entry.size === stat.size && entry.mtimeMs === stat.mtimeMs;
  if (!fresh) {
    const entries = getEntries(data);
    let ws = 0,
      sse = 0,
      totalDuration = 0,
      firstStart = null;
    const domainSet = new Set();
    const hostSet = new Set();
    let gql;
    for (const e of entries) {
      if (isWebSocket(e)) ws += 1;
      if (isSse(e)) sse += 1;
      totalDuration += durationMs(e);
      const sd = startedDateTime(e);
      if (sd && (!firstStart || sd < firstStart)) firstStart = sd;
      let parsedUrl;
      try {
        parsedUrl = new URL(urlOf(e));
      } catch {
        parsedUrl = null;
      }
      if (parsedUrl) {
        domainSet.add(parsedUrl.hostname);
        hostSet.add(parsedUrl.host);
      }
    }
    const gqlOps = detectGraphQLBasic(entries);
    gql = gqlOps.length;
    idx[filePath] = {
      size: stat.size,
      mtimeMs: stat.mtimeMs,
      entries: entries.length,
      hosts: hostSet.size,
      domains: [...domainSet],
      hasGraphQL: gql > 0,
      hasWebSocket: ws > 0,
      hasSSE: sse > 0,
      startedDateTime: firstStart || null,
      durationMs: Math.round(totalDuration),
      graphqlCount: gql,
    };
    saveIndex();
  }
  return { data, index: idx[filePath] };
}

function detectGraphQLBasic(entries) {
  const operations = [];
  for (const entry of entries) {
    const url = urlOf(entry);
    const contentType = (getHeaderValue(entry, "request", "content-type") || "").toLowerCase();
    const body = postBody(entry);
    let detected = /graphql/i.test(url) || contentType.includes("graphql");
    if (body) {
      try {
        const parsed = JSON.parse(body);
        detected ||= Boolean(parsed && (parsed.query || parsed.operationName || parsed.variables));
      } catch {
        detected ||= /\b(query|mutation|subscription)\b\s/i.test(body);
      }
    }
    if (detected) operations.push(entry);
  }
  return operations;
}

export function backupPath(filePath) {
  ensureCacheDirs();
  const base = path.basename(filePath).replace(/[^a-zA-Z0-9._-]/g, "_");
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  return path.join(BACKUP_DIR, `${base}.${stamp}.${randomUUID()}.bak`);
}

export function saveHar(filePath, data) {
  const resolved = fs.existsSync(filePath) ? fs.realpathSync(filePath) : path.resolve(filePath);
  const directory = path.dirname(resolved);
  const temporary = path.join(directory, `.${path.basename(resolved)}.${randomUUID()}.tmp`);
  let mode;
  try {
    mode = fs.statSync(resolved).mode & 0o777;
  } catch {
    mode = 0o600;
  }
  try {
    fs.writeFileSync(temporary, JSON.stringify(data, null, 2), { encoding: "utf-8", mode, flag: "wx" });
    fs.renameSync(temporary, resolved);
  } catch (error) {
    if (fs.existsSync(temporary)) fs.rmSync(temporary, { force: true });
    throw error;
  }
}

export function getEntries(data) {
  return (data?.log?.entries || []).filter(Boolean);
}

function headerValue(headers, name) {
  if (!Array.isArray(headers)) return undefined;
  const target = String(name).toLowerCase();
  for (const h of headers) {
    if (String(h?.name ?? "").toLowerCase() === target) return h?.value;
  }
  return undefined;
}

function headerValues(headers, name) {
  if (!Array.isArray(headers)) return [];
  const target = String(name).toLowerCase();
  const out = [];
  for (const h of headers) {
    if (String(h?.name ?? "").toLowerCase() === target) out.push(h?.value);
  }
  return out;
}

function _headersMap(headers) {
  const out = {};
  if (!Array.isArray(headers)) return out;
  for (const h of headers) {
    const name = h?.name;
    if (name == null) continue;
    (out[name] = out[name] || []).push(h?.value);
  }
  return out;
}

export function getAllHeaders(entry, side) {
  const headers = side === "response" ? entry?.response?.headers : entry?.request?.headers;
  return _headersMap(headers);
}

export function requestCookies(entry) {
  return entry?.request?.cookies || [];
}

export function responseCookies(entry) {
  return entry?.response?.cookies || [];
}

export function urlOf(entry) {
  return entry?.request?.url || "";
}

export function methodOf(entry) {
  return String(entry?.request?.method || "GET").toUpperCase();
}

export function statusOf(entry) {
  return Number(entry?.response?.status || 0);
}

export function statusTextOf(entry) {
  return entry?.response?.statusText || "";
}

export function domainOf(url) {
  try {
    return new URL(url).host;
  } catch {
    return "";
  }
}

export function pathOf(url) {
  try {
    const u = new URL(url);
    return u.pathname || "/";
  } catch {
    return url;
  }
}

export function queryParams(url) {
  try {
    const u = new URL(url);
    const out = [];
    u.searchParams.forEach((value, name) => out.push({ name, value }));
    return out;
  } catch {
    return [];
  }
}

export function requestHeaders(entry) {
  return entry?.request?.headers || [];
}

export function responseHeaders(entry) {
  return entry?.response?.headers || [];
}

export function getHeaderValue(entry, side, name) {
  const headers = side === "response" ? responseHeaders(entry) : requestHeaders(entry);
  return headerValue(headers, name);
}

export function getHeaderValues(entry, side, name) {
  const headers = side === "response" ? responseHeaders(entry) : requestHeaders(entry);
  return headerValues(headers, name);
}

export function postBody(entry) {
  const post = entry?.request?.postData;
  if (!post) return undefined;
  if (post.text != null) return post.text;
  if (post.params) return JSON.stringify(post.params);
  return undefined;
}

export function responseBody(entry) {
  const content = entry?.response?.content;
  if (!content || content.text == null) return undefined;
  if ((content.encoding || "").toLowerCase() === "base64") {
    try {
      return Buffer.from(content.text, "base64").toString("utf-8");
    } catch {
      return undefined;
    }
  }
  return content.text;
}

export function responseSize(entry) {
  const content = entry?.response?.content;
  if (typeof content?.size === "number") return content.size;
  const body = responseBody(entry);
  return body ? Buffer.byteLength(body, "utf-8") : 0;
}

export function durationMs(entry) {
  return Number(entry?.time || 0);
}

export function startedDateTime(entry) {
  return entry?.startedDateTime;
}
