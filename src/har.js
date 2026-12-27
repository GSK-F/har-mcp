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

function writeAtomic(filePath, content) {
  const directory = path.dirname(filePath);
  fs.mkdirSync(directory, { recursive: true });
  const temporaryPath = path.join(directory, "." + path.basename(filePath) + "." + process.pid + "." + randomUUID() + ".tmp");
  try {
    fs.writeFileSync(temporaryPath, content, { encoding: "utf-8", flag: "wx", mode: 0o600 });
    fs.renameSync(temporaryPath, filePath);
  } catch (error) {
    try {
      fs.rmSync(temporaryPath, { force: true });
    } catch (cleanupError) {
      error.cleanupError = cleanupError;
    }
    throw error;
  }
}

function saveIndex() {
  ensureCacheDirs();
  try {
    writeAtomic(INDEX_PATH, JSON.stringify(indexCache, null, 2));
  } catch (error) {
    process.emitWarning("Unable to persist HAR index: " + error.message);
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

function allowedRoots() {
  const configured = String(process.env.HAR_ALLOWED_DIRS || "")
    .split(path.delimiter)
    .map((value) => value.trim())
    .filter(Boolean);
  const roots = configured.length ? configured : [process.cwd()];
  return [...new Set(roots.map((root) => fs.realpathSync(path.resolve(root))))];
}

function isWithinDirectory(root, target) {
  const relative = path.relative(root, target);
  return relative === "" ||
    (relative !== ".." &&
      !relative.startsWith(".." + path.sep) &&
      !path.isAbsolute(relative));
}

function assertAllowedPath(target) {
  const roots = allowedRoots();
  if (!roots.some((root) => isWithinDirectory(root, target))) {
    throw new HarError("HAR path is outside the allowed directories. Configure HAR_ALLOWED_DIRS to grant access.");
  }
  return target;
}

export function assertReadableHarPath(filePath) {
  if (typeof filePath !== "string" || !filePath.trim()) {
    throw new HarError("HAR file path is required");
  }

  let realPath;
  try {
    realPath = fs.realpathSync(path.resolve(filePath));
  } catch {
    throw new HarError("HAR file not found: " + path.resolve(filePath));
  }

  let stat;
  try {
    stat = fs.statSync(realPath);
  } catch {
    throw new HarError("HAR file not found: " + realPath);
  }

  if (!stat.isFile()) throw new HarError("HAR path must reference a regular file");
  assertAllowedPath(realPath);
  return realPath;
}

export function loadHar(filePath) {
  const resolvedPath = assertReadableHarPath(filePath);
  const stat = fs.statSync(resolvedPath);
  if (stat.size === 0) throw new HarError("HAR file is empty: " + resolvedPath);

  const key = resolvedPath + ":" + stat.size + ":" + stat.mtimeMs;
  for (const cachedKey of harCache.keys()) {
    if (cachedKey.startsWith(resolvedPath + ":") && cachedKey !== key) harCache.delete(cachedKey);
  }
  const cached = harCache.get(key);
  if (cached) return cached;

  let data;
  try {
    data = JSON.parse(fs.readFileSync(resolvedPath, "utf-8"));
  } catch (error) {
    throw new HarError("Invalid JSON in HAR file: " + error.message);
  }
  if (!data || typeof data !== "object" || !data.log || typeof data.log !== "object") {
    throw new HarError("Not a valid HAR file (missing top-level 'log' object)");
  }
  if (data.log.entries != null && !Array.isArray(data.log.entries)) {
    throw new HarError("Invalid HAR file: log.entries must be an array");
  }
  harCache.set(key, data);
  return data;
}

export function assertWritableHarPath(filePath) {
  if (typeof filePath !== "string" || !filePath.trim()) {
    throw new HarError("HAR file path is required");
  }
  const resolvedPath = path.resolve(filePath);
  let stat;
  try {
    stat = fs.lstatSync(resolvedPath);
  } catch {
    throw new HarError("HAR file not found: " + resolvedPath);
  }
  if (stat.isSymbolicLink()) throw new HarError("Refusing to modify a symbolic link");
  if (!stat.isFile()) throw new HarError("HAR path must reference a regular file");
  return assertAllowedPath(fs.realpathSync(resolvedPath));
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
  const resolvedPath = assertReadableHarPath(filePath);
  const data = loadHar(resolvedPath);
  const stat = fs.statSync(resolvedPath);
  const idx = loadIndex();
  const entry = idx[resolvedPath];
  const fresh = entry && entry.size === stat.size && entry.mtimeMs === stat.mtimeMs;
  if (!fresh) {
    const entries = getEntries(data);
    const validEntries = entries.filter(Boolean);
    let ws = 0,
      sse = 0,
      totalDuration = 0,
      firstStart = null;
    const domainSet = new Set();
    for (const entry of validEntries) {
      if (isWebSocket(entry)) ws += 1;
      if (isSse(entry)) sse += 1;
      totalDuration += durationMs(entry);
      const started = startedDateTime(entry);
      if (started && (!firstStart || started < firstStart)) firstStart = started;
      let parsedUrl;
      try {
        parsedUrl = new URL(urlOf(entry));
      } catch {
        continue;
      }
      domainSet.add(parsedUrl.host);
    }
    const gql = detectGraphQLBasic(validEntries).length;
    idx[resolvedPath] = {
      size: stat.size,
      mtimeMs: stat.mtimeMs,
      entries: validEntries.length,
      hosts: domainSet.size,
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
  return { data, index: idx[resolvedPath] };
}

function detectGraphQLBasic(entries) {
  const operations = [];
  for (const entry of entries) {
    if (!entry) continue;
    const url = urlOf(entry);
    const contentType = String(getHeaderValue(entry, "request", "content-type") || "").toLowerCase();
    const body = postBody(entry) || "";
    let detected = /graphql/i.test(url) || contentType.includes("graphql");

    if (!detected && body) {
      try {
        const parsed = JSON.parse(body);
        detected = Boolean(parsed && (typeof parsed.query === "string" || parsed.operationName || parsed.variables));
      } catch {
        detected = /\\b(query|mutation|subscription)\\b\\s*[({]/i.test(body);
      }
    }

    if (detected) operations.push(entry);
  }
  return operations;
}

export function backupPath(filePath) {
  ensureCacheDirs();
  const base = path.basename(filePath);
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  return path.join(BACKUP_DIR, base + "." + stamp + "." + randomUUID() + ".bak");
}

export function saveHar(filePath, data) {
  const target = path.resolve(filePath);
  try {
    if (fs.lstatSync(target).isSymbolicLink()) throw new HarError("Refusing to overwrite a symbolic link");
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }
  writeAtomic(target, JSON.stringify(data, null, 2));
}

export function getEntries(data) {
  return Array.isArray(data?.log?.entries) ? data.log.entries : [];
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
