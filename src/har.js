import fs from "node:fs";
import { URL } from "node:url";

export class HarError extends Error {
  constructor(message) {
    super(message);
    this.name = "HarError";
  }
}

export function loadHar(path) {
  if (!fs.existsSync(path)) {
    throw new HarError(`HAR file not found: ${path}`);
  }
  const stat = fs.statSync(path);
  if (stat.size === 0) {
    throw new HarError(`HAR file is empty: ${path}`);
  }
  let data;
  try {
    data = JSON.parse(fs.readFileSync(path, "utf-8"));
  } catch (err) {
    throw new HarError(`Invalid JSON in HAR file: ${err.message}`);
  }
  if (!data || typeof data !== "object" || !data.log) {
    throw new HarError("Not a valid HAR file (missing top-level 'log' object)");
  }
  return data;
}

export function backupPath(path) {
  return `${path}.bak`;
}

export function saveHar(path, data) {
  fs.writeFileSync(path, JSON.stringify(data, null, 2), "utf-8");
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

function headersMap(headers) {
  const out = {};
  if (!Array.isArray(headers)) return out;
  for (const h of headers) {
    const name = h?.name;
    if (name == null) continue;
    (out[name] = out[name] || []).push(h?.value);
  }
  return out;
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
