import {
  getEntries,
  urlOf,
  methodOf,
  statusOf,
  statusTextOf,
  requestHeaders,
  responseHeaders,
  getHeaderValue,
  postBody,
  responseBody,
  responseSize,
  durationMs,
  startedDateTime,
  requestCookies,
  responseCookies,
  queryParams,
} from "./har.js";

export function hostPort(url) {
  try {
    const u = new URL(url);
    const port = u.port || (u.protocol === "https:" ? "443" : u.protocol === "http:" ? "80" : "");
    return port ? `${u.hostname}:${port}` : u.hostname;
  } catch {
    return "";
  }
}

export function matchesHost(url, host) {
  const target = String(host ?? "").trim().toLowerCase();
  if (!target) return false;
  try {
    const parsed = new URL(url);
    const hostname = parsed.hostname.toLowerCase();
    const explicitHost = parsed.host.toLowerCase();
    const normalizedHost = hostPort(url).toLowerCase();
    return target === hostname || target === explicitHost || target === normalizedHost;
  } catch {
    return false;
  }
}

export function schemeOf(url) {
  try {
    return new URL(url).protocol.replace(":", "");
  } catch {
    return "";
  }
}

export function protocolClass(httpVersion) {
  const v = String(httpVersion || "").toUpperCase();
  if (v.includes("3")) return "http3";
  if (v.includes("2")) return "http2";
  return "http1";
}

export function normalizeHttpVersion(httpVersion) {
  const v = String(httpVersion || "").toUpperCase();
  if (v.includes("3")) return "HTTP/3";
  if (v.includes("2")) return "HTTP/2";
  return "HTTP/1.1";
}

export function mimeClass(ct) {
  const c = (ct || "").toLowerCase();
  if (c.includes("json")) return "json";
  if (c.includes("xml")) return "xml";
  if (c.includes("html")) return "html";
  if (c.includes("javascript") || c.includes("ecmascript") || c.includes("x-js")) return "js";
  if (c.includes("x-www-form-urlencoded") || c.includes("graphql")) return "text";
  if (/^image\//.test(c)) return "image";
  if (/^audio\//.test(c) || /^video\//.test(c)) return "media";
  if (/octet-stream|application\/pdf|application\/zip|application\/gzip|application\/x-protobuf/.test(c)) return "binary";
  if (c.startsWith("text/") || c.includes("plain")) return "text";
  if (!c) return "unknown";
  return "binary";
}

export function codeClass(status) {
  const s = Number(status) || 0;
  if (s === 0) return "0xx";
  return `${Math.floor(s / 100)}xx`;
}

export function isWebSocket(entry) {
  const up = (getHeaderValue(entry, "request", "upgrade") || "").toLowerCase();
  if (up.includes("websocket")) return true;
  const s = schemeOf(urlOf(entry));
  return s === "ws" || s === "wss";
}

export function isSse(entry) {
  return (getHeaderValue(entry, "response", "content-type") || "").toLowerCase().includes("text/event-stream");
}

export function keepAlive(entry) {
  const v = protocolClass(entry?.request?.httpVersion);
  if (v === "http2" || v === "http3") return true;
  const conn = (getHeaderValue(entry, "request", "connection") || "").toLowerCase();
  return conn !== "close";
}

export function streamLabel(entry) {
  const id = entry?.connection ?? entry?._connectionId ?? entry?._streamId;
  if (id == null) return null;
  return `#${id}`;
}

export function remoteAddress(entry) {
  const ip = entry?.serverIPAddress;
  if (!ip) return null;
  const port = entry?._serverPort;
  return port ? `${ip}:${port}` : ip;
}

export function proxyProtocol(entry) {
  const pi = entry?._proxyInfo;
  if (!pi) return null;
  return pi.proxyScheme || pi.type || null;
}

export function normalize(entry, index) {
  const url = urlOf(entry);
  return {
    index,
    method: methodOf(entry),
    url,
    status: statusOf(entry),
    statusText: statusTextOf(entry),
    protocol: protocolClass(entry?.request?.httpVersion),
    httpVersion: entry?.request?.httpVersion,
    scheme: schemeOf(url),
    host: hostPort(url),
    hostname: (() => {
      try {
        return new URL(url).hostname;
      } catch {
        return "";
      }
    })(),
    remoteAddress: remoteAddress(entry),
    keepAlive: keepAlive(entry),
    stream: streamLabel(entry),
    contentType: getHeaderValue(entry, "response", "content-type"),
    proxyProtocol: proxyProtocol(entry),
    isWebSocket: isWebSocket(entry),
    isSse: isSse(entry),
    mimeClass: mimeClass(getHeaderValue(entry, "response", "content-type")),
    codeClass: codeClass(statusOf(entry)),
    started: startedDateTime(entry),
    durationMs: Math.round(durationMs(entry)),
    size: responseSize(entry),
  };
}

export function matchesFilter(entry, filter) {
  if (!filter) return true;
  if (filter.session) {
    const s = filter.session;
    if (s === "websocket" && !isWebSocket(entry)) return false;
    if (s === "sse" && !isSse(entry)) return false;
    if (s === "https" && schemeOf(urlOf(entry)) !== "https") return false;
    if (s === "http" && schemeOf(urlOf(entry)) !== "http") return false;
  }
  if (filter.protocol && protocolClass(entry?.request?.httpVersion) !== filter.protocol) return false;
  if (filter.mime && mimeClass(getHeaderValue(entry, "response", "content-type")) !== filter.mime) return false;
  if (filter.code && codeClass(statusOf(entry)) !== filter.code) return false;
  return true;
}

function isBinaryBody(entry, side) {
  const ct =
    side === "response"
      ? getHeaderValue(entry, "response", "content-type")
      : getHeaderValue(entry, "request", "content-type");
  const enc = side === "request" ? entry?.request?.postData?.encoding : entry?.response?.content?.encoding;
  return (
    /octet-stream|image\/|audio\/|video\//i.test(ct || "") ||
    (enc === "base64" && /octet|image|audio|video|pdf|zip/i.test(ct || ""))
  );
}

export function buildRaw(entry, side) {
  const u = (() => {
    try {
      return new URL(urlOf(entry));
    } catch {
      return null;
    }
  })();
  const lines = [];
  if (side === "request") {
    const proto = normalizeHttpVersion(entry?.request?.httpVersion);
    const target = u ? `${u.pathname}${u.search}` : urlOf(entry);
    lines.push(`${methodOf(entry)} ${target} ${proto}`);
    for (const h of requestHeaders(entry)) lines.push(`${h.name}: ${h.value}`);
    lines.push("");
    if (isBinaryBody(entry, "request")) {
      lines.push("<binary>");
    } else if (/multipart\/form-data/i.test(getHeaderValue(entry, "request", "content-type") || "")) {
      lines.push("<multipart form-data>");
    } else {
      const body = postBody(entry);
      if (body != null) lines.push(body);
    }
  } else {
    const proto = normalizeHttpVersion(entry?.response?.httpVersion || entry?.request?.httpVersion);
    lines.push(`${proto} ${statusOf(entry)} ${statusTextOf(entry)}`);
    for (const h of responseHeaders(entry)) lines.push(`${h.name}: ${h.value}`);
    lines.push("");
    if (isBinaryBody(entry, "response")) {
      lines.push("<binary>");
    } else {
      const body = responseBody(entry);
      if (body != null) lines.push(body);
    }
  }
  return lines.join("\n");
}

export function buildHeadersJson(entry, side) {
  const headers = side === "response" ? responseHeaders(entry) : requestHeaders(entry);
  const obj = {};
  const ver = side === "response" ? entry?.response?.httpVersion : entry?.request?.httpVersion;
  if (side === "request" && protocolClass(ver) === "http2" && (() => {
    try {
      return new URL(urlOf(entry));
    } catch {
      return null;
    }
  })()) {
    const u = new URL(urlOf(entry));
    obj[":method"] = methodOf(entry);
    obj[":scheme"] = u.protocol.replace(":", "");
    obj[":authority"] = u.host;
    obj[":path"] = u.pathname + u.search;
    for (const h of headers) {
      if (h.name.toLowerCase() === "host") continue;
      obj[h.name] = h.value;
    }
  } else if (side === "response" && protocolClass(ver) === "http2") {
    obj[":status"] = String(statusOf(entry));
    for (const h of headers) obj[h.name] = h.value;
  } else {
    for (const h of headers) obj[h.name] = h.value;
  }
  return obj;
}

export function buildCookiesJson(entry, side) {
  const cookies = side === "response" ? responseCookies(entry) : requestCookies(entry);
  const obj = {};
  for (const c of cookies) {
    if (c.name != null) obj[c.name] = c.value;
  }
  return obj;
}

export function buildQuery(url) {
  const obj = {};
  for (const q of queryParams(url)) {
    if (q.name != null) obj[q.name] = q.value;
  }
  return obj;
}

export function buildBody(entry, side) {
  const ct =
    side === "response"
      ? getHeaderValue(entry, "response", "content-type")
      : getHeaderValue(entry, "request", "content-type");
  const body = side === "response" ? responseBody(entry) : postBody(entry);
  if (body == null) return null;
  if (isBinaryBody(entry, side)) return "<binary>";
  if (side === "request" && /multipart\/form-data/i.test(ct || "")) return "<multipart form-data>";
  if (ct && ct.toLowerCase().includes("json")) {
    try {
      const pretty = JSON.stringify(JSON.parse(body), null, 2);
      return pretty.length > 20000 ? pretty.slice(0, 20000) + "\n...[truncated]" : pretty;
    } catch {
      /* fall through */
    }
  }
  return body.length > 20000 ? body.slice(0, 20000) + "\n...[truncated]" : body;
}

export function summaryOf(entry, index) {
  return {
    index,
    method: methodOf(entry),
    url: urlOf(entry),
    status: statusOf(entry),
    statusText: statusTextOf(entry),
    protocol: protocolClass(entry?.request?.httpVersion),
    httpVersion: entry?.request?.httpVersion,
    remoteAddress: remoteAddress(entry),
    keepAlive: keepAlive(entry),
    stream: streamLabel(entry),
    contentType: getHeaderValue(entry, "response", "content-type"),
    proxyProtocol: proxyProtocol(entry),
    scheme: schemeOf(urlOf(entry)),
    host: hostPort(urlOf(entry)),
    started: startedDateTime(entry),
    durationMs: Math.round(durationMs(entry)),
    size: responseSize(entry),
  };
}

export function summaryList(data) {
  return getEntries(data).map((e, i) => summaryOf(e, i));
}
