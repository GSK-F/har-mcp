import {
  getEntries,
  urlOf,
  methodOf,
  statusOf,
  domainOf,
  pathOf,
  queryParams,
  requestHeaders,
  responseHeaders,
  getHeaderValue,
  postBody,
  responseBody,
  responseSize,
  durationMs,
  requestCookies,
  responseCookies,
  loadHar,
  saveHar,
  backupPath,
  clearHarCache,
} from "./har.js";
import {
  hostPort,
  normalize,
  matchesFilter,
  buildRaw,
  buildHeadersJson,
  buildCookiesJson,
  buildQuery,
  buildBody,
  summaryOf,
} from "./request.js";

const ID_SEGMENT = /^(?:0|[1-9]\d*)$|^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$|^(?:[0-9a-f]{16,})$/i;

function normalizePath(path) {
  return path
    .split("/")
    .map((seg) => (ID_SEGMENT.test(seg) ? ":id" : seg))
    .join("/");
}

export function extractEndpoints(data) {
  const map = new Map();
  for (const entry of getEntries(data)) {
    const domain = domainOf(urlOf(entry));
    const basePath = normalizePath(pathOf(urlOf(entry)));
    const key = `${methodOf(entry)} ${domain} ${basePath}`;
    if (!map.has(key)) {
      map.set(key, {
        method: methodOf(entry),
        domain,
        path: basePath,
        count: 0,
        statuses: {},
        sampleUrl: urlOf(entry),
      });
    }
    const rec = map.get(key);
    rec.count += 1;
    const s = statusOf(entry);
    rec.statuses[s] = (rec.statuses[s] || 0) + 1;
  }
  const endpoints = [...map.values()];
  const api = endpoints.filter((e) => e.count && isApiLikeLike(data, e));
  api.sort((a, b) => b.count - a.count);
  const all = [...endpoints].sort((a, b) => b.count - a.count);
  return { total: all.length, apiEndpoints: api, allEndpoints: all };
}

function isApiLikeLike(_data, endpoint) {
  const url = endpoint.sampleUrl.toLowerCase();
  const path = endpoint.path.toLowerCase();
  if (/\/(api|v\d+|graphql|rest|rpc|trpc)\b/.test(url)) return true;
  if (/\.(json|xml|api)\b/.test(path)) return true;
  return false;
}

export function detectGraphQL(data) {
  const ops = [];
  const entries = getEntries(data);
  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];
    const url = urlOf(entry);
    const ct = (getHeaderValue(entry, "request", "content-type") || "").toLowerCase();
    const body = postBody(entry);
    let isGraphql = /graphql/i.test(url) || ct.includes("graphql");
    let operationName;
    let operationType;
    let queryText;
    if (body) {
      try {
        const parsed = JSON.parse(body);
        if (parsed && (parsed.query || parsed.operationName || parsed.variables)) {
          isGraphql = true;
          operationName = parsed.operationName;
          queryText = parsed.query;
        }
      } catch {
        if (/query\s|mutation\s|subscription\s/i.test(body)) {
          isGraphql = true;
          queryText = body;
        }
      }
    }
    if (!isGraphql) continue;
    if (queryText) {
      const m = queryText.match(/\b(query|mutation|subscription)\b\s*(\w+)?/i);
      if (m) {
        operationType = m[1].toLowerCase();
        operationName = operationName || m[2];
      }
    }
    const respBody = responseBody(entry);
    let errors;
    if (respBody) {
      try {
        const p = JSON.parse(respBody);
        if (p && Array.isArray(p.errors) && p.errors.length) {
          errors = p.errors.map((e) => e.message).filter(Boolean);
        }
      } catch {
        errors = undefined;
      }
    }
    ops.push({
      index: i,
      url,
      method: methodOf(entry),
      operationName: operationName || null,
      operationType: operationType || null,
      status: statusOf(entry),
      errors: errors || null,
    });
  }
  return { count: ops.length, operations: ops };
}

const SECRET_PATTERNS = [
  { name: "JWT", re: /\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g },
  { name: "Bearer Token", re: /\bBearer\s+([A-Za-z0-9._-]{8,})/g, group: 1 },
  { name: "AWS Access Key", re: /\b(AKIA[0-9A-Z]{16})\b/g },
  { name: "Stripe Secret Key", re: /\b(sk_(live|test)_[0-9a-zA-Z]{16,})\b/g },
  { name: "Google API Key", re: /\b(AIza[0-9A-Za-z_-]{35})\b/g },
  { name: "GitHub Token", re: /\b(gh[pousr]_[0-9A-Za-z]{36,})\b/g },
  { name: "Slack Token", re: /\b(xox[baprs]-[0-9A-Za-z-]{10,})\b/g },
  { name: "Private Key", re: /-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----[\s\S]*?-----END \1-----/g },
  { name: "OAuth/Access Token", re: /(?:oauth|access)[_-]?token\s*[:=]\s*['"]?([A-Za-z0-9._-]{12,})/gi, group: 1 },
  { name: "CSRF Token", re: /csrf[_-]?token\s*[:=]\s*['"]?([A-Za-z0-9._-]{8,})/gi, group: 1 },
  { name: "API Key", re: /(?:api[_-]?key|client[_-]?secret|x[-_]?auth[-_]?token)\s*[:=]\s*['"]?([A-Za-z0-9._-]{12,})/gi, group: 1 },
  { name: "Generic Secret", re: /(?:secret|token|password|passwd)\s*[:=]\s*['"]?([A-Za-z0-9._-]{12,})/gi, group: 1 },
];

const SENSITIVE_HEADER = /^(authorization|proxy-authorization|x-api-key|x-access-token|x-auth-token|x-csrf-token|x-xsrf-token|csrf-token|cookie|set-cookie)$/i;
const SENSITIVE_COOKIE = /^(session|sess|token|auth|access[_-]?token|csrf|xsrf|jwt|sid)$/i;

function scanText(text, where, location, secrets) {
  if (!text) return;
  for (const p of SECRET_PATTERNS) {
    let m;
    p.re.lastIndex = 0;
    while ((m = p.re.exec(text)) !== null) {
      const raw = p.group ? m[p.group] : m[0];
      if (!raw) continue;
      secrets.push({
        type: p.name,
        location,
        where,
        value: raw,
      });
      if (m.index === p.re.lastIndex) p.re.lastIndex++;
    }
  }
}

export function findSecrets(data) {
  const secrets = [];
  const entries = getEntries(data);
  entries.forEach((entry, i) => {
    const url = urlOf(entry);
    const loc = `#${i} ${methodOf(entry)} ${url}`;
    for (const h of requestHeaders(entry)) {
      const name = String(h.name || "");
      if (SENSITIVE_HEADER.test(name)) {
        scanText(h.value, "request-header", `${loc} (${h.name})`, secrets);
      }
    }
    for (const h of responseHeaders(entry)) {
      const name = String(h.name || "");
      if (/^(set-cookie|www-authenticate)$/i.test(name)) {
        scanText(h.value, "response-header", `${loc} (${h.name})`, secrets);
      }
    }
    for (const c of [...requestCookies(entry), ...responseCookies(entry)]) {
      if (SENSITIVE_COOKIE.test(String(c.name || "")) || c.value) {
        scanText(c.value, "cookie", `${loc} (cookie: ${c.name})`, secrets);
      }
    }
    scanText(url, "url", loc, secrets);
    scanText(postBody(entry), "request-body", loc, secrets);
    scanText(responseBody(entry), "response-body", loc, secrets);
  });
  return { count: secrets.length, secrets };
}

export function groupByDomain(data) {
  const map = new Map();
  for (const entry of getEntries(data)) {
    const domain = domainOf(urlOf(entry)) || "(unknown)";
    if (!map.has(domain)) {
      map.set(domain, {
        domain,
        requests: 0,
        methods: {},
        statuses: {},
        bytes: 0,
        durationMs: 0,
      });
    }
    const rec = map.get(domain);
    rec.requests += 1;
    const m = methodOf(entry);
    rec.methods[m] = (rec.methods[m] || 0) + 1;
    const s = statusOf(entry);
    rec.statuses[s] = (rec.statuses[s] || 0) + 1;
    rec.bytes += responseSize(entry);
    rec.durationMs += durationMs(entry);
  }
  const groups = [...map.values()].sort((a, b) => b.requests - a.requests);
  return { totalDomains: groups.length, groups };
}

const SECURITY_HEADERS = [
  "content-security-policy",
  "x-frame-options",
  "x-content-type-options",
  "strict-transport-security",
  "referrer-policy",
];

export function detectIssues(data) {
  const entries = getEntries(data);
  
  const issues = {
    errors: [],
    redirects: [],
    cors: [],
    cache: [],
    mixedContent: [],
    missingSecurityHeaders: [],
    largeResponses: [],
    slowRequests: [],
  };
  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];
    const url = urlOf(entry);
    const status = statusOf(entry);
    const label = `#${i} ${methodOf(entry)} ${url}`;
    if (status >= 400) issues.errors.push({ request: label, status, statusText: entry?.response?.statusText || "" });
    if (status >= 300 && status < 400) {
      issues.redirects.push({ request: label, status, location: getHeaderValue(entry, "response", "location") || null });
    }
    const reqOrigin = getHeaderValue(entry, "request", "origin");
    if (reqOrigin) {
      const allowOrigin = getHeaderValue(entry, "response", "access-control-allow-origin");
      const allowCredentials = String(getHeaderValue(entry, "response", "access-control-allow-credentials") || "").toLowerCase() === "true";
      if (!allowOrigin) {
        issues.cors.push({ request: label, origin: reqOrigin, reason: "missing Access-Control-Allow-Origin", confidence: "observed" });
      } else if (allowOrigin !== "*" && allowOrigin !== reqOrigin) {
        issues.cors.push({ request: label, origin: reqOrigin, allowedOrigin: allowOrigin, reason: "request origin does not match allowed origin", confidence: "observed" });
      } else if (allowOrigin === "*" && allowCredentials) {
        issues.cors.push({ request: label, origin: reqOrigin, allowedOrigin: allowOrigin, reason: "wildcard origin cannot be combined with credentialed CORS", confidence: "observed" });
      }
    }
    const ct = (getHeaderValue(entry, "response", "content-type") || "").toLowerCase();
    if (ct.startsWith("text/html")) {
      const headers = responseHeaders(entry);
      const names = new Set(headers.map((header) => String(header.name || "").toLowerCase()));
      const secure = /^https:\/\//i.test(url);
      const csp = String(getHeaderValue(entry, "response", "content-security-policy") || "").toLowerCase();
      const required = SECURITY_HEADERS.filter((header) => header !== "strict-transport-security" || secure);
      const missing = required.filter((header) => {
        if (header === "x-frame-options" && csp.includes("frame-ancestors")) return false;
        return !names.has(header);
      });
      if (missing.length) issues.missingSecurityHeaders.push({ request: label, missing });
    }
    const cacheControl = (getHeaderValue(entry, "response", "cache-control") || "").toLowerCase();
    const expires = getHeaderValue(entry, "response", "expires");
    const isStatic = /\.(js|css|png|jpg|jpeg|gif|svg|woff2?|ttf|ico|webp)(?:[?#]|$)/i.test(url);
    if (isStatic && !cacheControl && !expires) {
      issues.cache.push({ request: label, reason: "static asset without Cache-Control/Expires" });
    } else if (isStatic && /(?:^|,)\s*no-store\b/.test(cacheControl)) {
      issues.cache.push({ request: label, reason: "static asset uses no-store" });
    }
    const pageUrl = getHeaderValue(entry, "request", "referer") || getHeaderValue(entry, "request", "origin") || "";
    if (/^https:\/\//i.test(pageUrl) && /^http:\/\//i.test(url)) {
      issues.mixedContent.push({ request: label, page: pageUrl, reason: "HTTP resource requested by an HTTPS page", confidence: "observed" });
    }
    const bytes = responseSize(entry);
    if (bytes > 1024 * 1024) issues.largeResponses.push({ request: label, bytes });
    const duration = durationMs(entry);
    if (duration > 1000) issues.slowRequests.push({ request: label, durationMs: Math.round(duration) });
  }
  const total = Object.values(issues).reduce((sum, items) => sum + items.length, 0);
  return { total, issues };
}

export function listRequests(data, opts = {}) {
  const { limit = 50, offset = 0, host, filter } = opts;
  const normalizedHost = String(host || "").trim().toLowerCase();
  const filtered = getEntries(data).map((entry, index) => ({ entry, index })).filter(({ entry }) => {
    if (!matchesFilter(entry, filter)) return false;
    if (!normalizedHost) return true;
    const hostPortValue = hostPort(urlOf(entry)).toLowerCase();
    const hostname = (() => {
      try {
        return new URL(urlOf(entry)).hostname.toLowerCase();
      } catch {
        return "";
      }
    })();
    return hostPortValue === normalizedHost || hostname === normalizedHost;
  });
  const rows = filtered.slice(offset, offset + limit).map(({ entry, index }) => {
    const normalized = normalize(entry, index);
    return {
      index,
      time: normalized.started,
      method: normalized.method,
      status: normalized.status,
      host: normalized.host,
      url: normalized.url,
      durationMs: normalized.durationMs,
      bytes: normalized.size,
    };
  });
  return { total: filtered.length, returned: rows.length, offset, requests: rows };
}

export function findHeaders(data, name) {
  const target = String(name).toLowerCase();
  const matches = [];
  getEntries(data).forEach((entry, i) => {
    for (const h of [...requestHeaders(entry), ...responseHeaders(entry)]) {
      if (String(h.name || "").toLowerCase() === target) {
        matches.push({
          index: i,
          side: requestHeaders(entry).includes(h) ? "request" : "response",
          name: h.name,
          value: h.value,
          url: urlOf(entry),
        });
      }
    }
  });
  return { header: name, count: matches.length, matches };
}

export function findCookies(data, name) {
  const matches = [];
  getEntries(data).forEach((entry, i) => {
    for (const c of [...requestCookies(entry), ...responseCookies(entry)]) {
      if (!name || String(c.name || "").toLowerCase() === String(name).toLowerCase()) {
        matches.push({
          index: i,
          side: requestCookies(entry).includes(c) ? "request" : "response",
          name: c.name,
          value: c.value,
          domain: c.domain || domainOf(urlOf(entry)),
          url: urlOf(entry),
        });
      }
    }
  });
  return { cookie: name || "*", count: matches.length, matches };
}

export function extractJsonStructure(value, maxDepth = 3, currentDepth = 0) {
  if (currentDepth >= maxDepth) return "...";
  if (value === null) return "null";
  if (typeof value === "boolean") return "bool";
  if (typeof value === "number") return Number.isInteger(value) ? "int" : "float";
  if (typeof value === "string") return "string";
  if (Array.isArray(value)) {
    if (!value.length) return [];
    return [extractJsonStructure(value[0], maxDepth, currentDepth + 1)];
  }
  if (typeof value === "object") {
    const out = {};
    for (const key of Object.keys(value).slice(0, 10)) {
      out[key] = extractJsonStructure(value[key], maxDepth, currentDepth + 1);
    }
    return out;
  }
  return typeof value;
}

function requestHasAuth(entry) {
  for (const h of requestHeaders(entry)) {
    if (/auth|api[-_]?key|token|cookie|session/i.test(String(h.name || ""))) return true;
  }
  for (const q of queryParams(urlOf(entry))) {
    if (/auth|api[-_]?key|token|session/i.test(String(q.name || ""))) return true;
  }
  return false;
}

export function searchRequests(data, keyword, area = "all", limit = 50, opts = {}) {
  const { caseSensitive = false, regex = false, filter } = opts;
  const kw = String(keyword ?? "");
  const max = Math.max(1, Number.isFinite(Number(limit)) ? Math.trunc(Number(limit)) : 50);
  if (!kw) return { keyword, area, count: 0, matches: [] };
  let expression;
  if (regex) {
    try {
      expression = new RegExp(kw, caseSensitive ? "" : "i");
    } catch {
      return { keyword, area, error: "invalid regular expression", count: 0, matches: [] };
    }
  }
  const test = (value) => {
    const text = String(value ?? "");
    if (expression) {
      expression.lastIndex = 0;
      return expression.exec(text);
    }
    const source = caseSensitive ? text : text.toLowerCase();
    const needle = caseSensitive ? kw : kw.toLowerCase();
    const index = source.indexOf(needle);
    return index < 0 ? null : { index, 0: text.slice(index, index + kw.length) };
  };
  const areas = new Set(area === "all" ? ["url", "request_body", "response_body", "raw"] : [area]);
  const matches = [];
  const entries = getEntries(data);
  for (let i = 0; i < entries.length && matches.length < max; i++) {
    const entry = entries[i];
    if (!matchesFilter(entry, filter)) continue;
    const fields = [];
    if (areas.has("url")) fields.push(["url", urlOf(entry)]);
    if (areas.has("request_body")) fields.push(["request_body", postBody(entry) || ""]);
    if (areas.has("response_body")) fields.push(["response_body", responseBody(entry) || ""]);
    if (areas.has("raw")) fields.push(["raw", JSON.stringify(entry)]);
    let found;
    for (const [field, value] of fields) {
      const match = test(value);
      if (match) {
        found = { field, value: String(value), index: match.index };
        break;
      }
    }
    if (!found) continue;
    const snippet = found.value.slice(Math.max(0, found.index - 40), found.index + 120);
    matches.push({
      index: i,
      field: found.field,
      method: methodOf(entry),
      url: urlOf(entry),
      status: statusOf(entry),
      snippet,
    });
  }
  return { keyword, area, count: matches.length, matches };
}

export function getDomains(data) {
  const counter = new Map();
  for (const entry of getEntries(data)) {
    const domain = domainOf(urlOf(entry)) || "(unknown)";
    counter.set(domain, (counter.get(domain) || 0) + 1);
  }
  const domains = [...counter.entries()]
    .map(([domain, count]) => ({ domain, count }))
    .sort((a, b) => b.count - a.count);
  return { total: domains.length, domains };
}

export function analyzeApi(data, domain) {
  const target = String(domain || "").trim().toLowerCase();
  if (!target) return { error: "domain is required" };
  const endpoints = new Map();
  for (const entry of getEntries(data)) {
    if (domainOf(urlOf(entry)).toLowerCase() !== target) continue;
    const basePath = normalizePath(pathOf(urlOf(entry)));
    const key = `${methodOf(entry)} ${basePath}`;
    if (!endpoints.has(key)) {
      endpoints.set(key, {
        method: methodOf(entry),
        path: basePath,
        count: 0,
        statuses: new Set(),
        hasAuth: false,
        requestStructure: null,
        responseStructure: null,
        sampleUrl: urlOf(entry),
      });
    }
    const rec = endpoints.get(key);
    rec.count += 1;
    const s = statusOf(entry);
    if (s) rec.statuses.add(s);
    if (requestHasAuth(entry)) rec.hasAuth = true;
    if (!rec.requestStructure) {
      const j = tryJson(postBody(entry));
      if (j !== undefined) rec.requestStructure = extractJsonStructure(j);
    }
    if (!rec.responseStructure) {
      const j = tryJson(responseBody(entry));
      if (j !== undefined) rec.responseStructure = extractJsonStructure(j);
    }
  }
  const list = [...endpoints.values()]
    .map((e) => ({
      method: e.method,
      path: e.path,
      count: e.count,
      statuses: [...e.statuses].sort((a, b) => a - b),
      hasAuth: e.hasAuth,
      requestStructure: e.requestStructure,
      responseStructure: e.responseStructure,
      sampleUrl: e.sampleUrl,
    }))
    .sort((a, b) => b.count - a.count);
  return { domain: target, totalRequests: list.length, endpointsCount: list.length, endpoints: list };
}

function tryJson(text) {
  if (text == null) return undefined;
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

export function groupByHost(data, filter) {
  const counter = new Map();
  for (const entry of getEntries(data)) {
    if (!matchesFilter(entry, filter)) continue;
    const hp = hostPort(urlOf(entry)) || "(unknown)";
    counter.set(hp, (counter.get(hp) || 0) + 1);
  }
  const hosts = [...counter.entries()]
    .map(([host, count]) => ({ host, count }))
    .sort((a, b) => b.count - a.count);
  return { total: hosts.length, hosts };
}

export function deleteHostRequests(harPath, host) {
  const norm = String(host || "").trim().toLowerCase();
  if (!norm) throw new Error("host is required");
  const data = loadHar(harPath);
  const entries = getEntries(data);
  const kept = [];
  let removed = 0;
  for (const entry of entries) {
    const hp = hostPort(urlOf(entry)).toLowerCase();
    const hn = domainOf(urlOf(entry)).toLowerCase();
    if (hp === norm || hn === norm) {
      removed += 1;
    } else {
      kept.push(entry);
    }
  }
  if (removed === 0) {
    return { removed: 0, kept: entries.length, backup: null, message: "No matching host found; file not modified." };
  }
  const bak = backupPath(harPath);
  saveHar(bak, data);
  data.log.entries = kept;
  saveHar(harPath, data);
  clearHarCache();
  return { removed, kept: kept.length, backup: bak, message: `Removed ${removed} request(s); backup saved to ${bak}.` };
}

export function findDuplicates(data) {
  const map = new Map();
  getEntries(data).forEach((entry, i) => {
    const key = `${methodOf(entry)} ${urlOf(entry)}`;
    if (!map.has(key)) map.set(key, { key, method: methodOf(entry), url: urlOf(entry), count: 0, indices: [] });
    const rec = map.get(key);
    rec.count += 1;
    rec.indices.push(i);
  });
  const dups = [...map.values()].filter((d) => d.count > 1).sort((a, b) => b.count - a.count);
  return { total: dups.length, duplicates: dups };
}

export function deleteRequest(harPath, index) {
  const data = loadHar(harPath);
  const entries = getEntries(data);
  if (index < 0 || index >= entries.length) {
    return { removed: 0, kept: entries.length, backup: null, message: `Index ${index} out of range (0..${entries.length - 1}).` };
  }
  const removedEntry = entries[index];
  const bak = backupPath(harPath);
  saveHar(bak, data);
  data.log.entries = entries.filter((_, i) => i !== index);
  saveHar(harPath, data);
  clearHarCache();
  return {
    removed: 1,
    kept: entries.length - 1,
    backup: bak,
    removedRequest: `${methodOf(removedEntry)} ${urlOf(removedEntry)} (status ${statusOf(removedEntry)})`,
    message: `Removed 1 request at index ${index}; backup saved to ${bak}.`,
  };
}

export function getRequestDetailed(data, index, section, side) {
  const entries = getEntries(data);
  const entry = entries[index];
  if (!entry) return { error: `No request at index ${index}` };
  const sec = (section || "all").toLowerCase();
  const sd = (side || "both").toLowerCase();
  const wantReq = sd === "request" || sd === "both";
  const wantRes = sd === "response" || sd === "both";

  const blocks = [];
  const pushBlock = (title, text) => {
    if (text == null) return;
    blocks.push(`### ${title}\n\n${text}`);
  };

  if (sec === "all" || sec === "summary") {
    pushBlock("Summary", JSON.stringify(summaryOf(entry, index), null, 2));
  }
  if (sec === "raw") {
    if (wantReq) pushBlock("Request Raw", "```http\n" + buildRaw(entry, "request") + "\n```");
    if (wantRes) pushBlock("Response Raw", "```http\n" + buildRaw(entry, "response") + "\n```");
  }
  if (sec === "query") {
    if (wantReq) pushBlock("Query", JSON.stringify(buildQuery(urlOf(entry)), null, 2));
  }
  if (sec === "body") {
    if (wantReq) pushBlock("Request Body", buildBody(entry, "request"));
    if (wantRes) pushBlock("Response Body", buildBody(entry, "response"));
  }
  if (sec === "headers") {
    if (wantReq) pushBlock("Request Headers", JSON.stringify(buildHeadersJson(entry, "request"), null, 2));
    if (wantRes) pushBlock("Response Headers", JSON.stringify(buildHeadersJson(entry, "response"), null, 2));
  }
  if (sec === "cookies") {
    if (wantReq) pushBlock("Request Cookies", JSON.stringify(buildCookiesJson(entry, "request"), null, 2));
    if (wantRes) pushBlock("Response Cookies", JSON.stringify(buildCookiesJson(entry, "response"), null, 2));
  }
  return blocks.join("\n\n");
}
