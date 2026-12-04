import { URL } from "node:url";
import {
  getEntries,
  urlOf,
  methodOf,
  statusOf,
  domainOf,
  getHeaderValue,
  responseBody,
  postBody,
  requestHeaders,
  responseHeaders,
  startedDateTime,
  durationMs,
} from "./har.js";
import {
  extractEndpoints,
  detectGraphQL,
  extractJsonStructure,
} from "./analyze.js";
import { hostPort, mimeClass, codeClass, isWebSocket, isSse } from "./request.js";

function fmtRel(ms) {
  const m = Math.floor(ms / 60000);
  const s = Math.floor((ms % 60000) / 1000);
  const msPart = Math.floor(ms % 1000);
  return `${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}.${String(msPart).padStart(3, "0")}`;
}

export function timeline(data, opts = {}) {
  const { host, limit = 50, mermaid = false } = opts;
  let entries = getEntries(data);
  if (host) {
    const n = String(host).toLowerCase();
    entries = entries.filter((e) => {
      const hp = hostPort(urlOf(e)).toLowerCase();
      const hn = domainOf(urlOf(e)).toLowerCase();
      return hp === n || hn === n || hp.startsWith(n) || hn.startsWith(n);
    });
  }
  const parsed = entries
    .map((entry, i) => ({ i, entry, t: Date.parse(startedDateTime(entry)) }))
    .filter((p) => !isNaN(p.t))
    .sort((a, b) => a.t - b.t);
  const base = parsed.length ? parsed[0].t : 0;
  const rows = parsed.slice(0, limit).map((p) => ({
    index: p.i,
    rel: p.t - base,
    method: methodOf(p.entry),
    host: hostPort(urlOf(p.entry)),
    status: statusOf(p.entry),
    duration: Math.round(durationMs(p.entry)),
  }));

  if (mermaid) {
    const lines = ["gantt", "  dateFormat x", "  axisFormat %L", "  section Requests"];
    for (const r of rows) {
      const label = `${r.method} ${r.host}`.replace(/[:[\]]/g, " ").slice(0, 48);
      lines.push(`  ${label} : ${base + r.rel}, ${Math.max(1, r.duration)}`);
    }
    return { format: "mermaid", baseMs: base, rows, chart: lines.join("\n") };
  }

  const text = [
    "Timeline (relative to first request):",
    "",
    ...rows.map(
      (r) =>
        `${fmtRel(r.rel)}  ${r.method.padEnd(6)} ${r.host.padEnd(36)} ${String(r.status).padStart(3)}  ${r.duration}ms  (#${r.index})`
    ),
  ].join("\n");
  return { format: "table", baseMs: base, rows, text };
}

export function dependencyTree(data, host) {
  let entries = getEntries(data);
  if (host) {
    const n = String(host).toLowerCase();
    entries = entries.filter((e) => {
      const hp = hostPort(urlOf(e)).toLowerCase();
      const hn = domainOf(urlOf(e)).toLowerCase();
      return hp === n || hn === n || hp.startsWith(n) || hn.startsWith(n);
    });
  }
  const nodes = new Map();
  const byUrl = new Map();
  entries.forEach((entry, i) => {
    nodes.set(i, {
      i,
      method: methodOf(entry),
      url: urlOf(entry),
      referer: getHeaderValue(entry, "request", "referer"),
      host: hostPort(urlOf(entry)),
    });
    byUrl.set(urlOf(entry), i);
  });
  const children = new Map();
  const roots = [];
  for (const n of nodes.values()) {
    let parent = -1;
    if (n.referer) {
      const direct = byUrl.get(n.referer);
      if (direct != null && direct !== n.i) parent = direct;
    }
    if (parent >= 0) {
      if (!children.has(parent)) children.set(parent, []);
      children.get(parent).push(n.i);
    } else {
      roots.push(n.i);
    }
  }
  const render = (idxList, depth) => {
    const out = [];
    for (const idx of idxList) {
      const n = nodes.get(idx);
      const prefix = depth === 0 ? "" : "  ".repeat(depth - 1) + "└─ ";
      out.push(prefix + `${n.method} ${n.url}`);
      out.push(...render(children.get(idx) || [], depth + 1));
    }
    return out;
  };
  const tree = render(roots, 0).join("\n");
  return {
    note: "Heuristic tree built from Referer headers (request i spawned by the request whose URL matches the Referer). HAR has no explicit causality, so treat as a best-effort hint.",
    roots: roots.length,
    total: nodes.size,
    tree: tree || "(no requests)",
  };
}

export function analyzeGraphQL(data) {
  const { operations } = detectGraphQL(data);
  const byType = { query: new Map(), mutation: new Map(), subscription: new Map(), unknown: new Map() };
  for (const op of operations) {
    const type = (op.operationType || "unknown").toLowerCase();
    const bucket = byType[type] || byType.unknown;
    const name = op.operationName || "(anonymous)";
    bucket.set(name, (bucket.get(name) || 0) + 1);
  }
  const toList = (m) =>
    [...m.entries()].map(([name, count]) => ({ name, count })).sort((a, b) => b.count - a.count);
  return {
    total: operations.length,
    queries: toList(byType.query),
    mutations: toList(byType.mutation),
    subscriptions: toList(byType.subscription),
    unknown: toList(byType.unknown),
  };
}

export function generateOpenApi(data) {
  const entries = getEntries(data);
  const operations = new Map();
  const servers = new Map();
  for (const entry of entries) {
    let url;
    try {
      url = new URL(urlOf(entry));
    } catch {
      continue;
    }
    if (!["http:", "https:"].includes(url.protocol)) continue;
    const method = methodOf(entry).toLowerCase();
    const path = url.pathname.replace(/(^|\/)\d+(?=\/|$)/g, "$1{id}");
    const key = `${method} ${path}`;
    const serverUrl = url.origin;
    servers.set(serverUrl, { url: serverUrl });
    if (!operations.has(key)) operations.set(key, { method, path, entries: new Map(), servers: new Set() });
    const operation = operations.get(key);
    operation.servers.add(serverUrl);
    if (!operation.entries.has(serverUrl)) operation.entries.set(serverUrl, []);
    operation.entries.get(serverUrl).push(entry);
  }
  const paths = {};
  const operationIds = new Set();
  for (const operation of operations.values()) {
    const pathItem = paths[operation.path] || (paths[operation.path] = {});
    const samples = [...operation.entries.values()].flat();
    const statuses = new Map();
    const queryParamsByName = new Map();
    let requestSample;
    let responseSample;
    let requestContentType;
    let hasAuth = false;
    for (const entry of samples) {
      const status = String(statusOf(entry) || "default");
      if (!statuses.has(status)) statuses.set(status, entry);
      const url = new URL(urlOf(entry));
      for (const [name, value] of url.searchParams) {
        if (!queryParamsByName.has(name)) queryParamsByName.set(name, value);
      }
      const body = postBody(entry);
      if (body != null && requestSample === undefined) {
        requestSample = safeJson(body);
        requestContentType = getHeaderValue(entry, "request", "content-type") || "text/plain";
      }
      const response = responseBody(entry);
      if (response != null && responseSample === undefined) responseSample = safeJson(response);
      if (requestHeaders(entry).some((header) => /authorization|api[-_]?key|token|cookie|session/i.test(String(header.name || "")))) {
        hasAuth = true;
      }
    }
    const operationIdBase = `${operation.method}_${operation.path.replace(/[^a-zA-Z0-9]/g, "_").replace(/_+/g, "_").replace(/^_|_$/g, "")}`;
    let operationId = operationIdBase || operation.method;
    let suffix = 2;
    while (operationIds.has(operationId)) operationId = `${operationIdBase}_${suffix++}`;
    operationIds.add(operationId);
    const parameters = [
      ...[...operation.path.matchAll(/\{([^}]+)\}/g)].map((match) => ({
        name: match[1],
        in: "path",
        required: true,
        schema: { type: "string" },
      })),
      ...[...queryParamsByName].map(([name]) => ({
        name,
        in: "query",
        required: false,
        schema: { type: "string" },
      })),
    ];
    const responses = {};
    for (const [status, entry] of statuses) {
      const body = responseBody(entry);
      const contentType = getHeaderValue(entry, "response", "content-type");
      const response = { description: entry?.response?.statusText || (status === "default" ? "Response" : `HTTP ${status}`) };
      if (body != null) {
        response.content = {
          [contentType?.split(";")[0] || "application/octet-stream"]: {
            schema: jsonSchema(safeJson(body)),
            example: safeJson(body),
          },
        };
      }
      responses[status] = response;
    }
    const op = {
      operationId,
      summary: `${operation.method.toUpperCase()} ${operation.path}`,
      servers: [...operation.servers].sort().map((url) => ({ url })),
      responses: Object.keys(responses).length ? responses : { default: { description: "No response captured" } },
    };
    if (parameters.length) op.parameters = parameters;
    if (requestSample !== undefined && !["get", "head"].includes(operation.method)) {
      op.requestBody = {
        required: true,
        content: {
          [requestContentType?.split(";")[0] || "application/json"]: {
            schema: jsonSchema(requestSample),
            example: requestSample,
          },
        },
      };
    }
    if (hasAuth) op["x-auth-observed"] = true;
    pathItem[operation.method] = op;
  }
  return {
    openapi: "3.1.0",
    info: { title: "HAR Export", version: "1.0.0" },
    servers: [...servers.values()],
    paths,
  };
}

function safeJson(value) {
  try {
    return JSON.parse(value);
  } catch {
    return value;
  }
}

function jsonSchema(value) {
  if (value === null) return { type: "null" };
  if (Array.isArray(value)) {
    return { type: "array", items: value.length ? jsonSchema(value[0]) : {} };
  }
  if (typeof value === "object") {
    return {
      type: "object",
      properties: Object.fromEntries(Object.entries(value).map(([key, item]) => [key, jsonSchema(item)])),
    };
  }
  if (typeof value === "number" && Number.isInteger(value)) return { type: "integer" };
  if (typeof value === "number") return { type: "number" };
  if (typeof value === "boolean") return { type: "boolean" };
  return { type: "string" };
}

export function describeHar(data) {
  const entries = getEntries(data);
  const total = entries.length;
  const { total: endpoints } = extractEndpoints(data);
  const { total: domains } = (() => {
    const c = new Map();
    for (const e of entries) {
      const d = domainOf(urlOf(e)) || "(unknown)";
      c.set(d, (c.get(d) || 0) + 1);
    }
    return { total: c.size };
  })();
  const gql = detectGraphQL(data);
  const gqlByType = { query: 0, mutation: 0, subscription: 0, unknown: 0 };
  for (const op of gql.operations) gqlByType[(op.operationType || "unknown").toLowerCase()]++;
  let ws = 0;
  let sse = 0;
  const mimeCounts = {};
  let errors = 0;
  let authFlow = false;
  let slowest = 0;
  let largest = 0;
  let hasAuthHeader = false;
  let responseHeaderCount = 0;
  const statusClasses = { "1xx": 0, "2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0 };
  for (const e of entries) {
    if (isWebSocket(e)) ws += 1;
    if (isSse(e)) sse += 1;
    const mc = mimeClass(getHeaderValue(e, "response", "content-type"));
    mimeCounts[mc] = (mimeCounts[mc] || 0) + 1;
    const s = statusOf(e);
    const cc = codeClass(s);
    statusClasses[cc] = (statusClasses[cc] || 0) + 1;
    if (s >= 400) errors += 1;
    if (/\/(login|signin|sign-in|auth|oauth|token|session)\b/i.test(urlOf(e))) authFlow = true;
    slowest = Math.max(slowest, Math.round(durationMs(e)));
    const body = responseBody(e);
    if (body) largest = Math.max(largest, body.length);
    if (requestHeaders(e).some((h) => /authorization|bearer|x-api-key/i.test(h?.name || ""))) hasAuthHeader = true;
    responseHeaderCount += responseHeaders(e).length;
  }
  const lines = [
    `This HAR contains ${total} request(s) across ${domains} domain(s):`,
    `- ${endpoints} unique endpoint(s)`,
    `- ${gql.total} GraphQL operation(s) (${gqlByType.query} query, ${gqlByType.mutation} mutation, ${gqlByType.subscription} subscription)`,
    `- ${ws} WebSocket session(s)`,
    `- ${sse} SSE session(s)`,
  ];
  const statusLabels = { "1xx": "informational", "2xx": "successful", "3xx": "redirects", "4xx": "client errors", "5xx": "server errors" };
  for (const [cls, count] of Object.entries(statusClasses)) {
    if (count > 0) lines.push(`- ${count} ${statusLabels[cls] || cls} response(s)`);
  }
  if (hasAuthHeader) lines.push("- Authorization headers detected");
  lines.push(`- ${responseHeaderCount} total response header(s)`);
  const mimeLabels = { image: "images", media: "media files", js: "scripts", html: "HTML pages", json: "JSON responses", xml: "XML responses", text: "text responses", binary: "binary responses", unknown: "untyped responses" };
  for (const [mc, count] of Object.entries(mimeCounts).sort((a, b) => b[1] - a[1])) {
    if (mc === "unknown") continue;
    lines.push(`- ${count} ${mimeLabels[mc] || mc}`);
  }
  if (errors) lines.push(`- ${errors} error response(s) (4xx/5xx)`);
  if (authFlow) lines.push("- Authentication/login flow detected");
  lines.push(`- Slowest request: ${slowest}ms; largest response: ${Math.round(largest / 1024)} KB`);
  return lines.join("\n");
}
