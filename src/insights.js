import {
  getEntries,
  urlOf,
  methodOf,
  statusOf,
  domainOf,
  getHeaderValue,
  responseBody,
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
  const { apiEndpoints } = extractEndpoints(data);
  const byDomain = new Map();
  const samples = new Map();
  for (const e of apiEndpoints) {
    if (!byDomain.has(e.domain)) byDomain.set(e.domain, []);
    byDomain.get(e.domain).push(e);
    if (e.requestStructure || e.responseStructure) {
      const path = "/" + String(e.path).replace(/^\//, "").replace(/:id/g, "{id}");
      const req = e.requestStructure ? extractJsonStructure(e.requestStructure, 2) : null;
      const res = e.responseStructure ? extractJsonStructure(e.responseStructure, 2) : null;
      samples.set(`${e.method} ${path}`, { requestStructure: req, responseStructure: res });
    }
  }
  const servers = [...byDomain.keys()].map((d) => ({ url: `https://${d}` }));
  const paths = {};
  const opIdSeen = new Set();
  for (const [, eps] of byDomain) {
    for (const e of eps) {
      const path = "/" + String(e.path).replace(/^\//, "").replace(/:id/g, "{id}");
      paths[path] = paths[path] || {};
      const method = e.method.toLowerCase();
      let opId = `${method}_${path.replace(/[^a-zA-Z0-9]/g, "_").replace(/_+/g, "_").replace(/^_/, "")}`;
      let n = 1;
      while (opIdSeen.has(opId)) opId = `${opId}_${n++}`;
      opIdSeen.add(opId);
      const op = {
        operationId: opId,
        summary: `${e.method} ${e.path}`,
        responses: { "200": { description: "Successful response" } },
      };
      if (path.includes("{")) {
        const params = [...path.matchAll(/{([^}]+)}/g)].map((m) => ({
          name: m[1],
          in: "path",
          required: true,
          schema: { type: "string" },
        }));
        op.parameters = params;
      }
      if (e.method !== "GET" && e.method !== "HEAD" && e.method !== "DELETE") {
        const sampleKey = `${e.method} ${path}`;
        const sample = samples.get(sampleKey);
        op.requestBody = {
          content: {
            "application/json": {
              schema: { type: "object" },
              ...(sample?.requestStructure ? { example: sample.requestStructure } : {}),
            },
          },
        };
      }
      const sampleKey = `${e.method} ${path}`;
      const sample = samples.get(sampleKey);
      if (sample?.responseStructure) {
        op.responses["200"].content = {
          "application/json": {
            schema: { type: "object" },
            example: sample.responseStructure,
          },
        };
      }
      paths[path][method] = op;
    }
  }
  return {
    openapi: "3.1.0",
    info: { title: "HAR Export", version: "1.0.0" },
    servers,
    paths,
  };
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
