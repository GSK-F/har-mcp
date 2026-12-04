import {
  getEntries,
  urlOf,
  methodOf,
  statusOf,
  domainOf,
  getHeaderValue,
  responseBody,
  postBody,
  pathOf,
  requestHeaders,
  responseHeaders,
  startedDateTime,
  durationMs,
} from "./har.js";
import {
  extractEndpoints,
  detectGraphQL,
} from "./analyze.js";
import { hostPort, matchesHost, mimeClass, codeClass, isWebSocket, isSse } from "./request.js";

function fmtRel(ms) {
  const m = Math.floor(ms / 60000);
  const s = Math.floor((ms % 60000) / 1000);
  const msPart = Math.floor(ms % 1000);
  return `${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}.${String(msPart).padStart(3, "0")}`;
}

export function timeline(data, opts = {}) {
  const { host, limit = 50, mermaid = false } = opts;
  let entries = getEntries(data).map((entry, index) => ({ entry, index })).filter(({ entry }) => Boolean(entry));
  if (host) {
    const n = String(host).toLowerCase();
    entries = entries.filter(({ entry }) => matchesHost(urlOf(entry), n));
  }
  const parsed = entries
    .map(({ entry, index }) => ({ i: index, entry, t: Date.parse(startedDateTime(entry)) }))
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
  let entries = getEntries(data).map((entry, index) => ({ entry, index })).filter(({ entry }) => Boolean(entry));
  if (host) {
    const n = String(host).toLowerCase();
    entries = entries.filter(({ entry }) => matchesHost(urlOf(entry), n));
  }
  const nodes = new Map();
  const byUrl = new Map();
  entries.forEach(({ entry, index }) => {
    nodes.set(index, {
      i: index,
      method: methodOf(entry),
      url: urlOf(entry),
      referer: getHeaderValue(entry, "request", "referer"),
      host: hostPort(urlOf(entry)),
    });
    byUrl.set(urlOf(entry), index);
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

function normalizeApiPath(value) {
  const idSegment = /^(?:0|[1-9]\d*)$|^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$|^(?:[0-9a-f]{16,})$/i;
  return String(value || "")
    .split("/")
    .map((segment) => (idSegment.test(segment) ? ":id" : segment))
    .join("/");
}

function parseJsonBody(value) {
  if (value == null || value === "") return undefined;
  try {
    return JSON.parse(value);
  } catch {
    return undefined;
  }
}

function schemaOf(value, depth = 0) {
  if (depth > 8) return {};
  if (value === null) return { type: "null" };
  if (Array.isArray(value)) {
    const samples = value.slice(0, 20).map((item) => schemaOf(item, depth + 1));
    const unique = new Map(samples.map((schema) => [JSON.stringify(schema), schema]));
    return {
      type: "array",
      items: unique.size === 1 ? [...unique.values()][0] : { oneOf: [...unique.values()] },
    };
  }
  if (typeof value === "object") {
    const properties = {};
    for (const [key, item] of Object.entries(value)) properties[key] = schemaOf(item, depth + 1);
    return {
      type: "object",
      properties,
      ...(Object.keys(properties).length ? { required: Object.keys(properties) } : {}),
    };
  }
  if (typeof value === "number") return { type: Number.isInteger(value) ? "integer" : "number" };
  if (typeof value === "boolean") return { type: "boolean" };
  return { type: "string" };
}

function mediaTypeOf(entry, side, body) {
  const header = getHeaderValue(entry, side, "content-type");
  if (header) return String(header).split(";")[0].trim().toLowerCase();
  return parseJsonBody(body) !== undefined ? "application/json" : "text/plain";
}

function endpointSamples(entries, endpoint) {
  return entries.filter((entry) =>
    entry &&
    methodOf(entry) === endpoint.method &&
    domainOf(urlOf(entry)) === endpoint.domain &&
    normalizeApiPath(pathOf(urlOf(entry))) === endpoint.path
  );
}

function serverUrl(url) {
  try {
    const parsed = new URL(url);
    return parsed.origin;
  } catch {
    return null;
  }
}

function operationParameters(path, samples) {
  const parameters = [...path.matchAll(/\{([^}]+)\}/g)].map((match) => ({
    name: match[1],
    in: "path",
    required: true,
    schema: { type: "string" },
  }));
  const queryStats = new Map();

  for (const entry of samples) {
    let parsed;
    try {
      parsed = new URL(urlOf(entry));
    } catch {
      continue;
    }
    for (const [name, value] of parsed.searchParams) {
      if (!queryStats.has(name)) queryStats.set(name, { count: 0, example: value });
      queryStats.get(name).count += 1;
    }
  }

  for (const [name, stats] of queryStats) {
    parameters.push({
      name,
      in: "query",
      required: stats.count === samples.length && samples.length > 0,
      schema: { type: "string" },
      example: stats.example,
    });
  }
  return parameters;
}

function requestBodySpec(samples) {
  const content = {};
  for (const entry of samples) {
    const body = postBody(entry);
    if (body == null || body === "") continue;
    const parsed = parseJsonBody(body);
    const mediaType = mediaTypeOf(entry, "request", body);
    if (!content[mediaType]) {
      content[mediaType] = parsed === undefined
        ? { schema: { type: "string" }, example: body }
        : { schema: schemaOf(parsed), example: parsed };
    }
  }
  return Object.keys(content).length ? { required: false, content } : undefined;
}

function responseSpecs(samples) {
  const responses = new Map();
  for (const entry of samples) {
    const status = statusOf(entry) || "default";
    const body = responseBody(entry);
    if (!responses.has(status)) responses.set(status, { description: status === "default" ? "Response status not recorded" : "Observed response" });
    if (body == null || body === "") continue;
    const mediaType = mediaTypeOf(entry, "response", body);
    const parsed = parseJsonBody(body);
    const response = responses.get(status);
    response.content ||= {};
    if (!response.content[mediaType]) {
      response.content[mediaType] = parsed === undefined
        ? { schema: { type: "string" }, example: body }
        : { schema: schemaOf(parsed), example: parsed };
    }
  }
  return Object.fromEntries(responses);
}

function securityFor(samples) {
  const schemes = {};
  const required = [];
  for (const entry of samples) {
    for (const header of requestHeaders(entry)) {
      const name = String(header?.name || "").toLowerCase();
      const value = String(header?.value || "");
      if (name === "authorization" && /^bearer\s/i.test(value)) {
        schemes.bearerAuth = { type: "http", scheme: "bearer" };
        required.push({ bearerAuth: [] });
      } else if (name === "authorization" && /^basic\s/i.test(value)) {
        schemes.basicAuth = { type: "http", scheme: "basic" };
        required.push({ basicAuth: [] });
      } else if (/^(x-api-key|x-auth-token)$/.test(name)) {
        const key = name === "x-api-key" ? "apiKeyAuth" : "tokenHeaderAuth";
        schemes[key] = { type: "apiKey", in: "header", name: header.name };
        required.push({ [key]: [] });
      }
    }
  }
  return {
    schemes,
    required: [...new Map(required.map((item) => [JSON.stringify(item), item])).values()],
  };
}

export function generateOpenApi(data) {
  const endpoints = extractEndpoints(data).apiEndpoints;
  const entries = getEntries(data);
  const paths = {};
  const servers = new Map();
  const security = securityFor(entries);

  for (const endpoint of endpoints) {
    const samples = endpointSamples(entries, endpoint);
    if (!samples.length) continue;
    const routePath = "/" + String(endpoint.path).replace(/^\//, "").replace(/:id/g, "{id}");
    const method = endpoint.method.toLowerCase();
    const origins = [...new Set(samples.map((entry) => serverUrl(urlOf(entry))).filter(Boolean))];

    for (const origin of origins) servers.set(origin, { url: origin });
    const operation = {
      operationId: method + "_" + routePath.replace(/[^a-zA-Z0-9]/g, "_").replace(/_+/g, "_").replace(/^_+|_+$/g, ""),
      summary: endpoint.method + " " + endpoint.path,
      tags: [endpoint.domain],
      parameters: operationParameters(routePath, samples),
      responses: responseSpecs(samples),
      ...(origins.length ? { servers: origins.map((url) => ({ url })) } : {}),
    };

    const requestBody = requestBodySpec(samples);
    if (requestBody && !["get", "head"].includes(method)) operation.requestBody = requestBody;
    if (security.required.length) {
      const observed = security.required.filter((item) => {
        const key = Object.keys(item)[0];
        return samples.some((entry) => requestHeaders(entry).some((header) => {
          const name = String(header?.name || "").toLowerCase();
          return (key === "bearerAuth" || key === "basicAuth") ? name === "authorization" :
            key === "apiKeyAuth" ? name === "x-api-key" : name === "x-auth-token";
        }));
      });
      if (observed.length) operation.security = observed;
    }

    paths[routePath] ||= {};
    if (!paths[routePath][method]) {
      paths[routePath][method] = operation;
    } else {
      const current = paths[routePath][method];
      current.tags = [...new Set([...current.tags, endpoint.domain])];
      current.servers = [...new Map([...(current.servers || []), ...operation.servers].map((server) => [server.url, server])).values()];
      Object.assign(current.responses, operation.responses);
    }
  }

  const tagNames = [...new Set(endpoints.map((endpoint) => endpoint.domain))];
  const components = Object.keys(security.schemes).length
    ? { securitySchemes: security.schemes }
    : undefined;

  return {
    openapi: "3.1.0",
    info: { title: "HAR API", version: "1.0.0" },
    servers: [...servers.values()],
    tags: tagNames.map((name) => ({ name })),
    ...(components ? { components } : {}),
    paths,
  };
}


export function describeHar(data) {
  const entries = getEntries(data).filter(Boolean);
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
