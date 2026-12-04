import { URL } from "node:url";
import {
  getEntries,
  urlOf,
  methodOf,
  requestHeaders,
  postBody,
  responseBody,
  domainOf,
  queryParams,
} from "./har.js";
import { extractEndpoints, detectGraphQL, findSecrets, groupByDomain, detectIssues } from "./analyze.js";

const SKIP_HEADERS = new Set(["host", "content-length", "connection", "accept-encoding"]);

function safeHeaders(entry) {
  const out = {};
  for (const h of requestHeaders(entry)) {
    const name = String(h.name || "");
    if (SKIP_HEADERS.has(name.toLowerCase())) continue;
    out[name] = h.value;
  }
  return out;
}

function pythonLiteral(value) {
  if (value === null) return "None";
  if (value === true) return "True";
  if (value === false) return "False";
  if (typeof value === "string") return JSON.stringify(value);
  if (typeof value === "number") return Number.isFinite(value) ? String(value) : "None";
  if (Array.isArray(value)) return `[${value.map(pythonLiteral).join(", ")}]`;
  if (typeof value === "object") return `{${Object.entries(value).map(([key, item]) => `${JSON.stringify(key)}: ${pythonLiteral(item)}`).join(", ")}}`;
  return "None";
}

function parseJson(text) {
  if (text == null) return undefined;
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

export function generateCode(data, index, language = "python", framework = "requests") {
  const entries = getEntries(data);
  const entry = entries[index];
  if (!entry) {
    throw new Error(`No request at index ${index} (captured ${entries.length} requests)`);
  }
  const lang = String(language).toLowerCase().trim();
  const fw = String(framework).toLowerCase().trim();
  const method = methodOf(entry).toUpperCase();
  const url = urlOf(entry);
  const headers = safeHeaders(entry);
  const reqJson = parseJson(postBody(entry));
  const reqText = postBody(entry);

  if (lang === "python") {
    const useFw = fw === "httpx" ? "httpx" : "requests";
    const lines = [];
    if (useFw === "httpx") {
      lines.push("import asyncio", "import httpx", "", "async def main():");
      const ind = "    ";
      lines.push(`${ind}method = ${JSON.stringify(method)}`);
      lines.push(`${ind}url = ${JSON.stringify(url)}`);
      if (Object.keys(headers).length) lines.push(`${ind}headers = ${pythonLiteral(headers)}`);
      let payload = "";
      if (reqJson !== undefined) {
        lines.push(`${ind}payload = ${pythonLiteral(reqJson)}`);
        payload = ", json=payload";
      } else if (reqText != null) {
        lines.push(`${ind}payload = ${JSON.stringify(reqText)}`);
        payload = ", data=payload";
      }
      const hParam = Object.keys(headers).length ? ", headers=headers" : "";
      lines.push("");
      lines.push(`${ind}async with httpx.AsyncClient(timeout=30) as client:`);
      lines.push(`${ind}    response = await client.request(method, url${hParam}${payload})`);
      lines.push(`${ind}    print(response.status_code)`);
      lines.push(`${ind}    print(response.text)`);
      lines.push("");
      lines.push("asyncio.run(main())");
    } else {
      lines.push("import requests", "");
      lines.push(`method = ${JSON.stringify(method)}`);
      lines.push(`url = ${JSON.stringify(url)}`);
      if (Object.keys(headers).length) lines.push(`headers = ${pythonLiteral(headers)}`);
      let payload = "";
      if (reqJson !== undefined) {
        lines.push(`payload = ${pythonLiteral(reqJson)}`);
        payload = ", json=payload";
      } else if (reqText != null) {
        lines.push(`payload = ${JSON.stringify(reqText)}`);
        payload = ", data=payload";
      }
      const hParam = Object.keys(headers).length ? ", headers=headers" : "";
      lines.push("");
      lines.push(`response = requests.request(method, url${hParam}${payload}, timeout=30)`);
      lines.push("print(response.status_code)");
      lines.push("print(response.text)");
    }
    return lines.join("\n");
  }

  const isTs = lang === "typescript";
  const useFw = fw === "axios" ? "axios" : "fetch";
  if (useFw === "axios") {
    const config = { method, url };
    if (Object.keys(headers).length) config.headers = headers;
    if (reqJson !== undefined) config.data = reqJson;
    else if (reqText != null) config.data = reqText;
    const lines = [];
    if (isTs) lines.push(`import axios from "axios";`);
    else lines.push(`import axios from 'axios';`);
    lines.push("");
    lines.push(`const config = ${JSON.stringify(config, null, 2)};`);
    lines.push("");
    lines.push(`axios(config)`);
    lines.push(`  .then((response) => console.log(response.data))`);
    lines.push(`  .catch((error) => console.error(error));`);
    return lines.join("\n");
  }

  const lines = [];
  lines.push(`const url = ${JSON.stringify(url)};`);
  const options = { method };
  if (Object.keys(headers).length) options.headers = headers;
  lines.push(`const options = ${JSON.stringify(options, null, 2)};`);
  if (reqJson !== undefined) {
    lines.push(`options.body = JSON.stringify(${JSON.stringify(reqJson)});`);
  } else if (reqText != null) {
    lines.push(`options.body = ${JSON.stringify(reqText)};`);
  }
  lines.push("");
  lines.push(`fetch(url, options)`);
  lines.push(`  .then((response) => response.text())`);
  lines.push(`  .then((text) => console.log(text))`);
  lines.push(`  .catch((error) => console.error('Error:', error));`);
  return lines.join("\n");
}

function shellQuote(value) {
  return `'${String(value).replace(/'/g, `'\\''`)}'`;
}

export function exportPostman(data) {
  const entries = getEntries(data);
  const folders = new Map();
  const items = [];

  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];
    const domain = domainOf(urlOf(entry)) || "(unknown)";
    const url = urlOf(entry);
    const u = new URL(url);
    const query = queryParams(url).map((q) => ({ key: q.name, value: q.value }));
    const header = requestHeaders(entry).map((h) => ({ key: h.name, value: h.value }));
    const body = postBody(entry);
    const resBody = responseBody(entry);
    const item = {
      name: `${methodOf(entry)} ${u.pathname}`,
      request: {
        method: methodOf(entry),
        header,
        url: {
          raw: url,
          protocol: u.protocol.replace(":", ""),
          host: u.host.split("."),
          path: u.pathname,
          query,
        },
        body: body != null ? { mode: "raw", raw: body } : undefined,
      },
      response: resBody != null ? [{ body: resBody }] : undefined,
    };
    if (!folders.has(domain)) folders.set(domain, []);
    folders.get(domain).push(item);
  }

  for (const [domain, reqs] of folders) {
    items.push({ name: domain, item: reqs });
  }

  return {
    info: {
      name: "HAR Export",
      schema: "https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
      description: `Imported from HAR (${entries.length} requests)`,
    },
    item: items,
  };
}

function fmtBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

export function generateReport(data, format = "markdown") {
  const endpoints = extractEndpoints(data);
  const graphql = detectGraphQL(data);
  const secrets = findSecrets(data);
  const domains = groupByDomain(data);
  const issues = detectIssues(data);
  const total = getEntries(data).length;

  if (format === "html") {
    return renderHtml({ total, endpoints, graphql, secrets, domains, issues });
  }
  return renderMarkdown({ total, endpoints, graphql, secrets, domains, issues });
}

function renderMarkdown(c) {
  const lines = [];
  lines.push("# HAR Analysis Report");
  lines.push("");
  lines.push(`- **Total requests:** ${c.total}`);
  lines.push(`- **Unique endpoints:** ${c.endpoints.total}`);
  lines.push(`- **API endpoints:** ${c.endpoints.apiEndpoints.length}`);
  lines.push(`- **GraphQL operations:** ${c.graphql.count}`);
  lines.push(`- **Potential secrets:** ${c.secrets.count}`);
  lines.push(`- **Domains:** ${c.domains.totalDomains}`);
  lines.push(`- **Issues found:** ${c.issues.total}`);
  lines.push("");

  lines.push("## Top API Endpoints");
  lines.push("");
  lines.push("| Method | Domain | Path | Count | Statuses |");
  lines.push("| --- | --- | --- | --- | --- |");
  for (const e of c.endpoints.apiEndpoints.slice(0, 25)) {
    const statuses = Object.entries(e.statuses).map(([s, n]) => `${s}:${n}`).join(", ");
    lines.push(`| ${e.method} | ${e.domain} | ${e.path} | ${e.count} | ${statuses} |`);
  }
  lines.push("");

  lines.push("## Domains");
  lines.push("");
  lines.push("| Domain | Requests | Bytes | Avg ms |");
  lines.push("| --- | --- | --- | --- |");
  for (const g of c.domains.groups.slice(0, 25)) {
    const avg = g.requests ? Math.round(g.durationMs / g.requests) : 0;
    lines.push(`| ${g.domain} | ${g.requests} | ${fmtBytes(g.bytes)} | ${avg} |`);
  }
  lines.push("");

  if (c.graphql.count) {
    lines.push("## GraphQL Operations");
    lines.push("");
    lines.push("| Operation | Type | Status | Errors |");
    lines.push("| --- | --- | --- | --- |");
    for (const op of c.graphql.operations.slice(0, 25)) {
      lines.push(`| ${op.operationName || "(anonymous)"} | ${op.operationType || "?"} | ${op.status} | ${op.errors ? op.errors.length : 0} |`);
    }
    lines.push("");
  }

  if (c.secrets.count) {
    lines.push("## Potential Secrets");
    lines.push("");
    lines.push("| Type | Where | Location | Value |");
    lines.push("| --- | --- | --- | --- |");
    for (const s of c.secrets.secrets.slice(0, 25)) {
      lines.push(`| ${s.type} | ${s.where} | ${s.location} | ${s.value} |`);
    }
    lines.push("");
  }

  lines.push("## Issues");
  lines.push("");
  lines.push(`- HTTP errors (4xx/5xx): ${c.issues.issues.errors.length}`);
  lines.push(`- Redirects (3xx): ${c.issues.issues.redirects.length}`);
  lines.push(`- CORS problems: ${c.issues.issues.cors.length}`);
  lines.push(`- Cache problems: ${c.issues.issues.cache.length}`);
  lines.push(`- Mixed content: ${c.issues.issues.mixedContent.length}`);
  lines.push(`- Missing security headers: ${c.issues.issues.missingSecurityHeaders.length}`);
  lines.push(`- Large responses (>1MB): ${c.issues.issues.largeResponses.length}`);
  lines.push(`- Slow requests (>1s): ${c.issues.issues.slowRequests.length}`);
  lines.push("");

  lines.push("## Quick Replay");
  lines.push("");
  const firstEndpoint = c.endpoints.apiEndpoints[0];
  if (firstEndpoint) {
    const sampleUrl = firstEndpoint.sampleUrl;
    lines.push("```bash");
    lines.push(`curl -X ${shellQuote(firstEndpoint.method)} ${shellQuote(sampleUrl)}`);
    lines.push("```");
    lines.push("");
  }

  return lines.join("\n");
}

function esc(s) {
  return String(s).replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch]));
}

function renderHtml(c) {
  const rows = (arr, fn) => arr.map(fn).join("");
  const html = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>HAR Report</title>
<style>body{font-family:system-ui,sans-serif;margin:2rem;color:#1a1a1a}
h1{margin-bottom:.2rem}h2{margin-top:1.5rem;border-bottom:1px solid #ddd;padding-bottom:.3rem}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{border:1px solid #ddd;padding:6px 8px;text-align:left}
.stat{display:inline-block;margin-right:1.2rem}</style></head><body>
<h1>HAR Analysis Report</h1>
<div><span class="stat"><b>${c.total}</b> requests</span>
<span class="stat"><b>${c.endpoints.total}</b> endpoints</span>
<span class="stat"><b>${c.domains.totalDomains}</b> domains</span>
<span class="stat"><b>${c.secrets.count}</b> secrets</span>
<span class="stat"><b>${c.issues.total}</b> issues</span></div>
<h2>Top API Endpoints</h2>
<table><tr><th>Method</th><th>Domain</th><th>Path</th><th>Count</th><th>Statuses</th></tr>
${rows(c.endpoints.apiEndpoints.slice(0, 50), (e) => `<tr><td>${esc(e.method)}</td><td>${esc(e.domain)}</td><td>${esc(e.path)}</td><td>${e.count}</td><td>${esc(Object.entries(e.statuses).map(([s, n]) => `${s}:${n}`).join(", "))}</td></tr>`)}
</table>
<h2>Domains</h2>
<table><tr><th>Domain</th><th>Requests</th><th>Bytes</th><th>Avg ms</th></tr>
${rows(c.domains.groups.slice(0, 50), (g) => `<tr><td>${esc(g.domain)}</td><td>${g.requests}</td><td>${fmtBytes(g.bytes)}</td><td>${g.requests ? Math.round(g.durationMs / g.requests) : 0}</td></tr>`)}
</table>
<h2>GraphQL</h2>
<table><tr><th>Operation</th><th>Type</th><th>Status</th><th>Errors</th></tr>
${rows(c.graphql.operations.slice(0, 50), (o) => `<tr><td>${esc(o.operationName || "(anonymous)")}</td><td>${esc(o.operationType || "?")}</td><td>${o.status}</td><td>${o.errors ? o.errors.length : 0}</td></tr>`)}
</table>
<h2>Secrets</h2>
<table><tr><th>Type</th><th>Where</th><th>Location</th><th>Value</th></tr>
${rows(c.secrets.secrets.slice(0, 50), (s) => `<tr><td>${esc(s.type)}</td><td>${esc(s.where)}</td><td>${esc(s.location)}</td><td>${esc(s.value)}</td></tr>`)}
</table>
<h2>Issues</h2>
<ul>
<li>HTTP errors: ${c.issues.issues.errors.length}</li>
<li>Redirects: ${c.issues.issues.redirects.length}</li>
<li>CORS: ${c.issues.issues.cors.length}</li>
<li>Cache: ${c.issues.issues.cache.length}</li>
<li>Mixed content: ${c.issues.issues.mixedContent.length}</li>
<li>Missing security headers: ${c.issues.issues.missingSecurityHeaders.length}</li>
<li>Large responses: ${c.issues.issues.largeResponses.length}</li>
<li>Slow requests: ${c.issues.issues.slowRequests.length}</li>
</ul>
</body></html>`;
  return html;
}
