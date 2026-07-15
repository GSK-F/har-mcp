import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

import { loadHar, loadHarWithIndex, HarError, getEntries, startedDateTime, durationMs } from "./har.js";
import {
  listRequests,
  findHeaders,
  findCookies,
  extractEndpoints,
  detectGraphQL,
  findSecrets,
  groupByDomain,
  detectIssues,
  searchRequests,
  getDomains,
  analyzeApi,
  groupByHost,
  deleteHostRequests,
  deleteRequest,
  findDuplicates,
  getRequestDetailed,
} from "./analyze.js";
import { exportPostman, generateReport } from "./export.js";
import { generateCode } from "./snippets.js";
import { compareHar } from "./compare.js";
import { timeline, dependencyTree, analyzeGraphQL, generateOpenApi, describeHar } from "./insights.js";

function ok(text) {
  return { content: [{ type: "text", text: String(text) }] };
}

function fail(err) {
  const message = err instanceof HarError ? err.message : `Error: ${err.message || err}`;
  return { content: [{ type: "text", text: message }], isError: true };
}

function wrap(fn) {
  return async (args) => {
    try {
      return ok(await fn(args));
    } catch (err) {
      return fail(err);
    }
  };
}

function table(headers, rows, maxCols) {
  const cols = headers.length;
  const widths = headers.map((h, i) => {
    let w = String(h).length;
    for (const r of rows) w = Math.max(w, String(r[i] ?? "").length);
    return Math.min(w, maxCols ? maxCols[i] : 60);
  });
  const validate = rows.every((r) => r.length === cols);
  const fmt = (cells) =>
    "| " + cells.map((c, i) => String(c ?? "").slice(0, widths[i]).padEnd(widths[i])).join(" | ") + " |";
  const sep = "| " + widths.map((w) => "-".repeat(w)).join(" | ") + " |";
  const out = [validate ? fmt(headers) : "", validate ? sep : ""];
  for (const r of rows) out.push(validate ? fmt(r) : r.join(" | "));
  return out.join("\n");
}

function fmtBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

export function createServer() {
  const server = new McpServer({ name: "har-mcp", version: "0.1.0" });

  server.tool(
    "list_requests",
    "List captured HTTP requests (index, time, method, status, host:port, URL, duration, size). Supports filtering by host and by session/protocol/mime/code.",
    {
      har_path: z.string().describe("Path to the .har file"),
      host: z.string().optional().describe("Filter by host (e.g. api.example.com or api.example.com:443)"),
      limit: z.number().int().min(1).max(1000).optional().describe("Max rows to return (default 50)"),
      offset: z.number().int().min(0).optional().describe("Row offset for pagination (default 0)"),
      session: z.enum(["http", "https", "websocket", "sse"]).optional().describe("Filter by session type"),
      protocol: z.enum(["http1", "http2", "http3"]).optional().describe("Filter by HTTP protocol"),
      mime: z.enum(["json", "xml", "text", "html", "js", "image", "media", "binary"]).optional().describe("Filter by response MIME class"),
      code: z.enum(["1xx", "2xx", "3xx", "4xx", "5xx"]).optional().describe("Filter by status class"),
    },
    wrap(async ({ har_path, host, limit = 50, offset = 0, session, protocol, mime, code }) => {
      const data = loadHar(har_path);
      const filter = session || protocol || mime || code ? { session, protocol, mime, code } : undefined;
      const res = listRequests(data, { limit, offset, host, filter });
      const rows = res.requests.map((r) => [
        r.index,
        (r.time || "").slice(0, 19).replace("T", " "),
        r.method,
        r.status,
        r.host,
        `${r.durationMs}ms`,
        fmtBytes(r.bytes),
      ]);
      return (
        `Total requests: ${res.total} (showing ${res.returned} from offset ${res.offset})\n\n` +
        table(["#", "Time", "M", "Status", "Host", "Time(ms)", "Size"], rows, [6, 19, 6, 7, 26, 9, 10])
      );
    })
  );

  server.tool(
    "group_by_host",
    "Group requests by host:port (e.g. api.example.com:443) with request counts.",
    {
      har_path: z.string().describe("Path to the .har file"),
      session: z.enum(["http", "https", "websocket", "sse"]).optional().describe("Filter by session type"),
      protocol: z.enum(["http1", "http2", "http3"]).optional().describe("Filter by HTTP protocol"),
      mime: z.enum(["json", "xml", "text", "html", "js", "image", "media", "binary"]).optional().describe("Filter by response MIME class"),
      code: z.enum(["1xx", "2xx", "3xx", "4xx", "5xx"]).optional().describe("Filter by status class"),
    },
    wrap(async ({ har_path, session, protocol, mime, code }) => {
      const data = loadHar(har_path);
      const filter = session || protocol || mime || code ? { session, protocol, mime, code } : undefined;
      const res = groupByHost(data, filter);
      const rows = res.hosts.map((h) => [h.host, h.count]);
      return `${res.total} host(s):\n\n` + table(["Host", "Requests"], rows, [40, 10]);
    })
  );

  server.tool(
    "delete_host_requests",
    "Remove all requests for a given host from the HAR file, writing a .bak backup of the original first.",
    {
      har_path: z.string().describe("Path to the .har file"),
      host: z.string().describe("Host to remove (e.g. api.example.com or api.example.com:443)"),
    },
    wrap(async ({ har_path, host }) => {
      return JSON.stringify(deleteHostRequests(har_path, host), null, 2);
    })
  );

  server.tool(
    "get_request",
    "Show a single request in detail: summary (full url, status, method, protocol, remote address, keepalive, stream, content-type, proxy), plus Raw, Query, Body, Headers, and Cookies (request and/or response).",
    {
      har_path: z.string().describe("Path to the .har file"),
      index: z.number().int().min(0).describe("Request index from list_requests"),
      section: z.enum(["all", "summary", "raw", "query", "body", "headers", "cookies"]).optional().describe("Which section to show (default all)"),
      side: z.enum(["request", "response", "both"]).optional().describe("Request, response, or both (default both)"),
    },
    wrap(async ({ har_path, index, section = "all", side = "both" }) => {
      const data = loadHar(har_path);
      return getRequestDetailed(data, index, section, side);
    })
  );

  server.tool(
    "find_duplicates",
    "Find duplicate requests (same method + URL) in the HAR, useful for de-noising large captures.",
    { har_path: z.string().describe("Path to the .har file") },
    wrap(async ({ har_path }) => {
      const data = loadHar(har_path);
      const res = findDuplicates(data);
      if (!res.total) return "No duplicate requests found.";
      const rows = res.duplicates.slice(0, 50).map((d) => [d.count, d.method, d.url]);
      return (
        `${res.total} duplicated request signature(s):\n\n` +
        table(["Count", "Method", "URL"], rows, [6, 7, 70])
      );
    })
  );

  server.tool(
    "find_headers",
    "Find all request/response headers with a given name across the HAR.",
    {
      har_path: z.string().describe("Path to the .har file"),
      name: z.string().describe("Header name to search for (case-insensitive)"),
    },
    wrap(async ({ har_path, name }) => {
      const data = loadHar(har_path);
      const res = findHeaders(data, name);
      if (!res.count) return `No header "${name}" found.`;
      const rows = res.matches.slice(0, 100).map((m) => [m.index, m.side, m.value, m.url]);
      return (
        `Found ${res.count} matching header(s) for "${name}":\n\n` +
        table(["#", "Side", "Value", "URL"], rows, [6, 9, 50, 50])
      );
    })
  );

  server.tool(
    "find_cookies",
    "Find cookies in the HAR, optionally filtered by name.",
    {
      har_path: z.string().describe("Path to the .har file"),
      name: z.string().optional().describe("Optional cookie name filter"),
    },
    wrap(async ({ har_path, name }) => {
      const data = loadHar(har_path);
      const res = findCookies(data, name);
      if (!res.count) return name ? `No cookie "${name}" found.` : "No cookies found.";
      const rows = res.matches.slice(0, 100).map((m) => [m.index, m.side, m.name, m.domain, m.value]);
      return (
        `Found ${res.count} cookie(s) (filter: ${res.cookie}):\n\n` +
        table(["#", "Side", "Name", "Domain", "Value"], rows, [6, 9, 20, 22, 40])
      );
    })
  );

  server.tool(
    "generate_code",
    "Generate a ready-to-run code snippet that replays a captured HTTP request. Languages: c, csharp, dart, go, java, javascript, kotlin, nodejs, php, python, shell. Frameworks depend on language (e.g. csharp->httpclient|restsharp, java->asynchttp|httpclient|okhttp|unirest, javascript/nodejs->axios|fetch|jquery|xhr|native|request|unirest, php->curl|guzzle, python->httpclient|requests). Binary bodies use a file placeholder.",
    {
      har_path: z.string().describe("Path to the .har file"),
      index: z.number().int().min(0).describe("Request index from list_requests"),
      language: z.enum(["c", "csharp", "dart", "go", "java", "javascript", "kotlin", "nodejs", "php", "python", "shell"]).optional().describe("Target language (default python)"),
      framework: z.enum(["libcurl", "httpclient", "restsharp", "dio", "native", "asynchttp", "okhttp", "unirest", "axios", "fetch", "jquery", "xhr", "request", "curl", "guzzle", "httpclient", "requests"]).optional().describe("Framework (must match the language; invalid/omitted falls back to the language default)"),
    },
    wrap(async ({ har_path, index, language = "python", framework = "requests" }) => {
      const data = loadHar(har_path);
      return generateCode(data, index, language, framework);
    })
  );

  server.tool(
    "search_requests",
    "Search requests by keyword or regex in URL, request body, response body, or the raw entry. Supports case-sensitive (Aa) and regex (.*) modes, plus session/protocol/mime/code filters.",
    {
      har_path: z.string().describe("Path to the .har file"),
      keyword: z.string().describe("Keyword or regular expression to search for"),
      search_in: z.enum(["all", "url", "request_body", "response_body", "raw"]).optional().describe("Where to search (default all)"),
      case_sensitive: z.boolean().optional().describe("Aa: match case exactly (default false)"),
      regex: z.boolean().optional().describe(".*: treat keyword as a regular expression (default false)"),
      limit: z.number().int().min(1).max(200).optional().describe("Max matches (default 50)"),
      session: z.enum(["http", "https", "websocket", "sse"]).optional().describe("Filter by session type"),
      protocol: z.enum(["http1", "http2", "http3"]).optional().describe("Filter by HTTP protocol"),
      mime: z.enum(["json", "xml", "text", "html", "js", "image", "media", "binary"]).optional().describe("Filter by response MIME class"),
      code: z.enum(["1xx", "2xx", "3xx", "4xx", "5xx"]).optional().describe("Filter by status class"),
    },
    wrap(async ({ har_path, keyword, search_in = "all", case_sensitive = false, regex = false, limit = 50, session, protocol, mime, code }) => {
      const data = loadHar(har_path);
      const filter = session || protocol || mime || code ? { session, protocol, mime, code } : undefined;
      const res = searchRequests(data, keyword, search_in, limit, { caseSensitive: case_sensitive, regex, filter });
      if (res.error) return `Search error: ${res.error}`;
      if (!res.count) return `No matches for "${keyword}" in ${res.area}.`;
      const rows = res.matches.map((m) => [m.index, m.method, m.status, m.url, m.snippet]);
      return (
        `Found ${res.count} match(es) for "${keyword}" (area: ${res.area}${regex ? ", regex" : ""}${case_sensitive ? ", case-sensitive" : ""}):\n\n` +
        table(["#", "M", "Status", "URL", "Snippet"], rows, [6, 6, 7, 40, 60])
      );
    })
  );

  server.tool(
    "get_domains",
    "List all domains seen in the HAR with their request counts.",
    { har_path: z.string().describe("Path to the .har file") },
    wrap(async ({ har_path }) => {
      const data = loadHar(har_path);
      const { total, domains } = getDomains(data);
      const rows = domains.map((d) => [d.domain, d.count]);
      return `${total} domain(s):\n\n` + table(["Domain", "Requests"], rows, [40, 10]);
    })
  );

  server.tool(
    "analyze_api",
    "Analyze the API surface of one domain: clustered endpoints, status codes, auth presence, and request/response JSON body structure.",
    {
      har_path: z.string().describe("Path to the .har file"),
      domain: z.string().describe("Domain to analyze (e.g. api.example.com)"),
    },
    wrap(async ({ har_path, domain }) => {
      const data = loadHar(har_path);
      const res = analyzeApi(data, domain);
      if (res.error) return res.error;
      const rows = res.endpoints.map((e) => [
        e.method,
        e.path,
        e.count,
        e.statuses.join(","),
        e.hasAuth ? "yes" : "-",
      ]);
      let out =
        `Domain: ${res.domain} | endpoints: ${res.endpointsCount}\n\n` +
        table(["Method", "Path", "Count", "Statuses", "Auth"], rows, [7, 40, 7, 16, 6]);
      const withStruct = res.endpoints.find((e) => e.requestStructure || e.responseStructure);
      if (withStruct) {
        out += "\n\nSample body structures:\n";
        for (const e of res.endpoints.filter((x) => x.requestStructure || x.responseStructure).slice(0, 5)) {
          out += `\n### ${e.method} ${e.path}\n`;
          if (e.requestStructure) out += "request:\n```json\n" + JSON.stringify(e.requestStructure, null, 2) + "\n```\n";
          if (e.responseStructure) out += "response:\n```json\n" + JSON.stringify(e.responseStructure, null, 2) + "\n```\n";
        }
      }
      return out;
    })
  );

  server.tool(
    "extract_endpoints",
    "Extract and cluster unique API endpoints (method + path, with IDs normalized to :id).",
    { har_path: z.string().describe("Path to the .har file") },
    wrap(async ({ har_path }) => {
      const data = loadHar(har_path);
      const { total, apiEndpoints } = extractEndpoints(data);
      const rows = apiEndpoints.slice(0, 100).map((e) => [
        e.method,
        e.domain,
        e.path,
        e.count,
        Object.entries(e.statuses).map(([s, n]) => `${s}:${n}`).join(", "),
      ]);
      return (
        `Unique endpoints: ${total} | API-like: ${apiEndpoints.length}\n\n` +
        table(["Method", "Domain", "Path", "Count", "Statuses"], rows, [7, 24, 40, 7, 24])
      );
    })
  );

  server.tool(
    "detect_graphql",
    "Detect GraphQL operations (by URL, content-type, or body) and surface errors.",
    { har_path: z.string().describe("Path to the .har file") },
    wrap(async ({ har_path }) => {
      const data = loadHar(har_path);
      const { count, operations } = detectGraphQL(data);
      if (!count) return "No GraphQL operations detected.";
      const rows = operations.map((o) => [
        o.operationName || "(anonymous)",
        o.operationType || "?",
        o.method,
        o.status,
        o.errors ? o.errors.length : 0,
      ]);
      return (
        `Detected ${count} GraphQL operation(s):\n\n` +
        table(["Operation", "Type", "Method", "Status", "Errors"], rows, [28, 10, 8, 7, 7])
      );
    })
  );

  server.tool(
    "find_secrets",
    "Hunt for leaked secrets: Bearer tokens, JWTs, API keys, AWS/Stripe/GitHub tokens, private keys (values are masked).",
    { har_path: z.string().describe("Path to the .har file") },
    wrap(async ({ har_path }) => {
      const data = loadHar(har_path);
      const { count, secrets } = findSecrets(data);
      if (!count) return "No obvious secrets detected.";
      const rows = secrets.slice(0, 100).map((s) => [s.type, s.where, s.location, s.value]);
      return (
        `Found ${count} potential secret(s) (values masked):\n\n` +
        table(["Type", "Where", "Location", "Value"], rows, [16, 14, 40, 24])
      );
    })
  );

  server.tool(
    "group_by_domain",
    "Group requests by domain with counts, methods, bytes, and timings.",
    { har_path: z.string().describe("Path to the .har file") },
    wrap(async ({ har_path }) => {
      const data = loadHar(har_path);
      const { totalDomains, groups } = groupByDomain(data);
      const rows = groups.map((g) => {
        const methods = Object.entries(g.methods).map(([m, n]) => `${m}:${n}`).join(", ");
        const avg = g.requests ? Math.round(g.durationMs / g.requests) : 0;
        return [g.domain, g.requests, methods, fmtBytes(g.bytes), `${avg}ms`];
      });
      return (
        `${totalDomains} domain(s):\n\n` +
        table(["Domain", "Reqs", "Methods", "Bytes", "Avg"], rows, [26, 6, 26, 12, 8])
      );
    })
  );

  server.tool(
    "detect_issues",
    "Detect common web problems: 4xx/5xx errors, 3xx redirects, CORS, cache, mixed content, missing security headers, large/slow responses.",
    { har_path: z.string().describe("Path to the .har file") },
    wrap(async ({ har_path }) => {
      const data = loadHar(har_path);
      const { total, issues } = detectIssues(data);
      const lines = [`Total issues: ${total}`, ""];
      const push = (title, arr, render) => {
        lines.push(`### ${title} (${arr.length})`);
        if (arr.length) lines.push(...arr.slice(0, 30).map(render), "");
      };
      push("HTTP errors (4xx/5xx)", issues.errors, (e) => `- ${e.request} -> ${e.status}`);
      push("Redirects (3xx)", issues.redirects, (e) => `- ${e.request} -> ${e.status} => ${e.location}`);
      push("CORS problems", issues.cors, (e) => `- ${e.request} (Origin: ${e.origin})`);
      push("Cache problems", issues.cache, (e) => `- ${e.request}: ${e.reason}`);
      push("Mixed content", issues.mixedContent, (e) => `- ${e.request}`);
      push("Missing security headers", issues.missingSecurityHeaders, (e) => `- ${e.request}: ${e.missing.join(", ")}`);
      push("Large responses (>1MB)", issues.largeResponses, (e) => `- ${e.request} (${fmtBytes(e.bytes)})`);
      push("Slow requests (>1s)", issues.slowRequests, (e) => `- ${e.request} (${e.durationMs}ms)`);
      return lines.join("\n");
    })
  );


  server.tool(
    "export_postman",
    "Export the HAR as a Postman Collection (v2.1) JSON grouped by domain.",
    { har_path: z.string().describe("Path to the .har file") },
    wrap(async ({ har_path }) => {
      const data = loadHar(har_path);
      return JSON.stringify(exportPostman(data), null, 2);
    })
  );

  server.tool(
    "generate_report",
    "Generate a human-readable analysis report (markdown or html) covering endpoints, domains, GraphQL, secrets, and issues.",
    {
      har_path: z.string().describe("Path to the .har file"),
      format: z.enum(["markdown", "html"]).optional().describe("Report format (default markdown)"),
    },
    wrap(async ({ har_path, format = "markdown" }) => {
      const data = loadHar(har_path);
      return generateReport(data, format);
    })
  );

  server.tool(
    "compare_har",
    "Compare two HAR captures (before/after): added/removed/changed endpoints, new cookies, new secrets.",
    {
      har_path_a: z.string().describe("Path to the first (baseline) .har file"),
      har_path_b: z.string().describe("Path to the second (compared) .har file"),
    },
    wrap(async ({ har_path_a, har_path_b }) => {
      const a = loadHar(har_path_a);
      const b = loadHar(har_path_b);
      const res = compareHar(a, b);
      const lines = [];
      lines.push("## Summary");
      lines.push(`- Requests: ${res.summary.requestsA} -> ${res.summary.requestsB}`);
      lines.push(`- Endpoints: ${res.summary.endpointsA} -> ${res.summary.endpointsB}`);
      lines.push(`- Added endpoints: ${res.added}`);
      lines.push(`- Removed endpoints: ${res.removed}`);
      lines.push(`- Changed endpoints: ${res.changed}`);
      lines.push(`- New secrets: ${res.newSecrets.length}`);
      lines.push(`- New cookies: ${res.newCookies.length}`);
      lines.push("");
      if (res.addedEndpoints.length) {
        lines.push("### Added");
        for (const e of res.addedEndpoints.slice(0, 30)) lines.push(`- ${e.method} ${e.domain}${e.path}`);
        lines.push("");
      }
      if (res.removedEndpoints.length) {
        lines.push("### Removed");
        for (const e of res.removedEndpoints.slice(0, 30)) lines.push(`- ${e.method} ${e.domain}${e.path}`);
        lines.push("");
      }
      if (res.newSecrets.length) {
        lines.push("### New secrets");
        for (const s of res.newSecrets.slice(0, 30)) lines.push(`- [${s.type}] ${s.where} ${s.value}`);
        lines.push("");
      }
      return lines.join("\n");
    })
  );

  server.tool(
    "har_summary",
    "Quick overview of a HAR file: request count, domains, endpoints, GraphQL, secrets, and issue counts.",
    { har_path: z.string().describe("Path to the .har file") },
    wrap(async ({ har_path }) => {
      const data = loadHar(har_path);
      const endpoints = extractEndpoints(data);
      const graphql = detectGraphQL(data);
      const secrets = findSecrets(data);
      const domains = groupByDomain(data);
      const issues = detectIssues(data);
      const lines = [
        `# HAR Summary`,
        ``,
        `- Requests: ${getEntries(data).length}`,
        `- Unique endpoints: ${endpoints.total} (API-like: ${endpoints.apiEndpoints.length})`,
        `- Domains: ${domains.totalDomains}`,
        `- GraphQL operations: ${graphql.count}`,
        `- Potential secrets: ${secrets.count}`,
        `- Issues: ${issues.total} (errors: ${issues.issues.errors.length}, redirects: ${issues.issues.redirects.length}, CORS: ${issues.issues.cors.length})`,
        `- Capture start: ${startedDateTime(getEntries(data)[0])}`,
        `- Total duration: ${durationMs(getEntries(data)[getEntries(data).length - 1])}ms`,
      ];
      return lines.join("\n");
    })
  );

  server.tool(
    "delete_request",
    "Remove a single request by index from the HAR file, writing a .bak backup first.",
    {
      har_path: z.string().describe("Path to the .har file"),
      index: z.number().int().min(0).describe("Request index from list_requests"),
    },
    wrap(async ({ har_path, index }) => {
      return JSON.stringify(deleteRequest(har_path, index), null, 2);
    })
  );

  server.tool(
    "timeline",
    "Show a chronological timeline of requests with relative timings. Supports optional mermaid Gantt chart output.",
    {
      har_path: z.string().describe("Path to the .har file"),
      host: z.string().optional().describe("Filter by host"),
      limit: z.number().int().min(1).max(500).optional().describe("Max rows (default 50)"),
      mermaid: z.boolean().optional().describe("Return mermaid Gantt chart instead of table (default false)"),
    },
    wrap(async ({ har_path, host, limit = 50, mermaid = false }) => {
      const data = loadHar(har_path);
      const res = timeline(data, { host, limit, mermaid });
      if (res.format === "mermaid") return res.chart;
      return res.text;
    })
  );

  server.tool(
    "dependency_tree",
    "Build a best-effort dependency tree from Referer headers (heuristic only; HAR has no explicit causality).",
    {
      har_path: z.string().describe("Path to the .har file"),
      host: z.string().optional().describe("Filter by host"),
    },
    wrap(async ({ har_path, host }) => {
      const data = loadHar(har_path);
      const res = dependencyTree(data, host);
      return (
        `Dependency tree (roots: ${res.roots}, total: ${res.total})\n\n` +
        `${res.note}\n\n` +
        (res.tree || "(no requests)")
      );
    })
  );

  server.tool(
    "analyze_graphql",
    "Analyze GraphQL operations by type: queries, mutations, subscriptions.",
    { har_path: z.string().describe("Path to the .har file") },
    wrap(async ({ har_path }) => {
      const data = loadHar(har_path);
      const res = analyzeGraphQL(data);
      const lines = [
        `GraphQL analysis: ${res.total} operation(s)`,
        "",
        `- Queries: ${res.queries.length}`,
        `- Mutations: ${res.mutations.length}`,
        `- Subscriptions: ${res.subscriptions.length}`,
        `- Unknown: ${res.unknown.length}`,
        "",
      ];
      const push = (title, arr) => {
        if (!arr.length) return;
        lines.push(`### ${title}`);
        for (const item of arr.slice(0, 30)) lines.push(`- ${item.name} (${item.count})`);
        lines.push("");
      };
      push("Queries", res.queries);
      push("Mutations", res.mutations);
      push("Subscriptions", res.subscriptions);
      push("Unknown", res.unknown);
      return lines.join("\n");
    })
  );

  server.tool(
    "generate_openapi",
    "Generate a basic OpenAPI 3.1.0 spec from the HAR's API endpoints.",
    { har_path: z.string().describe("Path to the .har file") },
    wrap(async ({ har_path }) => {
      const data = loadHar(har_path);
      return JSON.stringify(generateOpenApi(data), null, 2);
    })
  );

  server.tool(
    "describe_har",
    "Generate a natural-language description of the HAR file contents.",
    { har_path: z.string().describe("Path to the .har file") },
    wrap(async ({ har_path }) => {
      const data = loadHar(har_path);
      return describeHar(data);
    })
  );

  server.tool(
    "workspace",
    "Return metadata about the loaded HAR file: entry count, hosts, domains, GraphQL/WebSocket/SSE presence, start time, and total duration.",
    { har_path: z.string().describe("Path to the .har file") },
    wrap(async ({ har_path }) => {
      const { index } = loadHarWithIndex(har_path);
      return JSON.stringify(index, null, 2);
    })
  );

  server.tool(
    "recommend_tool",
    "Suggest tools based on a natural-language goal. Helps agents choose the right workflow.",
    {
      goal: z.string().describe("Natural language goal (e.g. 'find leaked credentials', 'reverse engineer API')"),
    },
    wrap(async ({ goal }) => {
      const g = String(goal).toLowerCase();
      const rules = [
        { keywords: ["secret", "credential", "leak", "token", "jwt", "bearer", "api key", "aws", "stripe", "github"], tools: ["find_secrets", "find_headers", "find_cookies"], reason: "Inspect common locations where credentials appear." },
        { keywords: ["graphql", "gql", "operation", "mutation", "query"], tools: ["detect_graphql", "analyze_graphql"], reason: "Detect and analyze GraphQL traffic." },
        { keywords: ["api", "endpoint", "surface", "document", "reverse engineer"], tools: ["extract_endpoints", "analyze_api", "group_by_domain"], reason: "Discover and map API endpoints." },
        { keywords: ["openapi", "swagger", "spec"], tools: ["generate_openapi"], reason: "Export an OpenAPI spec." },
        { keywords: ["postman", "collection", "export"], tools: ["export_postman"], reason: "Export to Postman format." },
        { keywords: ["curl", "replay", "reproduce"], tools: ["generate_code"], reason: "Replay requests as code." },
        { keywords: ["timeline", "sequence", "gantt", "order"], tools: ["timeline"], reason: "Visualize request order and timings." },
        { keywords: ["dependency", "referer", "parent", "child"], tools: ["dependency_tree"], reason: "Inspect request dependencies from Referer headers." },
        { keywords: ["clean", "remove", "delete", "filter", "static"], tools: ["group_by_host", "delete_host_requests"], reason: "Identify and optionally remove unwanted hosts." },
        { keywords: ["security", "issue", "error", "redirect", "cors", "cache", "mixed content", "header"], tools: ["detect_issues", "find_headers"], reason: "Audit HTTP issues and headers." },
        { keywords: ["duplicate", "dedup", "noise"], tools: ["find_duplicates"], reason: "Find duplicate requests." },
        { keywords: ["compare", "diff", "before", "after", "changed"], tools: ["compare_har"], reason: "Compare two captures." },
        { keywords: ["report", "summary", "overview", "describe"], tools: ["har_summary", "describe_har", "generate_report"], reason: "Get a high-level overview." },
      ];

      const matched = rules.filter((r) => r.keywords.some((k) => g.includes(k)));
      if (!matched.length) {
        return JSON.stringify(
          {
            goal,
            recommendation: ["har_summary"],
            reason: "Start with a summary to understand the capture, then narrow down with specific tools.",
          },
          null,
          2
        );
      }

      const recommendation = matched.flatMap((r) => r.tools);
      const unique = [...new Set(recommendation)];
      const reasons = matched.map((r) => r.reason);

      return JSON.stringify(
        {
          goal,
          recommendation: unique,
          reason: reasons[0],
          alternatives: reasons.slice(1),
        },
        null,
        2
      );
    })
  );

  return server;
}

export async function main() {
  const server = createServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

export { HarError };
