import test from "node:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import assert from "node:assert/strict";
import { detectIssues, findSecrets, listRequests, searchRequests } from "../src/analyze.js";
import { compareHar } from "../src/compare.js";
import { generateOpenApi } from "../src/insights.js";
import { loadHar, loadHarWithIndex } from "../src/har.js";
import { generateCode, LANGUAGE_FRAMEWORKS } from "../src/snippets.js";
import { generateReport } from "../src/export.js";
import { buildBody } from "../src/request.js";

function entry(url, options = {}) {
  const {
    method = "GET",
    status = 200,
    requestHeaders = [],
    responseHeaders = [],
    requestBody,
    responseBody,
  } = options;
  return {
    startedDateTime: "2026-12-04T10:00:00.000Z",
    time: 120,
    request: {
      method,
      url,
      headers: requestHeaders,
      ...(requestBody === undefined ? {} : { postData: { text: requestBody } }),
    },
    response: {
      status,
      statusText: status === 200 ? "OK" : "Error",
      headers: responseHeaders,
      content: responseBody === undefined ? {} : { text: responseBody, size: Buffer.byteLength(responseBody) },
    },
  };
}

function har(entries, pages = []) {
  return { log: { version: "1.2", creator: { name: "test", version: "1" }, pages, entries } };
}

test("findSecrets returns complete values from headers and URLs", () => {
  const token = "abcdefghijklmnopqrstuvwxyz012345";
  const data = har([
    entry(`https://api.example.com/data?access_token=${token}`, {
      requestHeaders: [{ name: "Authorization", value: `Bearer ${token}` }],
    }),
  ]);
  const result = findSecrets(data);
  assert.ok(result.secrets.some((secret) => secret.value === token));
  assert.ok(result.secrets.every((secret) => !secret.value.includes("…")));
});

test("listRequests preserves original indices and matches hosts exactly", () => {
  const data = har([
    entry("https://static.example.com/a.js"),
    entry("https://api.example.com/users"),
    entry("https://api.example.com.evil.test/users"),
  ]);
  const result = listRequests(data, { host: "api.example.com", filter: { code: "2xx" } });
  assert.equal(result.total, 1);
  assert.equal(result.requests[0].index, 1);
});

test("searchRequests applies filters, regex and limit", () => {
  const data = har([
    entry("https://api.example.com/needle/one", { status: 200 }),
    entry("https://api.example.com/needle/two", { status: 404 }),
    entry("https://api.example.com/needle/three", { status: 200 }),
  ]);
  const result = searchRequests(data, "needle", "url", 1, { regex: true, filter: { code: "2xx" } });
  assert.equal(result.count, 1);
  assert.equal(result.matches[0].index, 0);
});

test("detectIssues only reports mixed content with HTTPS initiator evidence", () => {
  const data = har([
    entry("http://cdn.example.com/app.js", {
      requestHeaders: [{ name: "Referer", value: "https://www.example.com/" }],
    }),
    entry("http://legacy.example.com/app.js"),
  ]);
  const result = detectIssues(data);
  assert.equal(result.issues.mixedContent.length, 1);
  assert.match(result.issues.mixedContent[0].page, /^https:/);
});

test("compareHar counts failed requests and compares header values", () => {
  const before = har([
    entry("https://api.example.com/items", {
      status: 500,
      responseHeaders: [{ name: "x-version", value: "1" }],
    }),
    entry("https://api.example.com/items", {
      status: 503,
      responseHeaders: [{ name: "x-version", value: "1" }],
    }),
  ]);
  const after = har([
    entry("https://api.example.com/items", {
      status: 200,
      responseHeaders: [{ name: "x-version", value: "2" }],
    }),
  ]);
  const result = compareHar(before, after);
  assert.equal(result.changedEndpoints.length, 1);
  assert.equal(result.changedEndpoints[0].before.errors, 2);
  assert.equal(result.changedEndpoints[0].after.errors, 0);
  assert.equal(result.changedEndpoints[0].responseHeadersChanged, true);
});

test("generateOpenApi preserves scheme and derives parameters and schemas", () => {
  const data = har([
    entry("https://api.example.com/users/42?expand=roles", {
      method: "POST",
      requestHeaders: [{ name: "Content-Type", value: "application/json" }],
      requestBody: JSON.stringify({ active: true, count: 3 }),
      responseHeaders: [{ name: "Content-Type", value: "application/json" }],
      responseBody: JSON.stringify({ id: 42, active: true }),
    }),
  ]);
  const spec = generateOpenApi(data);
  const operation = spec.paths["/users/{id1}"].post;
  assert.equal(spec.openapi, "3.1.0");
  assert.equal(operation.servers[0].url, "https://api.example.com");
  assert.ok(operation.parameters.some((parameter) => parameter.name === "id1" && parameter.required));
  assert.ok(operation.parameters.some((parameter) => parameter.name === "expand" && !parameter.required));
  assert.equal(operation.requestBody.content["application/json"].schema.properties.active.type, "boolean");
  assert.equal(operation.responses["200"].content["application/json"].schema.properties.id.type, "integer");
});

test("loadHar rejects paths outside configured roots", () => {
  assert.throws(() => loadHar("/etc/passwd"), /outside the allowed directories/);
});

test("Python request generation emits Python booleans and null values", () => {
  const data = har([
    entry("https://api.example.com/state", {
      method: "POST",
      requestHeaders: [{ name: "Content-Type", value: "application/json" }],
      requestBody: JSON.stringify({ enabled: true, missing: null }),
    }),
  ]);
  const code = generateCode(data, 0, "python", "requests");
  assert.match(code, /"enabled": True/);
  assert.match(code, /"missing": None/);
});

test("workspace GraphQL detection includes JSON body operations", () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "har-mcp-"));
  const filePath = path.join(directory, "capture.har");
  const data = har([
    entry("https://api.example.com/rpc", {
      method: "POST",
      requestHeaders: [{ name: "Content-Type", value: "application/json" }],
      requestBody: JSON.stringify({ query: "query Profile { me { id } }" }),
    }),
  ]);
  try {
    fs.writeFileSync(filePath, JSON.stringify(data));
    const { index } = loadHarWithIndex(filePath);
    assert.equal(index.hasGraphQL, true);
    assert.equal(index.graphqlCount, 1);
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test("detectIssues reports CORS origin mismatches", () => {
  const data = har([
    entry("https://api.example.com/private", {
      requestHeaders: [{ name: "Origin", value: "https://app.example.com" }],
      responseHeaders: [{ name: "Access-Control-Allow-Origin", value: "https://other.example.com" }],
    }),
  ]);
  const result = detectIssues(data);
  assert.equal(result.issues.cors.length, 1);
  assert.match(result.issues.cors[0].reason, /does not match/);
});

test("JavaScript multipart generators read file contents instead of appending paths", () => {
  const data = har([
    {
      request: {
        method: "POST",
        url: "https://api.example.com/upload",
        headers: [{ name: "Content-Type", value: "multipart/form-data; boundary=abc" }],
        postData: {
          params: [{ name: "avatar", fileName: "/tmp/avatar.png", contentType: "image/png" }],
        },
      },
      response: { status: 200, headers: [], content: {} },
    },
  ]);
  const browserCode = generateCode(data, 0, "javascript", "fetch");
  const nodeCode = generateCode(data, 0, "nodejs", "fetch");
  const axiosCode = generateCode(data, 0, "javascript", "axios");
  const nodeAxiosCode = generateCode(data, 0, "nodejs", "axios");
  assert.match(browserCode, /document\.querySelector\("input\[type=file\]"\)\.files\[0\]/);
  assert.match(nodeCode, /fs\.readFileSync/);
  assert.doesNotMatch(browserCode, /form\.append\("avatar", "\/tmp\/avatar\.png"/);
  assert.match(axiosCode, /document\.querySelector/);
  assert.match(nodeAxiosCode, /fs\.createReadStream/);
});

test("findSecrets returns complete PEM private-key blocks", () => {
  const privateKey = "-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\\n-----END PRIVATE KEY-----";
  const data = har([entry("https://api.example.com/key", { requestBody: privateKey })]);
  const result = findSecrets(data);
  assert.equal(result.secrets.find((secret) => secret.type === "Private Key")?.value, privateKey);
});

test("Markdown and HTML reports include every complete secret value", () => {
  const values = Array.from({ length: 60 }, (_, i) => `secret_value_${String(i).padStart(3, "0")}_abcdefghijklmnopqrstuvwxyz`);
  const data = har([entry("https://api.example.com/secrets", {
    method: "POST",
    requestBody: values.map((value) => `token=${value}`).join("&"),
  })]);
  const markdown = generateReport(data, "markdown");
  const html = generateReport(data, "html");
  assert.ok(markdown.includes(values[0]));
  assert.ok(markdown.includes(values.at(-1)));
  assert.ok(html.includes(values[0]));
  assert.ok(html.includes(values.at(-1)));
});

test("buildBody returns complete bodies without truncation", () => {
  const body = "x".repeat(25000);
  const data = har([entry("https://api.example.com/large", { requestBody: body })]);
  assert.equal(buildBody(data.log.entries[0], "request"), body);
});

test("all generated snippets are free of comments and AI markers", () => {
  const captures = [
    har([entry("https://api.example.com/request", { method: "POST", requestBody: "payload" })]),
    har([{
      request: {
        method: "POST",
        url: "https://api.example.com/upload",
        headers: [{ name: "Content-Type", value: "multipart/form-data; boundary=abc" }],
        postData: {
          params: [
            { name: "avatar", fileName: "/tmp/avatar.png", contentType: "image/png" },
            { name: "description", value: "sample" },
          ],
        },
      },
      response: { status: 200, headers: [], content: {} },
    }]),
  ];
  const commentLine = /^\\s*(?:\\/\\/|\\/\\*|\\*\\/|#(?!include\\b|define\\b|if\\b|endif\\b|pragma\\b))/m;
  const aiMarker = /\\b(?:generated by (?:ai|chatgpt|copilot)|written by (?:ai|chatgpt|copilot)|chatgpt|openai|claude|gemini|copilot)\\b/i;
  for (const data of captures) {
    for (const [language, frameworks] of Object.entries(LANGUAGE_FRAMEWORKS)) {
      for (const framework of frameworks) {
        const code = generateCode(data, 0, language, framework);
        assert.doesNotMatch(code, commentLine, `${language}/${framework} emitted a comment`);
        assert.doesNotMatch(code, aiMarker, `${language}/${framework} emitted an AI marker`);
      }
    }
  }
});
