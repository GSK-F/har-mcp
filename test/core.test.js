import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync  , symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";

import {
  assertReadableHarPath,
  assertWritableHarPath,
  backupPath,
  loadHar,
  saveHar,
} from "../src/har.js";
import {
  detectIssues,
  findCookies,
  findHeaders,
  findSecrets,
  listRequests,
  searchRequests,
} from "../src/analyze.js";
import { compareHar } from "../src/compare.js";
import { generateOpenApi } from "../src/insights.js";
import { generateCode } from "../src/snippets.js";
import { buildBody } from "../src/request.js";
import { generateReport } from "../src/export.js";
import { matchesHost, mimeClass } from "../src/request.js";

function makeEntry({
  url = "https://api.example.com/api/users/7",
  method = "GET",
  status = 200,
  requestHeaders = [],
  responseHeaders = [{ name: "content-type", value: "application/json" }],
  requestBody,
  responseBody = '{"ok":true}',
  responseEncoding,
  queryString = [],
  referer,
  duration = 20,
} = {}) {
  const headers = [...requestHeaders];
  if (referer) headers.push({ name: "referer", value: referer });
  return {
    startedDateTime: "2026-12-04T10:00:00.000Z",
    time: duration,
    request: {
      method,
      url,
      httpVersion: "HTTP/1.1",
      headers,
      cookies: [],
      queryString,
      ...(requestBody === undefined ? {} : {
        postData: {
          mimeType: "application/json",
          text: requestBody,
        },
      }),
    },
    response: {
      status,
      statusText: status >= 400 ? "Error" : "OK",
      httpVersion: "HTTP/1.1",
      headers: responseHeaders,
      cookies: [],
      content: {
        size: Buffer.byteLength(responseBody || ""),
        mimeType: "application/json",
        text: responseBody,
        ...(responseEncoding ? { encoding: responseEncoding } : {}),
      },
    },
    timings: { wait: duration },
  };
}

function har(...entries) {
  return { log: { version: "1.2", creator: { name: "test", version: "1" }, entries } };
}

test("matchesHost compares exact hostnames and explicit ports", () => {
  assert.equal(matchesHost("https://api.example.com/users", "api.example.com"), true);
  assert.equal(matchesHost("https://api.example.com:8443/users", "api.example.com:8443"), true);
  assert.equal(matchesHost("https://api.example.com.evil.test/users", "api.example.com"), false);
  assert.equal(matchesHost("https://api.example.com/users", ""), false);
});

test("form URL encoded payloads are classified as text", () => {
  assert.equal(mimeClass("application/x-www-form-urlencoded"), "text");
});

test("listRequests preserves the original HAR index after filtering", () => {
  const data = har(null, makeEntry(), makeEntry({ url: "https://other.example.com/api/users/8" }));
  const result = listRequests(data, { host: "api.example.com" });
  assert.equal(result.total, 1);
  assert.equal(result.requests[0].index, 1);
});

test("searchRequests applies regex, filters, and result limits", () => {
  const data = har(
    makeEntry({ status: 500, responseBody: '{"message":"needle"}' }),
    makeEntry({ status: 200, responseBody: '{"message":"needle"}' }),
    makeEntry({ status: 503, responseBody: '{"message":"needle"}' })
  );
  const result = searchRequests(data, "need.*", "response_body", 1, {
    regex: true,
    filter: { code: "5xx" },
  });
  assert.equal(result.count, 1);
  assert.equal(result.matches[0].index, 0);
  assert.equal(result.matches[0].matchedIn, "response_body");
  assert.match(result.matches[0].snippet, /needle/);
});

test("findSecrets returns full values from headers, query strings, URLs, and private key blocks", () => {
  const token = "ghp_123456789012345678901234567890123456";
  const apiKey = "abcdefghijklmnop123456";
  const privateKey = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----";
  const entry = makeEntry({
    url: "https://api.example.com/api?api_key=" + apiKey,
    requestHeaders: [{ name: "authorization", value: "Bearer " + token }],
    requestBody: privateKey,
    queryString: [{ name: "api_key", value: apiKey }],
  });
  const secrets = findSecrets(har(entry)).secrets;
  assert.ok(secrets.some((secret) => secret.value === token));
  assert.ok(secrets.some((secret) => secret.value === apiKey));
  assert.ok(secrets.some((secret) => secret.value === privateKey));
});

test("detectIssues only reports mixed content when an HTTPS source is evidenced", () => {
  const data = har(
    makeEntry({ url: "http://cdn.example.com/plain.js" }),
    makeEntry({
      url: "http://cdn.example.com/insecure.js",
      referer: "https://app.example.com/",
    })
  );
  const result = detectIssues(data);
  assert.equal(result.issues.mixedContent.length, 1);
  assert.equal(result.issues.mixedContent[0].confidence, "confirmed");
});

test("compareHar counts failed requests and compares header values", () => {
  const before = har(
    makeEntry({
      status: 200,
      responseHeaders: [{ name: "x-build", value: "a" }],
    }),
    makeEntry({
      status: 500,
      responseHeaders: [{ name: "x-build", value: "a" }],
    })
  );
  const after = har(
    makeEntry({
      status: 500,
      responseHeaders: [{ name: "x-build", value: "b" }],
    }),
    makeEntry({
      status: 500,
      responseHeaders: [{ name: "x-build", value: "b" }],
    })
  );
  const result = compareHar(before, after);
  assert.equal(result.changedEndpoints.length, 1);
  assert.equal(result.changedEndpoints[0].before.errors, 1);
  assert.equal(result.changedEndpoints[0].after.errors, 2);
  assert.equal(result.changedEndpoints[0].responseHeadersChanged, true);
});

test("generateOpenApi uses observed servers, statuses, query parameters, and JSON schemas", () => {
  const entry = makeEntry({
    method: "POST",
    url: "http://api.example.com/api/users/42?expand=profile",
    status: 201,
    requestHeaders: [{ name: "authorization", value: "Bearer sampletoken123456" }],
    requestBody: '{"active":true}',
    responseBody: '{"id":42,"name":"Ada"}',
  });
  const spec = generateOpenApi(har(entry));
  const operation = spec.paths["/api/users/{id}"].post;
  assert.equal(spec.openapi, "3.1.0");
  assert.equal(spec.servers[0].url, "http://api.example.com");
  assert.equal(operation.responses["201"].content["application/json"].schema.properties.id.type, "integer");
  assert.equal(operation.parameters.find((parameter) => parameter.name === "id").in, "path");
  assert.equal(operation.parameters.find((parameter) => parameter.name === "expand").in, "query");
  assert.ok(operation.security.some((item) => item.bearerAuth));
});

test("generated Python uses valid Python literals for JSON values", () => {
  const data = har(makeEntry({
    method: "POST",
    requestBody: '{"enabled":true,"value":null}',
  }));
  const code = generateCode(data, 0, "python", "requests");
  assert.match(code, /payload = \{"enabled": True, "value": None\}/);
});

test("generated C uses C string escaping instead of shell quoting", () => {
  const data = har(makeEntry({ url: 'https://api.example.com/api?q="quoted"' }));
  const code = generateCode(data, 0, "c", "libcurl");
  assert.match(code, /CURLOPT_URL, "https:\/\/api\.example\.com\/api\?q=\\"quoted\\""/);
  assert.doesNotMatch(code, /CURLOPT_URL, '/);
});

test("generated Go omits unused body imports", () => {
  const code = generateCode(har(makeEntry()), 0, "go", "native");
  assert.doesNotMatch(code, /"strings"/);
});

test("generated Kotlin builds headers before materializing the request", () => {
  const data = har(makeEntry({
    requestHeaders: [{ name: "x-client", value: "desktop" }],
  }));
  const code = generateCode(data, 0, "kotlin", "okhttp");
  assert.match(code, /builder\.addHeader\("x-client", "desktop"\)/);
  assert.match(code, /val request = builder\.build\(\)/);
  assert.doesNotMatch(code, /^\s*\.addHeader/m);
});

test("multipart generators read actual file contents", () => {
  const entry = makeEntry({
    method: "POST",
    requestHeaders: [{ name: "content-type", value: "multipart/form-data; boundary=sample" }],
  });
  entry.request.postData = {
    mimeType: "multipart/form-data; boundary=sample",
    params: [
      { name: "upload", fileName: "/tmp/payload.bin", contentType: "application/octet-stream" },
      { name: "note", value: "sample" },
    ],
  };
  const data = har(entry);
  const go = generateCode(data, 0, "go", "native");
  const python = generateCode(data, 0, "python", "requests");
  const xhr = generateCode(data, 0, "javascript", "xhr");
  const php = generateCode(data, 0, "php", "guzzle");
  assert.match(go, /os\.Open\("\/tmp\/payload\.bin"\)/);
  assert.match(go, /io\.Copy\(part0, file0\)/);
  assert.match(python, /ExitStack/);
  assert.match(python, /enter_context\(open\(/);
  assert.match(xhr, /const xhr = new XMLHttpRequest\(\)/);
  assert.match(xhr, /input\[type=file\]/);
  assert.match(php, /fopen\('\/tmp\/payload\.bin', 'rb'\)/);
  assert.doesNotMatch(php, /\{ 'name' =>/);
});

test("binary Node fetch output reads the selected file instead of a placeholder", () => {
  const entry = makeEntry({
    method: "POST",
    requestHeaders: [{ name: "content-type", value: "application/octet-stream" }],
  });
  entry.request.postData = { mimeType: "application/octet-stream", encoding: "base64", text: "AAECAw==" };
  const code = generateCode(har(entry), 0, "nodejs", "fetch");
  assert.match(code, /fs\.readFileSync\("\/path\/to\/body\.bin"\)/);
  assert.doesNotMatch(code, /binary file contents/);
});

test("body extraction preserves complete text and base64 payloads", () => {
  const payload = "capture-value-".repeat(3000);
  const entry = makeEntry({ responseBody: payload });
  assert.equal(buildBody(entry, "response"), payload);

  const encoded = Buffer.from(payload).toString("base64");
  entry.response.content.encoding = "base64";
  entry.response.content.text = encoded;
  assert.equal(buildBody(entry, "response"), "base64:" + encoded);
});

test("header and cookie discovery preserves every full value", () => {
  const headerValue = "header-value-".repeat(100);
  const cookieValue = "cookie-value-".repeat(100);
  const entry = makeEntry({
    requestHeaders: [{ name: "x-session-token", value: headerValue }],
  });
  entry.request.cookies = [{ name: "session", value: cookieValue, domain: "api.example.com" }];
  const data = har(entry);
  assert.equal(findHeaders(data, "x-session-token").matches[0].value, headerValue);
  assert.equal(findCookies(data, "session").matches[0].value, cookieValue);
});

test("generated reports include full secret values without masking or caps", () => {
  const token = "ghp_" + "a".repeat(36);
  const entries = Array.from({ length: 30 }, (_, index) => makeEntry({
    url: "https://api.example.com/api/items/" + index,
    requestHeaders: [{ name: "authorization", value: "Bearer " + token + index }],
  }));
  const data = har(...entries);
  const markdown = generateReport(data, "markdown");
  const html = generateReport(data, "html");
  assert.match(markdown, /"value": "Bearer ghp_/);
  assert.match(markdown, new RegExp(token + "29"));
  assert.match(html, new RegExp(token + "29"));
  assert.doesNotMatch(markdown, /masked/i);
});

test("saveHar writes valid JSON atomically and blocks symlink mutation paths", () => {
  const directory = mkdtempSync(path.join(process.cwd(), ".har-mcp-test-"));
  const outsideDirectory = mkdtempSync(path.join(tmpdir(), "har-mcp-outside-"));
  const file = path.join(directory, "capture.har");
  const outsideFile = path.join(outsideDirectory, "outside.har");
  const link = path.join(directory, "capture-link.har");
  const previousAllowedDirectories = process.env.HAR_ALLOWED_DIRS;
  try {
    saveHar(file, har(makeEntry()));
    saveHar(outsideFile, har(makeEntry()));
    assert.throws(() => assertReadableHarPath(outsideFile), /outside the allowed directories/);
    assert.throws(() => loadHar(outsideFile), /outside the allowed directories/);
    process.env.HAR_ALLOWED_DIRS = outsideDirectory;
    assert.equal(loadHar(outsideFile).log.entries.length, 1);
    if (previousAllowedDirectories === undefined) delete process.env.HAR_ALLOWED_DIRS;
    else process.env.HAR_ALLOWED_DIRS = previousAllowedDirectories;
    assert.equal(loadHar(file).log.entries.length, 1);
    assert.equal(JSON.parse(readFileSync(file, "utf8")).log.entries.length, 1);
    symlinkSync(file, link);
    assert.throws(() => assertWritableHarPath(link), /symbolic link/);
    const firstBackup = backupPath(file);
    const secondBackup = backupPath(file);
    assert.notEqual(firstBackup, secondBackup);
  } finally {
    if (previousAllowedDirectories === undefined) delete process.env.HAR_ALLOWED_DIRS;
    else process.env.HAR_ALLOWED_DIRS = previousAllowedDirectories;
    rmSync(directory, { recursive: true, force: true });
    rmSync(outsideDirectory, { recursive: true, force: true });
  }
});
