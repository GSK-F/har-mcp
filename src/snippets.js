import {
  getEntries,
  urlOf,
  methodOf,
  requestHeaders,
  postBody,
  getHeaderValue,
} from "./har.js";

const SKIP_HEADERS = new Set(["host", "content-length", "connection", "proxy-connection"]);

const BINARY_CT_RE =
  /application\/octet-stream|image\/|audio\/|video\/|application\/pdf|application\/zip|application\/gzip|application\/x-protobuf/i;

const BINARY_PLACEHOLDER = "<binary file contents>";
const BINARY_PATH = "/path/to/body.bin";
const QESC = '\\"';

export const LANGUAGE_FRAMEWORKS = {
  c: ["libcurl"],
  csharp: ["httpclient", "restsharp"],
  dart: ["dio"],
  go: ["native"],
  java: ["asynchttp", "httpclient", "okhttp", "unirest"],
  javascript: ["axios", "fetch", "jquery", "xhr"],
  kotlin: ["okhttp"],
  nodejs: ["axios", "fetch", "native", "request", "unirest"],
  php: ["curl", "guzzle"],
  python: ["httpclient", "requests"],
  shell: ["curl"],
};

function shellQuote(value) {
  return `'${String(value).replace(/'/g, `'\\''`)}'`;
}

function cString(value) {
  let escaped = "";
  for (const character of String(value)) {
    const code = character.charCodeAt(0);
    if (character === "\\") escaped += "\\\\";
    else if (character === '"') escaped += '\\"';
    else if (character === "\r") escaped += "\\r";
    else if (character === "\n") escaped += "\\n";
    else if (character === "\t") escaped += "\\t";
    else if (code < 32 || code === 127) escaped += "\\" + code.toString(8).padStart(3, "0");
    else escaped += character;
  }
  return '"' + escaped + '"';
}

function pythonLiteral(value) {
  if (value === null) return "None";
  if (value === true) return "True";
  if (value === false) return "False";
  if (typeof value === "string") return JSON.stringify(value);
  if (typeof value === "number") return Number.isFinite(value) ? String(value) : "None";
  if (Array.isArray(value)) return "[" + value.map(pythonLiteral).join(", ") + "]";
  if (typeof value === "object") {
    return "{" + Object.entries(value).map(([key, item]) => pythonLiteral(key) + ": " + pythonLiteral(item)).join(", ") + "}";
  }
  return "None";
}

function phpStr(value) {
  return `'${String(value).replace(/\\/g, "\\\\").replace(/'/g, "\\'")}'`;
}

function tryJson(text) {
  if (text == null) return undefined;
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

function buildContext(data, index) {
  const entries = getEntries(data);
  const entry = entries[index];
  if (!entry) {
    throw new Error(`No request at index ${index} (captured ${entries.length} requests)`);
  }
  const method = methodOf(entry).toUpperCase();
  const url = urlOf(entry);
  const headers = {};
  for (const h of requestHeaders(entry)) {
    const name = String(h.name || "");
    if (SKIP_HEADERS.has(name.toLowerCase())) continue;
    headers[name] = h.value;
  }
  const ct = (getHeaderValue(entry, "request", "content-type") || "").toLowerCase();
  const encoding = entry?.request?.postData?.encoding;
  const isBinary =
    BINARY_CT_RE.test(ct) ||
    (encoding === "base64" && /octet|image|audio|video|pdf|zip/i.test(ct)) ||
    (ct === "" && encoding === "base64");
  const isMultipart = /multipart\/form-data/i.test(ct);
  const fields = isMultipart
    ? (entry?.request?.postData?.params || []).map((p) => ({
        name: p.name,
        value: p.value != null ? String(p.value) : "",
        fileName: p.fileName,
        contentType: p.contentType,
      }))
    : [];
  const bodyText = postBody(entry);
  const hasBody = (bodyText != null || isMultipart) && method !== "GET" && method !== "HEAD";
  const bodyJson = !isBinary && !isMultipart && hasBody ? tryJson(bodyText) : undefined;
  return { entry, method, url, headers, ct, isBinary, isMultipart, fields, hasBody, bodyText, bodyJson };
}

function jsonEmbed(ctx) {
  if (ctx.isBinary) return JSON.stringify(BINARY_PLACEHOLDER);
  if (ctx.bodyJson !== undefined) return JSON.stringify(ctx.bodyJson);
  return JSON.stringify(ctx.bodyText);
}

function headerLines(ctx, fn) {
  return Object.entries(ctx.headers).map(([n, v]) => fn(n, v));
}

function curlSnippet(ctx) {
  const parts = [`curl -X ${ctx.method} ${shellQuote(ctx.url)}`];
  parts.push(...headerLines(ctx, (n, v) => `-H ${shellQuote(`${n}: ${v}`)}`));
  if (ctx.hasBody) {
    if (ctx.isBinary) parts.push(`--data-binary ${shellQuote("@" + BINARY_PATH)}`);
    else parts.push(`--data-raw ${shellQuote(ctx.bodyText)}`);
  }
  return parts.join(" \\\n  ");
}

function cLibcurl(ctx) {
  const lines = [
    "#include <stdio.h>",
    "#include <stdlib.h>",
    "#include <curl/curl.h>",
    "",
    "int main(void) {",
    "  CURL *curl = curl_easy_init();",
    "  if (!curl) return 1;",
    `  curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, ${cString(ctx.method)});`,
    `  curl_easy_setopt(curl, CURLOPT_URL, ${cString(ctx.url)});`,
    "  struct curl_slist *headers = NULL;",
  ];
  for (const [name, value] of Object.entries(ctx.headers)) {
    lines.push(`  headers = curl_slist_append(headers, ${cString(name + ": " + value)});`);
  }
  lines.push("  curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);");
  if (ctx.hasBody && ctx.isBinary) {
    lines.push(`  FILE *file = fopen(${cString(BINARY_PATH)}, "rb");`);
    lines.push("  if (!file) { curl_slist_free_all(headers); curl_easy_cleanup(curl); return 1; }");
    lines.push("  fseek(file, 0, SEEK_END);");
    lines.push("  long body_size = ftell(file);");
    lines.push("  rewind(file);");
    lines.push("  char *body = malloc((size_t)body_size);");
    lines.push("  if (!body || fread(body, 1, (size_t)body_size, file) != (size_t)body_size) { free(body); fclose(file); curl_slist_free_all(headers); curl_easy_cleanup(curl); return 1; }");
    lines.push("  fclose(file);");
    lines.push("  curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body);");
    lines.push("  curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)body_size);");
    lines.push("  CURLcode result = curl_easy_perform(curl);");
    lines.push("  free(body);");
    lines.push("  curl_slist_free_all(headers);");
    lines.push("  curl_easy_cleanup(curl);");
    lines.push("  return result == CURLE_OK ? 0 : 1;");
  } else {
    if (ctx.hasBody) lines.push(`  curl_easy_setopt(curl, CURLOPT_POSTFIELDS, ${cString(ctx.bodyText)});`);
    lines.push("  CURLcode result = curl_easy_perform(curl);");
    lines.push("  curl_slist_free_all(headers);");
    lines.push("  curl_easy_cleanup(curl);");
    lines.push("  return result == CURLE_OK ? 0 : 1;");
  }
  lines.push("}");
  return lines.join("\n");
}


function csharpHttpClient(ctx) {
  const lines = [
    "using System;",
    "using System.Net.Http;",
    "using System.Text;",
    "using System.Threading.Tasks;",
    "",
    "class Program {",
    "  static async Task Main() {",
    "    using var client = new HttpClient();",
    "    var request = new HttpRequestMessage(HttpMethod.Parse(" + JSON.stringify(ctx.method) + "), " + JSON.stringify(ctx.url) + ");",
  ];
  for (const [n, v] of Object.entries(ctx.headers)) {
    if (ctx.hasBody && n.toLowerCase() === "content-type") continue;
    lines.push(`    request.Headers.TryAddWithoutValidation(${JSON.stringify(n)}, ${JSON.stringify(v)});`);
  }
  if (ctx.hasBody) {
    if (ctx.isBinary) {
      lines.push(`    var content = new ByteArrayContent(System.IO.File.ReadAllBytes(${JSON.stringify(BINARY_PATH)}));`);
    } else if (ctx.bodyJson !== undefined) {
      lines.push(`    var content = new StringContent(${JSON.stringify(JSON.stringify(ctx.bodyJson))}, Encoding.UTF8, "application/json");`);
    } else {
      const ct = ctx.ct || "text/plain";
      lines.push(`    var content = new StringContent(${JSON.stringify(ctx.bodyText)}, Encoding.UTF8, ${JSON.stringify(ct)});`);
    }
    if (ctx.ct) lines.push(`    content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue(${JSON.stringify(ctx.ct)});`);
    lines.push("    request.Content = content;");
  }
  lines.push("    var response = await client.SendAsync(request);");
  lines.push("    var body = await response.Content.ReadAsStringAsync();");
  lines.push("    Console.WriteLine(body);");
  lines.push("  }");
  lines.push("}");
  return lines.join("\n");
}

function csharpRestSharp(ctx) {
  const lines = [
    "using RestSharp;",
    "using System;",
    "using System.Threading.Tasks;",
    "",
    "class Program {",
    "  static async Task Main() {",
    "    var client = new RestClient();",
    `    var request = new RestRequest(${JSON.stringify(ctx.url)}, Method.${ctx.method});`,
  ];
  for (const [n, v] of Object.entries(ctx.headers)) {
    if (ctx.hasBody && n.toLowerCase() === "content-type") continue;
    lines.push(`    request.AddHeader(${JSON.stringify(n)}, ${JSON.stringify(v)});`);
  }
  if (ctx.hasBody) {
    if (ctx.isBinary) {
      lines.push(`    request.AddParameter(${JSON.stringify(ctx.ct || "application/octet-stream")}, System.IO.File.ReadAllBytes(${JSON.stringify(BINARY_PATH)}), ParameterType.RequestBody);`);
    } else if (ctx.bodyJson !== undefined) {
      lines.push(`    request.AddJsonBody(${JSON.stringify(ctx.bodyJson)});`);
    } else {
      lines.push(`    request.AddParameter(${JSON.stringify(ctx.ct || "text/plain")}, ${JSON.stringify(ctx.bodyText)}, ParameterType.RequestBody);`);
    }
  }
  lines.push("    var response = await client.ExecuteAsync(request);");
  lines.push("    Console.WriteLine(response.Content);");
  lines.push("  }");
  lines.push("}");
  return lines.join("\n");
}

function dartDio(ctx) {
  const lines = [
    "import 'dart:io';",
    "import 'package:dio/dio.dart';",
    "",
    "Future<void> main() async {",
    "  final dio = Dio();",
    "  final response = await dio.request(",
    `    ${JSON.stringify(ctx.url)},`,
    "    options: Options(",
    `      method: ${JSON.stringify(ctx.method)},`,
    `      headers: ${JSON.stringify(ctx.headers, null, 6).replace(/\n/g, "\n      ")},`,
    "    ),",
  ];
  if (ctx.hasBody) {
    lines.push(ctx.isBinary
      ? `    data: await File(${JSON.stringify(BINARY_PATH)}).readAsBytes(),`
      : `    data: ${jsonEmbed(ctx)},`);
  }
  lines.push("  );");
  lines.push("  print(response.data);");
  lines.push("}");
  return lines.join("\n");
}


function goNative(ctx) {
  const imports = ['"fmt"', '"io"', '"net/http"'];
  if (ctx.hasBody && ctx.isBinary) imports.push('"bytes"', '"os"');
  else if (ctx.hasBody) imports.push('"strings"');
  const lines = [
    "package main",
    "",
    "import (",
    ...imports.map((item) => "  " + item),
    ")",
    "",
    "func main() {",
    `  url := ${JSON.stringify(ctx.url)}`,
    `  method := ${JSON.stringify(ctx.method)}`,
  ];
  if (ctx.hasBody && ctx.isBinary) {
    lines.push(`  payload, err := os.ReadFile(${JSON.stringify(BINARY_PATH)})`);
    lines.push("  if err != nil { panic(err) }");
    lines.push("  body := bytes.NewReader(payload)");
    lines.push("  req, err := http.NewRequest(method, url, body)");
  } else if (ctx.hasBody) {
    lines.push(`  body := strings.NewReader(${JSON.stringify(ctx.bodyText)})`);
    lines.push("  req, err := http.NewRequest(method, url, body)");
  } else {
    lines.push("  req, err := http.NewRequest(method, url, nil)");
  }
  lines.push("  if err != nil { panic(err) }");
  for (const [name, value] of Object.entries(ctx.headers)) {
    lines.push(`  req.Header.Set(${JSON.stringify(name)}, ${JSON.stringify(value)})`);
  }
  lines.push("  client := &http.Client{}");
  lines.push("  resp, err := client.Do(req)");
  lines.push("  if err != nil { panic(err) }");
  lines.push("  defer resp.Body.Close()");
  lines.push("  data, err := io.ReadAll(resp.Body)");
  lines.push("  if err != nil { panic(err) }");
  lines.push("  fmt.Println(string(data))");
  lines.push("}");
  return lines.join("\n");
}


function javaHttpClient(ctx) {
  const lines = [
    "import java.net.URI;",
    "import java.net.http.HttpClient;",
    "import java.net.http.HttpRequest;",
    "import java.net.http.HttpResponse;",
    "import java.net.http.HttpRequest.BodyPublishers;",
    "import java.nio.charset.StandardCharsets;",
    "",
    "public class Main {",
    "  public static void main(String[] args) throws Exception {",
    "    HttpClient client = HttpClient.newHttpClient();",
    "    HttpRequest.Builder builder = HttpRequest.newBuilder().uri(URI.create(" + JSON.stringify(ctx.url) + "))",
  ];
  const pub =
    ctx.hasBody && !ctx.isBinary
      ? `BodyPublishers.ofString(${JSON.stringify(ctx.bodyText)}, StandardCharsets.UTF_8)`
      : ctx.hasBody && ctx.isBinary
      ? `BodyPublishers.ofFile(java.nio.file.Path.of(${JSON.stringify(BINARY_PATH)}))`
      : "BodyPublishers.noBody()";
  lines.push(`      .method(${JSON.stringify(ctx.method)}, ${pub});`);
  for (const [n, v] of Object.entries(ctx.headers)) {
    lines.push(`    builder.header(${JSON.stringify(n)}, ${JSON.stringify(v)});`);
  }
  lines.push("    HttpRequest request = builder.build();");
  lines.push("    HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());");
  lines.push("    System.out.println(response.statusCode());");
  lines.push("    System.out.println(response.body());");
  lines.push("  }");
  lines.push("}");
  return lines.join("\n");
}

function javaOkHttp(ctx) {
  const lines = [
    "import okhttp3.*;",
    "import java.io.IOException;",
    "",
    "public class Main {",
    "  public static void main(String[] args) throws IOException {",
    "    OkHttpClient client = new OkHttpClient();",
    `    MediaType mediaType = MediaType.parse(${JSON.stringify(ctx.ct || "application/json")});`,
  ];
  if (ctx.hasBody) {
    if (ctx.isBinary) {
      lines.push(`    RequestBody body = RequestBody.create(mediaType, java.nio.file.Files.readAllBytes(java.nio.file.Path.of(${JSON.stringify(BINARY_PATH)})));`);
    } else {
      lines.push(`    RequestBody body = RequestBody.create(mediaType, ${JSON.stringify(ctx.bodyText)});`);
    }
    lines.push(`    Request request = new Request.Builder().url(${JSON.stringify(ctx.url)}).method(${JSON.stringify(ctx.method)}, body).build();`);
  } else {
    lines.push(`    Request request = new Request.Builder().url(${JSON.stringify(ctx.url)}).method(${JSON.stringify(ctx.method)}, null).build();`);
  }
  for (const [n, v] of Object.entries(ctx.headers)) {
    lines.push(`    request = request.newBuilder().addHeader(${JSON.stringify(n)}, ${JSON.stringify(v)}).build();`);
  }
  lines.push("    try (Response response = client.newCall(request).execute()) {");
  lines.push("      System.out.println(response.body().string());");
  lines.push("    }");
  lines.push("  }");
  lines.push("}");
  return lines.join("\n");
}

function javaAsyncHttp(ctx) {
  const lines = [
    "import org.asynchttpclient.*;",
    "import java.util.concurrent.ExecutionException;",
    "",
    "public class Main {",
    "  public static void main(String[] args) throws Exception {",
    "    AsyncHttpClient client = Dsl.asyncHttpClient();",
    `    BoundRequestBuilder builder = client.prepare(${JSON.stringify(ctx.method)}, ${JSON.stringify(ctx.url)});`,
  ];
  for (const [n, v] of Object.entries(ctx.headers)) {
    lines.push(`    builder.addHeader(${JSON.stringify(n)}, ${JSON.stringify(v)});`);
  }
  if (ctx.hasBody) {
    if (ctx.isBinary) {
      lines.push(`    builder.setBody(java.nio.file.Files.readAllBytes(java.nio.file.Path.of(${JSON.stringify(BINARY_PATH)})));`);
    } else {
      lines.push(`    builder.setBody(${JSON.stringify(ctx.bodyText)});`);
    }
  }
  lines.push("    builder.execute(new AsyncCompletionHandler<Response>() {");
  lines.push("      @Override public Response onCompleted(Response response) throws Exception {");
  lines.push("        System.out.println(response.getResponseBody());");
  lines.push("        return response;");
  lines.push("      }");
  lines.push("      @Override public void onThrowable(Throwable t) { t.printStackTrace(); }");
  lines.push("    }).get();");
  lines.push("    client.close();");
  lines.push("  }");
  lines.push("}");
  return lines.join("\n");
}

function javaUnirest(ctx) {
  const lines = [
    "import kong.unirest.Unirest;",
    "import kong.unirest.HttpResponse;",
    "import java.nio.file.Files;",
    "import java.nio.file.Path;",
    "",
    "public class Main {",
    "  public static void main(String[] args) throws Exception {",
    `    var request = Unirest.request(${JSON.stringify(ctx.method)}, ${JSON.stringify(ctx.url)})`,
  ];
  for (const [name, value] of Object.entries(ctx.headers)) {
    lines.push(`      .header(${JSON.stringify(name)}, ${JSON.stringify(value)})`);
  }
  if (ctx.hasBody) {
    lines.push(ctx.isBinary
      ? `      .body(Files.readAllBytes(Path.of(${JSON.stringify(BINARY_PATH)})))`
      : `      .body(${JSON.stringify(ctx.bodyText)})`);
  }
  lines.push("      ;");
  lines.push("    HttpResponse<String> response = request.asString();");
  lines.push("    System.out.println(response.getBody());");
  lines.push("  }");
  lines.push("}");
  return lines.join("\n");
}

function kotlinOkHttp(ctx) {
  const lines = [
    "import okhttp3.*",
    "",
    "fun main() {",
    "  val client = OkHttpClient()",
    `  val mediaType = MediaType.parse(${JSON.stringify(ctx.ct || "application/json")})`,
  ];
  if (ctx.hasBody) {
    if (ctx.isBinary) {
      lines.push(`  val body = RequestBody.create(mediaType, java.nio.file.Files.readAllBytes(java.nio.file.Path.of(${JSON.stringify(BINARY_PATH)})))`);
    } else {
      lines.push(`  val body = RequestBody.create(mediaType, ${JSON.stringify(ctx.bodyText)})`);
    }
  } else {
    lines.push("  val body: RequestBody? = null");
  }
  lines.push(`  val builder = Request.Builder().url(${JSON.stringify(ctx.url)}).method(${JSON.stringify(ctx.method)}, body)`);
  for (const [name, value] of Object.entries(ctx.headers)) {
    lines.push(`  builder.addHeader(${JSON.stringify(name)}, ${JSON.stringify(value)})`);
  }
  lines.push("  val request = builder.build()");
  lines.push("  client.newCall(request).execute().use { response ->");
  lines.push("    println(response.body?.string())");
  lines.push("  }");
  lines.push("}");
  return lines.join("\n");
}


function jsAxios(ctx, target) {
  const lines = [target === "nodejs" ? "const axios = require('axios');" : "import axios from 'axios';"];
  if (ctx.hasBody && ctx.isBinary) {
    if (target === "nodejs") {
      lines.push("const fs = require('node:fs');");
      lines.push(`const data = fs.createReadStream(${JSON.stringify(BINARY_PATH)});`);
    } else {
      lines.push(`const input = document.querySelector("input[type=file]");`);
      lines.push("const data = input?.files?.[0];");
      lines.push("if (!data) throw new Error('Select the request body file');");
    }
  } else if (ctx.hasBody) {
    lines.push(`const data = ${jsonEmbed(ctx)};`);
  }
  lines.push("");
  lines.push("const config = {");
  lines.push(`  method: ${JSON.stringify(ctx.method)},`);
  lines.push(`  url: ${JSON.stringify(ctx.url)},`);
  lines.push(`  headers: ${JSON.stringify(ctx.headers, null, 2).replace(/\n/g, "\n  ")},`);
  if (ctx.hasBody) lines.push("  data");
  lines.push("};");
  lines.push("");
  lines.push("axios.request(config)");
  lines.push("  .then((response) => console.log(response.data))");
  lines.push("  .catch((error) => console.error(error));");
  return lines.join("\n");
}


function jsFetch(ctx, target) {
  const lines = [];
  if (target === "nodejs" && ctx.hasBody && ctx.isBinary) {
    lines.push("const fs = require('node:fs');");
  }
  lines.push(`const url = ${JSON.stringify(ctx.url)};`);
  if (ctx.hasBody && ctx.isBinary && target !== "nodejs") {
    lines.push('const input = document.querySelector("input[type=file]");');
    lines.push("const body = input?.files?.[0];");
    lines.push("if (!body) throw new Error('Select the request body file');");
  } else if (ctx.hasBody && ctx.isBinary) {
    lines.push(`const body = fs.readFileSync(${JSON.stringify(BINARY_PATH)});`);
  } else if (ctx.hasBody) {
    lines.push(`const body = ${JSON.stringify(ctx.bodyText)};`);
  }
  lines.push("const options = {");
  lines.push(`  method: ${JSON.stringify(ctx.method)},`);
  lines.push(`  headers: ${JSON.stringify(ctx.headers, null, 2).replace(/\n/g, "\n  ")},`);
  if (ctx.hasBody) lines.push("  body");
  lines.push("};");
  lines.push("");
  lines.push("fetch(url, options)");
  lines.push("  .then((response) => response.text())");
  lines.push("  .then((text) => console.log(text))");
  lines.push("  .catch((error) => console.error('Error:', error));");
  return lines.join("\n");
}


function jsJquery(ctx) {
  const lines = [];
  if (ctx.hasBody && ctx.isBinary) {
    lines.push('const input = document.querySelector("input[type=file]");');
    lines.push("const data = input?.files?.[0];");
    lines.push("if (!data) throw new Error('Select the request body file');");
  } else if (ctx.hasBody) {
    lines.push(`const data = ${JSON.stringify(ctx.bodyText)};`);
  }
  lines.push("$.ajax({");
  lines.push(`  url: ${JSON.stringify(ctx.url)},`);
  lines.push(`  method: ${JSON.stringify(ctx.method)},`);
  lines.push(`  headers: ${JSON.stringify(ctx.headers, null, 2).replace(/\n/g, "\n  ")},`);
  if (ctx.hasBody) {
    lines.push("  data,");
    if (ctx.isBinary) lines.push("  processData: false,");
    if (ctx.ct) lines.push(`  contentType: ${ctx.isBinary ? "false" : JSON.stringify(ctx.ct)},`);
  }
  lines.push("})");
  lines.push("  .done((response) => console.log(response))");
  lines.push("  .fail((error) => console.error(error));");
  return lines.join("\n");
}


function jsXhr(ctx) {
  const lines = ["const xhr = new XMLHttpRequest();"];
  if (ctx.hasBody && ctx.isBinary) {
    lines.push('const input = document.querySelector("input[type=file]");');
    lines.push("const body = input?.files?.[0];");
    lines.push("if (!body) throw new Error('Select the request body file');");
  }
  lines.push(`xhr.open(${JSON.stringify(ctx.method)}, ${JSON.stringify(ctx.url)});`);
  for (const [name, value] of Object.entries(ctx.headers)) {
    if (ctx.isBinary && name.toLowerCase() === "content-type") continue;
    lines.push(`xhr.setRequestHeader(${JSON.stringify(name)}, ${JSON.stringify(value)});`);
  }
  lines.push("xhr.onload = () => console.log(xhr.responseText);");
  lines.push("xhr.onerror = () => console.error('Network request failed');");
  lines.push(ctx.hasBody ? `xhr.send(${ctx.isBinary ? "body" : JSON.stringify(ctx.bodyText)});` : "xhr.send();");
  return lines.join("\n");
}


function nodeNative(ctx) {
  const u = new URL(ctx.url);
  const lib = u.protocol === "https:" ? "https" : "http";
  const lines = [
    `const ${lib} = require('node:${lib}');`,
    "const fs = require('node:fs');",
    `const url = new URL(${JSON.stringify(ctx.url)});`,
    "const options = {",
    `  method: ${JSON.stringify(ctx.method)},`,
    "  hostname: url.hostname,",
    "  port: url.port || (url.protocol === 'https:' ? 443 : 80),",
    "  path: url.pathname + url.search,",
    `  headers: ${JSON.stringify(ctx.headers, null, 2).replace(/\n/g, "\n  ")},`,
    "};",
    `const req = ${lib}.request(options, (res) => {`,
    "  const chunks = [];",
    "  res.on('data', (chunk) => chunks.push(chunk));",
    "  res.on('end', () => console.log(Buffer.concat(chunks).toString('utf8')));",
    "});",
    "req.on('error', (error) => console.error(error));",
  ];
  if (ctx.hasBody) {
    lines.push(ctx.isBinary
      ? `req.end(fs.readFileSync(${JSON.stringify(BINARY_PATH)}));`
      : `req.end(${JSON.stringify(ctx.bodyText)});`);
  } else {
    lines.push("req.end();");
  }
  return lines.join("\n");
}


function nodeRequest(ctx) {
  const lines = ["const request = require('request');"];
  if (ctx.hasBody && ctx.isBinary) lines.push("const fs = require('node:fs');");
  lines.push("");
  lines.push("request({");
  lines.push(`  method: ${JSON.stringify(ctx.method)},`);
  lines.push(`  url: ${JSON.stringify(ctx.url)},`);
  lines.push(`  headers: ${JSON.stringify(ctx.headers, null, 2).replace(/\n/g, "\n  ")},`);
  if (ctx.hasBody) {
    lines.push(ctx.isBinary
      ? `  body: fs.createReadStream(${JSON.stringify(BINARY_PATH)}),`
      : `  body: ${JSON.stringify(ctx.bodyText)},`);
  }
  lines.push("}, (error, response, body) => {");
  lines.push("  if (error) { console.error(error); return; }");
  lines.push("  console.log(body);");
  lines.push("});");
  return lines.join("\n");
}


function nodeUnirest(ctx) {
  const lines = ["const unirest = require('unirest');"];
  lines.push(`const request = unirest(${JSON.stringify(ctx.method)}, ${JSON.stringify(ctx.url)});`);
  for (const [name, value] of Object.entries(ctx.headers)) {
    lines.push(`request.headers({ ${JSON.stringify(name)}: ${JSON.stringify(value)} });`);
  }
  if (ctx.hasBody) {
    if (ctx.isBinary) {
      lines.push("const fs = require('node:fs');");
      lines.push(`request.attach('file', fs.createReadStream(${JSON.stringify(BINARY_PATH)}));`);
    } else {
      lines.push(`request.send(${JSON.stringify(ctx.bodyText)});`);
    }
  }
  lines.push("request.end((response) => console.log(response.body));");
  return lines.join("\n");
}


function phpCurl(ctx) {
  const headerArr = Object.entries(ctx.headers).map(([n, v]) => phpStr(`${n}: ${v}`));
  const lines = ["<?php"];
  lines.push("$ch = curl_init();");
  lines.push(`curl_setopt($ch, CURLOPT_URL, ${phpStr(ctx.url)});`);
  lines.push(`curl_setopt($ch, CURLOPT_CUSTOMREQUEST, ${phpStr(ctx.method)});`);
  lines.push(`curl_setopt($ch, CURLOPT_HTTPHEADER, [${headerArr.map((h) => "\n  " + h).join(",")}\n]);`);
  if (ctx.hasBody) {
    if (ctx.isBinary) {
      lines.push(`curl_setopt($ch, CURLOPT_POSTFIELDS, file_get_contents(${phpStr(BINARY_PATH)}));`);
    } else {
      lines.push(`curl_setopt($ch, CURLOPT_POSTFIELDS, ${phpStr(ctx.bodyText)});`);
    }
  }
  lines.push("curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);");
  lines.push("$response = curl_exec($ch);");
  lines.push("curl_close($ch);");
  lines.push("echo $response;");
  return lines.join("\n");
}

function phpGuzzle(ctx) {
  const lines = ["<?php", "use GuzzleHttp\\Client;", "require 'vendor/autoload.php';", ""];
  lines.push("$client = new Client();");
  lines.push("$response = $client->request(");
  lines.push(`  ${phpStr(ctx.method)},`);
  lines.push(`  ${phpStr(ctx.url)},`);
  lines.push("  [");
  lines.push(`    'headers' => [${Object.entries(ctx.headers).map(([n, v]) => "\n      " + phpStr(n) + " => " + phpStr(v)).join(",")}\n    ],`);
  if (ctx.hasBody) {
    lines.push(ctx.isBinary
      ? `    'body' => fopen(${phpStr(BINARY_PATH)}, 'rb'),`
      : `    'body' => ${phpStr(ctx.bodyText)},`);
  }
  lines.push("  ]");
  lines.push(");");
  lines.push("echo $response->getBody();");
  return lines.join("\n");
}

function pythonRequests(ctx) {
  const lines = ["import requests", ""];
  lines.push(`method = ${JSON.stringify(ctx.method)}`);
  lines.push(`url = ${JSON.stringify(ctx.url)}`);
  lines.push(`headers = ${JSON.stringify(ctx.headers)}`);
  if (ctx.hasBody) {
    if (ctx.isBinary) {
      lines.push(`with open(${JSON.stringify(BINARY_PATH)}, "rb") as f:`);
      lines.push(`    response = requests.request(method, url, headers=headers, data=f, timeout=30)`);
    } else if (ctx.bodyJson !== undefined) {
      lines.push(`payload = ${pythonLiteral(ctx.bodyJson)}`);
      lines.push(`response = requests.request(method, url, headers=headers, json=payload, timeout=30)`);
    } else {
      lines.push(`payload = ${JSON.stringify(ctx.bodyText)}`);
      lines.push(`response = requests.request(method, url, headers=headers, data=payload, timeout=30)`);
    }
  } else {
    lines.push(`response = requests.request(method, url, headers=headers, timeout=30)`);
  }
  lines.push("print(response.status_code)");
  lines.push("print(response.text)");
  return lines.join("\n");
}

function pythonHttpClient(ctx) {
  const u = new URL(ctx.url);
  const scheme = u.protocol === "https:" ? "HTTPS" : "HTTP";
  const lines = ["import http.client", "import json", ""];
  lines.push(`conn = http.client.${scheme}Connection(${JSON.stringify(u.hostname)})`);
  if (ctx.hasBody) {
    if (ctx.isBinary) {
      lines.push(`with open(${JSON.stringify(BINARY_PATH)}, "rb") as f:`);
      lines.push(`    body = f.read()`);
    } else if (ctx.bodyJson !== undefined) {
      lines.push(`body = json.dumps(${pythonLiteral(ctx.bodyJson)})`);
    } else {
      lines.push(`body = ${JSON.stringify(ctx.bodyText)}`);
    }
    lines.push(`conn.request(${JSON.stringify(ctx.method)}, ${JSON.stringify(u.path + u.search)}, body=body, headers=${JSON.stringify(ctx.headers)})`);
  } else {
    lines.push(`conn.request(${JSON.stringify(ctx.method)}, ${JSON.stringify(u.path + u.search)}, headers=${JSON.stringify(ctx.headers)})`);
  }
  lines.push("res = conn.getresponse()");
  lines.push("print(res.status)");
  lines.push("print(res.read().decode('utf-8'))");
  return lines.join("\n");
}

export function generateCode(data, index, language = "python", framework) {
  const ctx = buildContext(data, index);
  const lang = String(language).toLowerCase().trim();
  const fwList = LANGUAGE_FRAMEWORKS[lang];
  if (!fwList) {
    throw new Error(
      `Unsupported language '${language}'. Supported: ${Object.keys(LANGUAGE_FRAMEWORKS).join(", ")}`
    );
  }
  const fw = framework && fwList.includes(String(framework).toLowerCase())
    ? String(framework).toLowerCase()
    : fwList[0];

  if (ctx.isMultipart) return multipartCode(ctx, lang, fw);

  switch (`${lang}:${fw}`) {
    case "shell:curl":
      return curlSnippet(ctx);
    case "c:libcurl":
      return cLibcurl(ctx);
    case "csharp:httpclient":
      return csharpHttpClient(ctx);
    case "csharp:restsharp":
      return csharpRestSharp(ctx);
    case "dart:dio":
      return dartDio(ctx);
    case "go:native":
      return goNative(ctx);
    case "java:httpclient":
      return javaHttpClient(ctx);
    case "java:okhttp":
      return javaOkHttp(ctx);
    case "java:asynchttp":
      return javaAsyncHttp(ctx);
    case "java:unirest":
      return javaUnirest(ctx);
    case "javascript:axios":
      return jsAxios(ctx, "javascript");
    case "javascript:fetch":
      return jsFetch(ctx, "javascript");
    case "javascript:jquery":
      return jsJquery(ctx);
    case "javascript:xhr":
      return jsXhr(ctx);
    case "kotlin:okhttp":
      return kotlinOkHttp(ctx);
    case "nodejs:axios":
      return jsAxios(ctx, "nodejs");
    case "nodejs:fetch":
      return jsFetch(ctx, "nodejs");
    case "nodejs:native":
      return nodeNative(ctx);
    case "nodejs:request":
      return nodeRequest(ctx);
    case "nodejs:unirest":
      return nodeUnirest(ctx);
    case "php:curl":
      return phpCurl(ctx);
    case "php:guzzle":
      return phpGuzzle(ctx);
    case "python:requests":
      return pythonRequests(ctx);
    case "python:httpclient":
      return pythonHttpClient(ctx);
    default:
      throw new Error(`Unsupported combination: ${language}/${framework}`);
  }
}

const basename = (p) => String(p).split("/").pop() || String(p);

function mpHeadersObj(ctx) {
  const o = {};
  for (const [n, v] of Object.entries(ctx.headers)) {
    if (n.toLowerCase() === "content-type") continue;
    o[n] = v;
  }
  return o;
}

function curlFormField(f) {
  if (f.fileName) {
    let s = `${f.name}=@${f.fileName}`;
    if (f.contentType) s += `;type=${f.contentType}`;
    s += `;filename=${basename(f.fileName)}`;
    return s;
  }
  return `${f.name}=${f.value}`;
}

function curlMultipart(ctx) {
  const parts = [`curl -X ${ctx.method} ${shellQuote(ctx.url)}`];
  for (const [n, v] of Object.entries(mpHeadersObj(ctx))) {
    parts.push(`-H ${shellQuote(`${n}: ${v}`)}`);
  }
  for (const f of ctx.fields) parts.push(`-F ${shellQuote(curlFormField(f))}`);
  return parts.join(" \\\n  ");
}

function cLibcurlMultipart(ctx) {
  const lines = [
    "#include <curl/curl.h>",
    "",
    "int main(void) {",
    "  CURL *curl = curl_easy_init();",
    "  if (!curl) return 1;",
    `  curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, ${cString(ctx.method)});`,
    `  curl_easy_setopt(curl, CURLOPT_URL, ${cString(ctx.url)});`,
    "  struct curl_slist *headers = NULL;",
  ];
  for (const [name, value] of Object.entries(mpHeadersObj(ctx))) {
    lines.push(`  headers = curl_slist_append(headers, ${cString(name + ": " + value)});`);
  }
  lines.push("  curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);");
  lines.push("  curl_mime *mime = curl_mime_init(curl);");
  for (const field of ctx.fields) {
    lines.push("  curl_mimepart *part = curl_mime_addpart(mime);");
    lines.push(`  curl_mime_name(part, ${cString(field.name)});`);
    if (field.fileName) {
      lines.push(`  curl_mime_filedata(part, ${cString(field.fileName)});`);
      lines.push(`  curl_mime_filename(part, ${cString(basename(field.fileName))});`);
      if (field.contentType) lines.push(`  curl_mime_type(part, ${cString(field.contentType)});`);
    } else {
      lines.push(`  curl_mime_data(part, ${cString(field.value)}, CURL_ZERO_TERMINATED);`);
    }
  }
  lines.push("  curl_easy_setopt(curl, CURLOPT_MIMEPOST, mime);");
  lines.push("  CURLcode result = curl_easy_perform(curl);");
  lines.push("  curl_mime_free(mime);");
  lines.push("  curl_slist_free_all(headers);");
  lines.push("  curl_easy_cleanup(curl);");
  lines.push("  return result == CURLE_OK ? 0 : 1;");
  lines.push("}");
  return lines.join("\n");
}


function csharpHttpClientMultipart(ctx) {
  const lines = [
    "using System;",
    "using System.Net.Http;",
    "using System.Text;",
    "using System.Threading.Tasks;",
    "",
    "class Program {",
    "  static async Task Main() {",
    "    using var client = new HttpClient();",
    "    var request = new HttpRequestMessage(HttpMethod.Parse(" + JSON.stringify(ctx.method) + "), " + JSON.stringify(ctx.url) + ");",
  ];
  for (const [n, v] of Object.entries(mpHeadersObj(ctx))) {
    lines.push(`    request.Headers.TryAddWithoutValidation(${JSON.stringify(n)}, ${JSON.stringify(v)});`);
  }
  lines.push("    var content = new MultipartFormDataContent();");
  for (const f of ctx.fields) {
    if (f.fileName) {
      lines.push(`    content.Add(new ByteArrayContent(System.IO.File.ReadAllBytes(${JSON.stringify(f.fileName)})), ${JSON.stringify(f.name)}, ${JSON.stringify(basename(f.fileName))});`);
    } else {
      lines.push(`    content.Add(new StringContent(${JSON.stringify(f.value)}, Encoding.UTF8), ${JSON.stringify(f.name)});`);
    }
  }
  lines.push("    request.Content = content;");
  lines.push("    var response = await client.SendAsync(request);");
  lines.push("    var body = await response.Content.ReadAsStringAsync();");
  lines.push("    Console.WriteLine(body);");
  lines.push("  }");
  lines.push("}");
  return lines.join("\n");
}

function csharpRestSharpMultipart(ctx) {
  const lines = [
    "using RestSharp;",
    "using System;",
    "using System.Threading.Tasks;",
    "",
    "class Program {",
    "  static async Task Main() {",
    "    var client = new RestClient();",
    `    var request = new RestRequest(${JSON.stringify(ctx.url)}, Method.${ctx.method});`,
  ];
  for (const [n, v] of Object.entries(mpHeadersObj(ctx))) {
    lines.push(`    request.AddHeader(${JSON.stringify(n)}, ${JSON.stringify(v)});`);
  }
  for (const f of ctx.fields) {
    if (f.fileName) {
      lines.push(`    request.AddFile(${JSON.stringify(f.name)}, ${JSON.stringify(f.fileName)}, ${JSON.stringify(f.contentType || "application/octet-stream")});`);
    } else {
      lines.push(`    request.AddParameter(${JSON.stringify(f.name)}, ${JSON.stringify(f.value)});`);
    }
  }
  lines.push("    var response = await client.ExecuteAsync(request);");
  lines.push("    Console.WriteLine(response.Content);");
  lines.push("  }");
  lines.push("}");
  return lines.join("\n");
}

function dartMultipart(ctx) {
  const lines = [
    "import 'dart:io';",
    "import 'package:dio/dio.dart';",
    "import 'package:http_parser/http_parser.dart';",
    "",
    "Future<void> main() async {",
    "  final dio = Dio();",
    "  final formData = FormData.fromMap({",
  ];
  for (const field of ctx.fields) {
    if (field.fileName) {
      lines.push(`    ${JSON.stringify(field.name)}: await MultipartFile.fromFile(${JSON.stringify(field.fileName)}, filename: ${JSON.stringify(basename(field.fileName))}${field.contentType ? ", contentType: MediaType.parse(" + JSON.stringify(field.contentType) + ")" : ""}),`);
    } else {
      lines.push(`    ${JSON.stringify(field.name)}: ${JSON.stringify(field.value)},`);
    }
  }
  lines.push("  });");
  lines.push("  final response = await dio.request(");
  lines.push(`    ${JSON.stringify(ctx.url)},`);
  lines.push("    options: Options(");
  lines.push(`      method: ${JSON.stringify(ctx.method)},`);
  lines.push(`      headers: ${JSON.stringify(mpHeadersObj(ctx), null, 6).replace(/\n/g, "\n      ")},`);
  lines.push("    ),");
  lines.push("    data: formData,");
  lines.push("  );");
  lines.push("  print(response.data);");
  lines.push("}");
  return lines.join("\n");
}


function goMultipart(ctx) {
  const lines = [
    "package main",
    "",
    "import (",
    '  "bytes"',
    '  "fmt"',
    '  "io"',
    '  "mime/multipart"',
    '  "net/http"',
    '  "os"',
    ")",
    "",
    "func main() {",
    `  url := ${JSON.stringify(ctx.url)}`,
    `  method := ${JSON.stringify(ctx.method)}`,
    "  body := &bytes.Buffer{}",
    "  writer := multipart.NewWriter(body)",
  ];
  ctx.fields.forEach((field, index) => {
    if (field.fileName) {
      const fileVar = "file" + index;
      const partVar = "part" + index;
      lines.push(`  ${partVar}, err := writer.CreateFormFile(${JSON.stringify(field.name)}, ${JSON.stringify(basename(field.fileName))})`);
      lines.push("  if err != nil { panic(err) }");
      lines.push(`  ${fileVar}, err := os.Open(${JSON.stringify(field.fileName)})`);
      lines.push("  if err != nil { panic(err) }");
      lines.push(`  if _, err := io.Copy(${partVar}, ${fileVar}); err != nil { panic(err) }`);
      lines.push(`  if err := ${fileVar}.Close(); err != nil { panic(err) }`);
    } else {
      lines.push(`  if err := writer.WriteField(${JSON.stringify(field.name)}, ${JSON.stringify(field.value)}); err != nil { panic(err) }`);
    }
  });
  lines.push("  if err := writer.Close(); err != nil { panic(err) }");
  lines.push("  req, err := http.NewRequest(method, url, body)");
  lines.push("  if err != nil { panic(err) }");
  lines.push("  req.Header.Set(\"Content-Type\", writer.FormDataContentType())");
  for (const [name, value] of Object.entries(mpHeadersObj(ctx))) {
    lines.push(`  req.Header.Set(${JSON.stringify(name)}, ${JSON.stringify(value)})`);
  }
  lines.push("  client := &http.Client{}");
  lines.push("  resp, err := client.Do(req)");
  lines.push("  if err != nil { panic(err) }");
  lines.push("  defer resp.Body.Close()");
  lines.push("  data, err := io.ReadAll(resp.Body)");
  lines.push("  if err != nil { panic(err) }");
  lines.push("  fmt.Println(string(data))");
  lines.push("}");
  return lines.join("\n");
}


function javaHttpClientMultipart(ctx) {
  const boundary = "----harFormBoundary";
  const lines = [
    "import java.net.URI;",
    "import java.net.http.HttpClient;",
    "import java.net.http.HttpRequest;",
    "import java.net.http.HttpResponse;",
    "import java.nio.charset.StandardCharsets;",
    "import java.nio.file.Files;",
    "import java.nio.file.Paths;",
    "import java.io.ByteArrayOutputStream;",
    "",
    "public class Main {",
    "  public static void main(String[] args) throws Exception {",
    "    HttpClient client = HttpClient.newHttpClient();",
    `    String boundary = ${JSON.stringify(boundary)};`,
    "    ByteArrayOutputStream body = new ByteArrayOutputStream();",
  ];
  for (const field of ctx.fields) {
    if (field.fileName) {
      lines.push(`    body.write(("--" + boundary + "\\r\\nContent-Disposition: form-data; name=" + ${JSON.stringify(JSON.stringify(field.name))} + "; filename=" + ${JSON.stringify(JSON.stringify(basename(field.fileName)))} + "\\r\\nContent-Type: " + ${JSON.stringify(field.contentType || "application/octet-stream")} + "\\r\\n\\r\\n").getBytes(StandardCharsets.UTF_8));`);
      lines.push(`    Files.copy(Paths.get(${JSON.stringify(field.fileName)}), body);`);
      lines.push('    body.write("\\r\\n".getBytes(StandardCharsets.UTF_8));');
    } else {
      lines.push(`    body.write(("--" + boundary + "\\r\\nContent-Disposition: form-data; name=" + ${JSON.stringify(JSON.stringify(field.name))} + "\\r\\n\\r\\n" + ${JSON.stringify(field.value)} + "\\r\\n").getBytes(StandardCharsets.UTF_8));`);
    }
  }
  lines.push('    body.write(("--" + boundary + "--\\r\\n").getBytes(StandardCharsets.UTF_8));');
  lines.push(`    HttpRequest.Builder builder = HttpRequest.newBuilder().uri(URI.create(${JSON.stringify(ctx.url)}));`);
  lines.push(`    builder.header("Content-Type", "multipart/form-data; boundary=" + boundary);`);
  for (const [name, value] of Object.entries(mpHeadersObj(ctx))) {
    lines.push(`    builder.header(${JSON.stringify(name)}, ${JSON.stringify(value)});`);
  }
  lines.push(`    HttpRequest request = builder.method(${JSON.stringify(ctx.method)}, HttpRequest.BodyPublishers.ofByteArray(body.toByteArray())).build();`);
  lines.push("    HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());");
  lines.push("    System.out.println(response.body());");
  lines.push("  }");
  lines.push("}");
  return lines.join("\n");
}


function javaOkHttpMultipart(ctx) {
  const lines = [
    "import okhttp3.*;",
    "import java.io.IOException;",
    "import java.nio.file.Files;",
    "import java.nio.file.Paths;",
    "",
    "public class Main {",
    "  public static void main(String[] args) throws IOException {",
    "    OkHttpClient client = new OkHttpClient();",
    "    MultipartBody.Builder bodyBuilder = new MultipartBody.Builder().setType(MultipartBody.FORM);",
  ];
  for (const field of ctx.fields) {
    if (field.fileName) {
      lines.push(`    bodyBuilder.addFormDataPart(${JSON.stringify(field.name)}, ${JSON.stringify(basename(field.fileName))}, RequestBody.create(MediaType.parse(${JSON.stringify(field.contentType || "application/octet-stream")}), Files.readAllBytes(Paths.get(${JSON.stringify(field.fileName)}))));`);
    } else {
      lines.push(`    bodyBuilder.addFormDataPart(${JSON.stringify(field.name)}, ${JSON.stringify(field.value)});`);
    }
  }
  lines.push("    RequestBody body = bodyBuilder.build();");
  lines.push(`    Request.Builder requestBuilder = new Request.Builder().url(${JSON.stringify(ctx.url)}).method(${JSON.stringify(ctx.method)}, body);`);
  for (const [name, value] of Object.entries(mpHeadersObj(ctx))) {
    lines.push(`    requestBuilder.addHeader(${JSON.stringify(name)}, ${JSON.stringify(value)});`);
  }
  lines.push("    Request request = requestBuilder.build();");
  lines.push("    try (Response response = client.newCall(request).execute()) {");
  lines.push("      System.out.println(response.body().string());");
  lines.push("    }");
  lines.push("  }");
  lines.push("}");
  return lines.join("\n");
}


function javaAsyncHttpMultipart(ctx) {
  const lines = [
    "import org.asynchttpclient.*;",
    "import java.io.File;",
    "import java.util.concurrent.ExecutionException;",
    "",
    "public class Main {",
    "  public static void main(String[] args) throws Exception {",
    "    AsyncHttpClient client = Dsl.asyncHttpClient();",
    `    BoundRequestBuilder builder = client.prepare(${JSON.stringify(ctx.method)}, ${JSON.stringify(ctx.url)});`,
  ];
  for (const [n, v] of Object.entries(mpHeadersObj(ctx))) {
    lines.push(`    builder.addHeader(${JSON.stringify(n)}, ${JSON.stringify(v)});`);
  }
  for (const f of ctx.fields) {
    if (f.fileName) {
      lines.push(`    builder.addBodyPart(new FilePart(${JSON.stringify(f.name)}, new File(${JSON.stringify(f.fileName)}), ${JSON.stringify(f.contentType || "application/octet-stream")}, ${JSON.stringify(basename(f.fileName))}));`);
    } else {
      lines.push(`    builder.addBodyPart(new StringPart(${JSON.stringify(f.name)}, ${JSON.stringify(f.value)}));`);
    }
  }
  lines.push("    builder.execute(new AsyncCompletionHandler<Response>() {");
  lines.push("      @Override public Response onCompleted(Response response) throws Exception {");
  lines.push("        System.out.println(response.getResponseBody());");
  lines.push("        return response;");
  lines.push("      }");
  lines.push("      @Override public void onThrowable(Throwable t) { t.printStackTrace(); }");
  lines.push("    }).get();");
  lines.push("    client.close();");
  lines.push("  }");
  lines.push("}");
  return lines.join("\n");
}

function javaUnirestMultipart(ctx) {
  const lines = [
    "import kong.unirest.Unirest;",
    "import kong.unirest.HttpResponse;",
    "import java.io.File;",
    "",
    "public class Main {",
    "  public static void main(String[] args) {",
    `    HttpResponse<String> response = Unirest.request(${JSON.stringify(ctx.method)}, ${JSON.stringify(ctx.url)})`,
  ];
  for (const [n, v] of Object.entries(mpHeadersObj(ctx))) {
    lines.push(`      .header(${JSON.stringify(n)}, ${JSON.stringify(v)})`);
  }
  for (const f of ctx.fields) {
    if (f.fileName) {
      lines.push(`      .field(${JSON.stringify(f.name)}, new File(${JSON.stringify(f.fileName)}), ${JSON.stringify(f.contentType || "application/octet-stream")})`);
    } else {
      lines.push(`      .field(${JSON.stringify(f.name)}, ${JSON.stringify(f.value)})`);
    }
  }
  lines.push("      .asString();");
  lines.push("    System.out.println(response.getBody());");
  lines.push("  }");
  lines.push("}");
  return lines.join("\n");
}

function kotlinOkHttpMultipart(ctx) {
  const lines = [
    "import okhttp3.*",
    "import java.nio.file.Files",
    "import java.nio.file.Paths",
    "",
    "fun main() {",
    "  val client = OkHttpClient()",
    "  val bodyBuilder = MultipartBody.Builder().setType(MultipartBody.FORM)",
  ];
  for (const field of ctx.fields) {
    if (field.fileName) {
      lines.push(`  bodyBuilder.addFormDataPart(${JSON.stringify(field.name)}, ${JSON.stringify(basename(field.fileName))}, RequestBody.create(MediaType.parse(${JSON.stringify(field.contentType || "application/octet-stream")}), Files.readAllBytes(Paths.get(${JSON.stringify(field.fileName)}))))`);
    } else {
      lines.push(`  bodyBuilder.addFormDataPart(${JSON.stringify(field.name)}, ${JSON.stringify(field.value)})`);
    }
  }
  lines.push("  val body = bodyBuilder.build()");
  lines.push(`  val requestBuilder = Request.Builder().url(${JSON.stringify(ctx.url)}).method(${JSON.stringify(ctx.method)}, body)`);
  for (const [name, value] of Object.entries(mpHeadersObj(ctx))) {
    lines.push(`  requestBuilder.addHeader(${JSON.stringify(name)}, ${JSON.stringify(value)})`);
  }
  lines.push("  val request = requestBuilder.build()");
  lines.push("  client.newCall(request).execute().use { response ->");
  lines.push("    println(response.body?.string())");
  lines.push("  }");
  lines.push("}");
  return lines.join("\n");
}


function jsAxiosMultipart(ctx, target) {
  const lines = [];
  if (target === "nodejs") {
    lines.push("const axios = require('axios');");
    lines.push("const FormData = require('form-data');");
    lines.push("const fs = require('node:fs');");
    lines.push("");
    lines.push("const data = new FormData();");
    for (const field of ctx.fields) {
      if (field.fileName) {
        lines.push(`data.append(${JSON.stringify(field.name)}, fs.createReadStream(${JSON.stringify(field.fileName)}), { filename: ${JSON.stringify(basename(field.fileName))}${field.contentType ? ", contentType: " + JSON.stringify(field.contentType) : ""} });`);
      } else {
        lines.push(`data.append(${JSON.stringify(field.name)}, ${JSON.stringify(field.value)});`);
      }
    }
    lines.push("");
    lines.push("const config = {");
    lines.push(`  method: ${JSON.stringify(ctx.method)},`);
    lines.push(`  url: ${JSON.stringify(ctx.url)},`);
    lines.push(`  headers: { ...data.getHeaders(), ...${JSON.stringify(mpHeadersObj(ctx))} },`);
    lines.push("  data");
    lines.push("};");
  } else {
    lines.push("import axios from 'axios';");
    lines.push("");
    lines.push("const data = new FormData();");
    ctx.fields.forEach((field, index) => {
      if (field.fileName) {
        const fileVar = "file" + index;
        lines.push(`const input${index} = document.querySelector('input[type="file"][name="' + CSS.escape(${JSON.stringify(field.name)}) + '"]');`);
        lines.push(`const ${fileVar} = input${index}?.files?.[0];`);
        lines.push(`if (!${fileVar}) throw new Error(${JSON.stringify("Select the file for field " + field.name)});`);
        lines.push(`data.append(${JSON.stringify(field.name)}, ${fileVar}, ${JSON.stringify(basename(field.fileName))});`);
      } else {
        lines.push(`data.append(${JSON.stringify(field.name)}, ${JSON.stringify(field.value)});`);
      }
    });
    lines.push("");
    lines.push("const config = {");
    lines.push(`  method: ${JSON.stringify(ctx.method)},`);
    lines.push(`  url: ${JSON.stringify(ctx.url)},`);
    lines.push(`  headers: ${JSON.stringify(mpHeadersObj(ctx), null, 2).replace(/\n/g, "\n  ")},`);
    lines.push("  data");
    lines.push("};");
  }
  lines.push("");
  lines.push("axios.request(config)");
  lines.push("  .then((response) => console.log(response.data))");
  lines.push("  .catch((error) => console.error(error));");
  return lines.join("\n");
}


function jsFetchMultipart(ctx, target) {
  const lines = [];
  if (target === "nodejs") lines.push("const fs = require('node:fs');");
  lines.push("const form = new FormData();");
  ctx.fields.forEach((field, index) => {
    if (field.fileName && target === "nodejs") {
      lines.push(`form.append(${JSON.stringify(field.name)}, new Blob([fs.readFileSync(${JSON.stringify(field.fileName)})], { type: ${JSON.stringify(field.contentType || "application/octet-stream")} }), ${JSON.stringify(basename(field.fileName))});`);
    } else if (field.fileName) {
      const fileVar = "file" + index;
      lines.push(`const input${index} = document.querySelector("input[type=file][name=" + CSS.escape(${JSON.stringify(field.name)}) + "]");`);
      lines.push(`const ${fileVar} = input${index}?.files?.[0];`);
      lines.push(`if (!${fileVar}) throw new Error(${JSON.stringify("Select the file for field " + field.name)});`);
      lines.push(`form.append(${JSON.stringify(field.name)}, ${fileVar}, ${JSON.stringify(basename(field.fileName))});`);
    } else {
      lines.push(`form.append(${JSON.stringify(field.name)}, ${JSON.stringify(field.value)});`);
    }
  });
  lines.push("");
  lines.push(`const url = ${JSON.stringify(ctx.url)};`);
  lines.push("const options = {");
  lines.push(`  method: ${JSON.stringify(ctx.method)},`);
  lines.push(`  headers: ${JSON.stringify(mpHeadersObj(ctx), null, 2).replace(/\n/g, "\n  ")},`);
  lines.push("  body: form");
  lines.push("};");
  lines.push("");
  lines.push("fetch(url, options)");
  lines.push("  .then((response) => response.text())");
  lines.push("  .then((text) => console.log(text))");
  lines.push("  .catch((error) => console.error('Error:', error));");
  return lines.join("\n");
}


function jsJqueryMultipart(ctx) {
  const lines = ["const form = new FormData();"];
  ctx.fields.forEach((field, index) => {
    if (field.fileName) {
      const fileVar = "file" + index;
      lines.push(`const input${index} = document.querySelector('input[type="file"][name="' + CSS.escape(${JSON.stringify(field.name)}) + '"]');`);
      lines.push(`const ${fileVar} = input${index}?.files?.[0];`);
      lines.push(`if (!${fileVar}) throw new Error(${JSON.stringify("Select the file for field " + field.name)});`);
      lines.push(`form.append(${JSON.stringify(field.name)}, ${fileVar}, ${JSON.stringify(basename(field.fileName))});`);
    } else {
      lines.push(`form.append(${JSON.stringify(field.name)}, ${JSON.stringify(field.value)});`);
    }
  });
  lines.push("$.ajax({");
  lines.push(`  url: ${JSON.stringify(ctx.url)},`);
  lines.push(`  method: ${JSON.stringify(ctx.method)},`);
  lines.push(`  headers: ${JSON.stringify(mpHeadersObj(ctx), null, 2).replace(/\n/g, "\n  ")},`);
  lines.push("  data: form,");
  lines.push("  processData: false,");
  lines.push("  contentType: false");
  lines.push("})");
  lines.push("  .done((data) => console.log(data))");
  lines.push("  .fail((error) => console.error(error));");
  return lines.join("\n");
}


function jsXhrMultipart(ctx) {
  const lines = ["const xhr = new XMLHttpRequest();", "const form = new FormData();"];
  ctx.fields.forEach((field, index) => {
    if (field.fileName) {
      const fileVar = "file" + index;
      lines.push(`const input${index} = document.querySelector("input[type=file][name=" + CSS.escape(${JSON.stringify(field.name)}) + "]");`);
      lines.push(`const ${fileVar} = input${index}?.files?.[0];`);
      lines.push(`if (!${fileVar}) throw new Error(${JSON.stringify("Select the file for field " + field.name)});`);
      lines.push(`form.append(${JSON.stringify(field.name)}, ${fileVar}, ${JSON.stringify(basename(field.fileName))});`);
    } else {
      lines.push(`form.append(${JSON.stringify(field.name)}, ${JSON.stringify(field.value)});`);
    }
  });
  lines.push(`xhr.open(${JSON.stringify(ctx.method)}, ${JSON.stringify(ctx.url)});`);
  for (const [name, value] of Object.entries(mpHeadersObj(ctx))) {
    lines.push(`xhr.setRequestHeader(${JSON.stringify(name)}, ${JSON.stringify(value)});`);
  }
  lines.push("xhr.onload = () => console.log(xhr.responseText);");
  lines.push("xhr.onerror = () => console.error('Network request failed');");
  lines.push("xhr.send(form);");
  return lines.join("\n");
}


function nodeNativeMultipart(ctx) {
  const boundary = "----harFormBoundary";
  const lines = [
    "const http = require('node:http');",
    "const https = require('node:https');",
    "const fs = require('node:fs');",
    `const url = new URL(${JSON.stringify(ctx.url)});`,
    `const boundary = ${JSON.stringify(boundary)};`,
    "const chunks = [];",
    "const addText = (value) => chunks.push(Buffer.from(value, 'utf8'));",
  ];
  for (const field of ctx.fields) {
    if (field.fileName) {
      lines.push(`addText("--" + boundary + "\\r\\nContent-Disposition: form-data; name=${QESC}${field.name}${QESC}; filename=${QESC}${basename(field.fileName)}${QESC}\\r\\nContent-Type: ${field.contentType || "application/octet-stream"}\\r\\n\\r\\n");`);
      lines.push(`chunks.push(fs.readFileSync(${JSON.stringify(field.fileName)}));`);
    } else {
      lines.push(`addText("--" + boundary + "\\r\\nContent-Disposition: form-data; name=${QESC}${field.name}${QESC}\\r\\n\\r\\n" + ${JSON.stringify(field.value)});`);
    }
    lines.push("addText('\\r\\n');");
  }
  lines.push('addText("--" + boundary + "--\\r\\n");');
  lines.push("const body = Buffer.concat(chunks);");
  lines.push("const options = {");
  lines.push(`  method: ${JSON.stringify(ctx.method)},`);
  lines.push("  hostname: url.hostname,");
  lines.push("  port: url.port || (url.protocol === 'https:' ? 443 : 80),");
  lines.push("  path: url.pathname + url.search,");
  lines.push(`  headers: ${JSON.stringify({ ...mpHeadersObj(ctx), "Content-Type": "multipart/form-data; boundary=" + boundary }, null, 2).replace(/\n/g, "\n  ")},`);
  lines.push("};");
  lines.push("const request = (url.protocol === 'https:' ? https : http).request(options, (response) => {");
  lines.push("  const chunks = [];");
  lines.push("  response.on('data', (chunk) => chunks.push(chunk));");
  lines.push("  response.on('end', () => console.log(Buffer.concat(chunks).toString('utf8')));");
  lines.push("});");
  lines.push("request.on('error', (error) => console.error(error));");
  lines.push("request.end(body);");
  return lines.join("\n");
}


function nodeRequestMultipart(ctx) {
  const lines = ["const request = require('request');", "const fs = require('fs');", ""];
  lines.push("request({");
  lines.push(`  method: ${JSON.stringify(ctx.method)},`);
  lines.push(`  url: ${JSON.stringify(ctx.url)},`);
  lines.push(`  headers: ${JSON.stringify(mpHeadersObj(ctx), null, 2).replace(/\n/g, "\n  ")},`);
  lines.push("  formData: {");
  for (const f of ctx.fields) {
    if (f.fileName) {
      lines.push(`    ${JSON.stringify(f.name)}: fs.createReadStream(${JSON.stringify(f.fileName)}),`);
    } else {
      lines.push(`    ${JSON.stringify(f.name)}: ${JSON.stringify(f.value)},`);
    }
  }
  lines.push("  },");
  lines.push("}, (error, response, body) => {");
  lines.push("  if (error) { console.error(error); return; }");
  lines.push("  console.log(body);");
  lines.push("});");
  return lines.join("\n");
}

function nodeUnirestMultipart(ctx) {
  const lines = ["const unirest = require('unirest');"];
  lines.push(`const request = unirest(${JSON.stringify(ctx.method)}, ${JSON.stringify(ctx.url)});`);
  for (const [name, value] of Object.entries(mpHeadersObj(ctx))) {
    lines.push(`request.headers({ ${JSON.stringify(name)}: ${JSON.stringify(value)} });`);
  }
  for (const field of ctx.fields) {
    if (field.fileName) {
      lines.push(`request.attach(${JSON.stringify(field.name)}, ${JSON.stringify(field.fileName)}, ${JSON.stringify(basename(field.fileName))});`);
    } else {
      lines.push(`request.field(${JSON.stringify(field.name)}, ${JSON.stringify(field.value)});`);
    }
  }
  lines.push("request.end((response) => console.log(response.body));");
  return lines.join("\n");
}


function phpCurlMultipart(ctx) {
  const fields = ctx.fields.map((f) =>
    f.fileName
      ? `${JSON.stringify(f.name)} => new CURLFile(${phpStr(f.fileName)}, ${phpStr(f.contentType || "application/octet-stream")}, ${phpStr(basename(f.fileName))})`
      : `${JSON.stringify(f.name)} => ${phpStr(f.value)}`
  );
  const lines = ["<?php"];
  lines.push("$ch = curl_init();");
  lines.push(`curl_setopt($ch, CURLOPT_URL, ${phpStr(ctx.url)});`);
  lines.push(`curl_setopt($ch, CURLOPT_CUSTOMREQUEST, ${phpStr(ctx.method)});`);
  lines.push(`curl_setopt($ch, CURLOPT_HTTPHEADER, [${Object.entries(mpHeadersObj(ctx)).map(([n, v]) => "\n  " + phpStr(`${n}: ${v}`)).join(",")}\n]);`);
  lines.push(`curl_setopt($ch, CURLOPT_POSTFIELDS, [${fields.map((f) => "\n  " + f).join(",")}\n]);`);
  lines.push("curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);");
  lines.push("$response = curl_exec($ch);");
  lines.push("curl_close($ch);");
  lines.push("echo $response;");
  return lines.join("\n");
}

function phpGuzzleMultipart(ctx) {
  const lines = [
    "<?php",
    "use GuzzleHttp\\Client;",
    "require 'vendor/autoload.php';",
    "",
    "$client = new Client();",
  ];
  const multipart = ctx.fields.map((field) => {
    const values = [
      "'name' => " + phpStr(field.name),
      field.fileName
        ? "'contents' => fopen(" + phpStr(field.fileName) + ", 'rb')"
        : "'contents' => " + phpStr(field.value),
    ];
    if (field.fileName) {
      values.push("'filename' => " + phpStr(basename(field.fileName)));
      values.push("'headers' => ['Content-Type' => " + phpStr(field.contentType || "application/octet-stream") + "]");
    }
    return "[" + values.join(", ") + "]";
  });
  lines.push("$response = $client->request(");
  lines.push(`  ${phpStr(ctx.method)},`);
  lines.push(`  ${phpStr(ctx.url)},`);
  lines.push("  [");
  const headers = Object.entries(mpHeadersObj(ctx)).map(([name, value]) =>
    phpStr(name) + " => " + phpStr(value)
  );
  lines.push("    'headers' => [" + headers.join(", ") + "],");
  lines.push("    'multipart' => [" + multipart.join(", ") + "],");
  lines.push("  ]");
  lines.push(");");
  lines.push("echo $response->getBody();");
  return lines.join("\n");
}


function pythonRequestsMultipart(ctx) {
  const lines = [
    "import requests",
    "from contextlib import ExitStack",
    "",
    `method = ${JSON.stringify(ctx.method)}`,
    `url = ${JSON.stringify(ctx.url)}`,
    `headers = ${pythonLiteral(mpHeadersObj(ctx))}`,
    "data = {}",
    "files = []",
    "with ExitStack() as stack:",
  ];
  for (const field of ctx.fields) {
    if (field.fileName) {
      lines.push(`    files.append((${pythonLiteral(field.name)}, (${pythonLiteral(basename(field.fileName))}, stack.enter_context(open(${pythonLiteral(field.fileName)}, "rb")), ${pythonLiteral(field.contentType || "application/octet-stream")})))`);
    } else {
      lines.push(`    data[${pythonLiteral(field.name)}] = ${pythonLiteral(field.value)}`);
    }
  }
  lines.push("    response = requests.request(method, url, headers=headers, data=data, files=files, timeout=30)");
  lines.push("    print(response.status_code)");
  lines.push("    print(response.text)");
  return lines.join("\n");
}


function pythonHttpClientMultipart(ctx) {
  const u = new URL(ctx.url);
  const boundary = "----harFormBoundary";
  const connection = u.protocol === "https:" ? "HTTPSConnection" : "HTTPConnection";
  const lines = ["import http.client", ""];
  lines.push(`conn = http.client.${connection}(${JSON.stringify(u.hostname)}, ${u.port ? u.port : "None"})`);
  lines.push("body = bytearray()");
  lines.push(`boundary = ${JSON.stringify(boundary)}`);
  for (const field of ctx.fields) {
    if (field.fileName) {
      lines.push(`body.extend(("--" + boundary + "\\r\\nContent-Disposition: form-data; name=" + ${JSON.stringify(JSON.stringify(field.name))} + "; filename=" + ${JSON.stringify(JSON.stringify(basename(field.fileName)))} + "\\r\\nContent-Type: " + ${JSON.stringify(field.contentType || "application/octet-stream")} + "\\r\\n\\r\\n").encode())`);
      lines.push(`with open(${JSON.stringify(field.fileName)}, "rb") as file:`);
      lines.push("    body.extend(file.read())");
    } else {
      lines.push(`body.extend(("--" + boundary + "\\r\\nContent-Disposition: form-data; name=" + ${JSON.stringify(JSON.stringify(field.name))} + "\\r\\n\\r\\n" + ${JSON.stringify(field.value)}).encode())`);
    }
    lines.push('body.extend(b"\\r\\n")');
  }
  lines.push('body.extend(("--" + boundary + "--\\r\\n").encode())');
  lines.push(`headers = {**${JSON.stringify(mpHeadersObj(ctx))}, "Content-Type": "multipart/form-data; boundary=" + boundary}`);
  lines.push(`conn.request(${JSON.stringify(ctx.method)}, ${JSON.stringify(u.pathname + u.search)}, body=bytes(body), headers=headers)`);
  lines.push("response = conn.getresponse()");
  lines.push("print(response.status)");
  lines.push("print(response.read().decode('utf-8', errors='replace'))");
  return lines.join("\n");
}


function multipartCode(ctx, lang, fw) {
  switch (`${lang}:${fw}`) {
    case "php:curl":
      return phpCurlMultipart(ctx);
    case "php:guzzle":
      return phpGuzzleMultipart(ctx);
    case "python:requests":
      return pythonRequestsMultipart(ctx);
    case "python:httpclient":
      return pythonHttpClientMultipart(ctx);
    case "shell:curl":
      return curlMultipart(ctx);
    case "c:libcurl":
      return cLibcurlMultipart(ctx);
    case "csharp:httpclient":
      return csharpHttpClientMultipart(ctx);
    case "csharp:restsharp":
      return csharpRestSharpMultipart(ctx);
    case "dart:dio":
      return dartMultipart(ctx);
    case "go:native":
      return goMultipart(ctx);
    case "java:httpclient":
      return javaHttpClientMultipart(ctx);
    case "java:okhttp":
      return javaOkHttpMultipart(ctx);
    case "java:asynchttp":
      return javaAsyncHttpMultipart(ctx);
    case "java:unirest":
      return javaUnirestMultipart(ctx);
    case "javascript:axios":
      return jsAxiosMultipart(ctx, "javascript");
    case "javascript:fetch":
      return jsFetchMultipart(ctx, "javascript");
    case "javascript:jquery":
      return jsJqueryMultipart(ctx);
    case "javascript:xhr":
      return jsXhrMultipart(ctx);
    case "kotlin:okhttp":
      return kotlinOkHttpMultipart(ctx);
    case "nodejs:axios":
      return jsAxiosMultipart(ctx, "nodejs");
    case "nodejs:fetch":
      return jsFetchMultipart(ctx, "nodejs");
    case "nodejs:native":
      return nodeNativeMultipart(ctx);
    case "nodejs:request":
      return nodeRequestMultipart(ctx);
    case "nodejs:unirest":
      return nodeUnirestMultipart(ctx);
    default:
      throw new Error(`Unsupported combination: ${lang}/${fw}`);
  }
}
