# har-mcp

A professional [MCP](https://modelcontextprotocol.io) server for analyzing
**HAR (HTTP Archive)** network captures. Point an AI agent at a `.har` file and
let it extract endpoints, detect GraphQL, hunt leaked secrets, group traffic by
domain, surface web issues, export cURL/Postman, compare captures, and generate
reports.

## Install / Run

```bash
# via npx (no install)
npx har-mcp

# or globally
npm install -g har-mcp
har-mcp
```

The server speaks MCP over stdio, so it works with Claude Desktop, VS Code,
Cursor, and any MCP-compatible client.

## Tools

| Tool | Purpose |
| --- | --- |
| `har_summary` | Quick overview of a HAR file |
| `list_requests` | List requests (method, URL, status, size, time) |
| `find_headers` | Search headers by name |
| `find_cookies` | List cookies, optionally by name |
| `search_requests` | Keyword search across URL / request body / response body / raw entry |
| `get_domains` | List all domains with request counts |
| `analyze_api` | API surface of one domain: endpoints, statuses, auth, JSON body structure |
| `extract_endpoints` | Cluster unique API endpoints (IDs normalized to `:id`) |
| `detect_graphql` | Detect GraphQL operations and errors |
| `find_secrets` | Hunt Bearer/JWT/API keys (values masked) |
| `group_by_domain` | Group traffic by domain with stats |
| `detect_issues` | Find 4xx/5xx, redirects, CORS, cache, mixed content, missing security headers, large/slow responses |
| `to_curl` | Convert a captured HTTP request into a curl command |
| `generate_code` | Code snippets for 11 languages: C (libcurl), C# (HttpClient/RestSharp), Dart (Dio), Go (native), Java (AsyncHttp/HttpClient/OkHttp/Unirest), JS (axios/fetch/jquery/xhr), Kotlin (OkHttp), Node (axios/fetch/native/request/unirest), PHP (curl/guzzle), Python (http.client/Requests), shell (curl). Handles JSON, raw text, **binary** (file placeholder) and **multipart/form-data** (FormData / files) bodies |
| `group_by_host` | Group requests by `host:port` (e.g. `api.example.com:443`) with counts |
| `delete_host_requests` | Remove all requests for a host and write a `.bak` backup first |
| `get_request` | Full request detail: **summary** (url, status, method, protocol, remote address, keepalive, stream, content-type, proxy) + **Raw**, **Query**, **Body**, **Headers**, **Cookies** (request/response) |
| `find_duplicates` | Find duplicate (method+URL) requests |
| `export_postman` | Export a Postman Collection (v2.1) |
| `generate_report` | Markdown/HTML analysis report |
| `compare_har` | Diff two HAR captures (before/after) |

### Filtering & search

`list_requests`, `group_by_host`, and `search_requests` accept filters:
- `session`: `http` | `https` | `websocket` | `sse`
- `protocol`: `http1` | `http2` | `http3`
- `mime`: `json` | `xml` | `text` | `html` | `js` | `image` | `media` | `binary`
- `code`: `1xx` | `2xx` | `3xx` | `4xx` | `5xx`

`search_requests` also supports `case_sensitive` (Aa) and `regex` (`.*`) modes.


## License

MIT
