import { findSecrets, findCookies, extractJsonStructure } from "./analyze.js";
import {
  getEntries,
  urlOf,
  methodOf,
  domainOf,
  pathOf,
  responseBody,
  postBody,
  requestHeaders,
  responseHeaders,
  statusOf,
} from "./har.js";

const ID_SEGMENT = /^(?:0|[1-9]\d*)$|^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$|^(?:[0-9a-f]{16,})$/i;

function normalizePath(path) {
  return path.split("/").map((segment) => ID_SEGMENT.test(segment) ? ":id" : segment).join("/");
}

function endpointKey(entry) {
  return `${methodOf(entry)} ${domainOf(urlOf(entry))} ${normalizePath(pathOf(urlOf(entry)))}`;
}

function collectEndpoints(data) {
  const endpoints = new Map();
  for (const entry of getEntries(data)) {
    const key = endpointKey(entry);
    if (!endpoints.has(key)) {
      endpoints.set(key, {
        method: methodOf(entry),
        domain: domainOf(urlOf(entry)),
        path: normalizePath(pathOf(urlOf(entry))),
        entries: [],
        statuses: {},
      });
    }
    const endpoint = endpoints.get(key);
    endpoint.entries.push(entry);
    const status = statusOf(entry);
    endpoint.statuses[status] = (endpoint.statuses[status] || 0) + 1;
  }
  return endpoints;
}

function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.keys(value).sort().map((key) => [key, canonical(value[key])]));
  }
  return value;
}

function uniqueValues(values) {
  return [...new Set(values.map((value) => JSON.stringify(canonical(value))))].sort();
}

function headerValues(entries, side) {
  const read = side === "request" ? requestHeaders : responseHeaders;
  return uniqueValues(entries.flatMap((entry) => read(entry).map((header) => [
    String(header.name || "").toLowerCase(),
    String(header.value ?? ""),
  ])));
}

function bodyStructures(entries, side) {
  const read = side === "request" ? postBody : responseBody;
  return uniqueValues(entries.map((entry) => {
    const body = read(entry);
    if (body == null) return null;
    try {
      return extractJsonStructure(JSON.parse(body), 5);
    } catch {
      return { type: "text", value: body };
    }
  }));
}

function errorCount(statuses) {
  return Object.entries(statuses).reduce((total, [status, count]) => total + (Number(status) >= 400 ? count : 0), 0);
}

function statusChanges(before, after) {
  const codes = new Set([...Object.keys(before), ...Object.keys(after)]);
  return Object.fromEntries([...codes].sort((a, b) => Number(a) - Number(b)).map((code) => [
    code,
    { before: before[code] || 0, after: after[code] || 0 },
  ]).filter(([, counts]) => counts.before !== counts.after));
}

export function compareHar(dataA, dataB) {
  const aMap = collectEndpoints(dataA);
  const bMap = collectEndpoints(dataB);
  const addedEndpoints = [];
  const removedEndpoints = [];
  const changedEndpoints = [];

  for (const [key, after] of bMap) {
    if (!aMap.has(key)) {
      addedEndpoints.push({
        method: after.method,
        domain: after.domain,
        path: after.path,
        count: after.entries.length,
        statuses: after.statuses,
      });
      continue;
    }
    const before = aMap.get(key);
    const beforeRequestHeaders = headerValues(before.entries, "request");
    const afterRequestHeaders = headerValues(after.entries, "request");
    const beforeResponseHeaders = headerValues(before.entries, "response");
    const afterResponseHeaders = headerValues(after.entries, "response");
    const beforeRequestBodies = bodyStructures(before.entries, "request");
    const afterRequestBodies = bodyStructures(after.entries, "request");
    const beforeResponseBodies = bodyStructures(before.entries, "response");
    const afterResponseBodies = bodyStructures(after.entries, "response");
    const changedStatuses = statusChanges(before.statuses, after.statuses);
    const requestHeadersChanged = JSON.stringify(beforeRequestHeaders) !== JSON.stringify(afterRequestHeaders);
    const responseHeadersChanged = JSON.stringify(beforeResponseHeaders) !== JSON.stringify(afterResponseHeaders);
    const requestBodyChanged = JSON.stringify(beforeRequestBodies) !== JSON.stringify(afterRequestBodies);
    const responseBodyChanged = JSON.stringify(beforeResponseBodies) !== JSON.stringify(afterResponseBodies);
    const beforeErrors = errorCount(before.statuses);
    const afterErrors = errorCount(after.statuses);
    if (
      before.entries.length !== after.entries.length ||
      beforeErrors !== afterErrors ||
      Object.keys(changedStatuses).length ||
      requestHeadersChanged ||
      responseHeadersChanged ||
      requestBodyChanged ||
      responseBodyChanged
    ) {
      changedEndpoints.push({
        method: before.method,
        domain: before.domain,
        path: before.path,
        before: { count: before.entries.length, errors: beforeErrors, statuses: before.statuses },
        after: { count: after.entries.length, errors: afterErrors, statuses: after.statuses },
        changedStatuses,
        requestHeadersChanged,
        responseHeadersChanged,
        requestBodyChanged,
        responseBodyChanged,
      });
    }
  }

  for (const [key, before] of aMap) {
    if (bMap.has(key)) continue;
    removedEndpoints.push({
      method: before.method,
      domain: before.domain,
      path: before.path,
      count: before.entries.length,
      statuses: before.statuses,
    });
  }

  const secretsA = new Set(findSecrets(dataA).secrets.map((secret) => `${secret.type}|${secret.value}`));
  const newSecrets = findSecrets(dataB).secrets.filter((secret) => !secretsA.has(`${secret.type}|${secret.value}`));
  const cookiesA = new Set(findCookies(dataA).matches.map((cookie) => `${cookie.name}=${cookie.value}`));
  const newCookies = findCookies(dataB).matches.filter((cookie) => !cookiesA.has(`${cookie.name}=${cookie.value}`));

  return {
    summary: {
      requestsA: getEntries(dataA).length,
      requestsB: getEntries(dataB).length,
      endpointsA: aMap.size,
      endpointsB: bMap.size,
    },
    added: addedEndpoints.length,
    removed: removedEndpoints.length,
    changed: changedEndpoints.length,
    addedEndpoints,
    removedEndpoints,
    changedEndpoints,
    newSecrets,
    newCookies: newCookies.slice(0, 50).map((cookie) => ({
      name: cookie.name,
      value: cookie.value,
      domain: cookie.domain,
      url: cookie.url,
    })),
  };
}
