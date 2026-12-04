import {
  extractEndpoints,
  findSecrets,
  findCookies,
  extractJsonStructure,
} from "./analyze.js";
import {
  getEntries,
  urlOf,
  methodOf,
  domainOf,
  pathOf,
  postBody,
  responseBody,
  statusOf,
  requestHeaders,
  responseHeaders,
} from "./har.js";

const ID_SEGMENT = /^(?:0|[1-9]\d*)$|^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$|^(?:[0-9a-f]{16,})$/i;

function normalizePath(path) {
  return String(path || "")
    .split("/")
    .map((segment) => (ID_SEGMENT.test(segment) ? ":id" : segment))
    .join("/");
}

function endpointKey(method, domain, path) {
  return JSON.stringify([method, domain, path]);
}

function endpointMap(data) {
  const { allEndpoints } = extractEndpoints(data);
  return new Map(allEndpoints.map((endpoint) => [
    endpointKey(endpoint.method, endpoint.domain, endpoint.path),
    endpoint,
  ]));
}

function endpointEntries(data, endpoint) {
  return getEntries(data).filter((entry) => {
    if (!entry) return false;
    return methodOf(entry) === endpoint.method &&
      domainOf(urlOf(entry)) === endpoint.domain &&
      normalizePath(pathOf(urlOf(entry))) === endpoint.path;
  });
}

function errorCount(endpoint) {
  return Object.entries(endpoint.statuses || {}).reduce(
    (count, [status, requests]) => count + (Number(status) >= 400 ? Number(requests) : 0),
    0
  );
}

function safeParse(text) {
  if (text == null) return undefined;
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

function bodyStructures(entries, getBody) {
  const structures = new Set();
  for (const entry of entries) {
    const body = getBody(entry);
    if (body == null || body === "") continue;
    structures.add(JSON.stringify(extractJsonStructure(safeParse(body), 5)));
  }
  return [...structures].sort();
}

function headerValues(entries, side) {
  const values = new Set();
  for (const entry of entries) {
    const headers = side === "response" ? responseHeaders(entry) : requestHeaders(entry);
    for (const header of headers) {
      values.add(JSON.stringify([
        String(header?.name || "").toLowerCase(),
        String(header?.value ?? ""),
      ]));
    }
  }
  return [...values].sort();
}

function sameValue(a, b) {
  return JSON.stringify(a) === JSON.stringify(b);
}

function compareEndpoint(dataA, dataB, endpointA, endpointB) {
  const entriesA = endpointEntries(dataA, endpointA);
  const entriesB = endpointEntries(dataB, endpointB);
  const requestChanged = !sameValue(
    bodyStructures(entriesA, postBody),
    bodyStructures(entriesB, postBody)
  );
  const responseChanged = !sameValue(
    bodyStructures(entriesA, responseBody),
    bodyStructures(entriesB, responseBody)
  );
  const requestHeadersChanged = !sameValue(
    headerValues(entriesA, "request"),
    headerValues(entriesB, "request")
  );
  const responseHeadersChanged = !sameValue(
    headerValues(entriesA, "response"),
    headerValues(entriesB, "response")
  );
  const statusesChanged = !sameValue(endpointA.statuses, endpointB.statuses);

  return {
    before: {
      count: endpointA.count,
      errors: errorCount(endpointA),
      statuses: endpointA.statuses,
    },
    after: {
      count: endpointB.count,
      errors: errorCount(endpointB),
      statuses: endpointB.statuses,
    },
    requestChanged,
    responseChanged,
    requestHeadersChanged,
    responseHeadersChanged,
    headersChanged: requestHeadersChanged || responseHeadersChanged,
    statusesChanged,
    sampleBefore: endpointA.sampleUrl,
    sampleAfter: endpointB.sampleUrl,
  };
}

export function compareHar(dataA, dataB) {
  const aMap = endpointMap(dataA);
  const bMap = endpointMap(dataB);
  const addedEndpoints = [];
  const removedEndpoints = [];
  const changedEndpoints = [];

  for (const [key, endpoint] of bMap) {
    if (!aMap.has(key)) {
      addedEndpoints.push({
        method: endpoint.method,
        domain: endpoint.domain,
        path: endpoint.path,
        count: endpoint.count,
        statuses: endpoint.statuses,
        sampleUrl: endpoint.sampleUrl,
      });
    }
  }

  for (const [key, endpoint] of aMap) {
    if (!bMap.has(key)) {
      removedEndpoints.push({
        method: endpoint.method,
        domain: endpoint.domain,
        path: endpoint.path,
        count: endpoint.count,
        statuses: endpoint.statuses,
        sampleUrl: endpoint.sampleUrl,
      });
      continue;
    }

    const after = bMap.get(key);
    const changes = compareEndpoint(dataA, dataB, endpoint, after);
    const changed = endpoint.count !== after.count ||
      changes.errors !== undefined ||
      changes.requestChanged ||
      changes.responseChanged ||
      changes.headersChanged ||
      changes.statusesChanged;

    if (changed) {
      changedEndpoints.push({
        method: endpoint.method,
        domain: endpoint.domain,
        path: endpoint.path,
        ...changes,
      });
    }
  }

  const secretsA = new Set(findSecrets(dataA).secrets.map((secret) =>
    JSON.stringify([secret.type, secret.where, secret.value])
  ));
  const newSecrets = findSecrets(dataB).secrets.filter((secret) =>
    !secretsA.has(JSON.stringify([secret.type, secret.where, secret.value]))
  );

  const cookiesA = new Set(findCookies(dataA).matches.map((cookie) =>
    JSON.stringify([cookie.name, cookie.value, cookie.domain])
  ));
  const newCookies = findCookies(dataB).matches.filter((cookie) =>
    !cookiesA.has(JSON.stringify([cookie.name, cookie.value, cookie.domain]))
  );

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
    newCookies,
  };
}
