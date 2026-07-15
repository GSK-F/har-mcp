import { extractEndpoints, findSecrets, findCookies, extractJsonStructure } from "./analyze.js";
import { getEntries, urlOf, methodOf, domainOf, pathOf, responseBody, requestHeaders, responseHeaders } from "./har.js";

function endpointMap(data) {
  const { allEndpoints } = extractEndpoints(data);
  const map = new Map();
  for (const e of allEndpoints) {
    map.set(`${e.method} ${e.domain} ${e.path}`, e);
  }
  return map;
}

function _signatureOf(entry) {
  return `${methodOf(entry)} ${domainOf(urlOf(entry))} ${pathOf(urlOf(entry))}`;
}

function sampleEntry(data, key) {
  const [method, domain, path] = key.split(" ");
  for (const e of getEntries(data)) {
    if (methodOf(e) === method && domainOf(urlOf(e)) === domain && pathOf(urlOf(e)) === path) return e;
  }
  return null;
}

function headerNameSet(entry, side) {
  const headers = side === "response" ? responseHeaders(entry) : requestHeaders(entry);
  return new Set((headers || []).map((h) => String(h.name || "").toLowerCase()));
}

function sameSet(a, b) {
  if (a.size !== b.size) return false;
  for (const v of a) if (!b.has(v)) return false;
  return true;
}

function bodyStructureChanged(a, b) {
  if (a == null && b == null) return false;
  if (a == null || b == null) return true;
  const sa = extractJsonStructure(safeParse(a), 4);
  const sb = extractJsonStructure(safeParse(b), 4);
  return JSON.stringify(sa) !== JSON.stringify(sb);
}

function safeParse(text) {
  if (text == null) return undefined;
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

export function compareHar(dataA, dataB) {
  const aMap = endpointMap(dataA);
  const bMap = endpointMap(dataB);

  const added = [];
  const removed = [];
  const changed = [];

  for (const [key, b] of bMap) {
    if (!aMap.has(key)) {
      added.push({ method: b.method, domain: b.domain, path: b.path, count: b.count, statuses: b.statuses, signature: _signatureOf(sampleEntry(dataB, key)) });
    }
  }
  for (const [key, a] of aMap) {
    if (!bMap.has(key)) {
      removed.push({ method: a.method, domain: a.domain, path: a.path, count: a.count, statuses: a.statuses, signature: _signatureOf(sampleEntry(dataA, key)) });
    }
  }
  for (const [key, a] of aMap) {
    const b = bMap.get(key);
    if (!b) continue;
    const aErr = Object.keys(a.statuses).filter((s) => Number(s) >= 400).length;
    const bErr = Object.keys(b.statuses).filter((s) => Number(s) >= 400).length;
    const aEntry = sampleEntry(dataA, key);
    const bEntry = sampleEntry(dataB, key);
    const responseChanged =
      aEntry && bEntry ? bodyStructureChanged(responseBody(aEntry), responseBody(bEntry)) : false;
    const headersChanged =
      aEntry && bEntry
        ? !sameSet(headerNameSet(aEntry, "request"), headerNameSet(bEntry, "request")) ||
          !sameSet(headerNameSet(aEntry, "response"), headerNameSet(bEntry, "response"))
        : false;
    if (aErr !== bErr || a.count !== b.count || responseChanged || headersChanged) {
      changed.push({
        method: a.method,
        domain: a.domain,
        path: a.path,
        before: { count: a.count, errorStatuses: aErr },
        after: { count: b.count, errorStatuses: bErr },
        responseChanged,
        headersChanged,
        signature: _signatureOf(aEntry),
      });
    }
  }

  const secretsA = new Set(findSecrets(dataA).secrets.map((s) => `${s.type}|${s.value}`));
  const secretsB = findSecrets(dataB).secrets;
  const newSecrets = secretsB.filter((s) => !secretsA.has(`${s.type}|${s.value}`));

  const cookiesA = new Set(findCookies(dataA).matches.map((c) => `${c.name}=${c.value}`));
  const newCookies = findCookies(dataB).matches.filter((c) => !cookiesA.has(`${c.name}=${c.value}`));

  return {
    summary: {
      requestsA: getEntries(dataA).length,
      requestsB: getEntries(dataB).length,
      endpointsA: aMap.size,
      endpointsB: bMap.size,
    },
    added: added.length,
    removed: removed.length,
    changed: changed.length,
    addedEndpoints: added,
    removedEndpoints: removed,
    changedEndpoints: changed,
    newSecrets,
    newCookies: newCookies.slice(0, 50).map((c) => ({ name: c.name, domain: c.domain })),
  };
}
