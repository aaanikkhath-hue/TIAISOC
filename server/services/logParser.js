/**
 * Detect log flavor and parse lines into structured entries with IOC extraction.
 */

const IPV4 = /\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d{1,2})\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d{1,2})\b/g;
const URL_RX = /\bhttps?:\/\/[^\s"'<>[\]{}]+/gi;
// Domains like evil.com/path or www.foo.co.uk — conservative
const DOMAIN_RX = /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b/gi;
const SHA256_RX = /\b[a-fA-F0-9]{64}\b/g;
const MD5_RX = /\b[a-fA-F0-9]{32}\b/g;

function uniq(arr) {
  return [...new Set(arr.filter(Boolean))];
}

function extractUrls(text) {
  return uniq((text.match(URL_RX) || []).map(u => u.replace(/[),.;:]+$/, '')));
}

function extractIps(text) {
  return uniq(text.match(IPV4) || []);
}

function extractDomains(text) {
  const urls = extractUrls(text);
  const fromUrls = urls.map(u => {
    try {
      return new URL(u).hostname.toLowerCase();
    } catch {
      return null;
    }
  });
  const raw = text.match(DOMAIN_RX) || [];
  const filtered = raw
    .map(d => d.toLowerCase())
    .filter(d => !/^\d+\.\d+\.\d+\.\d+$/.test(d));
  return uniq([...fromUrls, ...filtered]);
}

function extractHashes(text) {
  const sha = text.match(SHA256_RX) || [];
  const md5 = text.match(MD5_RX) || [];
  return uniq([...sha, ...md5]);
}

function parseJsonBlob(line) {
  try {
    const o = JSON.parse(line);
    if (typeof o !== 'object' || o === null) return null;
    const ts =
      o.timestamp ||
      o.time ||
      o['@timestamp'] ||
      o.ts ||
      o.date ||
      o.created ||
      null;
    const ip = o.ip || o.src_ip || o.source_ip || o.client_ip || o.remote_ip || '';
    const user = o.user || o.username || o.user_name || o.userId || o.user_id || o.actor || '';
    const device =
      o.device ||
      o.deviceId ||
      o.device_id ||
      o.user_agent ||
      o.userAgent ||
      o.ua ||
      '';
    const eventType = o.event || o.eventType || o.action || o.type || o.msg || 'json_event';
    const url = o.url || o.uri || o.endpoint || '';
    const country = o.country || o.geo?.country || o.location?.country || '';
    const lat =
      typeof o.lat === 'number'
        ? o.lat
        : typeof o.latitude === 'number'
          ? o.latitude
          : typeof o.geo?.lat === 'number'
            ? o.geo.lat
            : null;
    const lon =
      typeof o.lon === 'number'
        ? o.lon
        : typeof o.longitude === 'number'
          ? o.longitude
          : typeof o.geo?.lon === 'number'
            ? o.geo.lon
            : null;
    return {
      timestamp: ts ? new Date(ts) : null,
      ip: String(ip || ''),
      user: String(user || ''),
      device: String(device || ''),
      eventType: String(eventType || ''),
      url: String(url || ''),
      country: String(country || ''),
      lat,
      lon,
      domains: extractDomains(line),
      hashes: extractHashes(line),
      raw: line,
    };
  } catch {
    return null;
  }
}

/** Syslog-ish or generic: grab IP, path-looking tokens */
function heuristicParse(line) {
  const ips = extractIps(line);
  const urls = extractUrls(line);
  const domains = extractDomains(line);
  const hashes = extractHashes(line);
  const userMatch =
    line.match(/\b(?:user|usr|login|account)[=:]\s*([^\s,;]{1,64})/i) ||
    line.match(/\buid[=:]\s*([^\s,;]{1,64})/i);
  const deviceMatch = line.match(
    /\b(?:device|agent|ua)[=:]\s*("|')?([^\s"';]{6,128})/i
  );

  let ts = null;
  const iso = line.match(/\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}/);
  if (iso) ts = new Date(iso[0]);
  else {
    const apache = line.match(/\[(\d{2}\/\w+\/\d{4}:\d{2}:\d{2}:\d{2}[^\]]*)\]/);
    if (apache) {
      const d = Date.parse(apache[1].replace(':', ' '));
      if (!Number.isNaN(d)) ts = new Date(d);
    }
  }

  const eventLower = line.toLowerCase();
  let eventType = 'generic';
  if (/\b(login|signin|auth)\b/i.test(line)) eventType = 'authentication';
  if (/\bfail|\b403\b|\b401\b|\blocked\b/i.test(eventLower)) eventType = 'auth_failure';

  return {
    timestamp: ts,
    ip: ips[0] || '',
    user: userMatch ? String(userMatch[1] || userMatch[2] || '').replace(/^["']|["']$/g, '') : '',
    device: deviceMatch ? String(deviceMatch[2] || '').trim() : '',
    eventType,
    url: urls[0] || '',
    country: '',
    lat: null,
    lon: null,
    domains,
    hashes,
    raw: line,
  };
}

function detectLogType(sampleLines) {
  if (sampleLines.length === 1) {
    try {
      const o = JSON.parse(sampleLines[0]);
      if (typeof o === 'object' && o !== null) return 'application/json-lines';
    } catch {}
  }
  const slice = sampleLines.slice(0, 50).join('\n');
  let jsonHits = 0;
  sampleLines.slice(0, 30).forEach(l => {
    const t = l.trim();
    if (!t || t.startsWith('#')) return;
    try {
      const o = JSON.parse(t);
      if (typeof o === 'object' && o !== null) jsonHits++;
    } catch {}
  });
  if (jsonHits >= Math.min(3, sampleLines.length * 0.4)) return 'application/json-lines';

  if (
    /\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/.test(slice) ||
    /\[\d{2}\/\w+\/\d{4}:/.test(slice)
  )
    return 'web_access';

  if (/^\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+/m.test(slice)) return 'syslog';

  return 'generic_text';
}

/**
 * @param {string} fileContent
 * @returns {{ logType: string, entries: object[], ips: string[], urls: string[], domains: string[], hashes: string[] }}
 */
function parseLogFile(fileContent) {
  const lines = fileContent.split(/\r?\n/).map(l => l.trim()).filter(l => l && !l.startsWith('#'));
  const logType = detectLogType(lines);

  const entries = [];
  let ips = [];
  let urls = [];
  let domains = [];
  let hashes = [];

  lines.forEach(line => {
    let e = null;
    if (logType === 'application/json-lines') {
      e = parseJsonBlob(line);
    }
    if (!e) e = heuristicParse(line);
    entries.push({
      ...e,
      ipsInLine: extractIps(line),
      urlsInLine: extractUrls(line),
      domainsInLine: uniq([...(e.domains || extractDomains(line))]),
      hashesInLine: extractHashes(line),
    });
    ips = ips.concat(entries[entries.length - 1].ipsInLine);
    urls = urls.concat(entries[entries.length - 1].urlsInLine);
    domains = domains.concat(entries[entries.length - 1].domainsInLine);
    hashes = hashes.concat(entries[entries.length - 1].hashesInLine);
  });

  return {
    logType,
    entries,
    ips: uniq(ips),
    urls: uniq(urls),
    domains: uniq(domains),
    hashes: uniq(hashes),
  };
}

module.exports = {
  parseLogFile,
  extractIps,
  extractUrls,
  extractDomains,
  extractHashes,
  detectLogType,
};
