/**
 * UEBA (User and Entity Behavior Analytics) Engine
 * Proactive threat hunting with behavioral analysis patterns.
 */

/** Deterministic coarse coordinates for demos when lat/lon are absent. */
function pseudoGeo(ip) {
  if (!ip || !/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(ip)) {
    return { lat: 0, lon: 0 };
  }
  const p = ip.split('.').map(n => Number(n) || 0);
  return {
    lat: (p[0] * p[2]) % 80,
    lon: (p[1] * p[3]) % 170,
    label: `${p[0]}.${p[1]}.x`,
  };
}

function haversineKm(a, b) {
  const R = 6371;
  const toR = Math.PI / 180;
  const dLat = (b.lat - a.lat) * toR;
  const dLon = (b.lon - a.lon) * toR;
  const la = a.lat * toR;
  const lb = b.lat * toR;
  const h =
    Math.sin(dLat / 2) ** 2 + Math.cos(la) * Math.cos(lb) * Math.sin(dLon / 2) ** 2;
  return 2 * R * Math.asin(Math.min(1, Math.sqrt(h)));
}

function parseLogDataBlob(str) {
  if (!str || typeof str !== 'string') return {};
  try {
    const o = JSON.parse(str);
    return typeof o === 'object' && o !== null ? o : {};
  } catch {
    return {};
  }
}

const isLoginLike = s => /\b(login|signin|auth|mfa|sso|session)\b/i.test(s);

/**
 * Enrich raw log documents into normalized events for UEBA.
 */
function enrichLogs(logs) {
  return logs.map(l => {
    const d = parseLogDataBlob(l.data);
    const user =
      d.user || d.username || d.user_name || d.userId || d.actor || l.ip;
    const device =
      String(d.device || d.deviceId || d.machine || d.hostname || d.user_agent || l.query || '').slice(0, 140);
    const geo =
      typeof d.lat === 'number' && typeof d.lon === 'number'
        ? { lat: d.lat, lon: d.lon, country: d.country || '' }
        : pseudoGeo(l.ip);
    return {
      id: String(l._id),
      timestamp: new Date(l.timestamp),
      ip: l.ip,
      eventType: String(l.eventType || ''),
      user,
      device,
      geo,
      raw: `${l.eventType} ${l.url || ''} ${l.query || ''} ${l.data || ''}`,
    };
  });
}

/**
 * Run all UEBA detection rules on enriched events.
 * @returns {object[]} findings
 */
function runDetectionRules(enriched) {
  const findings = [];

  // ---- Rule 1: Unusual Login Times (01:00-05:00) ----
  const loginEvents = enriched.filter(e => isLoginLike(e.eventType) || isLoginLike(e.raw));

  loginEvents.forEach(e => {
    const h = e.timestamp.getHours();
    if (h >= 1 && h <= 5) {
      findings.push({
        type: 'Unusual login time',
        category: 'off-hours',
        severity: 'Medium',
        user: e.user,
        ip: e.ip,
        timestamp: e.timestamp,
        description: `Authentication activity between 01:00–05:00 from ${e.ip} by user "${e.user}".`,
      });
    }
  });

  // ---- Rule 2: Impossible Travel & New Devices ----
  const byUser = {};
  enriched.forEach(e => {
    const k = e.user || `host:${e.ip}`;
    if (!byUser[k]) byUser[k] = [];
    byUser[k].push(e);
  });

  Object.entries(byUser).forEach(([user, evs]) => {
    const sorted = evs.sort((a, b) => a.timestamp - b.timestamp);
    const seenDevices = new Set();

    for (let i = 0; i < sorted.length; i++) {
      const e = sorted[i];
      const fp = (e.device || `agent:${String(e.raw).slice(0, 48)}`).trim();
      const isLogin = isLoginLike(e.eventType) || isLoginLike(e.raw);

      // New device detection
      if (fp.length >= 6 && isLogin && seenDevices.size >= 1 && !seenDevices.has(fp)) {
        findings.push({
          type: 'New device / unfamiliar client',
          category: 'new-device',
          severity: 'Medium',
          user,
          ip: e.ip,
          timestamp: e.timestamp,
          description: `New client fingerprint for "${user}" from ${e.ip} (${fp.slice(0, 72)}).`,
        });
      }
      if (fp.length >= 6) seenDevices.add(fp);

      // Impossible travel detection
      if (isLogin) {
        const prevLogin = [...sorted.slice(0, i)]
          .reverse()
          .find(x => isLoginLike(x.eventType) || isLoginLike(x.raw));
        if (prevLogin && prevLogin.ip !== e.ip) {
          const dtH = Math.abs(e.timestamp.getTime() - prevLogin.timestamp.getTime()) / (1000 * 60 * 60);
          const g1 = typeof prevLogin.geo?.lat === 'number'
            ? { lat: prevLogin.geo.lat, lon: prevLogin.geo.lon }
            : pseudoGeo(prevLogin.ip);
          const g2 = typeof e.geo?.lat === 'number'
            ? { lat: e.geo.lat, lon: e.geo.lon }
            : pseudoGeo(e.ip);
          const km = haversineKm(g1, g2);
          if (dtH > 0 && dtH < 3 && km > 900) {
            findings.push({
              type: 'Impossible travel (velocity anomaly)',
              category: 'impossible-travel',
              severity: 'High',
              user,
              ip: e.ip,
              timestamp: e.timestamp,
              description: `${km.toFixed(0)} km apart within ${dtH.toFixed(2)}h between ${prevLogin.ip} and ${e.ip}.`,
            });
          }
        }
      }
    }
  });

  // ---- Rule 3: Auth failure bursts ----
  const failBurst = {};
  enriched.forEach(e => {
    const t = /\bfail|\b403\b|\b401\b|denied|locked|bad password/i.test(`${e.eventType} ${e.raw}`);
    if (!t) return;
    const k = e.ip;
    if (!failBurst[k]) failBurst[k] = [];
    failBurst[k].push({ ts: e.timestamp.getTime(), user: e.user });
  });
  Object.entries(failBurst).forEach(([ip, events]) => {
    events.sort((a, b) => a.ts - b.ts);
    for (let i = 0; i < events.length; i++) {
      const windowStart = events[i].ts;
      let countInWin = 0;
      for (let j = i; j < events.length && events[j].ts - windowStart <= 15 * 60 * 1000; j++) {
        countInWin++;
      }
      if (countInWin >= 12) {
        findings.push({
          type: 'Suspicious user behavior (auth failure burst)',
          category: 'brute-force',
          severity: 'High',
          ip,
          description: `≥12 failed/denied auth events from ${ip} within a 15-minute window.`,
        });
        break;
      }
    }
  });

  // ---- Rule 4: Privilege escalation patterns ----
  enriched.forEach(e => {
    if (/\b(sudo|su\b|runas|privilege|escalat|admin|root)\b/i.test(e.raw)) {
      if (/\b(fail|denied|error|unauthorized)\b/i.test(e.raw)) {
        findings.push({
          type: 'Privilege escalation attempt',
          category: 'privilege-escalation',
          severity: 'High',
          user: e.user,
          ip: e.ip,
          timestamp: e.timestamp,
          description: `Possible privilege escalation attempt by "${e.user}" from ${e.ip}.`,
        });
      }
    }
  });

  // ---- Rule 5: Data exfiltration signals ----
  enriched.forEach(e => {
    if (/\b(download|export|transfer|exfil|bulk|dump)\b/i.test(e.raw)) {
      findings.push({
        type: 'Potential data exfiltration',
        category: 'data-exfil',
        severity: 'Medium',
        user: e.user,
        ip: e.ip,
        timestamp: e.timestamp,
        description: `Data transfer/download activity detected from "${e.user}" (${e.ip}).`,
      });
    }
  });

  // ---- Rule 6: Anomalous volume per user ----
  Object.entries(byUser).forEach(([user, evs]) => {
    if (evs.length >= 50) {
      findings.push({
        type: 'Anomalous activity volume',
        category: 'volume-anomaly',
        severity: 'Medium',
        user,
        description: `User "${user}" generated ${evs.length} events in the analysis window — significantly above baseline.`,
      });
    }
  });

  return findings;
}

/**
 * Deduplicate findings.
 */
function dedupeFindings(findings) {
  const dedupe = [];
  const seen = new Set();
  findings.forEach(f => {
    const key = `${f.type}|${f.user || ''}|${f.description}`;
    if (!seen.has(key)) {
      seen.add(key);
      dedupe.push(f);
    }
  });
  return dedupe.slice(0, 50);
}

/**
 * Build the AI augmentation prompt.
 */
function buildAIPrompt(enriched, findings) {
  return `You augment a UEBA engine. Recent normalized events (max 120):
${JSON.stringify(
    enriched.slice(0, 120).map(e => ({
      t: e.timestamp,
      user: e.user,
      ip: e.ip,
      ev: e.eventType,
    }))
  )}

Existing rule findings:
${JSON.stringify(findings.slice(0, 30))}

Add at most 5 novel hypotheses as JSON array only:
[{"type":"","category":"ai-hypothesis","severity":"Low|Medium|High|Critical","description":""}]
No markdown.`;
}

/**
 * Compute UEBA summary statistics.
 */
function computeStats(findings) {
  const stats = {
    total: findings.length,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    categories: {},
  };
  findings.forEach(f => {
    const sev = (f.severity || 'Medium').toLowerCase();
    if (sev === 'critical') stats.critical++;
    else if (sev === 'high') stats.high++;
    else if (sev === 'medium') stats.medium++;
    else stats.low++;

    const cat = f.category || f.type || 'other';
    stats.categories[cat] = (stats.categories[cat] || 0) + 1;
  });
  return stats;
}

module.exports = {
  enrichLogs,
  runDetectionRules,
  dedupeFindings,
  buildAIPrompt,
  computeStats,
  pseudoGeo,
  haversineKm,
  parseLogDataBlob,
};
