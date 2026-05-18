const fetch = require('node-fetch').default || require('node-fetch');

function normalizeQuery(q) {
  return String(q).trim();
}

function vtUrlForQuery(query) {
  const q = normalizeQuery(query);
  let path = '';
  let type = 'Hash';
  if (/^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/.test(q)) {
    type = 'IP';
    path = `ip_addresses/${encodeURIComponent(q)}`;
  } else if (/^https?:\/\//i.test(q) || /^[a-z0-9.-]+\.[a-z]{2,}\/?/i.test(q)) {
    type = 'URL';
    let urlStr = q;
    if (!/^https?:\/\//i.test(urlStr)) urlStr = `http://${urlStr}`;
    const encodedUrl = Buffer.from(urlStr).toString('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
    path = `urls/${encodedUrl}`;
  } else if (/^[a-fA-F0-9]{32}$/.test(q) || /^[a-fA-F0-9]{64}$/.test(q)) {
    type = 'Hash';
    path = `files/${q}`;
  } else {
    type = 'Domain';
    path = `domains/${encodeURIComponent(q)}`;
  }
  return { type, vtUrl: `https://www.virustotal.com/api/v3/${path}` };
}

async function virusTotalLookupOne(query, apiKey) {
  const { vtUrl } = vtUrlForQuery(query);
  if (!apiKey || apiKey === 'YOUR_VIRUSTOTAL_API_KEY') {
    return {
      mock: true,
      query,
      malicious: Math.random() > 0.85 ? Math.floor(Math.random() * 8) + 1 : 0,
      harmless: 60,
      undetected: 20,
      type: vtUrlForQuery(query).type,
    };
  }
  const vtRes = await fetch(vtUrl, {
    method: 'GET',
    headers: { accept: 'application/json', 'x-apikey': apiKey },
  });
  const vtData = await vtRes.json();
  if (!vtData || vtData.error) {
    return {
      error: true,
      query,
      message: vtData?.error?.message || 'VT request failed',
      type: vtUrlForQuery(query).type,
    };
  }
  const attr = vtData.data?.attributes || {};
  const stats = attr.last_analysis_stats || {};
  return {
    mock: false,
    query,
    type: vtUrlForQuery(query).type,
    malicious: stats.malicious ?? 0,
    suspicious: stats.suspicious ?? 0,
    harmless: stats.harmless ?? 0,
    undetected: stats.undetected ?? 0,
    reputation: attr.reputation,
  };
}

/**
 * Sequential lookups to respect VT free-tier rate limits.
 * @param {string[]} indicators
 * @param {number} max
 * @param {string} apiKey
 */
async function batchLookup(indicators, max, apiKey) {
  const out = [];
  const slice = indicators.slice(0, max);
  for (let i = 0; i < slice.length; i++) {
    const query = normalizeQuery(slice[i]);
    if (!query) continue;
    try {
      const r = await virusTotalLookupOne(query, apiKey);
      out.push(r);
      await new Promise(r => setTimeout(r, apiKey ? 1100 : 0));
    } catch (err) {
      out.push({
        error: true,
        query,
        message: err.message,
        type: vtUrlForQuery(query).type,
      });
    }
  }
  return out;
}

module.exports = {
  virusTotalLookupOne,
  batchLookup,
  vtUrlForQuery,
};
