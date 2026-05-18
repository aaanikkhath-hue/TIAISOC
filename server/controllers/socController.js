const Log = require('../models/Log');
const Alert = require('../models/Alert');
const ThreatIntel = require('../models/ThreatIntel');
const Indicator = require('../models/Indicator');
const Report = require('../models/Report');
const Groq = require('groq-sdk');
const fetch = require('node-fetch').default || require('node-fetch');
const { parseLogFile, extractDomains, extractHashes } = require('../services/logParser');
const { batchLookup } = require('../services/virusTotalBatch');

let sseClients = [];
exports.streamAlerts = (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders();
  
  sseClients.push(res);
  req.on('close', () => {
    sseClients = sseClients.filter(client => client !== res);
  });
};
const groq = process.env.GROQ_API_KEY && process.env.GROQ_API_KEY !== 'YOUR_GROQ_API_KEY' 
  ? new Groq({ apiKey: process.env.GROQ_API_KEY })
  : null;

// Helper to ask AI
async function askAI(prompt) {
  if (!groq) return null;
  try {
    const completion = await groq.chat.completions.create({
      messages: [{ role: "user", content: prompt }],
      model: "llama-3.3-70b-versatile", // Latest Groq model
    });
    return completion.choices[0]?.message?.content;
  } catch (err) {
    console.error("AI Error:", err.message);
    return null;
  }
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

function uniqStrings(arr) {
  return [...new Set((arr || []).filter(Boolean))];
}



exports.getLogs = async (req, res) => {
  try {
    const logs = await Log.find().sort({ timestamp: -1 }).limit(50);
    res.status(200).json({ success: true, logs });
  } catch (error) {
    res.status(500).json({ success: false, message: error.message });
  }
};

exports.getAlerts = async (req, res) => {
  try {
    const alerts = await Alert.find().populate('logId').sort({ createdAt: -1 });
    res.status(200).json({ success: true, alerts });
  } catch (error) {
    res.status(500).json({ success: false, message: error.message });
  }
};

exports.updateAlert = async (req, res) => {
  try {
    const { id } = req.params;
    const { status } = req.body;
    const alert = await Alert.findByIdAndUpdate(id, { status }, { new: true });
    res.status(200).json({ success: true, alert });
  } catch (error) {
    res.status(500).json({ success: false, message: error.message });
  }
};

exports.fetchThreatIntel = async (req, res) => {
  try {
    // Generate daily summary manually or via cron
    const mockNews = [
      "CRITICAL: Active exploitation of CVE-2024-XXXX detected in the wild. Immediate patching of edge firewalls required.",
      "WARNING: Spike in sophisticated business email compromise (BEC) attempts targeting finance departments.",
      "URGENT: New variant of 'ShadowStealer' malware spreading via malicious PDF attachments. Update endpoint definitions.",
      "SECURITY ADVISORY: Large-scale credential stuffing attack observed against regional banking portals."
    ];
    let summary = mockNews[Math.floor(Math.random() * mockNews.length)];
    
    if (groq) {
      const themes = [
        "Ransomware & Extortion",
        "Phishing & Social Engineering",
        "Cloud Security & Misconfigurations",
        "Zero-Day Vulnerabilities",
        "Supply Chain Attacks",
        "Advanced Persistent Threats (APTs)",
        "IoT & Edge Device Security",
        "Critical Infrastructure & ICS",
        "Identity & Access Management (IAM) threats",
        "Emerging Malware & C2 techniques"
      ];
      const randomTheme = themes[Math.floor(Math.random() * themes.length)];
      
      const prompt = `Act as a senior SOC intelligence analyst. Provide a concise briefing (3-4 bullet points) on latest security threats specifically focused on: ${randomTheme}. 
      Ensure the news feels diverse and different from previous briefings. Mention specific recent attack techniques or groups if possible. 
      Format: Return ONLY the bullet points, no intro/outro.`;
      
      const aiSummary = await askAI(prompt);
      if (aiSummary) summary = aiSummary;
    }
    
    const intel = new ThreatIntel({ summary });
    await intel.save();
    
    res.status(200).json({ success: true, intel });
  } catch (error) {
    res.status(500).json({ success: false, message: error.message });
  }
};

exports.getThreatIntel = async (req, res) => {
  try {
    const intel = await ThreatIntel.find().sort({ date: -1 }).limit(10);
    res.status(200).json({ success: true, intel });
  } catch (error) {
    res.status(500).json({ success: false, message: error.message });
  }
};

exports.virustotalLookup = async (req, res) => {
  try {
    const { query } = req.params; // IP, URL or Hash
    const apiKey = process.env.VIRUSTOTAL_API_KEY;
    
    let type = 'Hash';
    let vtUrl = `https://www.virustotal.com/api/v3/files/${query}`;
    
    if (/^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/.test(query)) {
      type = 'IP';
      vtUrl = `https://www.virustotal.com/api/v3/ip_addresses/${query}`;
    } else if (
      /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i.test(
        query
      ) &&
      !/^https?:\/\//i.test(query)
    ) {
      type = 'Domain';
      vtUrl = `https://www.virustotal.com/api/v3/domains/${query}`;
    } else if (/^https?:\/\//i.test(query) || /\.[a-z]{2,}(\/.*)?$/i.test(query)) {
      type = 'URL';
      const encodedUrl = Buffer.from(query).toString('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
      vtUrl = `https://www.virustotal.com/api/v3/urls/${encodedUrl}`;
    }

    if (!apiKey || apiKey === 'YOUR_VIRUSTOTAL_API_KEY') {
      const desc = "Mock analysis: This indicator shows patterns common to automated scanning bots.";
      const ind = new Indicator({ value: query, type, maliciousScore: 4, totalEngines: 90, communityVotes: "12 up / 3 down", description: desc });
      await ind.save();
      return res.status(200).json({ 
        success: true, 
        mock: true,
        data: { value: query, malicious: 4, community_votes: "12 up / 3 down", engines: "4/90 detections", type, description: desc } 
      });
    }

    const options = {
      method: 'GET',
      headers: { accept: 'application/json', 'x-apikey': apiKey }
    };

    const vtRes = await fetch(vtUrl, options);
    const vtData = await vtRes.json();
    
    if (vtData.error) {
      return res.status(400).json({ success: false, message: vtData.error.message });
    }

    const attr = vtData.data.attributes;
    const malicious = attr.last_analysis_stats.malicious;
    const total = Object.keys(attr.last_analysis_results).length;
    const votes = `${attr.total_votes?.harmless || 0} harmless / ${attr.total_votes?.malicious || 0} malicious`;
    const tags = Array.isArray(attr.tags) ? attr.tags.join(', ') : 'none';
    const categories = attr.categories ? Object.values(attr.categories).join(', ') : 'none';

    // Generate AI Description
    console.log(`[DEBUG] Generating AI Description for ${type}: ${query}...`);
    let description = "Analysis complete. Review engine detections for risk assessment.";
    if (groq) {
      console.log(`[DEBUG] Groq client found. Sending prompt...`);
      const prompt = `Act as a senior Cyber Threat Intelligence (CTI) analyst. Provide a highly specific, 1-sentence real-time technical description for this ${type}: ${query}. 
      Context:
      - VirusTotal: ${malicious}/${total} malicious detections
      - Community: ${votes}
      - Tags: ${tags}
      - Categories: ${categories}
      
      Requirements:
      1. Be extremely specific to THIS data. 
      2. If it's malicious, describe the likely threat actor or malware family if the tags suggest it. 
      3. If it's benign, identify the provider (e.g. Google, Cloudflare, Akamai).
      4. DO NOT use generic phrases like "patterns common to scanning bots" unless specifically supported by the tags.
      5. Return ONLY the 1-sentence description.`;
      
      const aiVerdict = await askAI(prompt);
      if (aiVerdict) {
        description = aiVerdict;
        console.log(`[DEBUG] AI Verdict: ${description}`);
      } else {
        console.log(`[DEBUG] AI Verdict was empty.`);
      }
    } else {
      console.log(`[DEBUG] Groq client is NULL. Check your API key in .env.`);
    }

    const ind = new Indicator({
      value: query,
      type,
      maliciousScore: malicious,
      totalEngines: total,
      communityVotes: votes,
      description
    });
    await ind.save();

    res.status(200).json({ 
      success: true, 
      data: { 
        value: query,
        malicious, 
        community_votes: votes, 
        engines: `${malicious}/${total} detections`, 
        type,
        description
      } 
    });

  } catch (error) {
    res.status(500).json({ success: false, message: error.message });
  }
};

exports.getIndicators = async (req, res) => {
  try {
    const indicators = await Indicator.find().sort({ timestamp: -1 }).limit(50);
    res.status(200).json({ success: true, indicators });
  } catch (error) {
    res.status(500).json({ success: false, message: error.message });
  }
};

// --- NEW FEATURES ---

// 1. Log File Analyzer — parse IOCs, optional VT, AI report & grouped alerts
exports.analyzeLogFile = async (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ success: false, message: "No file uploaded" });

    const fileContent = req.file.buffer.toString('utf8');
    const parsed = parseLogFile(fileContent);
    const totalEntries = parsed.entries.length;

    const suspiciousIps = parsed.ips.slice(0, 25);
    const suspiciousUrls = parsed.urls.slice(0, 25);
    const suspiciousDomains = parsed.domains.slice(0, 25);
    const suspiciousHashes = parsed.hashes.slice(0, 15);

    const scanVt =
      req.body.scanVirusTotal === 'true' ||
      req.body.scanVirusTotal === true ||
      req.body.scanvirusTotal === 'on';

    const vtKey = process.env.VIRUSTOTAL_API_KEY;
    let virusTotalResults = [];

    if (scanVt) {
      const toScan = uniqStrings([
        ...suspiciousIps.slice(0, 5),
        ...suspiciousUrls.slice(0, 5),
        ...suspiciousDomains.slice(0, 4),
      ]);
      virusTotalResults = await batchLookup(toScan, 12, vtKey);
    }

    /** Heuristic grouped alerts from parsed entries */
    const groupedAlerts = [];
    const failByIp = {};
    parsed.entries.forEach(ent => {
      const ip = ent.ip || (ent.ipsInLine && ent.ipsInLine[0]);
      if (!ip) return;
      const ev = `${ent.eventType} ${ent.raw || ''}`.toLowerCase();
      if (/fail|failed|403|401|invalid password|locked|denied/.test(ev)) {
        failByIp[ip] = (failByIp[ip] || 0) + 1;
      }
    });
    Object.entries(failByIp).forEach(([ip, n]) => {
      if (n >= 5) {
        groupedAlerts.push({
          group: 'Brute Force / Auth abuse',
          title: `High volume of failures from ${ip}`,
          count: n,
          severity: n >= 20 ? 'High' : 'Medium',
          sampleIndicators: [ip],
        });
      }
    });

    const vtHighlights = virusTotalResults.filter(v => !v.error && (v.malicious || 0) > 0);
    vtHighlights.forEach(v => {
      groupedAlerts.push({
        group: 'Threat intel (VirusTotal)',
        title: `Malicious verdicts on ${v.query}`,
        count: v.malicious || 0,
        severity: (v.malicious || 0) >= 5 ? 'Critical' : 'High',
        sampleIndicators: [v.query],
      });
    });

    let aiAnalysis = groq ? '' : 'AI analysis not available — set GROQ_API_KEY.';
    let summary = `Parsed ${totalEntries} log lines as ${parsed.logType}. Extracted IOCs: ${parsed.ips.length} IPs, ${parsed.urls.length} URLs, ${parsed.domains.length} domains, ${parsed.hashes.length} hashes.`;
    let threatLevel = 'Low';
    let attackType = 'Unknown';
    let recommendation =
      'Correlate findings with IAM and network egress controls; block high-confidence IOCs; rotate credentials after confirmed compromise.';

    if (virusTotalResults.length && vtHighlights.length === 0) {
      recommendation += ' VirusTotal scans showed no malicious detections on sampled IOCs.';
    }

    if (groq) {
      const sampleLines = parsed.entries
        .slice(0, 24)
        .map(e =>
          typeof e.raw === 'string'
            ? e.raw.slice(0, 280)
            : JSON.stringify({
                ts: e.timestamp,
                ip: e.ip,
                user: e.user,
                evt: e.eventType,
              })
        )
        .join('\n---\n');

      const vtSummary =
        virusTotalResults.length === 0
          ? '(VirusTotal not requested)'
          : JSON.stringify(
              virusTotalResults.map(v => ({
                q: v.query,
                malicious: v.malicious,
                mock: v.mock,
                err: v.error || false,
              }))
            );

      const prompt = `You are a SOC analyst. Analyze this log excerpt and IOC context.

Structured parse:
- logType: ${parsed.logType}
- totalEntries: ${totalEntries}
- heuristic grouped alerts (JSON): ${JSON.stringify(groupedAlerts.slice(0, 15))}

VirusTotal sample summary: ${vtSummary}

Log excerpt:
${sampleLines}

Return STRICTLY one JSON object (no markdown) with keys:
{
  "threatLevel": "Low|Medium|High|Critical",
  "summary": "2-4 sentences executive summary",
  "attackType": "primary hypothesis e.g. Brute Force|Phishing|Malware C2|Reconnaissance|Credential Stuffing|None",
  "recommendation": "actionable remediation steps",
  "detailedAnalysis": "longer narrative for analysts",
  "groupedAlerts": [
    {"group":"category","title":"short title","severity":"Low|Medium|High|Critical","description":"why it matters"}
  ]
}
Merge/improve heuristic groupedAlerts; add new ones if warranted.`;

      const aiResponse = await askAI(prompt);
      try {
        const jsonMatch = aiResponse && aiResponse.match(/\{[\s\S]*\}/);
        if (jsonMatch) {
          const result = JSON.parse(jsonMatch[0]);
          const allowed = ['Low', 'Medium', 'High', 'Critical'];
          if (allowed.includes(result.threatLevel)) threatLevel = result.threatLevel;
          if (result.summary) summary = result.summary;
          if (result.attackType) attackType = result.attackType;
          if (result.recommendation) recommendation = result.recommendation;
          aiAnalysis = result.detailedAnalysis || aiResponse || aiAnalysis;

          const aiGroups = Array.isArray(result.groupedAlerts) ? result.groupedAlerts : [];
          aiGroups.slice(0, 20).forEach(g => {
            groupedAlerts.push({
              group: g.group || 'AI',
              title: g.title || 'Finding',
              description: g.description || '',
              severity: g.severity || 'Medium',
              source: 'ai',
            });
          });
        } else if (aiResponse) {
          aiAnalysis = aiResponse;
        }
      } catch {
        aiAnalysis = aiResponse || aiAnalysis;
      }
    }

    if (!groupedAlerts.length && totalEntries > 0) {
      groupedAlerts.push({
        group: 'Baseline',
        title: 'No high-confidence clustered alerts',
        severity: 'Low',
        description: 'Heuristics did not cluster repeated failures or VT hits.',
      });
    }

    const report = new Report({
      fileName: req.file.originalname,
      logFile: req.file.originalname,
      logType: parsed.logType,
      totalEntries,
      threatLevel,
      summary,
      attackType,
      suspiciousUrls: suspiciousUrls.slice(0, 20),
      suspiciousIps: suspiciousIps.slice(0, 20),
      suspiciousDomains: suspiciousDomains.slice(0, 20),
      suspiciousHashes: suspiciousHashes.slice(0, 15),
      virusTotalResults,
      groupedAlerts,
      aiAnalysis:
        aiAnalysis ||
        summary,
      recommendation,
    });

    await report.save();

    // Generate persistent alerts for high/critical findings
    for (const g of groupedAlerts) {
      if (g.severity === 'High' || g.severity === 'Critical') {
        const newAlert = await Alert.create({
          title: g.title || 'Batch Analysis Finding',
          description: g.description || `Detected in ${req.file.originalname}`,
          severity: g.severity,
          status: 'Open'
        });

        // Notify SSE clients
        sseClients.forEach(client => {
          client.write(`data: ${JSON.stringify({ type: 'NEW_ALERT', alert: newAlert })}\n\n`);
        });
      }
    }

    res.status(200).json({ success: true, report });
  } catch (error) {
    res.status(500).json({ success: false, message: error.message });
  }
};

exports.getReports = async (req, res) => {
  try {
    // Only return fields needed for the list view to save bandwidth/memory
    const reports = await Report.find()
      .select('timestamp fileName logType totalEntries threatLevel attackType summary')
      .sort({ timestamp: -1 })
      .limit(100);
    res.status(200).json({ success: true, reports });
  } catch (error) {
    res.status(500).json({ success: false, message: error.message });
  }
};

exports.getStats = async (req, res) => {
  try {
    const totalLogs = await Log.countDocuments();
    const reports = await Report.find().select('totalEntries');
    const totalEntriesFromReports = reports.reduce((acc, r) => acc + (r.totalEntries || 0), 0);
    
    const openAlertsCount = await Alert.countDocuments({ status: { $ne: 'Closed' } });
    const highSeverityCount = await Alert.countDocuments({ severity: 'High' });
    const criticalSeverityCount = await Alert.countDocuments({ severity: 'Critical' });

    res.status(200).json({ 
      success: true, 
      stats: {
        totalAnalyzed: totalLogs + totalEntriesFromReports,
        openAlerts: openAlertsCount,
        criticalAlerts: highSeverityCount + criticalSeverityCount
      }
    });
  } catch (error) {
    res.status(500).json({ success: false, message: error.message });
  }
};

exports.getReportById = async (req, res) => {
  try {
    const report = await Report.findById(req.params.id);
    if (!report) return res.status(404).json({ success: false, message: 'Report not found' });
    res.status(200).json({ success: true, report });
  } catch (error) {
    res.status(500).json({ success: false, message: error.message });
  }
};

