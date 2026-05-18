// State and Tab Navigation
const TABS = ['dashboard-tab', 'analyzer-tab', 'alerts-tab', 'intel-tab', 'reports-tab', 'profile-tab'];

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

// Mobile Sidebar Toggle
function toggleSidebar() {
  const sidebar = document.getElementById('sidebar');
  const overlay = document.getElementById('sidebar-overlay');
  sidebar.classList.toggle('open');
  overlay.classList.toggle('hidden');
}

function showTab(tabId) {
  TABS.forEach(t => {
    const el = document.getElementById(t);
    const nav = document.getElementById(`nav-${t}`);
    if (el) el.classList.add('hidden');
    if (nav) {
      nav.classList.remove('bg-blue-600', 'text-white');
      nav.classList.add('text-gray-400', 'hover:bg-gray-800');
    }
  });
  const activeEl = document.getElementById(tabId);
  const activeNav = document.getElementById(`nav-${tabId}`);
  if (activeEl) activeEl.classList.remove('hidden');
  if (activeNav) {
    activeNav.classList.remove('text-gray-400', 'hover:bg-gray-800');
    activeNav.classList.add('bg-blue-600', 'text-white');
  }

  // Close sidebar on mobile after tab switch
  if (window.innerWidth < 768) {
    const sidebar = document.getElementById('sidebar');
    const overlay = document.getElementById('sidebar-overlay');
    if (sidebar) sidebar.classList.remove('open');
    if (overlay) overlay.classList.add('hidden');
  }

  // Special triggers for tabs
  if (tabId === 'reports-tab') fetchReports();
}

// Authentication Check
document.addEventListener("DOMContentLoaded", () => {
  const userEmail = localStorage.getItem('user_email');
  const uid = localStorage.getItem('user_id');
  if (!userEmail) {
    window.location.href = '/index.html';
    return;
  }
  document.getElementById('user-email-display').textContent = userEmail;
  document.getElementById('user-initial').textContent = userEmail.charAt(0).toUpperCase();

  // Populate Profile
  const profileEmail = document.getElementById('profile-email');
  if(profileEmail) profileEmail.textContent = userEmail;
  const profileInitial = document.getElementById('profile-initial');
  if(profileInitial) profileInitial.textContent = userEmail.charAt(0).toUpperCase();
  const profileUid = document.getElementById('profile-uid');
  if(profileUid) profileUid.textContent = uid || 'mock_uid_123';

  // Load Data
  fetchDashboardData();
  fetchAlerts();
  fetchIntel();
});

document.getElementById('logout-btn').addEventListener('click', async () => {
  if (window.firebaseSignOut && window.firebaseAuth) {
    try { await window.firebaseSignOut(window.firebaseAuth); } catch(e) {}
  }
  localStorage.removeItem('user_id');
  localStorage.removeItem('user_email');
  window.location.href = '/index.html';
});

// Toast Notifications
function showToast(title, message, type = 'info') {
  const container = document.getElementById('toast-container');
  if (!container) return;

  const toast = document.createElement('div');
  const bgColor = type === 'error' ? 'bg-red-600' : (type === 'warning' ? 'bg-yellow-500' : 'bg-blue-600');
  
  toast.className = `flex items-center gap-3 p-4 rounded-lg shadow-xl text-white ${bgColor} transform transition-all duration-300 translate-y-10 opacity-0`;
  toast.innerHTML = `
    <div>
      <h4 class="font-bold text-sm">${title}</h4>
      <p class="text-xs opacity-90">${message}</p>
    </div>
    <button class="ml-4 text-white hover:text-gray-200" onclick="this.parentElement.remove()">
      <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12"></path></svg>
    </button>
  `;

  container.appendChild(toast);
  
  // Animate in
  setTimeout(() => {
    toast.classList.remove('translate-y-10', 'opacity-0');
  }, 10);

  // Play standard beep
  try {
    const beep = new Audio('https://www.soundjay.com/buttons/sounds/button-3.mp3');
    beep.play().catch(() => {}); // ignore autoplay block
  } catch(e) {}

  // Auto remove
  setTimeout(() => {
    toast.classList.add('opacity-0', 'translate-x-full');
    setTimeout(() => toast.remove(), 300);
  }, 5000);
}

// SSE Connection for Real-time Alerts
function setupSSE() {
  const evtSource = new EventSource('/api/alerts/stream');
  
  evtSource.onmessage = function(event) {
    try {
      const data = JSON.parse(event.data);
      if (data.type === 'NEW_ALERT') {
        const severityStr = data.alert.severity || 'Unknown';
        const typeStr = data.alert.severity === 'High' ? 'error' : (data.alert.severity === 'Medium' ? 'warning' : 'info');
        
        showToast('🚨 New Security Alert', `Severity: ${severityStr}`, typeStr);
        
        // Refresh UI
        fetchAlerts();
        fetchDashboardData();
      }
    } catch(e) {
      console.error("Error parsing SSE data", e);
    }
  };

  evtSource.onerror = function() {
    console.warn("SSE connection lost. Reconnecting...");
    evtSource.close();
    setTimeout(setupSSE, 5000);
  };
}
setupSSE();

function showLoadingOverlay() {
  document.getElementById('loading-overlay').classList.remove('hidden');
}

function hideLoadingOverlay() {
  document.getElementById('loading-overlay').classList.add('hidden');
}

// File Upload Logic
document.getElementById('upload-file-btn').addEventListener('click', async () => {
  const fileInput = document.getElementById('log-file');
  if(!fileInput.files.length) return alert('Please select a file first.');
  const file = fileInput.files[0];

  showLoadingOverlay();
  const formData = new FormData();
  formData.append('logfile', file);
  const vtChk = document.getElementById('scan-vt');
  if (vtChk && vtChk.checked) formData.append('scanVirusTotal', 'true');

  try {
    const res = await fetch(`${API_BASE}/log/upload`, {
      method: 'POST',
      body: formData
    });
    const data = await res.json();
    if (data.success) {
      showToast('Success', 'Log file analyzed and report generated.', 'info');
      showTab('reports-tab');
    } else {
      showToast('Error', data.message, 'error');
    }
  } catch (err) {
    showToast('Error', 'Failed to upload log file.', 'error');
  } finally {
    hideLoadingOverlay();
  }
});

// API Calls Setup
const API_BASE = '/api';

async function fetchDashboardData() {
  try {
    // 1. Fetch Stats for the cards
    const statsRes = await fetch(`${API_BASE}/stats`);
    const statsData = await statsRes.json();
    if (statsData.success) {
      document.getElementById('stat-total-logs').textContent = statsData.stats.totalAnalyzed;
      document.getElementById('stat-open-alerts').textContent = statsData.stats.openAlerts;
      document.getElementById('stat-high-severity').textContent = statsData.stats.criticalAlerts;
    }

    // 2. Fetch Recent Reports for the overview list
    const reportsRes = await fetch(`${API_BASE}/reports`);
    const reportsData = await reportsRes.json();
    
    if(reportsData.success) {
      const reportsList = document.getElementById('reports-list-overview');
      if (!reportsList) return;
      reportsList.innerHTML = '';
      
      if (reportsData.reports.length === 0) {
        reportsList.innerHTML = '<p class="text-gray-500 text-sm italic col-span-2 text-center py-4">No reports generated yet. Upload a log file to see analysis here.</p>';
        return;
      }

      // Show top 4 reports on overview
      reportsData.reports.slice(0, 4).forEach(report => {
        let severityColor = 'text-green-400 bg-green-500/10';
        if (report.threatLevel === 'High') severityColor = 'text-yellow-400 bg-yellow-500/10';
        if (report.threatLevel === 'Critical') severityColor = 'text-red-400 bg-red-500/10';

        reportsList.innerHTML += `
          <div class="bg-gray-900/50 p-4 rounded-lg border border-gray-700 hover:border-blue-500/50 transition-all cursor-pointer group" onclick="viewFullReport('${report._id}')">
            <div class="flex justify-between items-start mb-2">
              <span class="text-xs font-bold px-2 py-1 rounded ${severityColor}">${report.threatLevel}</span>
              <span class="text-[10px] text-gray-500 font-mono">${new Date(report.timestamp).toLocaleDateString()}</span>
            </div>
            <h4 class="font-semibold text-sm text-gray-200 group-hover:text-blue-400 truncate">${report.fileName}</h4>
            <p class="text-[11px] text-gray-400 mt-1 line-clamp-1">${report.summary}</p>
          </div>
        `;
      });
    }
  } catch (error) {
    console.error("Dashboard data load error:", error);
  }
}

async function fetchAlerts() {
  try {
    const res = await fetch(`${API_BASE}/alerts`);
    const data = await res.json();
    if(data.success) {
      const tbody = document.getElementById('alerts-tbody');
      const cards = document.getElementById('alerts-cards');
      tbody.innerHTML = '';
      if (cards) cards.innerHTML = '';
      
      const openAlerts = data.alerts.filter(a => a.status !== 'Closed');
      document.getElementById('stat-open-alerts').textContent = openAlerts.length;
      document.getElementById('stat-high-severity').textContent = data.alerts.filter(a => a.severity === 'High').length;

      data.alerts.forEach(alert => {
        const severityColor = alert.severity === 'High' ? 'text-red-400 font-bold' : (alert.severity === 'Medium' ? 'text-yellow-400' : 'text-blue-400');
        const statusColor = alert.status === 'Open' ? 'text-red-500' : (alert.status === 'Investigating' ? 'text-yellow-500' : 'text-green-500');

        tbody.innerHTML += `
          <tr class="hover:bg-gray-800/50 transition-colors">
            <td class="px-6 py-4">${new Date(alert.createdAt).toLocaleString()}</td>
            <td class="px-6 py-4">${alert.title || (alert.logId ? alert.logId.groupType : 'Unknown')}</td>
            <td class="px-6 py-4 ${severityColor}">${alert.severity}</td>
            <td class="px-6 py-4 ${statusColor} font-semibold">${alert.status}</td>
            <td class="px-6 py-4">
              <select onchange="updateAlertStatus('${alert._id}', this.value)" class="bg-gray-900 border border-gray-700 rounded px-2 py-1 text-xs outline-none">
                <option value="Open" ${alert.status === 'Open' ? 'selected' : ''}>Open</option>
                <option value="Investigating" ${alert.status === 'Investigating' ? 'selected' : ''}>Investigating</option>
                <option value="Closed" ${alert.status === 'Closed' ? 'selected' : ''}>Closed</option>
              </select>
            </td>
          </tr>
        `;

        if (cards) {
          cards.innerHTML += `
            <div class="bg-gray-800 border border-gray-700 rounded-xl p-4 shadow-md">
              <div class="flex justify-between items-start gap-2 mb-2">
                <span class="text-xs text-gray-500">${new Date(alert.createdAt).toLocaleString()}</span>
                <span class="text-xs font-bold ${statusColor}">${alert.status}</span>
              </div>
              <p class="text-sm font-semibold text-white mb-1">${alert.title || (alert.logId ? alert.logId.groupType : 'Unknown')}</p>
              <p class="text-sm ${severityColor} mb-3">Severity: ${alert.severity}</p>
              <select onchange="updateAlertStatus('${alert._id}', this.value)" class="w-full bg-gray-900 border border-gray-700 rounded px-2 py-2 text-sm outline-none">
                <option value="Open" ${alert.status === 'Open' ? 'selected' : ''}>Open</option>
                <option value="Investigating" ${alert.status === 'Investigating' ? 'selected' : ''}>Investigating</option>
                <option value="Closed" ${alert.status === 'Closed' ? 'selected' : ''}>Closed</option>
              </select>
            </div>
          `;
        }
      });
    }
  } catch (error) {
    console.error("Error loading alerts:", error);
  }
}

window.updateAlertStatus = async (id, status) => {
  try {
    await fetch(`${API_BASE}/alerts/${id}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status })
    });
    fetchAlerts();
  } catch(error) {
    console.error("Error updating status:", error);
  }
};

async function fetchIntel() {
  try {
    const res = await fetch(`${API_BASE}/threat-intel`);
    const data = await res.json();
    if(data.success && data.intel.length > 0) {
      const intelFeed = document.getElementById('intel-feed');
      intelFeed.innerHTML = '';
      data.intel.forEach(item => {
        intelFeed.innerHTML += `
          <div class="bg-gray-800 border border-gray-700 rounded-xl p-6 shadow-lg">
            <div class="flex justify-between items-center mb-4">
              <span class="bg-gray-700 px-3 py-1 rounded text-xs font-semibold text-blue-300">${item.source}</span>
              <span class="text-xs text-gray-500">${new Date(item.date).toLocaleDateString()}</span>
            </div>
            <div class="text-gray-300 text-sm whitespace-pre-wrap leading-relaxed">${item.summary}</div>
          </div>
        `;
      });
    } else {
      document.getElementById('intel-feed').innerHTML = '<p class="text-gray-400">No intel found.</p>';
    }
  } catch (error) {
    console.error("Error loading intel:", error);
  }
}

// Event Listeners
document.getElementById('refresh-intel-btn').addEventListener('click', async () => {
  const btn = document.getElementById('refresh-intel-btn');
  const originalHtml = btn.innerHTML;
  btn.disabled = true;
  btn.innerHTML = '<svg class="w-4 h-4 mr-2 animate-spin" fill="none" viewBox="0 0 24 24"><circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle><path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path></svg> Generating...';
  
  try {
    const res = await fetch(`${API_BASE}/threat-intel/fetch`, { method: 'POST' });
    const data = await res.json();
    if (data.success) {
      const msgs = ['Intelligence feed updated!', 'New threat data synchronized.', 'Latest security bulletins retrieved.', 'Threat landscape updated successfully.'];
      const randomMsg = msgs[Math.floor(Math.random() * msgs.length)];
      showToast('System Update', randomMsg, 'success');
      fetchIntel();
    } else {
      showToast('Error', 'Failed to generate intel', 'error');
    }
  } catch (e) {
    console.error(e);
    showToast('Error', 'Network error during refresh', 'error');
  } finally {
    btn.disabled = false;
    btn.innerHTML = originalHtml;
  }
});

// --- NEW FEATURE FUNCTIONS ---

// 1. Fetch Reports
async function fetchReports() {
  try {
    const res = await fetch(`${API_BASE}/reports`);
    const data = await res.json();
    if (data.success) {
      const list = document.getElementById('reports-list');
      if (!list) return;
      if (data.reports.length === 0) {
        list.innerHTML = '<p class="text-gray-400">No reports generated yet.</p>';
        return;
      }
      list.innerHTML = '';
      data.reports.forEach(report => {
        const levelColor = report.threatLevel === 'Critical' ? 'text-red-600' : (report.threatLevel === 'High' ? 'text-red-400' : (report.threatLevel === 'Medium' ? 'text-yellow-400' : 'text-green-400'));
        list.innerHTML += `
          <div class="bg-gray-800 border border-gray-700 rounded-xl p-6 shadow-lg">
            <div class="flex justify-between items-start mb-4">
              <div>
                <h3 class="font-bold text-lg">${report.fileName}</h3>
                <span class="text-xs text-gray-500">${new Date(report.timestamp).toLocaleString()}</span>
              </div>
              <span class="px-2 py-1 rounded text-xs font-bold bg-gray-900 ${levelColor}">${report.threatLevel}</span>
            </div>
            <div class="space-y-3">
              <p class="text-sm text-gray-300"><span class="font-semibold text-blue-400">Attack Type:</span> ${report.attackType}</p>
              <p class="text-sm text-gray-400 italic">"${report.summary}"</p>
              <div class="pt-3 border-t border-gray-700">
                <h4 class="text-xs font-bold text-gray-500 uppercase mb-2">AI Analysis</h4>
                <p class="text-xs text-gray-400 leading-relaxed">${report.aiAnalysis ? report.aiAnalysis.substring(0, 200) : ''}...</p>
              </div>
              <div class="flex gap-2 pt-2">
                <button onclick="viewFullReport('${report._id}')" class="text-xs bg-blue-600 hover:bg-blue-700 px-3 py-1 rounded">View Full Report</button>
              </div>
            </div>
          </div>
        `;
      });
    }
  } catch (err) {
    console.error("Error fetching reports", err);
  }
}

// 4. Report Modal Logic
window.viewFullReport = async (id) => {
  showLoadingOverlay();
  try {
    const res = await fetch(`${API_BASE}/reports/${id}`);
    const data = await res.json();
    if (!data.success) {
      showToast('Error', 'Could not load report details', 'error');
      return;
    }
    const report = data.report;

    const modal = document.getElementById('report-modal');
    const content = document.getElementById('modal-report-content');
    
    const logLabel = report.logFile || report.fileName || 'uploaded log';
    document.getElementById('modal-report-title').textContent = `Threat report`;

    let levelClass = 'text-green-400';
    if (report.threatLevel === 'Critical') levelClass = 'text-red-600';
    else if (report.threatLevel === 'High') levelClass = 'text-red-400';
    else if (report.threatLevel === 'Medium') levelClass = 'text-yellow-400';

    const ips = Array.isArray(report.suspiciousIps) ? report.suspiciousIps : [];
    const urls = Array.isArray(report.suspiciousUrls) ? report.suspiciousUrls : [];
    const domains = Array.isArray(report.suspiciousDomains) ? report.suspiciousDomains : [];
    const hashes = Array.isArray(report.suspiciousHashes) ? report.suspiciousHashes : [];
    const vt = Array.isArray(report.virusTotalResults) ? report.virusTotalResults : [];
    const groups = Array.isArray(report.groupedAlerts) ? report.groupedAlerts : [];
    const analysisText = escapeHtml(String(report.aiAnalysis || report.summary || ''));
    const recText = escapeHtml(String(report.recommendation || ''));
    const sumText = escapeHtml(String(report.summary || ''));

    const vtRows = vt.length
      ? vt
          .map(
            v =>
              `<tr class="border-b border-gray-800">
                <td class="py-2 pr-2 font-mono text-xs break-all">${escapeHtml(String(v.query || ''))}</td>
                <td class="py-2 px-2 text-xs">${escapeHtml(String(v.type || ''))}</td>
                <td class="py-2 px-2 text-xs">${v.error ? escapeHtml(v.message || 'error') : `malicious: ${v.malicious ?? 0}${v.mock ? ' (mock/demo)' : ''}`}</td>
              </tr>`
          )
          .join('')
      : `<tr><td colspan="3" class="py-4 text-gray-500 text-sm">No VirusTotal scans for this report (leave unchecked unless you opted in).</td></tr>`;

    const groupCards = groups.length
      ? groups
          .map(
            g => `
          <div class="bg-gray-900/70 border border-gray-700 rounded-lg p-4">
            <div class="flex flex-wrap gap-2 items-center mb-2">
              <span class="text-xs uppercase font-bold text-cyan-400">${escapeHtml(String(g.group || 'Alert'))}</span>
              ${g.severity ? `<span class="text-[10px] px-2 py-0.5 rounded bg-gray-800 text-amber-300">${escapeHtml(String(g.severity))}</span>` : ''}
              ${g.count != null ? `<span class="text-[10px] text-gray-500">count ${g.count}</span>` : ''}
            </div>
            <p class="font-semibold text-gray-100 text-sm">${escapeHtml(String(g.title || g.description || 'Finding'))}</p>
            ${g.description ? `<p class="text-gray-400 text-xs mt-1">${escapeHtml(String(g.description))}</p>` : ''}
          </div>`
          )
          .join('')
      : '<p class="text-gray-500 text-sm">No grouped alerts.</p>';

    content.innerHTML = `
      <div class="space-y-2 text-xs text-gray-500">
        <p><span class="font-semibold text-gray-400">Timestamp:</span> ${new Date(report.timestamp).toLocaleString()}</p>
        <p><span class="font-semibold text-gray-400">Log file:</span> ${escapeHtml(String(logLabel))}</p>
        <p><span class="font-semibold text-gray-400">Attack type (hypothesis):</span> <span class="text-blue-300">${escapeHtml(String(report.attackType || 'Unknown'))}</span></p>
      </div>

      <div class="grid grid-cols-2 sm:grid-cols-2 md:grid-cols-4 gap-3 md:gap-6">
        <div class="bg-gray-900/50 p-3 md:p-4 rounded-xl border border-gray-700">
          <label class="text-xs font-bold text-gray-500 uppercase block mb-1">Threat level</label>
          <span class="text-base md:text-lg font-bold ${levelClass}">${escapeHtml(String(report.threatLevel || 'Low'))}</span>
        </div>
        <div class="bg-gray-900/50 p-3 md:p-4 rounded-xl border border-gray-700">
          <label class="text-xs font-bold text-gray-500 uppercase block mb-1">Total entries</label>
          <span class="text-base md:text-lg font-bold text-white">${report.totalEntries ?? '—'}</span>
        </div>
        <div class="bg-gray-900/50 p-3 md:p-4 rounded-xl border border-gray-700 col-span-2 md:col-span-1">
          <label class="text-xs font-bold text-gray-500 uppercase block mb-1">Log type</label>
          <span class="text-base md:text-lg font-bold text-blue-400 break-words">${escapeHtml(String(report.logType || '—'))}</span>
        </div>
        <div class="bg-gray-900/50 p-3 md:p-4 rounded-xl border border-gray-700 col-span-2 md:col-span-1">
          <label class="text-xs font-bold text-gray-500 uppercase block mb-1">Report date</label>
          <span class="text-xs md:text-sm font-bold text-gray-300">${new Date(report.timestamp).toLocaleDateString()}</span>
        </div>
      </div>

      <div>
        <h3 class="text-lg font-bold text-white mb-3 border-b border-gray-700 pb-2">Summary</h3>
        <p class="text-gray-300 leading-relaxed">${sumText}</p>
      </div>

      <div class="grid grid-cols-1 md:grid-cols-2 gap-6 md:gap-8">
        <div>
          <h3 class="text-sm font-bold text-red-400 uppercase mb-3">Suspicious IPs</h3>
          <div class="flex flex-wrap gap-2">
            ${ips.map(ip => `<span class="bg-red-500/10 text-red-400 border border-red-500/20 px-2 py-1 rounded font-mono text-xs break-all">${escapeHtml(ip)}</span>`).join('') || '<span class="text-gray-500">None extracted</span>'}
          </div>
        </div>
        <div>
          <h3 class="text-sm font-bold text-purple-400 uppercase mb-3">Suspicious URLs</h3>
          <div class="flex flex-col gap-2">
            ${urls.map(url => `<span class="bg-purple-500/10 text-purple-400 border border-purple-500/20 px-2 py-1 rounded font-mono text-xs break-all">${escapeHtml(url)}</span>`).join('') || '<span class="text-gray-500">None extracted</span>'}
          </div>
        </div>
        <div>
          <h3 class="text-sm font-bold text-fuchsia-400 uppercase mb-3">Suspicious domains</h3>
          <div class="flex flex-wrap gap-2">
            ${domains.map(d => `<span class="bg-fuchsia-500/10 text-fuchsia-300 border border-fuchsia-500/20 px-2 py-1 rounded font-mono text-xs break-all">${escapeHtml(d)}</span>`).join('') || '<span class="text-gray-500">None extracted</span>'}
          </div>
        </div>
        <div>
          <h3 class="text-sm font-bold text-yellow-400 uppercase mb-3">File hashes</h3>
          <div class="flex flex-col gap-2">
            ${hashes.map(h => `<span class="bg-yellow-500/10 text-yellow-300 border border-yellow-500/20 px-2 py-1 rounded font-mono text-xs break-all">${escapeHtml(h)}</span>`).join('') || '<span class="text-gray-500">None extracted</span>'}
          </div>
        </div>
      </div>

      <div>
        <h3 class="text-lg font-bold text-amber-200 mb-2 border-b border-gray-700 pb-2">VirusTotal (sample)</h3>
        <div class="overflow-x-auto rounded-xl border border-gray-700">
          <table class="w-full text-left text-xs md:text-sm min-w-[320px]">
            <thead class="bg-gray-900/90 text-gray-400 uppercase text-[10px] md:text-xs">
              <tr>
                <th class="py-2 pl-3 pr-2 font-medium">Indicator</th>
                <th class="py-2 px-2 font-medium">Type</th>
                <th class="py-2 pr-3 font-medium">Result</th>
              </tr>
            </thead>
            <tbody class="text-gray-200">${vtRows}</tbody>
          </table>
        </div>
      </div>

      <div>
        <h3 class="text-lg font-bold text-cyan-300 mb-3 border-b border-gray-700 pb-2">Grouped alerts</h3>
        <div class="grid grid-cols-1 gap-3">${groupCards}</div>
      </div>

      <div class="bg-blue-500/5 border border-blue-500/20 rounded-2xl p-4 sm:p-6">
        <h3 class="text-lg font-bold text-blue-400 mb-3 flex items-center gap-2">
          <svg class="w-5 h-5 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M13 10V3L4 14h7v7l9-11h-7z"></path></svg>
          AI analysis
        </h3>
        <div class="text-gray-300 leading-relaxed whitespace-pre-wrap">${analysisText}</div>
      </div>

      <div class="bg-green-500/5 border border-green-500/20 rounded-2xl p-4 sm:p-6">
        <h3 class="text-lg font-bold text-green-400 mb-3 flex items-center gap-2">
          <svg class="w-5 h-5 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z"></path></svg>
          Recommendations
        </h3>
        <p class="text-gray-300 leading-relaxed">${recText}</p>
      </div>
    `;

    modal.classList.remove('hidden');
  } catch (err) {
    console.error("Error showing report", err);
  } finally {
    hideLoadingOverlay();
  }
};

window.closeReportModal = () => {
  document.getElementById('report-modal').classList.add('hidden');
};
