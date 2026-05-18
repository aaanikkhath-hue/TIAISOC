const mongoose = require('mongoose');

const ReportSchema = new mongoose.Schema({
  timestamp: { type: Date, default: Date.now },
  fileName: String,
  logFile: String,
  logType: String,
  totalEntries: Number,
  threatLevel: { type: String, enum: ['Low', 'Medium', 'High', 'Critical'], default: 'Low' },
  summary: String,
  attackType: String,
  suspiciousUrls: [String],
  suspiciousIps: [String],
  suspiciousDomains: [String],
  suspiciousHashes: [String],
  virusTotalResults: [mongoose.Schema.Types.Mixed],
  groupedAlerts: [mongoose.Schema.Types.Mixed],
  recommendation: String,
  aiAnalysis: String
});

module.exports = mongoose.model('Report', ReportSchema);
