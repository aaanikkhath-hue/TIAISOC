const mongoose = require('mongoose');

const LogSchema = new mongoose.Schema({
  timestamp: { type: Date, default: Date.now },
  ip: { type: String, required: true },
  eventType: { type: String, required: true },
  url: { type: String },
  query: { type: String },
  data: { type: String },
  aiClassification: { type: String, enum: ['Benign', 'Suspicious', 'Malicious'], default: 'Benign' },
  aiExplanation: { type: String },
  groupType: { type: String, enum: ['Brute Force', 'Phishing', 'Malware', 'Reconnaissance', 'None'], default: 'None' }
});

module.exports = mongoose.model('Log', LogSchema);
