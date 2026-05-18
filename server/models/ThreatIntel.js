const mongoose = require('mongoose');

const ThreatIntelSchema = new mongoose.Schema({
  date: { type: Date, default: Date.now },
  summary: { type: String, required: true },
  source: { type: String, default: 'Automated Bot' }
});

module.exports = mongoose.model('ThreatIntel', ThreatIntelSchema);
