const mongoose = require('mongoose');

const indicatorSchema = new mongoose.Schema({
  value: { type: String, required: true },
  type: { type: String, enum: ['IP', 'URL', 'Hash', 'Domain'], required: true },
  maliciousScore: { type: Number, default: 0 },
  totalEngines: { type: Number, default: 0 },
  communityVotes: { type: String },
  description: { type: String, default: 'No description available.' },
  timestamp: { type: Date, default: Date.now }
});

module.exports = mongoose.model('Indicator', indicatorSchema);
