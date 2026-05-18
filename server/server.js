require('dotenv').config();
const express = require('express');
const cors = require('cors');
const cron = require('node-cron');
const path = require('path');
const connectDB = require('../config/db');

const app = express();

// Middlewares
app.use(cors());
app.use(express.json());

// Routes attached to /api
const apiRoutes = require('./routes/api');
app.use('/api', apiRoutes);

// Frontend static serving
app.use(express.static(path.join(__dirname, '../client')));

// Basic route fallback
app.use((req, res) => {
  res.sendFile(path.join(__dirname, '../client', 'index.html'));
});

// Setup Cron Job for daily Threat Intel fetch at 8 AM
cron.schedule('0 8 * * *', async () => {
  console.log('Running daily Threat Intel fetch...');
  try {
    const fetch = require('node-fetch').default || require('node-fetch');
    // Using local API to simulate the fetch job via controller
    await fetch(`http://localhost:${process.env.PORT || 5000}/api/threat-intel/fetch`, { method: 'POST' });
  } catch (e) {
    console.error("Cron Job Error:", e.message);
  }
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
  connectDB();
});
