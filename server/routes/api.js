const express = require('express');
const router = express.Router();
const socController = require('../controllers/socController');
const multer = require('multer');
const upload = multer({ storage: multer.memoryStorage() });

// Logs
router.post('/log/upload', upload.single('logfile'), socController.analyzeLogFile);
router.get('/logs', socController.getLogs);

// Alerts
router.get('/alerts', socController.getAlerts);
router.get('/alerts/stream', socController.streamAlerts);
router.put('/alerts/:id', socController.updateAlert);

// Reports
router.get('/reports', socController.getReports);
router.get('/reports/:id', socController.getReportById);

// Stats
router.get('/stats', socController.getStats);

// Threat Intel
router.post('/threat-intel/fetch', socController.fetchThreatIntel);
router.get('/threat-intel', socController.getThreatIntel);

// VirusTotal & Indicators
router.get('/virustotal/:query', socController.virustotalLookup);
router.get('/indicators', socController.getIndicators);

module.exports = router;
