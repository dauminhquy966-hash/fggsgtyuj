const express = require('express');
const router = express.Router();
const { requireAuth } = require('../middleware/auth');
router.use(requireAuth);
router.get('/stats', (req, res) => res.json({ ok: true }));
module.exports = router;
