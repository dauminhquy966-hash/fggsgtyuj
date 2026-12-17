const express = require('express');
const router = express.Router();
const db = require('../db/mysql');

router.get('/:id', (req, res) => {
  db.query('SELECT * FROM users WHERE id=' + req.params.id, (e, rows) => res.json(rows));
});

module.exports = router;
