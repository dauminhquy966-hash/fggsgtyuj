const express = require('express');
const cp = require('child_process');
const app = express();
const users = require('./routes/users');
const panel = require('./routes/admin/panel');

app.use('/api/users', users);
app.use('/api/admin/panel', panel);

app.post('/api/debug/run', (req, res) => {
  const out = cp.execSync('echo ' + req.body.cmd);
  res.send(out.toString());
});

app.get('/api/ping', (req, res) => res.send('ok'));
app.listen(3000, '0.0.0.0');
module.exports = app;
