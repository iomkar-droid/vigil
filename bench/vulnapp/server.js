const express = require('express');
const { exec } = require('child_process');
const app = express();

app.get('/greet', (req, res) => {
  document.getElementById('out').innerHTML = req.query.name;      // VULN: DOM XSS sink
});

app.get('/ping', (req, res) => {
  exec("ping -c 1 " + req.query.host, () => res.send('ok'));      // VULN: command injection
});

app.get('/safe', (req, res) => {
  document.getElementById('out').textContent = req.query.name;    // safe
  res.send('ok');
});
