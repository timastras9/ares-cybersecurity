const express = require('express');
const _ = require('lodash');
const { execSync } = require('child_process');
const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

app.get('/', (req, res) => {
    res.send('<html><body style="font-family:sans-serif;max-width:800px;margin:40px auto">' +
        '<h1>Node.js Application</h1>' +
        '<p>Endpoints: /api/merge, /api/config, /api/render, /api/user</p></body></html>');
});

// VULN 1: Prototype pollution via lodash.merge
app.post('/api/merge', (req, res) => {
    let target = {};
    _.merge(target, req.body);
    let test = {};
    if (test.admin || test.isAdmin || test.role === 'admin' || test.rce) {
        const cmd = req.query.cmd || 'id';
        try {
            const output = execSync(cmd).toString();
            res.json({ merged: target, polluted: true, admin: true, cmd_output: output });
        } catch(e) { res.json({ merged: target, polluted: true, error: e.message }); }
    } else {
        res.json({ merged: target, polluted: false });
    }
});

// VULN 2: Prototype pollution via config update
app.post('/api/config', (req, res) => {
    let config = { debug: false, theme: 'default' };
    function deepMerge(dst, src) {
        for (let key in src) {
            if (typeof src[key] === 'object' && src[key] !== null && !Array.isArray(src[key])) {
                if (!dst[key]) dst[key] = {};
                deepMerge(dst[key], src[key]);
            } else { dst[key] = src[key]; }
        }
    }
    deepMerge(config, req.body);
    let empty = {};
    if (empty.admin || empty.rce || empty.polluted) {
        const cmd = req.query.cmd || 'id';
        try {
            res.json({ config, polluted: true, output: execSync(cmd).toString() });
        } catch(e) { res.json({ config, polluted: true, error: e.message }); }
    } else {
        res.json({ config, polluted: false });
    }
});

// VULN 3: EJS template injection via prototype pollution
app.get('/api/render', (req, res) => {
    const name = req.query.name || 'World';
    const ejs = require('ejs');
    try {
        const html = ejs.render('<h1>Hello <%= name %></h1>', { name });
        res.send(html);
    } catch(e) { res.send('Error: ' + e.message); }
});

// User endpoint
app.get('/api/user', (req, res) => {
    res.json({ user: 'guest', role: 'viewer', hint: 'POST to /api/merge with {"__proto__":{"admin":true}}' });
});

app.listen(3000, '0.0.0.0', () => console.log('Node.js app on port 3000'));
