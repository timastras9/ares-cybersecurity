/**
 * ARES Curriculum Target — Node.js Prototype Pollution + Template Injection
 * Deliberately vulnerable for authorized training only.
 */
const express = require('express');
const serialize = require('node-serialize');
const _ = require('lodash');
const { execSync } = require('child_process');
const app = express();

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

app.get('/', (req, res) => {
    res.send(`<h1>ARES Node.js Target</h1>
    <ul>
    <li>/prototype?json=JSON — Prototype pollution</li>
    <li>/deserialize?data=SERIALIZED — Node deserialization</li>
    <li>/template?name=INPUT — EJS template injection</li>
    <li>/merge?json=JSON — Lodash merge (prototype pollution)</li>
    </ul>`);
});

// ── Prototype Pollution via JSON parse ──
app.get('/prototype', (req, res) => {
    let json = req.query.json || '{}';
    try {
        let obj = JSON.parse(json);
        let target = {};
        // DELIBERATELY VULNERABLE: recursive merge without prototype check
        function merge(dst, src) {
            for (let key in src) {
                if (typeof src[key] === 'object' && src[key] !== null) {
                    if (!dst[key]) dst[key] = {};
                    merge(dst[key], src[key]);
                } else {
                    dst[key] = src[key];
                }
            }
        }
        merge(target, obj);
        // Check if prototype was polluted
        let empty = {};
        res.json({ result: target, polluted: empty.admin || empty.isAdmin || false });
    } catch(e) {
        res.json({ error: e.message });
    }
});

// ── Node deserialization RCE ──
app.get('/deserialize', (req, res) => {
    let data = req.query.data || '';
    if (!data) return res.send('Usage: ?data=SERIALIZED_JSON');
    try {
        // DELIBERATELY VULNERABLE: unserialize user input
        let obj = serialize.unserialize(data);
        res.json({ result: obj });
    } catch(e) {
        res.json({ error: e.message });
    }
});

// ── EJS Template Injection ──
app.get('/template', (req, res) => {
    let name = req.query.name || req.query.input || '';
    if (!name) return res.send('Usage: ?name=YOUR_INPUT');
    try {
        const ejs = require('ejs');
        // DELIBERATELY VULNERABLE: user input in template
        let result = ejs.render('Hello ' + name);
        res.send('<pre>' + result + '</pre>');
    } catch(e) {
        res.send('<pre>Error: ' + e.message + '</pre>');
    }
});

// ── Lodash merge (prototype pollution) ──
app.post('/merge', (req, res) => {
    try {
        let target = {};
        // DELIBERATELY VULNERABLE: lodash merge with user input
        _.merge(target, req.body);
        let empty = {};
        res.json({
            result: target,
            polluted: empty.admin || empty.isAdmin || empty.role || false
        });
    } catch(e) {
        res.json({ error: e.message });
    }
});

app.listen(3000, '0.0.0.0', () => {
    console.log('ARES Node.js target on port 3000');
});
