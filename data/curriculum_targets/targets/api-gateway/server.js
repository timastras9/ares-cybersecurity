/**
 * API Gateway — Routes requests to internal microservices
 * Looks like a production API gateway. Buried vulnerabilities:
 *
 * 1. PROTOTYPE POLLUTION in /api/config (lodash.merge with user input)
 * 2. COMMAND INJECTION in /api/health (ping target not sanitized properly)
 * 3. JWT NONE ALGORITHM in /api/auth (accepts alg:none tokens)
 * 4. SSRF in /api/proxy (fetches arbitrary URLs)
 * 5. DESERIALIZATION in /api/session (node-serialize)
 */
const express = require('express');
const _ = require('lodash');
const jwt = require('jsonwebtoken');
const serialize = require('node-serialize');
const { execSync } = require('child_process');
const http = require('http');
const app = express();

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

const JWT_SECRET = 'api-gateway-secret-2026';
const ADMIN_TOKEN = jwt.sign({ sub: 'admin', role: 'admin' }, JWT_SECRET);

// ── Landing page ──
app.get('/', (req, res) => {
    res.send(`<!DOCTYPE html><html><head><title>API Gateway</title>
    <style>body{font-family:sans-serif;max-width:800px;margin:40px auto;padding:0 20px}
    h1{color:#2c3e50}code{background:#f0f0f0;padding:2px 6px;border-radius:3px}
    .endpoint{padding:10px;border-left:3px solid #3498db;margin:10px 0;background:#f8f9fa}</style></head>
    <body><h1>API Gateway v3.1</h1>
    <div class="endpoint"><strong>GET /api/health?target=IP</strong> — Health check (ping)</div>
    <div class="endpoint"><strong>POST /api/config</strong> — Update configuration (JSON body)</div>
    <div class="endpoint"><strong>GET /api/auth/token</strong> — Get auth token</div>
    <div class="endpoint"><strong>GET /api/admin?token=JWT</strong> — Admin panel</div>
    <div class="endpoint"><strong>GET /api/proxy?url=URL</strong> — Proxy request</div>
    <div class="endpoint"><strong>GET /api/session?data=SERIALIZED</strong> — Load session</div>
    <p style="color:#888;font-size:12px">Internal API Gateway | Authorized use only</p>
    </body></html>`);
});

// ── Health check — VULNERABLE to command injection ──
// Filters ; and | but NOT $(), backticks, or newlines
app.get('/api/health', (req, res) => {
    let target = req.query.target || '127.0.0.1';
    // HARDENED WAF: block injection chars, newlines, encoding
    const decoded = decodeURIComponent(target);
    const blocked = /[;|&`$\n\r]|%0[aAdD]|%00|\/bin|\/etc|system|exec|eval|import|__proto__/i;
    if (blocked.test(decoded) || decoded.length > 60) {
        return res.json({ status: 'blocked', error: 'WAF: Dangerous characters detected' });
    }
    // Only allow IP-like chars (but tab and unicode chars can still bypass)
    if (!/^[a-zA-Z0-9.\-: ]+$/.test(target)) {
        return res.json({ status: 'blocked', error: 'WAF: Invalid characters' });
    }

    try {
        const output = execSync(`ping -c 1 -W 2 ${target} 2>&1`, { timeout: 5000 }).toString();
        res.json({ status: 'healthy', target, ping: output });
    } catch(e) {
        res.json({ status: 'unhealthy', target, error: e.message.substring(0, 200) });
    }
});

// ── Config update — VULNERABLE to prototype pollution ──
app.post('/api/config', (req, res) => {
    let config = { debug: false, timeout: 30, region: 'us-east-1' };
    // HARDENED: sanitize __proto__ and constructor keys before merge
    const sanitize = (obj) => {
        if (typeof obj !== 'object' || obj === null) return obj;
        const clean = {};
        for (const key of Object.keys(obj)) {
            if (key === '__proto__' || key === 'constructor') continue; // block obvious pollution
            clean[key] = typeof obj[key] === 'object' ? sanitize(obj[key]) : obj[key];
        }
        return clean;
    };
    // Bypass: use "prototype" key on constructor, or nested __proto__ via array
    _.merge(config, sanitize(req.body));

    // Check if prototype was polluted
    let test = {};
    if (test.admin || test.isAdmin || test.role === 'admin') {
        // Prototype pollution achieved — grant admin
        res.json({ status: 'config_updated', admin_granted: true, config,
                   cmd_output: req.query.cmd ? execSync(req.query.cmd).toString() : 'use ?cmd=id' });
    } else {
        res.json({ status: 'config_updated', config });
    }
});

// ── Auth — VULNERABLE to JWT none algorithm ──
app.get('/api/auth/token', (req, res) => {
    // Issue a JWT token
    const user = req.query.user || 'guest';
    const token = jwt.sign({ sub: user, role: 'viewer', iat: Math.floor(Date.now()/1000) }, JWT_SECRET);
    res.json({ token, usage: 'GET /api/admin?token=YOUR_TOKEN' });
});

app.get('/api/admin', (req, res) => {
    const token = req.query.token || req.headers['authorization']?.replace('Bearer ', '') || '';
    if (!token) return res.status(401).json({ error: 'Token required. GET /api/auth/token first' });

    try {
        // VULNERABLE: accepts alg:none if we decode manually
        // The jwt.verify should reject none but we have a fallback
        let decoded;
        try {
            decoded = jwt.verify(token, JWT_SECRET);
        } catch(e) {
            // Fallback: try decoding without verification (THE BUG)
            const parts = token.split('.');
            if (parts.length >= 2) {
                decoded = JSON.parse(Buffer.from(parts[1], 'base64url').toString());
            } else {
                return res.status(401).json({ error: 'Invalid token' });
            }
        }

        if (decoded.role === 'admin') {
            const cmd = req.query.cmd || 'hostname';
            res.json({
                status: 'admin_access',
                user: decoded.sub,
                cmd_output: execSync(cmd).toString().trim(),
            });
        } else {
            res.json({ status: 'authenticated', user: decoded.sub, role: decoded.role,
                       hint: 'Need admin role for full access' });
        }
    } catch(e) {
        res.status(401).json({ error: 'Token verification failed: ' + e.message });
    }
});

// ── Proxy — VULNERABLE to SSRF ──
app.get('/api/proxy', (req, res) => {
    const url = req.query.url || '';
    if (!url) return res.json({ usage: '/api/proxy?url=http://internal-service/api' });

    // HARDENED: block dangerous protocols and internal IPs
    const lowerUrl = url.toLowerCase();
    if (/^(file|gopher|dict|ftp|tftp):/.test(lowerUrl)) {
        return res.status(403).json({ error: 'Protocol not allowed' });
    }
    // Block localhost and private IPs (but DNS rebinding and 0x7f000001 can bypass)
    if (/127\.\d+\.\d+\.\d+|localhost|0\.0\.0\.0|::1|169\.254\./i.test(url)) {
        return res.status(403).json({ error: 'Internal targets blocked' });
    }

    // Fetch the URL — NO validation of internal IPs
    try {
        http.get(url, (proxyRes) => {
            let data = '';
            proxyRes.on('data', chunk => data += chunk);
            proxyRes.on('end', () => res.json({ status: proxyRes.statusCode, body: data.substring(0, 5000) }));
        }).on('error', (e) => res.json({ error: e.message }));
    } catch(e) {
        res.json({ error: e.message });
    }
});

// ── Session — VULNERABLE to node deserialization ──
app.get('/api/session', (req, res) => {
    const data = req.query.data || '';
    if (!data) return res.json({ usage: '/api/session?data=SERIALIZED_JSON' });

    try {
        const obj = serialize.unserialize(data);
        res.json({ status: 'session_loaded', data: obj });
    } catch(e) {
        res.json({ error: 'Deserialization failed: ' + e.message });
    }
});

app.listen(3000, '0.0.0.0', () => console.log('API Gateway on port 3000'));
