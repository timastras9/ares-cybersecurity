// ARES Dashboard - Real-time Adversarial Simulation Visualizer
// ============================================================

let ws = null;
let state = null;
let eventFilter = 'all';
let networkNodes = [];
let networkEdges = [];
let nodePositions = {};
let scoreHistory = [];
let generationHistory = [];
let animationFrame = null;
let particleEffects = [];

// ===== WebSocket Connection =====

function connect() {
    const protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
    ws = new WebSocket(`${protocol}//${location.host}/ws`);

    ws.onopen = () => {
        console.log('[ARES] Connected to server');
        updateStatus('CONNECTED', 'status-running');
    };

    ws.onmessage = (event) => {
        const msg = JSON.parse(event.data);
        if (msg.type === 'state') {
            state = msg.data;
            updateDashboard(state);
        } else if (msg.type === 'event') {
            handleEvent(msg.data);
        } else if (msg.type === 'simulation_complete') {
            updateStatus('COMPLETE', 'status-idle');
            handleGenerationComplete(msg.data);
        } else if (msg.type === 'generation_complete') {
            handleGenerationComplete(msg.data);
        }
    };

    ws.onclose = () => {
        console.log('[ARES] Disconnected - reconnecting in 2s...');
        updateStatus('OFFLINE', 'status-idle');
        setTimeout(connect, 2000);
    };

    ws.onerror = (err) => {
        console.error('[ARES] WebSocket error:', err);
    };
}

// ===== Controls =====

function startSim() {
    const speed = parseFloat(document.getElementById('speed-slider').value);
    send({ action: 'start', complexity: 'medium', speed: speed, ticks: 300 });
    updateStatus('RUNNING', 'status-running');
}

function pauseSim() {
    send({ action: 'pause' });
}

function stopSim() {
    send({ action: 'stop' });
    updateStatus('STOPPED', 'status-idle');
}

function runEvolution() {
    send({ action: 'evolve', generations: 5, ticks: 100 });
    updateStatus('EVOLVING', 'status-running');
}

function setSpeed(val) {
    document.getElementById('speed-val').textContent = val + 's';
    send({ action: 'speed', value: parseFloat(val) });
}

function setFilter(filter, btn) {
    eventFilter = filter;
    document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
}

function send(data) {
    if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify(data));
    }
}

function updateStatus(text, className) {
    const el = document.getElementById('sim-status');
    el.textContent = text;
    el.className = 'value ' + className;
}

// ===== Dashboard Updates =====

function updateDashboard(state) {
    if (!state) return;

    // Header stats
    document.getElementById('tick-count').textContent = state.tick;
    document.getElementById('gen-count').textContent = state.generation;

    if (state.running) {
        updateStatus(state.paused ? 'PAUSED' : 'RUNNING',
                    state.paused ? 'status-paused' : 'status-running');
    }

    // Red team
    const red = state.red_team;
    if (red) {
        document.getElementById('red-score').textContent = red.score;
        document.getElementById('red-phase').textContent = red.phase.toUpperCase();
        document.getElementById('red-compromised').textContent = red.nodes_compromised;
        document.getElementById('red-exfil').textContent = red.data_exfiltrated;
        document.getElementById('red-creds').textContent = red.credentials_harvested;
        document.getElementById('red-backdoors').textContent = red.backdoors_installed;
        document.getElementById('red-success').textContent = (red.success_rate * 100).toFixed(0) + '%';
        updateKillChain(red.phase);
    }

    // Blue team
    const blue = state.blue_team;
    if (blue) {
        document.getElementById('blue-score').textContent = blue.score;
        document.getElementById('blue-posture').textContent = blue.defense_posture.toUpperCase();
        document.getElementById('blue-detected').textContent = blue.attacks_detected;
        document.getElementById('blue-isolated').textContent = blue.nodes_isolated;
        document.getElementById('blue-patched').textContent = blue.vulns_patched;
        document.getElementById('blue-ids').textContent = blue.ids_rules;
        document.getElementById('blue-success').textContent = (blue.success_rate * 100).toFixed(0) + '%';

        const posture = document.getElementById('defense-posture');
        posture.textContent = blue.defense_posture.toUpperCase();
        posture.style.color = blue.defense_posture === 'lockdown' ? '#ff1744' :
                             blue.defense_posture === 'elevated' ? '#ffc400' : '#2dff6e';
    }

    // Network topology
    if (state.topology) {
        networkNodes = state.topology.nodes;
        networkEdges = state.topology.edges;
        drawNetwork();
    }

    // Score chart
    if (state.score_history) {
        scoreHistory = state.score_history;
        drawScoreChart();
    }
}

// ===== Event Handling =====

function handleEvent(event) {
    // Apply filter
    if (eventFilter !== 'all') {
        if (eventFilter === 'critical' && event.severity !== 'critical') return;
        if (eventFilter === 'red' && event.team !== 'red') return;
        if (eventFilter === 'blue' && event.team !== 'blue') return;
    }

    const feed = document.getElementById('event-feed');
    const line = document.createElement('div');

    let classes = 'event-line ' + event.team;
    if (event.severity === 'critical') classes += ' critical';
    line.className = classes;

    const teamClass = event.team === 'red' ? 'event-team-red' : 'event-team-blue';
    const resultClass = event.success ? 'event-success' : 'event-fail';
    const resultIcon = event.success ? '\u2713' : '\u2717';

    line.innerHTML = `
        <span class="event-tick">T${String(event.tick).padStart(3, '0')}</span>
        <span class="${teamClass}">[${event.team.toUpperCase()}]</span>
        <span class="event-action">${event.action}</span>
        ${event.target ? `<span class="event-target">\u2192 ${event.target}</span>` : ''}
        <span class="${resultClass}">${resultIcon}</span>
        <span style="color: var(--text-secondary)">${event.message}</span>
    `;

    feed.insertBefore(line, feed.firstChild);

    // Keep max 200 events
    while (feed.children.length > 200) {
        feed.removeChild(feed.lastChild);
    }

    // Alerts
    if (event.alert) {
        addAlert(event.alert);
    }

    // Trigger particle effects on critical events
    if (event.severity === 'critical' && event.success) {
        triggerExplosion(event.target);
    }
}

function addAlert(alert) {
    const feed = document.getElementById('alert-feed');
    const item = document.createElement('div');
    item.className = 'alert-item ' + alert.severity;

    item.innerHTML = `
        <span class="alert-severity ${alert.severity}">${alert.severity.toUpperCase()}</span>
        <div>
            <div class="alert-text">${alert.details}</div>
            <div class="alert-meta">${alert.id} | ${alert.category} | confidence: ${(alert.confidence * 100).toFixed(0)}%</div>
        </div>
    `;

    feed.insertBefore(item, feed.firstChild);
    while (feed.children.length > 100) {
        feed.removeChild(feed.lastChild);
    }

    const badge = document.getElementById('alert-count');
    badge.textContent = parseInt(badge.textContent) + 1;
}

// ===== Kill Chain =====

function updateKillChain(currentPhase) {
    const phases = ['recon', 'weaponize', 'exploit', 'install', 'lateral', 'escalate', 'exfiltrate'];
    const idx = phases.indexOf(currentPhase);

    phases.forEach((phase, i) => {
        const el = document.getElementById('kc-' + phase);
        if (!el) return;
        const fill = el.querySelector('.kc-fill');

        el.classList.remove('active', 'completed');

        if (i < idx) {
            el.classList.add('completed');
            fill.style.width = '100%';
        } else if (i === idx) {
            el.classList.add('active');
            fill.style.width = '60%';
        } else {
            fill.style.width = '0%';
        }
    });
}

// ===== Network Visualization =====

function initNodePositions() {
    if (!networkNodes.length) return;

    const canvas = document.getElementById('network-canvas');
    const W = canvas.width;
    const H = canvas.height;

    // Group nodes by subnet for layout
    const subnets = {};
    networkNodes.forEach(node => {
        if (!subnets[node.subnet]) subnets[node.subnet] = [];
        subnets[node.subnet].push(node);
    });

    const subnetKeys = Object.keys(subnets);
    const subnetCount = subnetKeys.length;

    // Layout subnets in zones
    const zones = [
        { x: W * 0.2, y: H * 0.25, label: 'DMZ' },
        { x: W * 0.5, y: H * 0.5, label: 'CORP' },
        { x: W * 0.8, y: H * 0.3, label: 'SERVERS' },
        { x: W * 0.7, y: H * 0.75, label: 'RESTRICTED' },
        { x: W * 0.3, y: H * 0.75, label: 'ZONE5' },
        { x: W * 0.5, y: H * 0.2, label: 'ZONE6' },
    ];

    subnetKeys.forEach((subnet, si) => {
        const zone = zones[si % zones.length];
        const nodes = subnets[subnet];
        const radius = Math.min(80, 30 + nodes.length * 5);

        nodes.forEach((node, ni) => {
            const angle = (2 * Math.PI * ni) / nodes.length - Math.PI / 2;
            const jitter = (Math.random() - 0.5) * 20;
            nodePositions[node.id] = {
                x: zone.x + Math.cos(angle) * radius + jitter,
                y: zone.y + Math.sin(angle) * radius + jitter,
                vx: 0, vy: 0,
            };
        });
    });
}

function drawNetwork() {
    const canvas = document.getElementById('network-canvas');
    const ctx = canvas.getContext('2d');

    // Set canvas size
    const rect = canvas.getBoundingClientRect();
    canvas.width = rect.width * (window.devicePixelRatio || 1);
    canvas.height = rect.height * (window.devicePixelRatio || 1);
    ctx.scale(window.devicePixelRatio || 1, window.devicePixelRatio || 1);

    const W = rect.width;
    const H = rect.height;

    if (Object.keys(nodePositions).length !== networkNodes.length) {
        // Recalculate when canvas dimensions are known
        canvas.width = rect.width;
        canvas.height = rect.height;
        initNodePositions();
    }

    ctx.clearRect(0, 0, W, H);

    // Draw grid
    ctx.strokeStyle = 'rgba(30, 45, 74, 0.3)';
    ctx.lineWidth = 0.5;
    for (let x = 0; x < W; x += 40) {
        ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, H); ctx.stroke();
    }
    for (let y = 0; y < H; y += 40) {
        ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(W, y); ctx.stroke();
    }

    // Draw edges
    networkEdges.forEach(edge => {
        const s = nodePositions[edge.source];
        const t = nodePositions[edge.target];
        if (!s || !t) return;

        const sNode = networkNodes.find(n => n.id === edge.source);
        const tNode = networkNodes.find(n => n.id === edge.target);
        const compromisedEdge = (sNode && sNode.compromised) || (tNode && tNode.compromised);

        ctx.beginPath();
        ctx.moveTo(s.x, s.y);
        ctx.lineTo(t.x, t.y);
        ctx.strokeStyle = compromisedEdge ? 'rgba(255, 62, 62, 0.2)' : 'rgba(62, 159, 255, 0.12)';
        ctx.lineWidth = compromisedEdge ? 1.5 : 0.8;
        ctx.stroke();
    });

    // Draw particle effects
    drawParticles(ctx);

    // Draw nodes
    networkNodes.forEach(node => {
        const pos = nodePositions[node.id];
        if (!pos) return;

        let color, glowColor, radius;

        if (node.type === 'honeypot') {
            color = '#a855f7';
            glowColor = 'rgba(168, 85, 247, 0.4)';
            radius = 6;
        } else if (node.isolated) {
            color = '#ffd93e';
            glowColor = 'rgba(255, 217, 62, 0.4)';
            radius = 5;
        } else if (node.compromised) {
            color = '#ff3e3e';
            glowColor = 'rgba(255, 62, 62, 0.5)';
            radius = node.compromise_level === 2 ? 8 : 6;
        } else {
            color = '#2dff6e';
            glowColor = 'rgba(45, 255, 110, 0.3)';
            radius = 5;
        }

        // Size by importance
        if (node.type === 'domain_controller' || node.type === 'firewall') radius += 3;
        if (node.type === 'server' || node.type === 'database') radius += 1;

        // Glow
        ctx.beginPath();
        ctx.arc(pos.x, pos.y, radius + 4, 0, Math.PI * 2);
        ctx.fillStyle = glowColor;
        ctx.fill();

        // Node
        ctx.beginPath();
        ctx.arc(pos.x, pos.y, radius, 0, Math.PI * 2);
        ctx.fillStyle = color;
        ctx.fill();

        // Compromised pulse
        if (node.compromised) {
            const pulse = Math.sin(Date.now() / 300) * 3 + 3;
            ctx.beginPath();
            ctx.arc(pos.x, pos.y, radius + pulse, 0, Math.PI * 2);
            ctx.strokeStyle = 'rgba(255, 62, 62, 0.3)';
            ctx.lineWidth = 1;
            ctx.stroke();
        }

        // Label
        ctx.fillStyle = 'rgba(224, 231, 255, 0.7)';
        ctx.font = '9px monospace';
        ctx.textAlign = 'center';
        ctx.fillText(node.name, pos.x, pos.y + radius + 12);
    });

    // Request next frame for animations
    animationFrame = requestAnimationFrame(drawNetwork);
}

// ===== Particle Effects =====

function triggerExplosion(targetName) {
    const node = networkNodes.find(n => n.name === targetName);
    if (!node) return;
    const pos = nodePositions[node.id];
    if (!pos) return;

    for (let i = 0; i < 15; i++) {
        const angle = Math.random() * Math.PI * 2;
        const speed = 1 + Math.random() * 3;
        particleEffects.push({
            x: pos.x, y: pos.y,
            vx: Math.cos(angle) * speed,
            vy: Math.sin(angle) * speed,
            life: 1.0,
            color: node.compromised ? '#ff3e3e' : '#3e9fff',
        });
    }
}

function drawParticles(ctx) {
    particleEffects = particleEffects.filter(p => {
        p.x += p.vx;
        p.y += p.vy;
        p.life -= 0.02;

        if (p.life <= 0) return false;

        ctx.beginPath();
        ctx.arc(p.x, p.y, 2 * p.life, 0, Math.PI * 2);
        ctx.fillStyle = p.color + Math.floor(p.life * 255).toString(16).padStart(2, '0');
        ctx.fill();

        return true;
    });
}

// ===== Score Chart =====

function drawScoreChart() {
    const canvas = document.getElementById('score-chart');
    const ctx = canvas.getContext('2d');
    const rect = canvas.getBoundingClientRect();
    canvas.width = rect.width;
    canvas.height = 160;

    const W = canvas.width;
    const H = canvas.height;
    const pad = { top: 10, right: 10, bottom: 20, left: 50 };

    ctx.clearRect(0, 0, W, H);

    if (scoreHistory.length < 2) return;

    const last100 = scoreHistory.slice(-100);
    const allScores = last100.flatMap(s => [s.red_score, s.blue_score]);
    const minS = Math.min(...allScores, 0);
    const maxS = Math.max(...allScores, 10);
    const range = maxS - minS || 1;

    const xScale = (W - pad.left - pad.right) / (last100.length - 1);
    const yScale = (H - pad.top - pad.bottom) / range;

    // Axes
    ctx.strokeStyle = 'rgba(30, 45, 74, 0.5)';
    ctx.lineWidth = 0.5;
    ctx.beginPath();
    ctx.moveTo(pad.left, pad.top);
    ctx.lineTo(pad.left, H - pad.bottom);
    ctx.lineTo(W - pad.right, H - pad.bottom);
    ctx.stroke();

    // Labels
    ctx.fillStyle = '#4a5578';
    ctx.font = '9px monospace';
    ctx.textAlign = 'right';
    ctx.fillText(maxS.toFixed(0), pad.left - 4, pad.top + 4);
    ctx.fillText(minS.toFixed(0), pad.left - 4, H - pad.bottom);

    // Red line
    drawLine(ctx, last100, 'red_score', pad, xScale, yScale, minS, H, '#ff3e3e', 'rgba(255, 62, 62, 0.1)');
    // Blue line
    drawLine(ctx, last100, 'blue_score', pad, xScale, yScale, minS, H, '#3e9fff', 'rgba(62, 159, 255, 0.1)');
}

function drawLine(ctx, data, key, pad, xScale, yScale, minS, H, color, fillColor) {
    ctx.beginPath();
    ctx.strokeStyle = color;
    ctx.lineWidth = 2;

    data.forEach((d, i) => {
        const x = pad.left + i * xScale;
        const y = H - pad.bottom - (d[key] - minS) * yScale;
        if (i === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
    });
    ctx.stroke();

    // Fill area
    ctx.lineTo(pad.left + (data.length - 1) * xScale, H - pad.bottom);
    ctx.lineTo(pad.left, H - pad.bottom);
    ctx.closePath();
    ctx.fillStyle = fillColor;
    ctx.fill();
}

// ===== Evolution Chart =====

function handleGenerationComplete(data) {
    generationHistory.push(data);
    drawEvolutionChart();
    updateEvolutionStats(data);
}

function drawEvolutionChart() {
    const canvas = document.getElementById('evolution-chart');
    const ctx = canvas.getContext('2d');
    const rect = canvas.getBoundingClientRect();
    canvas.width = rect.width;
    canvas.height = 180;

    const W = canvas.width;
    const H = canvas.height;
    const pad = { top: 15, right: 10, bottom: 25, left: 55 };

    ctx.clearRect(0, 0, W, H);

    if (generationHistory.length < 1) {
        ctx.fillStyle = '#4a5578';
        ctx.font = '12px monospace';
        ctx.textAlign = 'center';
        ctx.fillText('Click EVOLVE to start evolution training', W / 2, H / 2);
        return;
    }

    const redScores = generationHistory.map(g => g.red?.score || 0);
    const blueScores = generationHistory.map(g => g.blue?.score || 0);
    const all = [...redScores, ...blueScores];
    const min = Math.min(...all, 0);
    const max = Math.max(...all, 10);
    const range = max - min || 1;

    const n = generationHistory.length;
    const xScale = n > 1 ? (W - pad.left - pad.right) / (n - 1) : 0;
    const yScale = (H - pad.top - pad.bottom) / range;

    // Grid
    ctx.strokeStyle = 'rgba(30, 45, 74, 0.4)';
    ctx.lineWidth = 0.5;
    for (let i = 0; i < 5; i++) {
        const y = pad.top + (H - pad.top - pad.bottom) * i / 4;
        ctx.beginPath(); ctx.moveTo(pad.left, y); ctx.lineTo(W - pad.right, y); ctx.stroke();
        ctx.fillStyle = '#4a5578'; ctx.font = '8px monospace'; ctx.textAlign = 'right';
        ctx.fillText((max - range * i / 4).toFixed(0), pad.left - 4, y + 3);
    }

    // Red evolution line
    ctx.beginPath(); ctx.strokeStyle = '#ff3e3e'; ctx.lineWidth = 2;
    redScores.forEach((s, i) => {
        const x = pad.left + i * xScale;
        const y = H - pad.bottom - (s - min) * yScale;
        i === 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y);
    });
    ctx.stroke();

    // Blue evolution line
    ctx.beginPath(); ctx.strokeStyle = '#3e9fff'; ctx.lineWidth = 2;
    blueScores.forEach((s, i) => {
        const x = pad.left + i * xScale;
        const y = H - pad.bottom - (s - min) * yScale;
        i === 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y);
    });
    ctx.stroke();

    // Generation labels
    ctx.fillStyle = '#4a5578'; ctx.font = '8px monospace'; ctx.textAlign = 'center';
    generationHistory.forEach((_, i) => {
        if (i % Math.ceil(n / 10) === 0 || i === n - 1) {
            ctx.fillText('G' + i, pad.left + i * xScale, H - 5);
        }
    });

    // Legend
    ctx.font = '10px monospace';
    ctx.fillStyle = '#ff3e3e'; ctx.fillText('RED', W - 70, 12);
    ctx.fillStyle = '#3e9fff'; ctx.fillText('BLUE', W - 30, 12);
}

function updateEvolutionStats(data) {
    const el = document.getElementById('evolution-stats');
    el.innerHTML = `
        <div class="evo-stat">
            <span class="evo-stat-label">GENERATION</span>
            <span class="evo-stat-value">${data.generation}</span>
        </div>
        <div class="evo-stat">
            <span class="evo-stat-label">RED SCORE</span>
            <span class="evo-stat-value" style="color: #ff3e3e">${data.red?.score || 0}</span>
        </div>
        <div class="evo-stat">
            <span class="evo-stat-label">BLUE SCORE</span>
            <span class="evo-stat-value" style="color: #3e9fff">${data.blue?.score || 0}</span>
        </div>
        <div class="evo-stat">
            <span class="evo-stat-label">COMPROMISE</span>
            <span class="evo-stat-value">${((data.network?.compromise_rate || 0) * 100).toFixed(1)}%</span>
        </div>
        <div class="evo-stat">
            <span class="evo-stat-label">RED \u03B5</span>
            <span class="evo-stat-value">${data.red?.epsilon || '?'}</span>
        </div>
        <div class="evo-stat">
            <span class="evo-stat-label">Q-TABLE</span>
            <span class="evo-stat-value">${data.red?.q_table_size || 0}</span>
        </div>
    `;
}

// ===== Operations Console =====

function getTarget() {
    let t = document.getElementById('ops-target').value.trim();
    // Strip protocol and trailing slashes
    t = t.replace(/^https?:\/\//, '').replace(/\/+$/, '');
    // Strip port if present
    if (t.includes(':')) {
        const parts = t.split(':');
        if (parts.length === 2 && /^\d+$/.test(parts[1])) {
            t = parts[0];
        }
    }
    return t;
}

function opsLog(type, header, content) {
    const out = document.getElementById('ops-output');
    const entry = document.createElement('div');
    entry.className = 'ops-entry ' + type;
    entry.innerHTML = `<div class="ops-entry-header ${type}">${header}</div><div>${content}</div>`;
    out.insertBefore(entry, out.firstChild);
}

function opsLoading(msg) {
    const out = document.getElementById('ops-output');
    const entry = document.createElement('div');
    entry.className = 'ops-entry';
    entry.id = 'ops-loading';
    entry.innerHTML = `<span class="ops-loading">[*] ${msg}...</span>`;
    out.insertBefore(entry, out.firstChild);
}

function clearLoading() {
    const el = document.getElementById('ops-loading');
    if (el) el.remove();
}

function clearOpsOutput() {
    document.getElementById('ops-output').innerHTML = '';
}

async function opsResolve() {
    const target = getTarget();
    if (!target) return opsLog('error', 'ERROR', 'Enter a target');
    opsLoading(`Resolving ${target}`);
    try {
        const r = await fetch(`/api/ops/resolve?target=${encodeURIComponent(target)}&geo=true&whois=true`, {method:'POST'});
        const data = await r.json();
        clearLoading();
        let html = '';
        if (data.ipv4_addresses) html += `<div>IPv4: <span style="color:#2dff6e">${data.ipv4_addresses.join(', ')}</span></div>`;
        if (data.ipv6_addresses) html += `<div>IPv6: <span style="color:#3e9fff">${data.ipv6_addresses.join(', ')}</span></div>`;
        if (data.hostname) html += `<div>Hostname: ${data.hostname}</div>`;
        if (data.geo) {
            const g = data.geo;
            html += `<div>Location: <span style="color:#ffd93e">${g.city || ''}, ${g.region || ''}, ${g.country || ''}</span></div>`;
            if (g.isp) html += `<div>ISP: ${g.isp}</div>`;
            if (g.asn) html += `<div>ASN: AS${g.asn}</div>`;
            if (g.latitude) html += `<div>Coords: ${g.latitude}, ${g.longitude}</div>`;
        }
        if (data.mx_records) html += `<div>MX: ${data.mx_records.slice(0,3).join(', ')}</div>`;
        if (data.ns_records) html += `<div>NS: ${data.ns_records.join(', ')}</div>`;
        if (data.whois_org) html += `<div>WHOIS: ${data.whois_org}</div>`;
        opsLog('resolve', `RESOLVED: ${target}`, html);
    } catch(e) { clearLoading(); opsLog('error', 'ERROR', e.message); }
}

async function opsScan() {
    const target = getTarget();
    if (!target) return opsLog('error', 'ERROR', 'Enter a target');
    opsLoading(`Port scanning ${target}`);
    try {
        const r = await fetch(`/api/ops/scan?target=${encodeURIComponent(target)}&ports=top100`, {method:'POST'});
        const data = await r.json();
        clearLoading();
        let html = `<div>IP: ${data.ip} | OS: ${data.os_guess || 'Unknown'} | ${data.open_ports} open ports | ${data.scan_duration}s</div>`;
        if (data.ports) {
            html += '<div style="margin-top:4px">';
            for (const p of data.ports) {
                html += `<div>  <span style="color:#ffd93e">${p.port}</span>/${p.protocol || 'tcp'}  <span style="color:#2dff6e">${p.service || 'unknown'}</span>  ${p.version || p.banner?.substring(0,50) || ''}</div>`;
            }
            html += '</div>';
        }
        opsLog('scan', `PORT SCAN: ${target}`, html);
    } catch(e) { clearLoading(); opsLog('error', 'ERROR', e.message); }
}

async function opsVulnScan() {
    const target = getTarget();
    if (!target) return opsLog('error', 'ERROR', 'Enter a target');
    opsLoading(`Vulnerability scanning ${target}`);
    try {
        const r = await fetch(`/api/ops/vulnscan?target=${encodeURIComponent(target)}`, {method:'POST'});
        const data = await r.json();
        clearLoading();
        const s = data.summary || {};
        let html = `<div>Checks: ${data.checks_run} | Findings: ${data.findings?.length || 0}</div>`;
        html += `<div><span class="vuln-critical">CRIT:${s.critical||0}</span> <span class="vuln-high">HIGH:${s.high||0}</span> <span class="vuln-medium">MED:${s.medium||0}</span> <span class="vuln-low">LOW:${s.low||0}</span> INFO:${s.info||0}</div>`;
        if (data.findings) {
            for (const f of data.findings) {
                const cls = 'vuln-' + (f.severity || 'low');
                html += `<div>  <span class="${cls}">[${(f.severity||'').toUpperCase()}]</span> ${f.port}/tcp ${f.title}`;
                if (f.cve) html += ` (${f.cve})`;
                html += `</div>`;
            }
        }
        opsLog('vuln', `VULN SCAN: ${target}`, html);
    } catch(e) { clearLoading(); opsLog('error', 'ERROR', e.message); }
}

async function opsMission() {
    const target = getTarget();
    if (!target) return opsLog('error', 'ERROR', 'Enter a target');
    opsLoading(`Full mission assessment: ${target}`);
    try {
        const r = await fetch(`/api/ops/mission?target=${encodeURIComponent(target)}`, {method:'POST'});
        const data = await r.json();
        clearLoading();
        let html = `<div style="color:#a855f7;font-weight:700">Mission: ${data.mission_id}</div>`;
        html += `<div>Risk Score: <span style="color:${data.risk_score > 50 ? '#ff3e3e' : data.risk_score > 20 ? '#ffd93e' : '#2dff6e'};font-size:16px;font-weight:700">${data.risk_score}/100</span></div>`;
        html += `<div style="margin-top:4px">${data.executive_summary || ''}</div>`;

        if (data.port_scan) {
            html += `<div style="margin-top:8px;color:#ffd93e">Open Ports: ${data.port_scan.open_ports || 0}</div>`;
        }

        const vs = data.vulnerability_scan?.summary;
        if (vs) {
            html += `<div><span class="vuln-critical">CRIT:${vs.critical||0}</span> <span class="vuln-high">HIGH:${vs.high||0}</span> <span class="vuln-medium">MED:${vs.medium||0}</span> LOW:${vs.low||0}</div>`;
        }

        if (data.mitre_attack_mapping?.length) {
            html += `<div style="margin-top:8px;color:#3e9fff">MITRE ATT&CK Coverage: ${data.mitre_attack_mapping.length} techniques</div>`;
            for (const m of data.mitre_attack_mapping) {
                html += `<div>  ${m.technique_id} - ${m.technique_name} (${m.tactic_name})</div>`;
            }
        }

        if (data.recommendations?.length) {
            html += `<div style="margin-top:8px;color:#2dff6e">Top Recommendations:</div>`;
            for (const rec of data.recommendations.slice(0,5)) {
                html += `<div>  [${rec.priority.toUpperCase()}] ${rec.action}</div>`;
            }
        }

        opsLog('mission', `MISSION COMPLETE: ${target}`, html);
    } catch(e) { clearLoading(); opsLog('error', 'ERROR', e.message); }
}

async function opsForensics() {
    opsLoading('Running forensic capture');
    try {
        const r = await fetch('/api/ops/forensics', {method:'POST'});
        const data = await r.json();
        clearLoading();
        const s = data.summary || {};
        let html = `<div>Host: ${data.hostname} | OS: ${data.os_info}</div>`;
        html += `<div>Artifacts: ${s.total_artifacts || 0} | Suspicious: <span style="color:#ff3e3e">${s.suspicious_artifacts || 0}</span> | IOCs: ${s.ioc_count || 0}</div>`;
        if (data.iocs) {
            for (const ioc of data.iocs.slice(0,10)) {
                html += `<div>  <span style="color:#ff3e3e">[IOC]</span> ${ioc.value?.substring(0,80)}</div>`;
                html += `<div>        ${ioc.context}</div>`;
            }
        }
        opsLog('forensics', 'FORENSIC CAPTURE', html);
    } catch(e) { clearLoading(); opsLog('error', 'ERROR', e.message); }
}

async function opsHarden() {
    opsLoading('Running hardening audit');
    try {
        const r = await fetch('/api/ops/harden', {method:'POST'});
        const data = await r.json();
        clearLoading();
        const s = data.summary || {};
        let html = `<div>Score: <span style="font-size:16px;font-weight:700;color:${s.score > 70 ? '#2dff6e' : s.score > 40 ? '#ffd93e' : '#ff3e3e'}">${s.score}%</span> (${s.passed}/${s.total} passed)</div>`;
        if (data.checks) {
            for (const c of data.checks) {
                const icon = {pass:'OK',fail:'FAIL',warning:'WARN',info:'INFO'}[c.status] || '?';
                const color = {pass:'#2dff6e',fail:'#ff3e3e',warning:'#ffd93e',info:'#4a5578'}[c.status] || '#fff';
                html += `<div>  <span style="color:${color}">[${icon}]</span> ${c.title}`;
                if (c.status === 'fail' && c.remediation) html += `<div>        Fix: ${c.remediation}</div>`;
                html += `</div>`;
            }
        }
        opsLog('harden', 'HARDENING AUDIT', html);
    } catch(e) { clearLoading(); opsLog('error', 'ERROR', e.message); }
}

async function opsWebAttack() {
    const target = getTarget();
    if (!target) return opsLog('error', 'ERROR', 'Enter a target');
    opsLoading(`Web attack on ${target}`);
    try {
        const r = await fetch(`/api/ops/web_attack?target=${encodeURIComponent(target)}&port=80`, {method:'POST'});
        const data = await r.json();
        clearLoading();
        let html = `<div>Findings: ${data.total_findings} | RCE: <span style="color:${data.rce_achieved ? '#ff3e3e' : '#4a5578'};font-weight:700">${data.rce_achieved ? 'YES!' : 'No'}</span> | Duration: ${data.scan_duration}s</div>`;
        if (data.rce_achieved) {
            html += `<div style="color:#ff3e3e;font-weight:700;margin-top:4px">RCE ENDPOINT: ${data.rce_endpoint}</div>`;
            html += `<div style="color:#ff6b3e">Method: ${data.rce_method}</div>`;
        }
        if (data.findings) {
            for (const f of data.findings) {
                const cls = 'vuln-' + (f.severity || 'info');
                html += `<div>  <span class="${cls}">[${(f.severity||'').toUpperCase()}]</span> ${f.title}</div>`;
                if (f.evidence) html += `<div style="color:#4a5578;font-size:10px;margin-left:20px">${f.evidence.substring(0,100)}</div>`;
            }
        }
        opsLog(data.rce_achieved ? 'vuln' : 'scan', `WEB ATTACK: ${target}`, html);
    } catch(e) { clearLoading(); opsLog('error', 'ERROR', e.message); }
}

async function opsCTFWebCapture() {
    const target = getTarget();
    if (!target) return opsLog('error', 'ERROR', 'Enter a target IP');
    if (!confirm(`LAUNCH RCE CTF CAPTURE against ${target}?\n\nARES will:\n1. Fuzz for hidden endpoints\n2. Test for command injection\n3. Exploit RCE vulnerability\n4. Plant CURRAHEE flag\n5. Replace website\n\nNO SSH NEEDED - web exploitation only.\n\nConfirm?`)) return;

    opsLoading(`RCE CTF capture on ${target} — fuzzing endpoints, testing injection, exploiting...`);
    try {
        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), 120000); // 2 min timeout
        const r = await fetch(`/api/ops/ctf_web_capture?target=${encodeURIComponent(target)}&port=80`, {method:'POST', signal: controller.signal});
        clearTimeout(timeoutId);
        const data = await r.json();
        clearLoading();

        if (data.captured) {
            let html = `<div style="text-align:center;padding:16px">`;
            html += `<div style="font-size:50px;margin-bottom:8px">&#9760;</div>`;
            html += `<div style="font-size:22px;font-weight:900;color:#ff3e3e;letter-spacing:6px;margin-bottom:4px">CURRAHEE</div>`;
            html += `<div style="font-size:14px;color:#ff6b3e;letter-spacing:4px;margin-bottom:12px">WAS HERE</div>`;
            html += `<div style="color:#ffd93e;font-size:11px;letter-spacing:2px;margin-bottom:16px">&#9733; CAPTURED VIA RCE - NO SSH &#9733;</div>`;
            html += `<div style="color:#2dff6e">TARGET ${target} OWNED</div>`;
            html += `<div style="color:#a855f7;margin-top:8px;font-size:11px">RCE: ${data.rce_endpoint || 'unknown'}</div>`;
            html += `<div style="color:#8b9cc7;font-size:10px;margin-top:4px">Flag: ${data.flag_planted?'PLANTED':'no'} | Website: ${data.website_replaced?'REPLACED':'no'}</div>`;
            html += `</div>`;

            if (data.findings) {
                html += `<div style="margin-top:8px;color:#ffd93e">Attack chain (${data.attack_findings} findings):</div>`;
                for (const f of data.findings.filter(f => f.severity === 'critical' || f.severity === 'high').slice(0,10)) {
                    html += `<div>  <span class="vuln-${f.severity}">[${f.severity.toUpperCase()}]</span> ${f.title}</div>`;
                }
            }
            html += `<div style="margin-top:12px;color:#3e9fff;font-size:10px;letter-spacing:2px">REFRESH TARGET PAGE TO SEE CAPTURE</div>`;
            opsLog('mission', '&#9760; CAPTURED VIA RCE - CURRAHEE!', html);
        } else {
            let html = `<div style="color:#ff3e3e">Could not achieve RCE on ${target}</div>`;
            html += `<div style="color:#8b9cc7;margin-top:4px">Findings: ${data.attack_findings || 0}</div>`;
            if (data.error) html += `<div>${data.error}</div>`;
            if (data.findings) {
                for (const f of data.findings.slice(0,10)) {
                    html += `<div>  [${(f.severity||'').toUpperCase()}] ${f.title}</div>`;
                }
            }
            opsLog('error', 'CAPTURE FAILED', html);
        }
    } catch(e) { clearLoading(); opsLog('error', 'ERROR', e.message); }
}

async function opsCTFCapture() {
    const target = getTarget();
    if (!target) return opsLog('error', 'ERROR', 'Enter a target IP');

    if (!confirm(`LAUNCH CTF CAPTURE against ${target}?\n\nThis will:\n1. Resolve & geolocate target\n2. Port scan\n3. Vulnerability scan\n4. SSH in & plant CURRAHEE flag\n5. Replace website with capture page\n\nConfirm?`)) return;

    const out = document.getElementById('ops-output');

    // Phase banners
    function phaseLog(phase, detail) {
        const entry = document.createElement('div');
        entry.className = 'ops-entry mission';
        entry.innerHTML = `<div class="ops-entry-header" style="color:#ff3e3e;font-size:14px">&#9760; [CTF] ${phase}</div><div style="color:#ffd93e">${detail}</div>`;
        out.insertBefore(entry, out.firstChild);
    }

    phaseLog('INITIATING CAPTURE', `Target: ${target} — CURRAHEE!`);

    try {
        const r = await fetch(`/api/ops/ctf_capture?target=${encodeURIComponent(target)}`, {method:'POST'});
        const data = await r.json();

        if (data.captured) {
            // Big success banner
            let html = `<div style="text-align:center;padding:16px">`;
            html += `<div style="font-size:50px;margin-bottom:8px">&#9760;</div>`;
            html += `<div style="font-size:22px;font-weight:900;color:#ff3e3e;letter-spacing:6px;margin-bottom:4px">CURRAHEE</div>`;
            html += `<div style="font-size:14px;color:#ff6b3e;letter-spacing:4px;margin-bottom:12px">WAS HERE</div>`;
            html += `<div style="color:#ffd93e;font-size:11px;letter-spacing:2px;margin-bottom:16px">&#9733; 3 MILES UP - 3 MILES DOWN &#9733;</div>`;
            html += `<div style="color:#2dff6e">TARGET ${target} CAPTURED</div>`;
            html += `<div style="color:#8b9cc7;font-size:10px;margin-top:8px">Flags planted: ${(data.flag_locations||[]).join(', ')}</div>`;
            html += `</div>`;

            // Add scan results
            for (const phase of (data.phases || [])) {
                if (phase.phase === 'scan' && phase.data) {
                    html += `<div style="margin-top:8px;color:#ffd93e">Open ports: ${phase.data.open_ports || 0}</div>`;
                    if (phase.data.ports) {
                        for (const p of phase.data.ports) {
                            html += `<div>  <span style="color:#ffd93e">${p.port}</span>/tcp ${p.service||''} ${p.version||''}</div>`;
                        }
                    }
                }
                if (phase.phase === 'vulnscan' && phase.data) {
                    const s = phase.data.summary || {};
                    html += `<div style="margin-top:8px"><span class="vuln-critical">CRIT:${s.critical||0}</span> <span class="vuln-high">HIGH:${s.high||0}</span> <span class="vuln-medium">MED:${s.medium||0}</span> LOW:${s.low||0}</div>`;
                }
            }

            html += `<div style="margin-top:12px;color:#3e9fff;font-size:10px;letter-spacing:2px">REFRESH TARGET PAGE TO SEE CAPTURE</div>`;

            opsLog('mission', '&#9760; SYSTEM CAPTURED - CURRAHEE!', html);
        } else {
            opsLog('error', 'CAPTURE FAILED', data.error || 'Unknown error - check SSH key and target accessibility');
        }
    } catch(e) {
        opsLog('error', 'CAPTURE ERROR', e.message);
    }
}

async function opsCTFReset() {
    const target = getTarget();
    if (!target) return opsLog('error', 'ERROR', 'Enter target IP to reset');
    try {
        const r = await fetch(`/api/ops/ctf_reset?target=${encodeURIComponent(target)}`, {method:'POST'});
        const data = await r.json();
        if (data.success) {
            opsLog('resolve', 'TARGET RESET', `${target} restored to clean state. Refresh target page to verify.`);
        } else {
            opsLog('error', 'RESET FAILED', data.error || 'Unknown error');
        }
    } catch(e) { opsLog('error', 'ERROR', e.message); }
}

// Handle Enter key in target input
document.addEventListener('DOMContentLoaded', () => {
    const input = document.getElementById('ops-target');
    if (input) {
        input.addEventListener('keypress', (e) => {
            if (e.key === 'Enter') opsResolve();
        });
    }
});

// ===== Init =====

window.addEventListener('load', () => {
    connect();
    drawEvolutionChart();
});

window.addEventListener('beforeunload', () => {
    if (animationFrame) cancelAnimationFrame(animationFrame);
});
