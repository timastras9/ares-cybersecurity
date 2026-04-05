#!/usr/bin/env python3
"""ARES Force-on-Force — Web Dashboard
======================================
Real-time web interface showing red vs blue battle metrics.

Usage:
    python3 scripts/web_dashboard.py
    Then open http://localhost:8080

Features:
    - Live force-on-force metrics
    - Attack feed with payload details
    - Defense rule generation tracking
    - Purple team threat model stats
    - Zero-day database browser
"""

import asyncio
import json
import os
import sys
import time
import threading
from pathlib import Path
from http.server import HTTPServer, BaseHTTPRequestHandler

sys.path.insert(0, str(Path(__file__).parent.parent))

# Load env
env_path = Path(__file__).parent.parent / '.env'
if env_path.exists():
    for line in env_path.read_text().splitlines():
        if '=' in line and not line.startswith('#'):
            k, v = line.strip().split('=', 1)
            os.environ.setdefault(k, v)


# ═══════════════════════════════════════════════════════════════
#  DATA COLLECTION
# ═══════════════════════════════════════════════════════════════

def get_stats():
    """Collect all ARES stats for the dashboard."""
    stats = {
        'timestamp': time.time(),
        'zero_day_db': {'total': 0, 'rce': 0, 'probes': 0, 'by_type': {}},
        'pattern_db': {'total': 0, 'by_type': {}},
        'purple_model': {'accuracy': 0, 'threat_detection': 0, 'samples': 0},
        'force_on_force': {'rounds': [], 'defense_rules': 0, 'total_red': 0, 'total_blue': 0},
        'recent_attacks': [],
    }

    # Zero-day DB
    try:
        from engine.zero_day_db import ZeroDayDB
        db = ZeroDayDB()
        c = db.db.cursor()
        c.execute('SELECT COUNT(*) FROM discoveries WHERE rce=1')
        stats['zero_day_db']['rce'] = c.fetchone()[0]
        c.execute('SELECT COUNT(*) FROM discoveries')
        stats['zero_day_db']['total'] = c.fetchone()[0]
        c.execute('SELECT COUNT(*) FROM probes')
        stats['zero_day_db']['probes'] = c.fetchone()[0]
        c.execute('SELECT vuln_type, COUNT(*) FROM discoveries GROUP BY vuln_type ORDER BY COUNT(*) DESC')
        stats['zero_day_db']['by_type'] = {r[0]: r[1] for r in c.fetchall()}
        # Recent attacks
        c.execute('SELECT vuln_type, endpoint, payload, rce FROM discoveries ORDER BY id DESC LIMIT 20')
        stats['recent_attacks'] = [
            {'type': r[0], 'endpoint': r[1], 'payload': str(r[2])[:80], 'rce': bool(r[3])}
            for r in c.fetchall()
        ]
    except:
        pass

    # Pattern DB
    try:
        from engine.exploit_trainer import ExploitTrainer
        old_stdout = sys.stdout
        sys.stdout = open(os.devnull, 'w')
        t = ExploitTrainer()
        sys.stdout = old_stdout
        stats['pattern_db']['total'] = len(t.pattern_db.records)
        by_type = {}
        for r in t.pattern_db.records:
            by_type[r.vuln_type] = by_type.get(r.vuln_type, 0) + 1
        stats['pattern_db']['by_type'] = by_type
    except:
        pass

    # Force-on-force state — read live log first, fallback to state.json
    try:
        live_file = Path('data/force_on_force/live.json')
        state_file = Path('data/force_on_force/state.json')
        fof_data = {}
        if live_file.exists():
            fof_data = json.load(open(live_file))
        elif state_file.exists():
            d = json.load(open(state_file))
            fof_data = {'rounds': d.get('rounds', []), 'defense_rules': len(d.get('rules', []))}

        rounds = fof_data.get('rounds', [])
        stats['force_on_force']['defense_rules'] = fof_data.get('defense_rules', 0)
        stats['force_on_force']['rounds'] = rounds[-30:]
        rt = fof_data.get('red_total')
        stats['force_on_force']['total_red'] = rt if rt is not None else sum(1 for r in rounds if r.get('winner') == 'red')
        bt = fof_data.get('blue_total')
        stats['force_on_force']['total_blue'] = bt if bt is not None else sum(1 for r in rounds if r.get('winner') == 'blue')
        stats['force_on_force']['current_target'] = fof_data.get('current_target', '')
        stats['force_on_force']['current_round'] = fof_data.get('current_round', 0)
    except:
        pass

    return stats


# ═══════════════════════════════════════════════════════════════
#  HTML TEMPLATE
# ═══════════════════════════════════════════════════════════════

HTML = r'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>ARES // CLASSIFIED</title>
<link href="https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Rajdhani:wght@300;400;600;700&display=swap" rel="stylesheet">
<style>
  @import url('https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Rajdhani:wght@300;500;700&display=swap');
  :root {
    --gold: #c9a84c; --gold2: #f0d080; --red: #cc2200; --blue: #0077cc;
    --green: #00cc66; --silver: #a0b0c0; --bg: #050810; --bg2: #080d1a;
    --panel: #0a1020; --border: #1a2540;
  }
  * { margin:0; padding:0; box-sizing:border-box; }
  body { font-family:'Share Tech Mono',monospace; background:var(--bg); color:var(--silver); overflow-x:hidden; }

  /* Scanline overlay */
  body::before {
    content:''; position:fixed; top:0; left:0; width:100%; height:100%; pointer-events:none; z-index:999;
    background:repeating-linear-gradient(0deg,transparent,transparent 2px,rgba(0,0,0,.03) 2px,rgba(0,0,0,.03) 4px);
  }

  /* Corner brackets */
  .bracket { position:relative; }
  .bracket::before,.bracket::after {
    content:''; position:absolute; width:12px; height:12px; border-color:var(--gold); border-style:solid;
  }
  .bracket::before { top:0; left:0; border-width:1px 0 0 1px; }
  .bracket::after  { bottom:0; right:0; border-width:0 1px 1px 0; }

  /* Header */
  .header {
    background:linear-gradient(180deg,#0a1428 0%,#050810 100%);
    border-bottom:1px solid var(--gold); padding:0; position:relative; overflow:hidden;
  }
  .header::before {
    content:''; position:absolute; bottom:0; left:0; right:0; height:1px;
    background:linear-gradient(90deg,transparent,var(--gold),transparent);
  }
  .header-inner { display:flex; justify-content:space-between; align-items:center; padding:16px 30px; }
  .header-left { display:flex; align-items:center; gap:20px; }
  .mi6-logo {
    font-family:'Rajdhani',sans-serif; font-size:11px; font-weight:700; color:var(--gold);
    letter-spacing:4px; text-transform:uppercase; border:1px solid var(--gold);
    padding:4px 10px; position:relative;
  }
  .header h1 {
    font-family:'Rajdhani',sans-serif; font-size:26px; font-weight:700;
    color:var(--gold2); letter-spacing:6px; text-transform:uppercase;
  }
  .header h1 span { color:var(--red); }
  .header .sub { color:#506080; font-size:10px; letter-spacing:3px; margin-top:3px; text-transform:uppercase; }
  .live-indicator {
    display:flex; align-items:center; gap:8px; font-size:11px; letter-spacing:2px;
  }
  .live-dot { width:8px; height:8px; border-radius:50%; background:var(--green); box-shadow:0 0 8px var(--green); animation:pulse 1.5s infinite; }
  @keyframes pulse { 0%,100%{opacity:1;box-shadow:0 0 8px var(--green)} 50%{opacity:.5;box-shadow:0 0 3px var(--green)} }
  .live-text { color:var(--green); }
  #update-time { color:#506080; font-size:10px; }

  /* Status ticker */
  .status-bar {
    background:#03080f; border-bottom:1px solid #0d1a2e; padding:6px 30px;
    display:flex; gap:30px; align-items:center; font-size:11px; letter-spacing:1px;
  }
  .status-item { display:flex; align-items:center; gap:6px; }
  .status-label { color:#304060; text-transform:uppercase; }
  .status-val { color:var(--gold); }
  .status-sep { color:#1a3050; }

  /* Grid */
  .grid { display:grid; gap:12px; padding:12px 20px; }
  .grid-4 { grid-template-columns:repeat(4,1fr); }
  .grid-3 { grid-template-columns:repeat(3,1fr); }
  .grid-2 { grid-template-columns:1fr 1fr; }
  .grid-full { grid-template-columns:1fr; }
  .grid-2-1 { grid-template-columns:2fr 1fr; }

  /* Cards */
  .card {
    background:var(--panel); border:1px solid var(--border); position:relative; padding:18px;
    clip-path:polygon(0 0,calc(100% - 12px) 0,100% 12px,100% 100%,12px 100%,0 calc(100% - 12px));
  }
  .card::after {
    content:''; position:absolute; top:0; right:0; border-style:solid;
    border-width:0 12px 12px 0; border-color:transparent var(--border) transparent transparent;
  }
  .card-gold  { border-color:#3a2800; }
  .card-gold::before  { content:''; position:absolute; top:0; left:0; right:0; height:1px; background:linear-gradient(90deg,transparent,var(--gold),transparent); }
  .card-red   { border-color:#2a0800; }
  .card-red::before   { content:''; position:absolute; top:0; left:0; right:0; height:1px; background:linear-gradient(90deg,transparent,var(--red),transparent); }
  .card-blue  { border-color:#002050; }
  .card-blue::before  { content:''; position:absolute; top:0; left:0; right:0; height:1px; background:linear-gradient(90deg,transparent,var(--blue),transparent); }
  .card-green { border-color:#002a18; }
  .card-green::before { content:''; position:absolute; top:0; left:0; right:0; height:1px; background:linear-gradient(90deg,transparent,var(--green),transparent); }
  .card-silver{ border-color:#1a2030; }
  .card-silver::before{ content:''; position:absolute; top:0; left:0; right:0; height:1px; background:linear-gradient(90deg,transparent,var(--silver),transparent); }

  .card-label {
    font-size:9px; letter-spacing:3px; text-transform:uppercase; color:#304060;
    margin-bottom:10px; display:flex; align-items:center; gap:8px;
  }
  .card-label::after { content:''; flex:1; height:1px; background:var(--border); }

  /* Numbers */
  .big-num { font-family:'Rajdhani',sans-serif; font-size:52px; font-weight:700; line-height:1; }
  .big-num.gold   { color:var(--gold2); text-shadow:0 0 20px rgba(201,168,76,.3); }
  .big-num.red    { color:#ff4422; text-shadow:0 0 20px rgba(204,34,0,.4); }
  .big-num.blue   { color:#44aaff; text-shadow:0 0 20px rgba(0,119,204,.4); }
  .big-num.green  { color:var(--green); text-shadow:0 0 20px rgba(0,204,102,.3); }
  .big-num.silver { color:var(--silver); }
  .num-label { font-size:9px; letter-spacing:2px; color:#304060; text-transform:uppercase; margin-top:4px; }

  /* Score board */
  .scoreboard {
    display:flex; justify-content:center; align-items:center; gap:0; padding:10px 0;
  }
  .score-side { text-align:center; flex:1; padding:10px 20px; }
  .score-side.red-side { background:linear-gradient(135deg,rgba(204,34,0,.05),transparent); border-right:1px solid #1a2540; }
  .score-side.blue-side { background:linear-gradient(225deg,rgba(0,119,204,.05),transparent); }
  .score-team { font-size:9px; letter-spacing:4px; text-transform:uppercase; }
  .score-team.red  { color:var(--red); }
  .score-team.blue { color:var(--blue); }
  .score-num { font-family:'Rajdhani',sans-serif; font-size:72px; font-weight:700; line-height:1; margin:5px 0; }
  .score-num.red  { color:#ff4422; text-shadow:0 0 30px rgba(204,34,0,.5); }
  .score-num.blue { color:#44aaff; text-shadow:0 0 30px rgba(0,119,204,.5); }
  .score-div { font-family:'Rajdhani',sans-serif; font-size:24px; color:#304060; padding:0 20px; }

  /* Bars */
  .bar-row { display:flex; align-items:center; gap:8px; margin:3px 0; font-size:10px; }
  .bar-label { width:100px; color:#506080; text-align:right; padding-right:8px; letter-spacing:1px; }
  .bar-outer { flex:1; height:14px; background:#050c18; border:1px solid #0d1a2e; }
  .bar-inner { height:100%; transition:width .5s; display:flex; align-items:center; padding-left:4px; font-size:9px; }
  .bar-inner.red    { background:linear-gradient(90deg,#660000,#cc2200); }
  .bar-inner.blue   { background:linear-gradient(90deg,#002266,#0077cc); }
  .bar-inner.gold   { background:linear-gradient(90deg,#5a3c00,#c9a84c); color:#000; }
  .bar-inner.green  { background:linear-gradient(90deg,#003322,#00cc66); color:#000; }
  .bar-inner.silver { background:linear-gradient(90deg,#1a2030,#607080); }

  /* Feed */
  .feed { max-height:280px; overflow-y:auto; }
  .feed-row {
    display:flex; align-items:center; gap:8px; padding:5px 8px;
    border-bottom:1px solid #070f1e; font-size:10px; letter-spacing:.5px;
  }
  .feed-row:hover { background:#0a1428; }
  .feed-row.rce  { border-left:2px solid var(--red); }
  .feed-row.auth { border-left:2px solid var(--gold); }
  .feed-tag {
    font-size:8px; letter-spacing:2px; padding:1px 5px; border:1px solid; min-width:52px; text-align:center;
    text-transform:uppercase;
  }
  .tag-cmdi  { color:#ff4422; border-color:#551100; background:#1a0500; }
  .tag-auth  { color:var(--gold); border-color:#3a2800; background:#0d0a00; }
  .tag-ssti  { color:#9966ff; border-color:#331166; background:#0d0520; }
  .tag-sqli  { color:#44aaff; border-color:#003366; background:#000d1a; }
  .tag-deser { color:#44cccc; border-color:#006666; background:#001a1a; }
  .tag-proto { color:var(--green); border-color:#005522; background:#001a08; }
  .tag-file_upload { color:#ff66aa; border-color:#551133; background:#1a0010; }
  .tag-ssrf  { color:#ffaa44; border-color:#554400; background:#1a0d00; }
  .tag-rce   { color:#ff2200; border-color:#660000; background:#200000; }
  .feed-ep   { color:#304060; width:120px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  .feed-pay  { color:#506080; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; flex:1; font-size:9px; }

  /* Round rows */
  .round-row { display:flex; align-items:center; gap:8px; padding:5px 8px; border-bottom:1px solid #070f1e; font-size:10px; }
  .detect-bar { flex:1; height:8px; background:#050c18; border:1px solid #0d1a2e; }
  .detect-fill { height:100%; transition:width .6s; }

  /* Footer */
  .footer {
    text-align:center; padding:15px; color:#202c3c; font-size:9px; letter-spacing:3px;
    text-transform:uppercase; border-top:1px solid #0d1a2e;
  }

  /* Scrollbar */
  ::-webkit-scrollbar { width:4px; }
  ::-webkit-scrollbar-track { background:#030608; }
  ::-webkit-scrollbar-thumb { background:var(--gold); border-radius:0; }

  /* Glow effects */
  .glow-red  { text-shadow:0 0 10px var(--red); }
  .glow-gold { text-shadow:0 0 10px var(--gold); }
  .glow-green{ text-shadow:0 0 10px var(--green); }
</style>
</head>
<body>

<!-- HEADER -->
<div class="header">
  <div class="header-inner">
    <div class="header-left">
      <div class="mi6-logo">MI-6 // ARES</div>
      <div>
        <h1>FORCE<span>—</span>ON<span>—</span>FORCE</h1>
        <div class="sub">Adversarial Evolution System // DARPA Classified // Active</div>
      </div>
    </div>
    <div style="text-align:right">
      <div class="live-indicator">
        <div class="live-dot"></div>
        <span class="live-text">LIVE INTELLIGENCE</span>
      </div>
      <div id="update-time" style="margin-top:4px">—</div>
    </div>
  </div>
</div>

<!-- STATUS BAR -->
<div class="status-bar">
  <div class="status-item"><span class="status-label">Target</span><span class="status-sep">//</span><span class="status-val" id="current-target">—</span></div>
  <div class="status-item"><span class="status-label">Round</span><span class="status-sep">//</span><span class="status-val" id="current-round">—</span></div>
  <div class="status-item"><span class="status-label">Rules</span><span class="status-sep">//</span><span class="status-val" id="live-rules">0</span></div>
  <div class="status-item"><span class="status-label">Probes/s</span><span class="status-sep">//</span><span class="status-val" id="probe-rate">—</span></div>
  <div style="flex:1"></div>
  <div id="last-update" style="color:#203050;font-size:10px;letter-spacing:2px">—</div>
</div>

<!-- SCOREBOARD -->
<div class="grid grid-full" style="padding-bottom:0">
  <div class="card card-silver">
    <div class="scoreboard">
      <div class="score-side red-side">
        <div class="score-team red">Red Team // Offense</div>
        <div class="score-num red" id="red-score">0</div>
        <div style="font-size:9px;color:#501010;letter-spacing:2px">ROUNDS WON</div>
      </div>
      <div class="score-div">VS</div>
      <div class="score-side blue-side">
        <div class="score-num blue" id="blue-score">0</div>
        <div class="score-team blue">Blue Team // Defense</div>
        <div style="font-size:9px;color:#102050;letter-spacing:2px">ROUNDS WON</div>
      </div>
    </div>
  </div>
</div>

<!-- TOP METRICS -->
<div class="grid grid-4">
  <div class="card card-red">
    <div class="card-label">Zero-Day Exploits</div>
    <div class="big-num red" id="zd-total">0</div>
    <div class="num-label">RCE discoveries</div>
  </div>
  <div class="card card-blue">
    <div class="card-label">Defense Rules</div>
    <div class="big-num blue" id="def-rules">0</div>
    <div class="num-label">WAF // Snort // Nginx</div>
  </div>
  <div class="card card-gold">
    <div class="card-label">Pattern Arsenal</div>
    <div class="big-num gold" id="pattern-total">0</div>
    <div class="num-label">Exploit patterns</div>
  </div>
  <div class="card card-silver">
    <div class="card-label">Behavioral Probes</div>
    <div class="big-num silver" id="probes">0</div>
    <div class="num-label">Total probes sent</div>
  </div>
</div>

<!-- CHARTS + ROUNDS -->
<div class="grid grid-2">
  <div class="card card-red">
    <div class="card-label">Exploit Intelligence // By Type</div>
    <div id="exploit-chart"></div>
  </div>
  <div class="card card-blue">
    <div class="card-label">Battle Log // Force-on-Force Rounds</div>
    <div class="feed" id="rounds-feed"></div>
  </div>
</div>

<!-- LIVE ATTACK FEED -->
<div class="grid grid-full">
  <div class="card card-green">
    <div class="card-label">Live Attack Intelligence Feed</div>
    <div class="feed" id="attack-feed"></div>
  </div>
</div>

<!-- BOTTOM ROW -->
<div class="grid grid-3">
  <div class="card card-silver">
    <div class="card-label">Pattern Distribution</div>
    <div id="pattern-chart"></div>
  </div>
  <div class="card card-gold">
    <div class="card-label">Purple Team // Neural Model</div>
    <div class="big-num gold" style="font-size:36px">ACTIVE</div>
    <div class="num-label" id="model-label">Threat prediction engaged</div>
  </div>
  <div class="card card-blue">
    <div class="card-label">Arsenal Status</div>
    <div style="font-size:10px;line-height:2;letter-spacing:1px">
      <div><span style="color:#304060">Zero-Days  :</span> <span style="color:#ff4422" id="b-zd">—</span></div>
      <div><span style="color:#304060">Patterns   :</span> <span style="color:var(--gold)" id="b-pat">—</span></div>
      <div><span style="color:#304060">Probes     :</span> <span style="color:var(--blue)" id="b-probe">—</span></div>
      <div><span style="color:#304060">Def Rules  :</span> <span style="color:var(--green)" id="b-rules">—</span></div>
    </div>
  </div>
</div>

<div class="footer">ARES v3.0 // CLASSIFIED // DARPA CYBERSECURITY // Force-on-Force Adversarial Evolution</div>

<script>
let lastProbes = 0, lastTime = Date.now();

function fmt(n) {
  if(!n) return '0';
  if(n>=1e6) return (n/1e6).toFixed(1)+'M';
  if(n>=1e3) return (n/1e3).toFixed(1)+'K';
  return ''+n;
}

function makeBars(data, container, cls, maxVal) {
  const el = document.getElementById(container);
  if(!el||!data) return;
  const entries = Object.entries(data).sort((a,b)=>b[1]-a[1]).slice(0,8);
  const max = maxVal || Math.max(...entries.map(e=>e[1]),1);
  el.innerHTML = entries.map(([k,v]) =>
    `<div class="bar-row">
      <div class="bar-label">${k}</div>
      <div class="bar-outer"><div class="bar-inner ${cls}" style="width:${Math.max(2,v/max*100)}%">${v}</div></div>
    </div>`
  ).join('');
}

function tagClass(type) {
  const t = (type||'').replace('prototype_pollution','proto').replace('file_upload','upload');
  return `tag-${t}`;
}

function updateDashboard(stats) {
  const now = new Date();
  document.getElementById('update-time').textContent = now.toLocaleTimeString();
  document.getElementById('last-update').textContent = 'UPLINK // ' + now.toLocaleTimeString();

  // Probe rate
  const probes = stats.zero_day_db.probes || 0;
  const dt = (Date.now() - lastTime) / 1000;
  if(dt > 2) {
    const rate = Math.round((probes - lastProbes) / dt);
    document.getElementById('probe-rate').textContent = rate > 0 ? rate + '/s' : '—';
    lastProbes = probes; lastTime = Date.now();
  }

  const fof = stats.force_on_force;

  // Status bar
  document.getElementById('current-target').textContent = fof.current_target || 'STANDBY';
  document.getElementById('current-round').textContent = fof.current_round > 0 ? fof.current_round : '—';
  document.getElementById('live-rules').textContent = fof.defense_rules || 0;

  // Scoreboard
  document.getElementById('red-score').textContent = fof.total_red || 0;
  document.getElementById('blue-score').textContent = fof.total_blue || 0;

  // Metrics
  document.getElementById('zd-total').textContent     = fmt(stats.zero_day_db.rce);
  document.getElementById('def-rules').textContent    = fmt(fof.defense_rules);
  document.getElementById('pattern-total').textContent= fmt(stats.pattern_db.total);
  document.getElementById('probes').textContent       = fmt(probes);
  document.getElementById('b-zd').textContent         = fmt(stats.zero_day_db.rce);
  document.getElementById('b-pat').textContent        = fmt(stats.pattern_db.total);
  document.getElementById('b-probe').textContent      = fmt(probes);
  document.getElementById('b-rules').textContent      = fmt(fof.defense_rules);
  document.getElementById('model-label').textContent  = `${fmt(stats.pattern_db.total)} patterns loaded`;

  // Charts
  makeBars(stats.zero_day_db.by_type, 'exploit-chart', 'red');
  makeBars(Object.fromEntries(Object.entries(stats.pattern_db.by_type||{}).slice(0,8)), 'pattern-chart', 'gold');

  // Rounds feed
  const roundsEl = document.getElementById('rounds-feed');
  const rounds = fof.rounds || [];
  if(roundsEl && rounds.length > 0) {
    roundsEl.innerHTML = rounds.slice(-15).reverse().map(r => {
      const detect = ((r.blue_detection_rate || r.detect_rate || 0) * 100);
      const color = r.winner==='blue' ? '#0077cc' : r.winner==='red' ? '#cc2200' : '#c9a84c';
      const icon  = r.winner==='blue' ? '🛡' : r.winner==='red' ? '⚔' : '⚖';
      const label = (r.target||'').substring(0,12);
      return `<div class="round-row">
        <span style="font-size:12px">${icon}</span>
        <span style="color:#506080;min-width:80px">${label}</span>
        <span style="color:#304060;min-width:16px">R${r.round||r.round_num||'?'}</span>
        <div class="detect-bar"><div class="detect-fill" style="width:${detect}%;background:${color}"></div></div>
        <span style="color:${color};min-width:38px;text-align:right">${detect.toFixed(0)}%</span>
      </div>`;
    }).join('');
  }

  // Attack feed
  const feedEl = document.getElementById('attack-feed');
  if(feedEl && (stats.recent_attacks||[]).length > 0) {
    feedEl.innerHTML = stats.recent_attacks.map(a => {
      const t = (a.type||'').replace('prototype_pollution','proto').replace('file_upload','upload');
      return `<div class="feed-row ${a.rce?'rce':''}">
        <span class="feed-tag ${tagClass(a.type)}">${t}</span>
        <span class="feed-ep">${a.endpoint||''}</span>
        <span class="feed-pay">${(a.payload||'').replace(/</g,'&lt;')}</span>
      </div>`;
    }).join('');
  }
}

async function poll() {
  try {
    const r = await fetch('/api/stats');
    const s = await r.json();
    updateDashboard(s);
  } catch(e) {}
  setTimeout(poll, 2000);
}
poll();
</script>
</body>
</html>'''



# ═══════════════════════════════════════════════════════════════
#  HTTP SERVER
# ═══════════════════════════════════════════════════════════════

class DashboardHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == '/api/stats':
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Access-Control-Allow-Origin', '*')
            self.end_headers()
            stats = get_stats()
            self.wfile.write(json.dumps(stats).encode())
        else:
            self.send_response(200)
            self.send_header('Content-Type', 'text/html')
            self.end_headers()
            self.wfile.write(HTML.encode())

    def log_message(self, format, *args):
        pass  # Suppress request logs


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8080

    print(f'\033[91m{"="*55}\033[0m')
    print(f'\033[91m  ARES Force-on-Force Web Dashboard\033[0m')
    print(f'\033[91m{"="*55}\033[0m')
    print(f'  Open: \033[96mhttp://localhost:{port}\033[0m')
    print(f'  Stats API: \033[96mhttp://localhost:{port}/api/stats\033[0m')
    print(f'\033[91m{"="*55}\033[0m\n')

    server = HTTPServer(('0.0.0.0', port), DashboardHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print('\n  Dashboard stopped.')
        server.server_close()


if __name__ == '__main__':
    main()
