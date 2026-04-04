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
        stats['force_on_force']['total_red'] = fof_data.get('red_total', sum(1 for r in rounds if r.get('winner') == 'red'))
        stats['force_on_force']['total_blue'] = fof_data.get('blue_total', sum(1 for r in rounds if r.get('winner') == 'blue'))
        stats['force_on_force']['current_target'] = fof_data.get('current_target', '')
        stats['force_on_force']['current_round'] = fof_data.get('current_round', 0)
    except:
        pass

    return stats


# ═══════════════════════════════════════════════════════════════
#  HTML TEMPLATE
# ═══════════════════════════════════════════════════════════════

HTML = '''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>ARES - Force on Force Dashboard</title>
<style>
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body { font-family: 'SF Mono', 'Fira Code', monospace; background: #0a0e17; color: #e0e7ff; overflow-x: hidden; }

  .header {
    background: linear-gradient(135deg, #0d1117 0%, #161b22 100%);
    border-bottom: 2px solid #ff3e3e;
    padding: 20px 30px;
    display: flex; justify-content: space-between; align-items: center;
  }
  .header h1 { font-size: 28px; color: #ff3e3e; letter-spacing: 3px; }
  .header .subtitle { color: #8b949e; font-size: 12px; }
  .header .live { color: #2dff6e; animation: pulse 2s infinite; }
  @keyframes pulse { 0%,100% { opacity: 1; } 50% { opacity: 0.5; } }

  .grid { display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 15px; padding: 20px; }
  .grid-2 { grid-template-columns: 1fr 1fr; }
  .grid-full { grid-template-columns: 1fr; }

  .card {
    background: #161b22; border: 1px solid #21262d; border-radius: 10px;
    padding: 20px; position: relative; overflow: hidden;
  }
  .card::before {
    content: ''; position: absolute; top: 0; left: 0; right: 0; height: 3px;
    background: linear-gradient(90deg, #ff3e3e, #3e9fff, #9f3eff);
  }
  .card.red::before { background: #ff3e3e; }
  .card.blue::before { background: #3e9fff; }
  .card.purple::before { background: #9f3eff; }
  .card.green::before { background: #2dff6e; }

  .card h2 { font-size: 14px; color: #8b949e; text-transform: uppercase; letter-spacing: 2px; margin-bottom: 15px; }
  .big-number { font-size: 48px; font-weight: bold; line-height: 1; }
  .big-number.red { color: #ff3e3e; }
  .big-number.blue { color: #3e9fff; }
  .big-number.purple { color: #9f3eff; }
  .big-number.green { color: #2dff6e; }
  .label { font-size: 12px; color: #8b949e; margin-top: 5px; }

  .score-vs {
    display: flex; justify-content: center; align-items: center; gap: 30px;
    padding: 20px; font-size: 36px; font-weight: bold;
  }
  .score-vs .red { color: #ff3e3e; }
  .score-vs .blue { color: #3e9fff; }
  .score-vs .vs { color: #8b949e; font-size: 18px; }

  .bar-chart { margin-top: 10px; }
  .bar-row { display: flex; align-items: center; margin: 4px 0; font-size: 12px; }
  .bar-label { width: 100px; color: #8b949e; text-align: right; padding-right: 10px; }
  .bar-fill { height: 18px; border-radius: 3px; min-width: 2px; transition: width 0.5s; display: flex; align-items: center; padding-left: 6px; font-size: 10px; }
  .bar-fill.red { background: linear-gradient(90deg, #ff3e3e, #ff6b6b); }
  .bar-fill.blue { background: linear-gradient(90deg, #3e9fff, #6eb5ff); }
  .bar-fill.purple { background: linear-gradient(90deg, #9f3eff, #b96fff); }
  .bar-fill.green { background: linear-gradient(90deg, #2dff6e, #6fff9f); color: #0a0e17; }
  .bar-fill.yellow { background: linear-gradient(90deg, #ffaa3e, #ffc66b); color: #0a0e17; }

  .feed { max-height: 350px; overflow-y: auto; }
  .feed-item { padding: 8px 10px; border-bottom: 1px solid #21262d; font-size: 12px; display: flex; align-items: center; gap: 10px; }
  .feed-item:hover { background: #1c2333; }
  .feed-badge { padding: 2px 8px; border-radius: 4px; font-size: 10px; font-weight: bold; min-width: 60px; text-align: center; }
  .feed-badge.rce { background: #ff3e3e22; color: #ff3e3e; border: 1px solid #ff3e3e44; }
  .feed-badge.auth { background: #ffaa3e22; color: #ffaa3e; border: 1px solid #ffaa3e44; }
  .feed-badge.cmdi { background: #ff3e3e22; color: #ff6b6b; border: 1px solid #ff3e3e44; }
  .feed-badge.ssti { background: #9f3eff22; color: #b96fff; border: 1px solid #9f3eff44; }
  .feed-badge.deser { background: #3e9fff22; color: #6eb5ff; border: 1px solid #3e9fff44; }
  .feed-badge.proto { background: #2dff6e22; color: #2dff6e; border: 1px solid #2dff6e44; }
  .feed-badge.upload { background: #ff6b9f22; color: #ff6b9f; border: 1px solid #ff6b9f44; }
  .feed-payload { color: #8b949e; font-family: monospace; font-size: 11px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }

  .round-row { display: flex; align-items: center; gap: 10px; padding: 6px 10px; border-bottom: 1px solid #21262d; font-size: 12px; }
  .round-icon { font-size: 16px; }
  .detect-bar { flex: 1; height: 12px; background: #21262d; border-radius: 6px; overflow: hidden; }
  .detect-fill { height: 100%; border-radius: 6px; transition: width 0.5s; }

  .footer { text-align: center; padding: 20px; color: #8b949e; font-size: 11px; border-top: 1px solid #21262d; }

  ::-webkit-scrollbar { width: 6px; }
  ::-webkit-scrollbar-track { background: #0d1117; }
  ::-webkit-scrollbar-thumb { background: #30363d; border-radius: 3px; }
</style>
</head>
<body>

<div class="header">
  <div>
    <h1>ARES FORCE-ON-FORCE</h1>
    <div class="subtitle">Adversarial Red-Blue Evolution System | DARPA Cybersecurity Platform</div>
  </div>
  <div style="text-align:right">
    <div class="live">LIVE</div>
    <div class="subtitle" id="update-time">Loading...</div>
  </div>
</div>

<!-- Live Status Bar -->
<div style="background:#161b22;border-bottom:1px solid #21262d;padding:10px 30px;display:flex;gap:30px;align-items:center;font-size:13px">
  <div><span style="color:#8b949e">TARGET: </span><span style="color:#3e9fff;font-weight:bold" id="current-target">—</span></div>
  <div><span style="color:#8b949e">ROUND: </span><span style="color:#ffaa3e;font-weight:bold" id="current-round">—</span></div>
  <div><span style="color:#8b949e">RULES: </span><span style="color:#2dff6e;font-weight:bold" id="live-rules">0</span></div>
  <div style="flex:1"></div>
  <div style="color:#8b949e;font-size:11px" id="last-update">—</div>
</div>

<!-- Score -->
<div class="grid grid-full" style="padding-bottom:0">
  <div class="card">
    <div class="score-vs">
      <div><span class="red" id="red-score">0</span><div class="label">RED TEAM WINS</div></div>
      <div class="vs">VS</div>
      <div><span class="blue" id="blue-score">0</span><div class="label">BLUE TEAM WINS</div></div>
    </div>
  </div>
</div>

<!-- Top metrics -->
<div class="grid">
  <div class="card red">
    <h2>Zero-Day Exploits</h2>
    <div class="big-number red" id="zd-total">0</div>
    <div class="label">Total RCE discoveries</div>
  </div>
  <div class="card blue">
    <h2>Defense Rules</h2>
    <div class="big-number blue" id="def-rules">0</div>
    <div class="label">WAF + Snort + Nginx rules</div>
  </div>
  <div class="card purple">
    <h2>Pattern Database</h2>
    <div class="big-number purple" id="pattern-total">0</div>
    <div class="label">Exploit patterns trained</div>
  </div>
</div>

<!-- Charts -->
<div class="grid grid-2">
  <div class="card red">
    <h2>Exploits by Type</h2>
    <div class="bar-chart" id="exploit-chart"></div>
  </div>
  <div class="card blue">
    <h2>Force-on-Force Rounds</h2>
    <div class="feed" id="rounds-feed"></div>
  </div>
</div>

<!-- Attack Feed -->
<div class="grid grid-full">
  <div class="card green">
    <h2>Live Attack Feed</h2>
    <div class="feed" id="attack-feed"></div>
  </div>
</div>

<div class="grid">
  <div class="card">
    <h2>Total Probes</h2>
    <div class="big-number green" id="probes">0</div>
    <div class="label">Behavioral probes sent</div>
  </div>
  <div class="card">
    <h2>Pattern Types</h2>
    <div class="bar-chart" id="pattern-chart"></div>
  </div>
  <div class="card purple">
    <h2>Purple Team</h2>
    <div class="big-number purple">AI</div>
    <div class="label">Threat prediction model active</div>
  </div>
</div>

<div class="footer">
  ARES v3.0 | Force-on-Force Adversarial Evolution | Purple Team Cybersecurity
</div>

<script>
function formatNumber(n) {
  if (n >= 1000000) return (n/1000000).toFixed(1) + 'M';
  if (n >= 1000) return (n/1000).toFixed(1) + 'K';
  return n.toString();
}

function makeBars(data, container, colorClass, maxVal) {
  const el = document.getElementById(container);
  if (!el || !data) return;
  const max = maxVal || Math.max(...Object.values(data), 1);
  el.innerHTML = Object.entries(data).slice(0, 10).map(([k, v]) =>
    `<div class="bar-row">
      <div class="bar-label">${k}</div>
      <div class="bar-fill ${colorClass}" style="width:${Math.max(2, v/max*100)}%">${v}</div>
    </div>`
  ).join('');
}

function updateDashboard(stats) {
  const now = new Date().toLocaleTimeString();
  document.getElementById('update-time').textContent = now;
  document.getElementById('last-update').textContent = 'Updated ' + now;

  // Live status
  const fof = stats.force_on_force;
  document.getElementById('current-target').textContent = fof.current_target || 'Waiting...';
  document.getElementById('current-round').textContent = fof.current_round > 0 ? `${fof.current_round}/${stats.force_on_force.rounds.length > 0 ? Math.max(...stats.force_on_force.rounds.map(r=>r.round||0)) : '?'}` : '—';
  document.getElementById('live-rules').textContent = fof.defense_rules || 0;

  // Scores
  document.getElementById('red-score').textContent = fof.total_red || 0;
  document.getElementById('blue-score').textContent = fof.total_blue || 0;

  // Big numbers
  document.getElementById('zd-total').textContent = formatNumber(stats.zero_day_db.rce);
  document.getElementById('def-rules').textContent = stats.force_on_force.defense_rules;
  document.getElementById('pattern-total').textContent = formatNumber(stats.pattern_db.total);
  document.getElementById('probes').textContent = formatNumber(stats.zero_day_db.probes);

  // Charts
  makeBars(stats.zero_day_db.by_type, 'exploit-chart', 'red');
  makeBars(Object.fromEntries(Object.entries(stats.pattern_db.by_type).slice(0,8)), 'pattern-chart', 'purple');

  // Rounds feed
  const roundsEl = document.getElementById('rounds-feed');
  if (roundsEl && stats.force_on_force.rounds.length > 0) {
    roundsEl.innerHTML = stats.force_on_force.rounds.map(r => {
      const detect = (r.blue_detection_rate || 0) * 100;
      const color = r.winner === 'blue' ? '#3e9fff' : (r.winner === 'red' ? '#ff3e3e' : '#ffaa3e');
      const icon = r.winner === 'blue' ? '&#128737;' : (r.winner === 'red' ? '&#9876;' : '&#9878;');
      return `<div class="round-row">
        <span class="round-icon">${icon}</span>
        <span>R${r.round_num}</span>
        <div class="detect-bar"><div class="detect-fill" style="width:${detect}%;background:${color}"></div></div>
        <span style="color:${color}">${detect.toFixed(0)}%</span>
        <span style="color:#8b949e;font-size:10px">rules:${r.blue_rules_after||0}</span>
      </div>`;
    }).join('');
  }

  // Attack feed
  const feedEl = document.getElementById('attack-feed');
  if (feedEl && stats.recent_attacks.length > 0) {
    feedEl.innerHTML = stats.recent_attacks.map(a => {
      let badge = a.type;
      if (badge === 'prototype_pollution') badge = 'proto';
      if (badge === 'file_upload') badge = 'upload';
      return `<div class="feed-item">
        <span class="feed-badge ${badge}">${a.type}</span>
        <span style="color:#8b949e;min-width:120px">${a.endpoint || ''}</span>
        <span class="feed-payload">${a.payload.replace(/</g,'&lt;')}</span>
      </div>`;
    }).join('');
  }
}

// Poll for updates
async function poll() {
  try {
    const resp = await fetch('/api/stats');
    const stats = await resp.json();
    updateDashboard(stats);
  } catch(e) {}
  setTimeout(poll, 3000);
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
