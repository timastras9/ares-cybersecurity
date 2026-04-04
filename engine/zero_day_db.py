"""ARES - Zero-Day Discovery Database
=============================================
SQLite database that stores every zero-day exploit discovered
by the mutation engine. Tracks lineage, mutations, targets,
and allows querying by vuln type, target, or technique.

Tables:
  discoveries  — Every zero-day exploit found
  probes       — Behavioral probe results per target
  predictions  — Vulnerability predictions with confidence
  mutations    — Mutation lineage tracking (parent → child)
  targets      — Target profiles and what worked on them

USAGE:
  from engine.zero_day_db import ZeroDayDB
  db = ZeroDayDB()
  db.record_discovery(payload, endpoint, param, vuln_type, ...)
  results = db.search(vuln_type='cmdi', min_fitness=0.8)
  stats = db.stats()
"""

import json
import sqlite3
import time
from pathlib import Path


DB_PATH = Path('data/ares_zero_days.db')


def get_db() -> sqlite3.Connection:
    """Get database connection, creating tables if needed."""
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(str(DB_PATH))
    db.row_factory = sqlite3.Row
    _create_tables(db)
    return db


def _create_tables(db: sqlite3.Connection):
    db.executescript('''
        CREATE TABLE IF NOT EXISTS discoveries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp REAL NOT NULL,
            target TEXT NOT NULL,
            port INTEGER NOT NULL,
            endpoint TEXT NOT NULL,
            param TEXT NOT NULL,
            payload TEXT NOT NULL,
            payload_hash TEXT NOT NULL,
            vuln_type TEXT NOT NULL,
            rce INTEGER NOT NULL DEFAULT 0,
            fitness REAL NOT NULL DEFAULT 0.0,
            generation INTEGER NOT NULL DEFAULT 0,
            parent_payload TEXT DEFAULT '',
            mutations TEXT DEFAULT '[]',
            response_sample TEXT DEFAULT '',
            notes TEXT DEFAULT ''
        );

        CREATE TABLE IF NOT EXISTS probes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp REAL NOT NULL,
            target TEXT NOT NULL,
            port INTEGER NOT NULL,
            endpoint TEXT NOT NULL,
            param TEXT NOT NULL,
            probe_type TEXT NOT NULL,
            payload TEXT NOT NULL,
            status_code INTEGER DEFAULT 0,
            reflected INTEGER DEFAULT 0,
            blocked INTEGER DEFAULT 0,
            error_triggered INTEGER DEFAULT 0,
            response_time_ms REAL DEFAULT 0,
            response_sample TEXT DEFAULT ''
        );

        CREATE TABLE IF NOT EXISTS predictions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp REAL NOT NULL,
            target TEXT NOT NULL,
            port INTEGER NOT NULL,
            endpoint TEXT NOT NULL,
            param TEXT NOT NULL,
            vuln_type TEXT NOT NULL,
            confidence REAL NOT NULL,
            evidence TEXT DEFAULT '[]',
            verified INTEGER DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS targets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target TEXT NOT NULL,
            port INTEGER NOT NULL,
            first_seen REAL NOT NULL,
            last_seen REAL NOT NULL,
            total_probes INTEGER DEFAULT 0,
            total_discoveries INTEGER DEFAULT 0,
            vulns_found TEXT DEFAULT '[]',
            tech_stack TEXT DEFAULT '',
            notes TEXT DEFAULT '',
            UNIQUE(target, port)
        );

        CREATE INDEX IF NOT EXISTS idx_disc_target ON discoveries(target, port);
        CREATE INDEX IF NOT EXISTS idx_disc_vuln ON discoveries(vuln_type);
        CREATE INDEX IF NOT EXISTS idx_disc_fitness ON discoveries(fitness);
        CREATE INDEX IF NOT EXISTS idx_pred_conf ON predictions(confidence);
    ''')
    db.commit()


class ZeroDayDB:
    """Interface to the zero-day discovery database."""

    def __init__(self):
        self.db = get_db()

    def record_discovery(self, target: str, port: int, endpoint: str,
                          param: str, payload: str, vuln_type: str,
                          rce: bool = False, fitness: float = 0.0,
                          generation: int = 0, parent_payload: str = '',
                          mutations: list = None, response_sample: str = '',
                          notes: str = '') -> int:
        """Record a discovered zero-day exploit. Returns the row ID."""
        import hashlib
        payload_hash = hashlib.sha256(payload.encode()).hexdigest()[:16]

        cur = self.db.execute('''
            INSERT INTO discoveries
            (timestamp, target, port, endpoint, param, payload, payload_hash,
             vuln_type, rce, fitness, generation, parent_payload, mutations,
             response_sample, notes)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (time.time(), target, port, endpoint, param, payload, payload_hash,
              vuln_type, 1 if rce else 0, fitness, generation, parent_payload,
              json.dumps(mutations or []), response_sample[:500], notes))
        self.db.commit()

        # Update target record
        self._update_target(target, port, discoveries=1, vuln_type=vuln_type)
        return cur.lastrowid

    def record_probe(self, target: str, port: int, endpoint: str,
                      param: str, probe_type: str, payload: str,
                      status_code: int = 0, reflected: bool = False,
                      blocked: bool = False, error_triggered: bool = False,
                      response_time_ms: float = 0, response_sample: str = '') -> int:
        """Record a behavioral probe result."""
        cur = self.db.execute('''
            INSERT INTO probes
            (timestamp, target, port, endpoint, param, probe_type, payload,
             status_code, reflected, blocked, error_triggered,
             response_time_ms, response_sample)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (time.time(), target, port, endpoint, param, probe_type, payload,
              status_code, 1 if reflected else 0, 1 if blocked else 0,
              1 if error_triggered else 0, response_time_ms, response_sample[:500]))
        self.db.commit()
        self._update_target(target, port, probes=1)
        return cur.lastrowid

    def record_prediction(self, target: str, port: int, endpoint: str,
                           param: str, vuln_type: str, confidence: float,
                           evidence: list = None, verified: bool = False) -> int:
        """Record a vulnerability prediction."""
        cur = self.db.execute('''
            INSERT INTO predictions
            (timestamp, target, port, endpoint, param, vuln_type, confidence,
             evidence, verified)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (time.time(), target, port, endpoint, param, vuln_type, confidence,
              json.dumps(evidence or []), 1 if verified else 0))
        self.db.commit()
        return cur.lastrowid

    def _update_target(self, target: str, port: int,
                        probes: int = 0, discoveries: int = 0,
                        vuln_type: str = ''):
        """Update or create target record."""
        existing = self.db.execute(
            'SELECT * FROM targets WHERE target=? AND port=?', (target, port)
        ).fetchone()

        now = time.time()
        if existing:
            vulns = json.loads(existing['vulns_found'])
            if vuln_type and vuln_type not in vulns:
                vulns.append(vuln_type)
            self.db.execute('''
                UPDATE targets SET
                    last_seen=?, total_probes=total_probes+?,
                    total_discoveries=total_discoveries+?, vulns_found=?
                WHERE target=? AND port=?
            ''', (now, probes, discoveries, json.dumps(vulns), target, port))
        else:
            self.db.execute('''
                INSERT INTO targets (target, port, first_seen, last_seen,
                    total_probes, total_discoveries, vulns_found)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (target, port, now, now, probes, discoveries,
                  json.dumps([vuln_type] if vuln_type else [])))
        self.db.commit()

    def search(self, vuln_type: str = '', target: str = '',
               min_fitness: float = 0.0, rce_only: bool = False,
               limit: int = 100) -> list[dict]:
        """Search discoveries. Returns list of dicts."""
        query = 'SELECT * FROM discoveries WHERE fitness >= ?'
        params = [min_fitness]

        if vuln_type:
            query += ' AND vuln_type = ?'
            params.append(vuln_type)
        if target:
            query += ' AND target = ?'
            params.append(target)
        if rce_only:
            query += ' AND rce = 1'

        query += ' ORDER BY fitness DESC, timestamp DESC LIMIT ?'
        params.append(limit)

        rows = self.db.execute(query, params).fetchall()
        return [dict(r) for r in rows]

    def get_payloads(self, vuln_type: str, min_fitness: float = 0.5) -> list[str]:
        """Get proven payloads for a vuln type. Feeds back into specialists."""
        rows = self.db.execute('''
            SELECT DISTINCT payload FROM discoveries
            WHERE vuln_type = ? AND fitness >= ?
            ORDER BY fitness DESC LIMIT 50
        ''', (vuln_type, min_fitness)).fetchall()
        return [r['payload'] for r in rows]

    def stats(self) -> dict:
        """Get database statistics."""
        discoveries = self.db.execute('SELECT COUNT(*) as c FROM discoveries').fetchone()['c']
        rce_count = self.db.execute('SELECT COUNT(*) as c FROM discoveries WHERE rce=1').fetchone()['c']
        probes = self.db.execute('SELECT COUNT(*) as c FROM probes').fetchone()['c']
        predictions = self.db.execute('SELECT COUNT(*) as c FROM predictions').fetchone()['c']
        targets = self.db.execute('SELECT COUNT(*) as c FROM targets').fetchone()['c']

        by_type = {}
        for row in self.db.execute('SELECT vuln_type, COUNT(*) as c FROM discoveries GROUP BY vuln_type'):
            by_type[row['vuln_type']] = row['c']

        return {
            'total_discoveries': discoveries,
            'rce_exploits': rce_count,
            'total_probes': probes,
            'total_predictions': predictions,
            'targets_scanned': targets,
            'by_vuln_type': by_type,
        }

    def import_json_discoveries(self, json_dir: str = 'data/zero_days'):
        """Import existing JSON discovery files into the database."""
        imported = 0
        for f in Path(json_dir).glob('discoveries_*.json'):
            try:
                data = json.load(open(f))
                for d in data:
                    self.record_discovery(
                        target='localhost', port=80,
                        endpoint=d.get('endpoint', ''),
                        param=d.get('param', ''),
                        payload=d.get('payload', ''),
                        vuln_type=d.get('vuln_type', 'unknown'),
                        rce=d.get('rce', False),
                        fitness=d.get('fitness', 0),
                        generation=d.get('generation', 0),
                        parent_payload=d.get('parent_payload', ''),
                        mutations=d.get('mutations_from_parent', []),
                    )
                    imported += 1
            except:
                pass
        return imported


def print_stats():
    """Print zero-day database stats."""
    db = ZeroDayDB()
    s = db.stats()
    print(f'\n  ARES Zero-Day Database')
    print(f'  {"="*40}')
    print(f'  Discoveries:  {s["total_discoveries"]}')
    print(f'  RCE Exploits: {s["rce_exploits"]}')
    print(f'  Probes:       {s["total_probes"]}')
    print(f'  Predictions:  {s["total_predictions"]}')
    print(f'  Targets:      {s["targets_scanned"]}')
    if s['by_vuln_type']:
        print(f'  By type:')
        for vtype, count in sorted(s['by_vuln_type'].items(), key=lambda x: -x[1]):
            print(f'    {vtype}: {count}')
    print(f'  {"="*40}\n')
