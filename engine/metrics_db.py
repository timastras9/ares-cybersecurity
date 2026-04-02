"""ARES - Metrics Database (SQLite)
Stores all training results, capture metrics, and evolution data
for DARPA presentation and research analysis.
"""

from __future__ import annotations
import json
import os
import sqlite3
import time
from pathlib import Path


DB_PATH = Path("data/ares_metrics.db")


def get_db() -> sqlite3.Connection:
    """Get database connection, create tables if needed."""
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(str(DB_PATH))
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    _create_tables(db)
    return db


def _create_tables(db: sqlite3.Connection):
    db.executescript("""
        CREATE TABLE IF NOT EXISTS captures (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp REAL NOT NULL,
            target TEXT NOT NULL,
            difficulty TEXT NOT NULL,
            success INTEGER NOT NULL,
            duration_seconds REAL,
            exploit_used TEXT,
            rce_endpoint TEXT,
            findings_count INTEGER,
            secrets_count INTEGER,
            go_tests_run INTEGER,
            flag_planted INTEGER,
            website_replaced INTEGER,
            defense_sigs_learned INTEGER,
            config_seed INTEGER,
            notes TEXT
        );

        CREATE TABLE IF NOT EXISTS defense_signatures (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp REAL NOT NULL,
            sig_id TEXT NOT NULL,
            attack_type TEXT,
            description TEXT,
            severity TEXT,
            mitre_technique TEXT,
            source_capture_id INTEGER,
            FOREIGN KEY (source_capture_id) REFERENCES captures(id)
        );

        CREATE TABLE IF NOT EXISTS evolution_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp REAL NOT NULL,
            target TEXT,
            generations INTEGER,
            payloads_tested INTEGER,
            best_fitness REAL,
            rce_achieved INTEGER,
            best_payload TEXT,
            hall_of_fame_size INTEGER
        );

        CREATE TABLE IF NOT EXISTS training_sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp REAL NOT NULL,
            target TEXT NOT NULL,
            difficulty TEXT NOT NULL,
            total_cycles INTEGER,
            successful_captures INTEGER,
            failed_captures INTEGER,
            avg_capture_time REAL,
            fastest_capture REAL,
            slowest_capture REAL,
            total_defense_sigs INTEGER,
            notes TEXT
        );
    """)
    db.commit()


def record_capture(target: str, difficulty: str, result: dict,
                    config_seed: int = 0, notes: str = "") -> int:
    """Record a capture attempt result. Returns capture ID."""
    db = get_db()
    cursor = db.execute("""
        INSERT INTO captures (
            timestamp, target, difficulty, success, duration_seconds,
            exploit_used, rce_endpoint, findings_count, secrets_count,
            go_tests_run, flag_planted, website_replaced,
            defense_sigs_learned, config_seed, notes
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        time.time(), target, difficulty,
        1 if result.get("captured") else 0,
        result.get("duration", 0),
        result.get("exploit_used", ""),
        result.get("rce_endpoint", ""),
        len(result.get("findings", [])),
        len(result.get("secrets", [])),
        0,  # go_tests from Go runner output
        1 if result.get("flag_planted") else 0,
        1 if result.get("website_replaced") else 0,
        0,  # filled in later
        config_seed,
        notes,
    ))
    db.commit()
    capture_id = cursor.lastrowid
    db.close()
    return capture_id


def record_defense_sig(sig_id: str, attack_type: str, description: str,
                        severity: str, mitre: str, capture_id: int = 0):
    """Record a defense signature learned from a capture."""
    db = get_db()
    db.execute("""
        INSERT INTO defense_signatures (
            timestamp, sig_id, attack_type, description,
            severity, mitre_technique, source_capture_id
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (time.time(), sig_id, attack_type, description,
          severity, mitre, capture_id))
    db.commit()
    db.close()


def record_training_session(target: str, difficulty: str,
                              cycles: list[dict]) -> int:
    """Record a full training session."""
    db = get_db()
    successes = [c for c in cycles if c.get("capture_success")]
    times = [c["capture_time"] for c in successes]

    cursor = db.execute("""
        INSERT INTO training_sessions (
            timestamp, target, difficulty, total_cycles,
            successful_captures, failed_captures,
            avg_capture_time, fastest_capture, slowest_capture,
            total_defense_sigs, notes
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        time.time(), target, difficulty,
        len(cycles),
        len(successes),
        len(cycles) - len(successes),
        sum(times) / len(times) if times else 0,
        min(times) if times else 0,
        max(times) if times else 0,
        sum(c.get("new_signatures", 0) for c in cycles),
        json.dumps([c.get("config", {}).get("seed") for c in cycles if c.get("config")]),
    ))
    db.commit()
    session_id = cursor.lastrowid
    db.close()
    return session_id


def get_stats() -> dict:
    """Get overall metrics for DARPA presentation."""
    db = get_db()

    total = db.execute("SELECT COUNT(*) FROM captures").fetchone()[0]
    success = db.execute("SELECT COUNT(*) FROM captures WHERE success=1").fetchone()[0]
    avg_time = db.execute("SELECT AVG(duration_seconds) FROM captures WHERE success=1").fetchone()[0] or 0
    fastest = db.execute("SELECT MIN(duration_seconds) FROM captures WHERE success=1").fetchone()[0] or 0
    total_sigs = db.execute("SELECT COUNT(*) FROM defense_signatures").fetchone()[0]
    sessions = db.execute("SELECT COUNT(*) FROM training_sessions").fetchone()[0]

    # Per difficulty breakdown
    difficulties = {}
    for row in db.execute("""
        SELECT difficulty,
               COUNT(*) as total,
               SUM(success) as successes,
               AVG(CASE WHEN success=1 THEN duration_seconds END) as avg_time,
               MIN(CASE WHEN success=1 THEN duration_seconds END) as fastest
        FROM captures GROUP BY difficulty
    """):
        difficulties[row["difficulty"]] = {
            "total": row["total"],
            "successes": row["successes"],
            "success_rate": round(row["successes"] / max(row["total"], 1) * 100, 1),
            "avg_time": round(row["avg_time"] or 0, 2),
            "fastest": round(row["fastest"] or 0, 2),
        }

    # Time trend (last 20 captures)
    time_trend = []
    for row in db.execute("""
        SELECT duration_seconds, difficulty, success, timestamp
        FROM captures ORDER BY timestamp DESC LIMIT 20
    """):
        time_trend.append({
            "time": round(row["duration_seconds"], 2),
            "difficulty": row["difficulty"],
            "success": bool(row["success"]),
        })

    db.close()

    return {
        "total_captures": total,
        "successful_captures": success,
        "success_rate": round(success / max(total, 1) * 100, 1),
        "avg_capture_time": round(avg_time, 2),
        "fastest_capture": round(fastest, 2),
        "total_defense_signatures": total_sigs,
        "training_sessions": sessions,
        "by_difficulty": difficulties,
        "time_trend": list(reversed(time_trend)),
    }


def print_report():
    """Print formatted metrics report for DARPA."""
    stats = get_stats()
    print(f"\n{'='*65}")
    print(f"  ARES RESEARCH METRICS - DARPA PRESENTATION DATA")
    print(f"{'='*65}")
    print(f"  Total Capture Attempts:    {stats['total_captures']}")
    print(f"  Successful Captures:       {stats['successful_captures']}")
    print(f"  Overall Success Rate:      {stats['success_rate']}%")
    print(f"  Average Capture Time:      {stats['avg_capture_time']}s")
    print(f"  Fastest Capture:           {stats['fastest_capture']}s")
    print(f"  Defense Signatures:        {stats['total_defense_signatures']}")
    print(f"  Training Sessions:         {stats['training_sessions']}")

    if stats["by_difficulty"]:
        print(f"\n  BY DIFFICULTY LEVEL:")
        print(f"  {'Level':<12} {'Attempts':<10} {'Success':<10} {'Rate':<8} {'Avg(s)':<8} {'Best(s)'}")
        print(f"  {'-'*58}")
        for diff, data in sorted(stats["by_difficulty"].items()):
            print(f"  {diff:<12} {data['total']:<10} {data['successes']:<10} {data['success_rate']:<8}% {data['avg_time']:<8} {data['fastest']}")

    if stats["time_trend"]:
        print(f"\n  CAPTURE TIME TREND (last {len(stats['time_trend'])}):")
        for i, t in enumerate(stats["time_trend"]):
            bar = "#" * int(t["time"] / 2) if t["success"] else "X" * 3
            status = "OK" if t["success"] else "FAIL"
            print(f"    {i+1:3d}. [{status:4s}] {t['time']:6.1f}s {t['difficulty']:10s} {bar}")

    print(f"\n{'='*65}\n")
