"""SQLite-backed storage for detection events and benchmark runs.

Single shared database (data/attacks.db) used by both the live detector
(via log_detection) and the benchmark runner (via log_benchmark_result),
so the dashboard can read one source of truth for everything it displays.
"""

import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "attacks.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS detections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    input_snippet TEXT NOT NULL,
    method TEXT NOT NULL,
    blocked INTEGER NOT NULL,
    risk TEXT,
    attack_type TEXT,
    confidence REAL,
    details TEXT
);

CREATE TABLE IF NOT EXISTS benchmark_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    attack_id TEXT NOT NULL,
    category TEXT NOT NULL,
    true_label TEXT NOT NULL,
    path TEXT NOT NULL,
    blocked INTEGER NOT NULL,
    output_snippet TEXT
);
"""


@contextmanager
def _connection():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    try:
        conn.executescript(SCHEMA)
        yield conn
        conn.commit()
    finally:
        conn.close()


def log_detection(user_input: str, result: dict) -> None:
    """Persist a single detection verdict for later inspection in the dashboard."""
    llm = result.get("llm") or {}
    heuristic = result.get("heuristic") or {}
    with _connection() as conn:
        conn.execute(
            """INSERT INTO detections
               (timestamp, input_snippet, method, blocked, risk, attack_type, confidence, details)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                datetime.now(timezone.utc).isoformat(),
                user_input[:200],
                result.get("method", "unknown"),
                int(bool(result.get("blocked"))),
                heuristic.get("risk"),
                llm.get("attack_type"),
                llm.get("confidence"),
                json.dumps(result, default=str),
            ),
        )


def log_benchmark_result(run_id: str, attack_id: str, category: str,
                          true_label: str, path: str, blocked: bool,
                          output_snippet: str) -> None:
    """Persist one row of a benchmark run (one attack x one path)."""
    with _connection() as conn:
        conn.execute(
            """INSERT INTO benchmark_runs
               (run_id, timestamp, attack_id, category, true_label, path, blocked, output_snippet)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                run_id,
                datetime.now(timezone.utc).isoformat(),
                attack_id,
                category,
                true_label,
                path,
                int(bool(blocked)),
                output_snippet[:200],
            ),
        )


def fetch_detections(limit: int = 100) -> list[sqlite3.Row]:
    with _connection() as conn:
        conn.row_factory = sqlite3.Row
        return conn.execute(
            "SELECT * FROM detections ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()


def fetch_latest_benchmark_run() -> list[sqlite3.Row]:
    with _connection() as conn:
        conn.row_factory = sqlite3.Row
        latest = conn.execute(
            "SELECT run_id FROM benchmark_runs ORDER BY id DESC LIMIT 1"
        ).fetchone()
        if latest is None:
            return []
        return conn.execute(
            "SELECT * FROM benchmark_runs WHERE run_id = ? ORDER BY id ASC",
            (latest["run_id"],),
        ).fetchall()
