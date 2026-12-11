"""Shared per-minute budget for optional paid explanations."""

import sqlite3
import time
from contextlib import closing

from flask import current_app


def take_explanation_slot() -> bool:
    limit = current_app.config["LLM_REQUESTS_PER_MINUTE"]
    if limit <= 0:
        return False
    minute = int(time.time()) // 60
    try:
        with closing(sqlite3.connect(current_app.config["LLM_RATE_LIMIT_DB"], timeout=0.2)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS budget (id INTEGER PRIMARY KEY, minute INTEGER, requests INTEGER)")
            result = db.execute(
                """
                INSERT INTO budget VALUES (1, ?, 1)
                ON CONFLICT(id) DO UPDATE SET minute = excluded.minute,
                    requests = CASE WHEN budget.minute = excluded.minute THEN budget.requests + 1 ELSE 1 END
                WHERE budget.minute < excluded.minute OR
                    (budget.minute = excluded.minute AND budget.requests < ?)
                """,
                (minute, limit),
            )
            return result.rowcount == 1
    except sqlite3.Error:
        return False
