"""
audit.py -- Integrity layer.

Every meaningful user action is written to an immutable-style `logs` table with
user id, role, action type, timestamp and free-text details.  Admin alone can
review/export the trail (enforced in app.py).
"""

from datetime import datetime

import pandas as pd

from db import db, get_connection


def log_action(user: dict | None, action: str, details: str = "") -> bool:
    """Append one audit event. Returns True on success, False if logging failed."""
    try:
        with db() as conn:
            conn.execute(
                "INSERT INTO logs (user_id, role, action, timestamp, details) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    user.get("user_id") if user else None,
                    user.get("role", "system") if user else "system",
                    action,
                    datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    str(details)[:500],
                ),
            )
        return True
    except Exception:
        # Auditing must never crash the dashboard, but failure is visible in UI
        # through the return value.
        return False


def get_logs(limit: int = 500, action: str | None = None,
             role: str | None = None) -> pd.DataFrame:
    """Return filtered audit rows, newest first."""
    query = (
        "SELECT l.log_id, l.user_id, l.role, l.action, l.timestamp, l.details, "
        "u.username FROM logs l LEFT JOIN users u ON u.user_id = l.user_id "
    )
    clauses, params = [], []
    if action and action != "All":
        clauses.append("l.action = ?")
        params.append(action)
    if role and role != "All":
        clauses.append("l.role = ?")
        params.append(role)
    if clauses:
        query += "WHERE " + " AND ".join(clauses) + " "
    query += "ORDER BY l.log_id DESC LIMIT ?"
    params.append(limit)

    with get_connection() as conn:
        rows = conn.execute(query, params).fetchall()
    return pd.DataFrame([dict(r) for r in rows])


def activity_by_day() -> pd.DataFrame:
    """Daily event counts for the real-time activity graph (bonus)."""
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT substr(timestamp, 1, 10) AS day, COUNT(*) AS events "
            "FROM logs GROUP BY day ORDER BY day"
        ).fetchall()
    df = pd.DataFrame([dict(r) for r in rows], columns=["day", "events"])
    if df.empty:
        return pd.DataFrame({"day": [datetime.now().strftime("%Y-%m-%d")],
                             "events": [0]})
    return df


def action_breakdown() -> pd.DataFrame:
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT action, COUNT(*) AS events FROM logs GROUP BY action ORDER BY events DESC"
        ).fetchall()
    return pd.DataFrame([dict(r) for r in rows], columns=["action", "events"])


def role_breakdown() -> pd.DataFrame:
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT role, COUNT(*) AS events FROM logs GROUP BY role ORDER BY events DESC"
        ).fetchall()
    return pd.DataFrame([dict(r) for r in rows], columns=["role", "events"])


def last_sync() -> str:
    """Most recent audited event = last time the system synchronised state."""
    try:
        with get_connection() as conn:
            row = conn.execute("SELECT MAX(timestamp) FROM logs").fetchone()
        return row[0] or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return "unavailable"
