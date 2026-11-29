"""
db.py -- Availability + Integrity data layer.

Creates a SQLite database with:
  * CHECK constraints (roles, flags, action whitelist)
  * FOREIGN KEYs (referential integrity)
  * UNIQUE username (identity integrity)
  * deterministic seed data so the dashboard is immediately demonstrable
"""

import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta

from security import hash_password

HERE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(HERE, "hospital.db")

SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    user_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    username     TEXT    NOT NULL UNIQUE,
    password_hash TEXT   NOT NULL,
    salt         TEXT    NOT NULL,
    role         TEXT    NOT NULL CHECK (role IN ('admin','doctor','receptionist')),
    created_at   TEXT    NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS patients (
    patient_id           INTEGER PRIMARY KEY,
    name                 TEXT NOT NULL CHECK (length(name) > 0),
    contact              TEXT NOT NULL CHECK (length(contact) > 0),
    diagnosis            TEXT NOT NULL CHECK (length(diagnosis) > 0),
    anonymized_name      TEXT,
    anonymized_contact   TEXT,
    anonymized_diagnosis TEXT,
    encrypted_name       TEXT,
    encrypted_contact    TEXT,
    encrypted_diagnosis  TEXT,
    is_anonymized        INTEGER NOT NULL DEFAULT 0 CHECK (is_anonymized IN (0,1)),
    consent              INTEGER NOT NULL DEFAULT 0 CHECK (consent IN (0,1)),
    date_added           TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    added_by             INTEGER REFERENCES users(user_id)
);

CREATE TABLE IF NOT EXISTS logs (
    log_id    INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id   INTEGER REFERENCES users(user_id),
    role      TEXT NOT NULL,
    action    TEXT NOT NULL CHECK (action IN (
                'login','failed_login','logout','anonymization','update',
                'view','insert','decrypt','export','consent','purge')),
    timestamp TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    details   TEXT
);

CREATE INDEX IF NOT EXISTS idx_logs_timestamp ON logs(timestamp);
CREATE INDEX IF NOT EXISTS idx_logs_action    ON logs(action);
"""

# Demo credentials required by the assignment brief.
SEED_USERS = [
    ("admin", "admin123", "admin"),
    ("Dr. Bob", "doc123", "doctor"),
    ("Alice_recep", "rec123", "receptionist"),
]

# Patient IDs start at 1021 so pseudonyms match the brief: ANON_1021 ...
SEED_PATIENTS = [
    (1021, "Ahmed Khan",      "0300-123-4592", "Type 2 Diabetes Mellitus", 1, 1),
    (1022, "Fatima Gillani",  "0301-456-7781", "Hypertension",             1, 1),
    (1023, "James Walker",    "0302-987-3310", "Asthma (moderate)",        1, 2),
    (1024, "Maria Perez",     "0303-221-6645", "Migraine with aura",       1, 2),
    (1025, "Usman Tariq",     "0304-778-9021", "Chronic Kidney Disease",   0, 3),
    (1026, "Lina Chen",       "0305-334-1188", "Hypothyroidism",           1, 4),
    (1027, "Robert Brown",    "0306-559-0034", "Coronary Artery Disease",  1, 5),
    (1028, "Ayesha Malik",    "0307-881-4476", "Iron Deficiency Anaemia",  1, 6),
    (1029, "Daniel Kim",      "0308-667-2250", "Allergic Rhinitis",        0, 7),
    (1030, "Sana Iqbal",      "0309-442-9903", "Epilepsy (controlled)",    1, 8),
]


def get_connection() -> sqlite3.Connection:
    """New connection per operation -> thread-safe and easy to close."""
    conn = sqlite3.connect(DB_PATH, check_same_thread=False, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


@contextmanager
def db():
    """Context manager: commit on success, roll back on any error."""
    conn = get_connection()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    """Build schema and seed demo data once. Safe to call repeatedly."""
    with db() as conn:
        conn.executescript(SCHEMA)

        for username, password, role in SEED_USERS:
            existing = conn.execute(
                "SELECT 1 FROM users WHERE username = ?", (username,)
            ).fetchone()
            if not existing:
                pw_hash, salt = hash_password(password)
                conn.execute(
                    "INSERT INTO users (username, password_hash, salt, role) "
                    "VALUES (?, ?, ?, ?)",
                    (username, pw_hash, salt, role),
                )

        if conn.execute("SELECT COUNT(*) FROM patients").fetchone()[0] == 0:
            admin_id = conn.execute(
                "SELECT user_id FROM users WHERE role = 'admin' LIMIT 1"
            ).fetchone()[0]
            today = datetime.now()
            for pid, name, contact, diagnosis, consent, days_ago in SEED_PATIENTS:
                added = (today - timedelta(days=days_ago)).strftime("%Y-%m-%d %H:%M:%S")
                conn.execute(
                    "INSERT INTO patients "
                    "(patient_id, name, contact, diagnosis, consent, date_added, added_by) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (pid, name, contact, diagnosis, consent, added, admin_id),
                )
