
import sqlite3
from datetime import datetime
from config import DATABASE_PATH


def get_connection():
    return sqlite3.connect(DATABASE_PATH)


def init_db():
    with get_connection() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_type TEXT NOT NULL,
                category TEXT,
                risk_score INTEGER,
                risk_level TEXT,
                summary TEXT,
                created_at TEXT NOT NULL
            )
        """)
        conn.commit()


def save_scan(scan_type, category, risk_score, risk_level, summary):
    created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    with get_connection() as conn:
        cursor = conn.execute("""
            INSERT INTO scans
            (scan_type, category, risk_score, risk_level, summary, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            str(scan_type),
            str(category),
            int(risk_score),
            str(risk_level),
            str(summary),
            created_at
        ))
        conn.commit()
        return cursor.lastrowid


def get_scan_history(limit=500):
    with get_connection() as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.execute("""
            SELECT id, scan_type, category, risk_score,
                   risk_level, summary, created_at
            FROM scans
            ORDER BY id DESC
            LIMIT ?
        """, (int(limit),))
        return [dict(row) for row in cursor.fetchall()]


def get_scan_statistics():
    with get_connection() as conn:
        cursor = conn.execute("""
            SELECT
                COUNT(*) AS total_scans,
                SUM(CASE WHEN risk_level = 'High' THEN 1 ELSE 0 END) AS high_risk,
                SUM(CASE WHEN risk_level = 'Medium' THEN 1 ELSE 0 END) AS medium_risk,
                SUM(CASE WHEN risk_level = 'Low' THEN 1 ELSE 0 END) AS low_risk
            FROM scans
        """)
        row = cursor.fetchone()

        return {
            "total_scans": row[0] or 0,
            "high_risk": row[1] or 0,
            "medium_risk": row[2] or 0,
            "low_risk": row[3] or 0
        }


def clear_scan_history():
    with get_connection() as conn:
        conn.execute("DELETE FROM scans")
        conn.commit()
