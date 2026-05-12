import sqlite3
import os
from datetime import datetime

DB_PATH = "file_monitor.db"

def init_db():
    """Initialize database with required tables."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS file_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            filename TEXT NOT NULL,
            filepath TEXT,
            action TEXT NOT NULL,
            filesize INTEGER DEFAULT 0,
            filetype TEXT,
            timestamp TEXT NOT NULL,
            status TEXT DEFAULT 'normal',
            encrypted INTEGER DEFAULT 0,
            hash TEXT
        )
    ''')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            filename TEXT NOT NULL,
            alert_type TEXT NOT NULL,
            description TEXT,
            severity TEXT DEFAULT 'medium',
            timestamp TEXT NOT NULL,
            resolved INTEGER DEFAULT 0
        )
    ''')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS statistics (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            total_uploads INTEGER DEFAULT 0,
            total_size INTEGER DEFAULT 0,
            total_alerts INTEGER DEFAULT 0,
            last_updated TEXT
        )
    ''')

    # Insert default stats row if not exists
    cursor.execute("SELECT COUNT(*) FROM statistics")
    if cursor.fetchone()[0] == 0:
        cursor.execute("INSERT INTO statistics (total_uploads, total_size, total_alerts, last_updated) VALUES (0, 0, 0, ?)",
                       (datetime.now().strftime("%Y-%m-%d %H:%M:%S"),))

    conn.commit()
    conn.close()


def log_file_action(filename, action, filepath="", filesize=0,
                    filetype="", status="normal", encrypted=0, file_hash=""):
    """Log a file action to the database."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute('''
        INSERT INTO file_logs (filename, filepath, action, filesize, filetype, timestamp, status, encrypted, hash)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (filename, filepath, action, filesize, filetype, timestamp, status, encrypted, file_hash))
    conn.commit()
    conn.close()
    update_stats(filesize=filesize)


def log_alert(filename, alert_type, description, severity="medium"):
    """Log a security alert."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute('''
        INSERT INTO alerts (filename, alert_type, description, severity, timestamp)
        VALUES (?, ?, ?, ?, ?)
    ''', (filename, alert_type, description, severity, timestamp))
    conn.commit()
    conn.close()
    update_stats(alert=True)


def update_stats(filesize=0, alert=False):
    """Update running statistics."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    if filesize > 0:
        cursor.execute("UPDATE statistics SET total_uploads = total_uploads + 1, total_size = total_size + ?, last_updated = ?",
                       (filesize, datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
    if alert:
        cursor.execute("UPDATE statistics SET total_alerts = total_alerts + 1, last_updated = ?",
                       (datetime.now().strftime("%Y-%m-%d %H:%M:%S"),))
    conn.commit()
    conn.close()


def get_logs(limit=50):
    """Retrieve recent file logs."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM file_logs ORDER BY id DESC LIMIT ?", (limit,))
    rows = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return rows


def get_alerts(limit=20, unresolved_only=False):
    """Retrieve alerts."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    if unresolved_only:
        cursor.execute("SELECT * FROM alerts WHERE resolved=0 ORDER BY id DESC LIMIT ?", (limit,))
    else:
        cursor.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,))
    rows = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return rows


def resolve_alert(alert_id):
    """Mark an alert as resolved."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("UPDATE alerts SET resolved=1 WHERE id=?", (alert_id,))
    conn.commit()
    conn.close()


def get_statistics():
    """Get dashboard statistics."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM statistics ORDER BY id DESC LIMIT 1")
    stats = dict(cursor.fetchone() or {})

    # Live counts
    cursor.execute("SELECT COUNT(*) as cnt FROM alerts WHERE resolved=0")
    stats['unresolved_alerts'] = cursor.fetchone()['cnt']

    cursor.execute("SELECT COUNT(*) as cnt FROM file_logs WHERE action='UPLOADED'")
    stats['total_uploads'] = cursor.fetchone()['cnt']

    cursor.execute("SELECT COUNT(*) as cnt FROM file_logs WHERE status='suspicious'")
    stats['suspicious_files'] = cursor.fetchone()['cnt']

    cursor.execute("SELECT COUNT(*) as cnt FROM file_logs WHERE encrypted=1")
    stats['encrypted_files'] = cursor.fetchone()['cnt']

    conn.close()
    return stats


def get_file_by_id(file_id):
    """Get a specific file log entry."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM file_logs WHERE id=?", (file_id,))
    row = cursor.fetchone()
    conn.close()
    return dict(row) if row else None
