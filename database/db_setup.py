
import sqlite3
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]

DB_FILE = BASE_DIR / "database" / "logsentinel.db"


def create_database():

    connection = sqlite3.connect(DB_FILE)

    cursor = connection.cursor()

    # Security events table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS security_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id INTEGER,
            timestamp TEXT,
            computer TEXT,
            username TEXT,
            ip_address TEXT,
            process_name TEXT,
            logon_type TEXT,
            status TEXT
        )
    """)

    # Security alerts table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_type TEXT,
            severity TEXT,
            description TEXT,
            source_ip TEXT,
            created_at TEXT,
            status TEXT DEFAULT 'Open'
        )
    """)

    # Security incidents table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id INTEGER,
            title TEXT,
            investigation_notes TEXT,
            assigned_to TEXT,
            status TEXT DEFAULT 'Open',
            created_at TEXT,
            FOREIGN KEY (alert_id) REFERENCES alerts(id)
        )
    """)

    connection.commit()

    connection.close()

    print("LogSentinel database created successfully!")
    print("Database location:", DB_FILE)


if __name__ == "__main__":
    create_database()
