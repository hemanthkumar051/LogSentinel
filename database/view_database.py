
import sqlite3
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]

DB_FILE = BASE_DIR / "database" / "logsentinel.db"

connection = sqlite3.connect(DB_FILE)
cursor = connection.cursor()

cursor.execute("""
    SELECT event_id, COUNT(*)
    FROM security_events
    GROUP BY event_id
    ORDER BY event_id
""")

print("\nALL AVAILABLE WINDOWS EVENT IDS")
print("================================")

for event_id, count in cursor.fetchall():
    print(f"Event ID {event_id}: {count}")

connection.close()
