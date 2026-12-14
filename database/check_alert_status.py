
import sqlite3
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]

DB_FILE = BASE_DIR / "database" / "logsentinel.db"

connection = sqlite3.connect(DB_FILE)
cursor = connection.cursor()

cursor.execute("""
    SELECT id, alert_type, severity, status
    FROM alerts
    ORDER BY id
""")

print("\nALERT STATUS REPORT")
print("===================")

for alert in cursor.fetchall():
    print("Alert ID:", alert[0])
    print("Type:", alert[1])
    print("Severity:", alert[2])
    print("Status:", alert[3])
    print("-------------------")

connection.close()
