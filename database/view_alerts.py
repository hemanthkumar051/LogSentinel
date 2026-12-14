
import sqlite3
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]

DB_FILE = BASE_DIR / "database" / "logsentinel.db"

connection = sqlite3.connect(DB_FILE)
cursor = connection.cursor()

cursor.execute("""
    SELECT id, alert_type, severity, description, created_at, status
    FROM alerts
    ORDER BY id DESC
""")

alerts = cursor.fetchall()

print("\nLOGSENTINEL SECURITY ALERTS")
print("===========================")

for alert in alerts:
    print("\nAlert ID:", alert[0])
    print("Type:", alert[1])
    print("Severity:", alert[2])
    print("Description:", alert[3])
    print("Timestamp:", alert[4])
    print("Status:", alert[5])

print("\nTotal alerts:", len(alerts))

connection.close()
