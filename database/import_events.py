
import sqlite3
import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]

DB_FILE = BASE_DIR / "database" / "logsentinel.db"

JSON_FILE = BASE_DIR / "data" / "processed" / "windows_events.json"


def import_events():

    with open(JSON_FILE, "r", encoding="utf-8") as file:
        events = json.load(file)

    connection = sqlite3.connect(DB_FILE)
    cursor = connection.cursor()

    inserted = 0

    for event in events:

        details = event.get("event_data", {})

        cursor.execute("""
            INSERT INTO security_events (
                event_id,
                timestamp,
                computer,
                username,
                ip_address,
                process_name,
                logon_type,
                status
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            event.get("event_id"),
            event.get("timestamp"),
            event.get("computer"),
            details.get("TargetUserName"),
            details.get("IpAddress"),
            details.get("ProcessName"),
            details.get("LogonType"),
            details.get("Status")
        ))

        inserted += 1

    connection.commit()
    connection.close()

    print("\nEVENT IMPORT COMPLETED")
    print("----------------------")
    print("Events imported:", inserted)
    print("Database:", DB_FILE)


if __name__ == "__main__":
    import_events()
