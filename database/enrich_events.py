
import sqlite3
import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]

DB_FILE = BASE_DIR / "database" / "logsentinel.db"
JSON_FILE = BASE_DIR / "data" / "processed" / "windows_events.json"


def enrich_events():

    with open(JSON_FILE, "r", encoding="utf-8") as file:
        events = json.load(file)

    connection = sqlite3.connect(DB_FILE)
    cursor = connection.cursor()

    # Check existing columns
    cursor.execute("PRAGMA table_info(security_events)")
    existing_columns = {
        row[1] for row in cursor.fetchall()
    }

    # Add new columns if they do not exist
    new_columns = {
        "subject_username": "TEXT",
        "target_username": "TEXT",
        "failure_reason": "TEXT",
        "sub_status": "TEXT",
        "authentication_package": "TEXT",
        "workstation_name": "TEXT"
    }

    for column, data_type in new_columns.items():

        if column not in existing_columns:
            cursor.execute(
                f"ALTER TABLE security_events ADD COLUMN {column} {data_type}"
            )

    updated = 0

    for event in events:

        details = event.get("event_data", {})

        cursor.execute("""
            UPDATE security_events
            SET
                username = ?,
                subject_username = ?,
                target_username = ?,
                ip_address = ?,
                process_name = ?,
                logon_type = ?,
                status = ?,
                failure_reason = ?,
                sub_status = ?,
                authentication_package = ?,
                workstation_name = ?
            WHERE
                event_id = ?
                AND timestamp = ?
                AND computer = ?
        """, (
            details.get("SubjectUserName"),
            details.get("SubjectUserName"),
            details.get("TargetUserName"),
            details.get("IpAddress"),
            details.get("ProcessName"),
            details.get("LogonType"),
            details.get("Status"),
            details.get("FailureReason"),
            details.get("SubStatus"),
            details.get("AuthenticationPackageName"),
            details.get("WorkstationName"),
            event.get("event_id"),
            event.get("timestamp"),
            event.get("computer")
        ))

        updated += cursor.rowcount

    connection.commit()

    cursor.execute("SELECT COUNT(*) FROM security_events")
    total_events = cursor.fetchone()[0]

    connection.close()

    print("\nEVENT ENRICHMENT COMPLETED")
    print("==========================")
    print("Database rows updated:", updated)
    print("Total database events:", total_events)
    print("New fields added successfully.")


if __name__ == "__main__":
    enrich_events()
