
import sqlite3
from pathlib import Path
from datetime import datetime, timezone, timedelta

BASE_DIR = Path(__file__).resolve().parents[1]
DB_FILE = BASE_DIR / "database" / "logsentinel.db"

# Existing event summary rules
DETECTION_RULES = {
    4648: ("Explicit Credential Usage", "Low"),
    4672: ("Privileged Logon Activity", "Informational"),
    4738: ("User Account Modified", "Medium"),
    4616: ("System Time Changed", "Medium"),
    4904: ("Security Event Source Registered", "Medium"),
    4905: ("Security Event Source Unregistered", "Medium")
}

FAILED_LOGIN_EVENT = 4625
FAILURE_THRESHOLD = 5
TIME_WINDOW_MINUTES = 5


def create_alert(cursor, alert_type, severity, description, source_ip=None):

    cursor.execute("""
        SELECT id FROM alerts
        WHERE alert_type = ?
        AND description = ?
    """, (alert_type, description))

    if cursor.fetchone():
        print("Already recorded:", alert_type)
        return False

    cursor.execute("""
        INSERT INTO alerts (
            alert_type,
            severity,
            description,
            source_ip,
            created_at,
            status
        )
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        alert_type,
        severity,
        description,
        source_ip,
        datetime.now(timezone.utc).isoformat(),
        "Open"
    ))

    return True


def detect_failed_logins(cursor):

    print("\nFAILED LOGIN ANALYSIS")
    print("---------------------")

    cursor.execute("""
        SELECT
            timestamp,
            COALESCE(
                NULLIF(subject_username, ''),
                NULLIF(username, '')
            ),
            ip_address
        FROM security_events
        WHERE event_id = ?
        ORDER BY timestamp ASC
    """, (FAILED_LOGIN_EVENT,))

    rows = cursor.fetchall()

    # Group failed logins by account
    account_events = {}

    for timestamp, username, ip_address in rows:

        if not username or username == "-":
            continue

        try:
            event_time = datetime.fromisoformat(timestamp)
        except (ValueError, TypeError):
            continue

        account_events.setdefault(username, []).append(
            (event_time, ip_address)
        )

    alerts_created = 0

    for username, events in account_events.items():

        events.sort(key=lambda item: item[0])

        index = 0

        while index < len(events):

            start_time = events[index][0]
            end_time = start_time + timedelta(
                minutes=TIME_WINDOW_MINUTES
            )

            window_events = []

            while (
                index < len(events)
                and events[index][0] <= end_time
            ):
                window_events.append(events[index])
                index += 1

            if len(window_events) < FAILURE_THRESHOLD:
                continue

            # Keep only actual IP addresses, not missing values
            valid_ips = {
                ip for _, ip in window_events
                if ip and ip.strip() not in ("-", "")
            }

            source_ip = (
                next(iter(valid_ips))
                if len(valid_ips) == 1
                else None
            )

            first_seen = window_events[0][0].isoformat()
            last_seen = window_events[-1][0].isoformat()

            description = (
                f"Detected {len(window_events)} failed logins "
                f"for account '{username}' within "
                f"{TIME_WINDOW_MINUTES} minutes. "
                f"First seen: {first_seen}. "
                f"Last seen: {last_seen}. "
                f"Source IP: {source_ip or 'Unavailable'}."
            )

            created = create_alert(
                cursor,
                "Possible Brute-Force Pattern",
                "Medium",
                description,
                source_ip
            )

            if created:
                alerts_created += 1
                print(
                    f"Suspicious login pattern: {username} "
                    f"({len(window_events)} failures)"
                )

    return alerts_created


def detect_alerts():

    connection = sqlite3.connect(DB_FILE)
    cursor = connection.cursor()

    alerts_created = 0

    print("\nLOGSENTINEL DETECTION ENGINE")
    print("===========================")

    # Run time-based failed login detection
    alerts_created += detect_failed_logins(cursor)

    # Run existing event summary detections
    for event_id, rule in DETECTION_RULES.items():

        alert_type, severity = rule

        cursor.execute("""
            SELECT COUNT(*), MIN(timestamp), MAX(timestamp)
            FROM security_events
            WHERE event_id = ?
        """, (event_id,))

        count, first_seen, last_seen = cursor.fetchone()

        if count == 0:
            continue

        description = (
            f"Detected {count} Windows events with Event ID "
            f"{event_id}. First seen: {first_seen}. "
            f"Last seen: {last_seen}."
        )

        if create_alert(
            cursor,
            alert_type,
            severity,
            description
        ):
            alerts_created += 1
            print(f"Alert created: {alert_type} ({count} events)")

    connection.commit()
    connection.close()

    print("\nDetection completed.")
    print("New alerts created:", alerts_created)


if __name__ == "__main__":
    detect_alerts()
