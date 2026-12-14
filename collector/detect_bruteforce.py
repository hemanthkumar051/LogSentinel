
import json
from pathlib import Path
from datetime import datetime, timedelta
from collections import defaultdict

BASE_DIR = Path(__file__).resolve().parents[1]

LOG_FILE = BASE_DIR / "data" / "processed" / "windows_events.json"

THRESHOLD = 5
TIME_WINDOW = timedelta(minutes=5)


def detect_bruteforce():

    with open(LOG_FILE, "r", encoding="utf-8") as file:
        events = json.load(file)

    failed_logins = [
        event for event in events
        if event.get("event_id") == 4625
    ]

    source_attempts = defaultdict(list)
    unattributed = 0

    for event in failed_logins:

        details = event.get("event_data", {})

        ip_address = details.get("IpAddress", "-")

        if not ip_address or ip_address == "-":
            unattributed += 1
            continue

        timestamp = event.get("timestamp")

        if not timestamp:
            continue

        event_time = datetime.fromisoformat(timestamp)

        source_attempts[ip_address].append(event_time)

    print("\nBRUTE-FORCE DETECTION")
    print("====================")

    print("Failed login events:", len(failed_logins))
    print("Events without source IP:", unattributed)

    alerts_found = 0

    for ip_address, timestamps in source_attempts.items():

        timestamps.sort()

        for i in range(len(timestamps)):

            window_end = timestamps[i] + TIME_WINDOW

            attempts = [
                time for time in timestamps
                if timestamps[i] <= time <= window_end
            ]

            if len(attempts) >= THRESHOLD:

                print("\nPOSSIBLE BRUTE-FORCE ACTIVITY")
                print("-----------------------------")
                print("Source IP:", ip_address)
                print("Failed attempts:", len(attempts))
                print("Time window:", TIME_WINDOW)
                print("Start:", timestamps[i])
                print("End:", attempts[-1])

                alerts_found += 1
                break

    if alerts_found == 0:
        print("\nNo brute-force patterns detected.")

    print("Total alerts:", alerts_found)


if __name__ == "__main__":
    detect_bruteforce()
