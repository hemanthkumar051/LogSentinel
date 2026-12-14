
import json
from pathlib import Path
from collections import Counter

BASE_DIR = Path(__file__).resolve().parents[1]

LOG_FILE = BASE_DIR / "data" / "processed" / "windows_events.json"


def analyze_logins():

    with open(LOG_FILE, "r", encoding="utf-8") as file:
        events = json.load(file)

    analyze_failed_processes(events)    

    failed_logins = [
        event for event in events
        if event["event_id"] == 4625
    ]

    successful_logins = [
        event for event in events
        if event["event_id"] == 4624
    ]

    print("\nLOGIN SECURITY ANALYSIS")
    print("======================")
    print("Total failed logins:", len(failed_logins))
    print("Total successful logins:", len(successful_logins))

    print("\nFAILED LOGIN DETAILS")
    print("--------------------")

    for event in failed_logins:

        details = event.get("event_data", {})

        print("\nTimestamp:", event.get("timestamp"))

        print("\nALL AVAILABLE EVENT FIELDS")
        print("--------------------------")

        for key, value in details.items():
            print(f"{key}: {value}")

    print("\nSUCCESSFUL LOGIN SUMMARY")
    print("------------------------")

    users = Counter()

    for event in successful_logins:

        details = event.get("event_data", {})

        username = details.get(
            "TargetUserName", "Unknown"
        )

        users[username] += 1

    for username, count in users.most_common(10):
        print(username, ":", count)

def analyze_failed_processes(events):

    process_counts = Counter()

    for event in events:

        if event["event_id"] == 4625:

            details = event.get("event_data", {})

            process = details.get(
                "ProcessName", "Unknown"
            )

            process_counts[process] += 1

    print("\nFAILED LOGIN PROCESS ANALYSIS")
    print("-----------------------------")

    for process, count in process_counts.most_common():

        print(f"{process}: {count}")

if __name__ == "__main__":
    analyze_logins()
