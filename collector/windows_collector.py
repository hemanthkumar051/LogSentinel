import json
from collections import Counter
from pathlib import Path
import xml.etree.ElementTree as ET
from Evtx.Evtx import Evtx

BASE_DIR = Path(__file__).resolve().parents[1]
EVTX_FILE = BASE_DIR / "data" / "raw" / "security_logs.evtx"


def collect_windows_logs(file_path):
    events = []
    errors = 0

    namespace = {
        "e": "http://schemas.microsoft.com/win/2004/08/events/event"
    }

    if not file_path.exists():
        raise FileNotFoundError(f"File not found: {file_path}")

    with Evtx(str(file_path)) as log:
        for record in log.records():
            try:
                xml_data = record.xml()
                root = ET.fromstring(xml_data)

                system = root.find("e:System", namespace)

                if system is None:
                    errors += 1
                    continue

                event_id = system.findtext(
                    "e:EventID", namespaces=namespace
                )

                time_created = system.find("e:TimeCreated", namespace)

                timestamp = (
                    time_created.get("SystemTime")
                    if time_created is not None else None
                )

                computer = system.findtext(
                    "e:Computer", namespaces=namespace
                )

                if event_id is None:
                    errors += 1
                    continue

                event_data = {}

                for item in root.findall(
                    ".//e:EventData/e:Data", namespace
                ):
                    name = item.get("Name")
                    if name:
                        event_data[name] = item.text

                events.append({
                    "event_id": int(event_id),
                    "timestamp": timestamp,
                    "computer": computer,
                    "event_data": event_data,
                    "raw_xml": xml_data
                })

            except Exception as error:
                errors += 1
                print("Record error:", error)

    print("\nWindows Log Collection Completed")
    print("--------------------------------")
    print("Total events:", len(events))
    print("Records with errors:", errors)

    return events



if __name__ == "__main__":

    logs = collect_windows_logs(EVTX_FILE)

    # Count events by Event ID
    event_counts = Counter(
        event["event_id"] for event in logs
    )

    print("\nEvent ID Analysis")
    print("-----------------")

    for event_id, count in event_counts.most_common(20):
        print(f"Event ID {event_id}: {count} events")

    # Prepare data for JSON export
    output_data = []

    for event in logs:
        output_data.append({
            "event_id": event["event_id"],
            "timestamp": event["timestamp"],
            "computer": event["computer"],
            "event_data": event["event_data"]
        })

    # Save collected events
    output_file = (
        BASE_DIR / "data" / "processed" / "windows_events.json"
    )

    output_file.parent.mkdir(parents=True, exist_ok=True)

    with open(output_file, "w", encoding="utf-8") as file:
        json.dump(output_data, file, indent=4)

    print("\nJSON Export Completed")
    print("Saved to:", output_file)
