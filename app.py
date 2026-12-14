
import sqlite3
from pathlib import Path
from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for
)

app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent
DB_FILE = BASE_DIR / "database" / "logsentinel.db"



def get_database_data():

    connection = sqlite3.connect(DB_FILE)
    connection.row_factory = sqlite3.Row
    cursor = connection.cursor()

    # Total security events
    cursor.execute("SELECT COUNT(*) FROM security_events")
    total_events = cursor.fetchone()[0]

    # Total alerts
    cursor.execute("SELECT COUNT(*) FROM alerts")
    total_alerts = cursor.fetchone()[0]

    # Open alerts
    cursor.execute("""
        SELECT COUNT(*) FROM alerts
        WHERE status = 'Open'
    """)
    open_alerts = cursor.fetchone()[0]

    # High severity alerts
    cursor.execute("""
        SELECT COUNT(*) FROM alerts
        WHERE severity = 'High'
    """)
    high_alerts = cursor.fetchone()[0]

    # Successful logins
    cursor.execute("""
        SELECT COUNT(*) FROM security_events
        WHERE event_id = 4624
    """)
    successful_logins = cursor.fetchone()[0]

    # Failed logins
    cursor.execute("""
        SELECT COUNT(*) FROM security_events
        WHERE event_id = 4625
    """)
    failed_logins = cursor.fetchone()[0]

    # Most common event IDs
    cursor.execute("""
        SELECT event_id, COUNT(*) AS total
        FROM security_events
        GROUP BY event_id
        ORDER BY total DESC
        LIMIT 10
    """)
    event_types = [dict(row) for row in cursor.fetchall()]

    # Recent alerts
    cursor.execute("""
        SELECT *
        FROM alerts
        ORDER BY id DESC
        LIMIT 20
    """)
    recent_alerts = [dict(row) for row in cursor.fetchall()]

    # Latest security events
    cursor.execute("""
        SELECT *
        FROM security_events
        ORDER BY timestamp DESC
        LIMIT 10
    """)
    recent_events = [dict(row) for row in cursor.fetchall()]

    connection.close()

    return {
        "total_events": total_events,
        "total_alerts": total_alerts,
        "open_alerts": open_alerts,
        "high_alerts": high_alerts,
        "successful_logins": successful_logins,
        "failed_logins": failed_logins,
        "event_types": event_types,
        "recent_alerts": recent_alerts,
        "recent_events": recent_events
    }


@app.route("/")
def dashboard():
    data = get_database_data()
    return render_template("index.html", **data)


@app.route("/alerts/<int:alert_id>/status", methods=["POST"])
def update_alert_status(alert_id):

    allowed_statuses = [
        "Open",
        "Investigating",
        "Resolved",
        "Closed"
    ]

    new_status = request.form.get("status")

    if new_status not in allowed_statuses:
        return "Invalid alert status", 400

    connection = sqlite3.connect(DB_FILE)
    cursor = connection.cursor()

    cursor.execute("""
        UPDATE alerts
        SET status = ?
        WHERE id = ?
    """, (new_status, alert_id))

    updated = cursor.rowcount

    connection.commit()
    connection.close()

    if updated == 0:
        return "Alert not found", 404

    return redirect(url_for("dashboard"))


@app.route("/events")
def search_events():

    event_id = request.args.get("event_id", "").strip()
    username = request.args.get("username", "").strip()
    start_date = request.args.get("start_date", "").strip()
    end_date = request.args.get("end_date", "").strip()

    if event_id and not event_id.isdigit():
        return "Event ID must contain numbers only", 400

    if start_date and end_date and start_date > end_date:
        return "Start date cannot be later than end date", 400

    query = """
        SELECT *
        FROM security_events
        WHERE 1 = 1
    """

    parameters = []

    if event_id:
        query += " AND event_id = ?"
        parameters.append(int(event_id))

    if username:
        query += " AND username LIKE ?"
        parameters.append(f"%{username}%")

    if start_date:
        query += " AND date(timestamp) >= date(?)"
        parameters.append(start_date)

    if end_date:
        query += " AND date(timestamp) <= date(?)"
        parameters.append(end_date)

    query += " ORDER BY timestamp DESC LIMIT 100"

    connection = sqlite3.connect(DB_FILE)
    connection.row_factory = sqlite3.Row
    cursor = connection.cursor()

    cursor.execute(query, parameters)
    events = [dict(row) for row in cursor.fetchall()]

    connection.close()

    return render_template(
        "events.html",
        events=events,
        event_id=event_id,
        username=username,
        start_date=start_date,
        end_date=end_date
    )


if __name__ == "__main__":
    app.run(debug=True)
