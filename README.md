
# LogSentinel - Mini SOC Monitoring System

LogSentinel is a Python-based mini Security Operations Center (SOC) monitoring and threat detection project.

It collects Windows Security Event Logs, stores security events in an SQLite database, identifies basic suspicious activities, and displays security information through a Flask web dashboard.


## Dashboard Preview

### SOC Dashboard
![SOC Dashboard](screenshots/dashboard/overview.png)

### Security Events
![Security Events](screenshots/dashboard/events.png)

## Features

- Windows Security Event Log collection
- Security event analysis
- SQLite database integration
- Failed login monitoring
- Basic security alert detection
- Alert status management
- Flask-based SOC dashboard
- Security event search

## Technologies Used

- Python
- Flask
- SQLite
- HTML
- CSS
- Windows Event Logs

## Project Structure

```text
LogSentinel/
├── collector/
│   ├── windows_collector.py
│   ├── analyze_logins.py
│   └── detect_bruteforce.py
├── database/
│   ├── db_setup.py
│   ├── import_events.py
│   ├── view_database.py
│   ├── detect_alerts.py
│   ├── view_alerts.py
│   └── enrich_events.py
├── templates/
│   ├── index.html
│   └── events.html
├── data/
├── app.py
├── requirements.txt
└── README.md
```

## Installation

1. Clone the repository:

```bash
git clone https://github.com/hemanthkumar051/LogSentinel.git
```

2. Open the project folder:

```bash
cd LogSentinel
```

3. Create a virtual environment:

```bash
python -m venv venv
```

4. Activate it on Windows:

```powershell
venv\Scripts\activate
```

5. Install dependencies:

```bash
pip install -r requirements.txt
```

## Running the Dashboard

```bash
python app.py
```

Open your browser:

http://127.0.0.1:5000

## Project Purpose

This project was developed for learning practical cybersecurity concepts, Windows security event monitoring, basic threat detection, and SOC dashboard development.

## Disclaimer

This project is intended for educational purposes and local security monitoring.
