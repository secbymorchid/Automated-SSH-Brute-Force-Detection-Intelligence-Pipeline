# SSH Brute Force Detection Tool
## Project Overview
A lightweight, custom-built SIEM (Security Information and Event Management) tool designed to secure Linux environments. This pipeline automates the extraction of failed login attempts from system logs, parses the data, and stores it in a relational database for long-term threat analysis.

It bridges the gap between raw, unstructured logs and actionable threat intelligence.

## Features
* **Log Parsing Engine:** Extracts IPs and Usernames from unstructured Linux logs using `grep` and `awk`.
* **Smart Normalization:** Handles variable log formats (e.g., "Invalid User" vs. standard failures) to ensure data accuracy.
* **Database Persistence:** Archives attack data using SQLite for historical tracking.
* **Threat Intelligence:** Uses SQL queries to identify high-risk IP addresses and attack patterns.

## Project Structure
```text
logs/               # Contains dummy logs for testing (e.g., dummy_auth.log)
├── notes/              # Lab research and logic documentation
├── scripts/            # Automation scripts
│   └── monitor.sh      # Core ETL script for log ingestion
└── security_project.db # SQLite database (auto-generated)
## How
```
## HOW It Works

The core engine is scripts/monitor.sh, which functions as an ETL (Extract, Transform, Load) agent:

Extract: Reads raw entries from the authentication log (logs/dummy_auth.log or /var/log/auth.log).

Transform:

  - Filters for "Failed password" events.

  - Logic Puzzle Solved: Uses conditional awk logic to handle column shifting when the log contains "invalid user".

  - Load: Sanitizes and injects the IP, Username, and Timestamp into the log_history table in SQLite.
## Usage 

To run the detection module manually:

 Make the script executable:
```Bash
chmod +x scripts/monitor.sh
```
Run the analyzer:
```Bash
./scripts/monitor.sh
```
### Output
```bash
Attack Detected -> IP: 192.168.1.10 | User: root
Attack Detected -> IP: 10.0.0.5     | User: user1
Analysis Complete.
```
Verify the Data: 
check the data base to confirm the attacks were logged:
```bash
sqlite3 security_project.db "SELECT * FROM log_history;"
```
