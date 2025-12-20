# SSH Brute Force Detection Tool

## Project Overview
A lightweight "SIEM" tool built with **Linux (Bash)** and **SQL (SQLite)**. It monitors system logs for failed login attempts, parses the data, and stores it in a relational database for threat analysis.

## Features
- **Log Parsing:** Extracts IPs and Usernames from unstructured Linux logs using `grep` and `awk`.
- **Database Storage:** Archives attack data using SQLite.
- **Threat Intelligence:** Uses SQL queries to identify high-risk IP addresses.

## How It Works
1. **Extract:** The script reads `/var/log/auth.log`.
2. **Transform:** It filters for "Failed password" and extracts the attacker's metadata.
3. **Load:** It inserts the data into the `log_history` table.
