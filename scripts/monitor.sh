#!/bin/bash

LOG_FILE="sql/logs/dummy_auth.log"
DB_NAME="security_project.db"

grep "Failed password" "$LOG_FILE" | while read -r line; do

    IP=$(echo "$line" | awk '{print $(NF-3)}')
    USER=$(echo "$line" | awk '{if ($4=="invalid"){print $6}else {print $4}}')
    echo "Attack Detected -> IP: $IP | User: $USER"
    sqlite3 $DB_NAME "INSERT INTO log_history (ip_address, username, event_time) VALUES ('$IP', '$USER', datetime('now'));"

done
echo "Analysis Complete."
