-- Security Analysis Queries for SSH Brute Force Detection
-- Usage: sqlite3 security_project.db < sql/threat_hunting.sql

-- 1. Identify the Top Suspects (Most frequent attacking IPs)
-- This helps us determine which IP addresses to block in the firewall.
SELECT ip_address, COUNT(*) as attempt_count 
FROM log_history 
GROUP BY ip_address 
ORDER BY attempt_count DESC 
LIMIT 5;

-- 2. Identify Targeted Usernames
-- This reveals if attackers are guessing common names (admin, root) or specific employees.
SELECT username, COUNT(*) as attempt_count 
FROM log_history 
GROUP BY username 
ORDER BY attempt_count DESC 
LIMIT 5;

-- 3. Attack Timeline (Last 10 events)
-- Provides a real-time view of the most recent intrusion attempts.
SELECT event_time, ip_address, username 
FROM log_history 
ORDER BY event_time DESC 
LIMIT 10;
