-- Keep the busiest five-minute window for each host and source address.
-- Integer microseconds keep events just outside the boundary out of the count.
WITH events AS (
    SELECT host, ip_address, event_time,
           CAST(strftime('%s', substr(event_time, 1, 19)) AS INTEGER) * 1000000
           + CAST(substr(event_time, 21, 6) AS INTEGER) AS time_us
    FROM log_history
), windows AS (
    SELECT host, ip_address, event_time,
           COUNT(*) OVER (
               PARTITION BY host, ip_address
               ORDER BY time_us
               RANGE BETWEEN 300000000 PRECEDING AND CURRENT ROW
           ) AS failures
    FROM events
), ranked AS (
    SELECT *, ROW_NUMBER() OVER (
        PARTITION BY host, ip_address ORDER BY failures DESC, event_time
    ) AS position
    FROM windows
    WHERE failures >= 5
)
SELECT host, ip_address, failures, event_time AS window_end_utc
FROM ranked
WHERE position = 1
ORDER BY failures DESC, host, ip_address;

-- These totals cover the whole database, including failures below the threshold.
SELECT ip_address, COUNT(*) AS attempt_count
FROM log_history
GROUP BY ip_address
ORDER BY attempt_count DESC, ip_address
LIMIT 5;

SELECT username, COUNT(*) AS attempt_count, SUM(invalid_user) AS invalid_user_count
FROM log_history
GROUP BY username
ORDER BY attempt_count DESC, username
LIMIT 5;

SELECT event_time AS event_utc, host, ip_address, username
FROM log_history
ORDER BY event_time DESC, id DESC
LIMIT 10;
