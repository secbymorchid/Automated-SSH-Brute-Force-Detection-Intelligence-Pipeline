CREATE TABLE IF NOT EXISTS log_history (
    id           INTEGER PRIMARY KEY,
    event_time   TEXT NOT NULL,
    source_time  TEXT NOT NULL,
    host         TEXT NOT NULL,
    process      TEXT NOT NULL,
    username     TEXT NOT NULL,
    invalid_user INTEGER NOT NULL CHECK (invalid_user IN (0, 1)),
    ip_address   TEXT NOT NULL,
    source_port  INTEGER NOT NULL CHECK (source_port BETWEEN 1 AND 65535),

    -- Two failures in the same second may come from different connections.
    UNIQUE (event_time, host, process, username, invalid_user, ip_address, source_port)
);
