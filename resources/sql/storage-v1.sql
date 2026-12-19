-- SPDX-License-Identifier: MPL-2.0
-- Rustle Sync volume format v1. The format is independent of daemon implementation.
BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS folders (id TEXT PRIMARY KEY, config TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS advanced_shares (
    folder TEXT PRIMARY KEY REFERENCES folders(id) ON DELETE CASCADE,
    data BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS files (
    folder TEXT REFERENCES folders(id) ON DELETE CASCADE,
    path BLOB NOT NULL, entry BLOB NOT NULL, stamp BLOB, info BLOB,
    PRIMARY KEY (folder, path)
);
CREATE TABLE IF NOT EXISTS partial_files (
    folder TEXT REFERENCES folders(id) ON DELETE CASCADE,
    path BLOB NOT NULL, entry BLOB NOT NULL, info BLOB NOT NULL, baseline BLOB,
    PRIMARY KEY (folder, path)
);
-- BEGIN partial stage tables
CREATE TABLE IF NOT EXISTS partial_stage_progress (
    folder TEXT NOT NULL REFERENCES folders(id) ON DELETE CASCADE,
    path BLOB NOT NULL, signature BLOB NOT NULL,
    piece INTEGER NOT NULL CHECK (piece >= 0),
    length INTEGER NOT NULL CHECK (length > 0),
    PRIMARY KEY (folder, path, piece)
);
-- END partial stage tables
CREATE TABLE IF NOT EXISTS archives (
    folder TEXT NOT NULL REFERENCES folders(id) ON DELETE CASCADE,
    root BLOB NOT NULL, id TEXT NOT NULL, path BLOB NOT NULL, stored BLOB NOT NULL,
    hash BLOB NOT NULL, archived_at INTEGER NOT NULL, mode INTEGER NOT NULL,
    reason TEXT NOT NULL, stamp BLOB NOT NULL,
    PRIMARY KEY (folder, root, id), UNIQUE (folder, root, stored)
);
CREATE INDEX IF NOT EXISTS archive_age ON archives(folder, root, archived_at);
CREATE TABLE IF NOT EXISTS transfer_jobs (
    id TEXT PRIMARY KEY,
    data TEXT NOT NULL
);
-- BEGIN diagnostic tables
CREATE TABLE IF NOT EXISTS diagnostic_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, time INTEGER NOT NULL, kind TEXT NOT NULL,
    level TEXT NOT NULL, folder TEXT, message TEXT NOT NULL, unread INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS diagnostic_alerts (
    folder TEXT PRIMARY KEY, message TEXT NOT NULL, first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL, acknowledged INTEGER NOT NULL
);
-- END diagnostic tables
PRAGMA application_id = 1381190739; -- ASCII RSLS
PRAGMA user_version = 1;
COMMIT;
