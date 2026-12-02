-- Last in-window state the schedule watcher acted on, per scheduled rule
-- (#747 review). Persisted so a window that opens or closes while the
-- daemon is down is still treated as a flip on the next start (existing
-- connections are cut), without cutting on every restart.
CREATE TABLE IF NOT EXISTS schedule_window_state (
    rule_id    TEXT PRIMARY KEY,
    active     INTEGER NOT NULL,
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);
