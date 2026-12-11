"""Single coordinated SQLite connection; only normalized metadata is stored."""
import json
import sqlite3
import threading
from pathlib import Path


DEFAULT_SETTINGS = {
    "retention_days": 7, "max_capture_seconds": 600,
    "packet_buffer_limit": 10000, "traffic_threshold_bps": 10000000,
    "packet_threshold_pps": 1000, "alert_duration_seconds": 10,
    "alert_cooldown_seconds": 60, "local_subnet": "192.168.1.0/24",
    "approved_targets": ["127.0.0.1", "::1"],
    "approved_dns_names": ["example.com"], "store_packet_metadata": False,
}


class Store:
    def __init__(self, path: str):
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        with self.lock:
            self.conn.executescript("""
                PRAGMA journal_mode=WAL;
                PRAGMA foreign_keys=ON;
                CREATE TABLE IF NOT EXISTS sessions (
                  id TEXT PRIMARY KEY, start_at TEXT, end_at TEXT, state TEXT,
                  mode TEXT, interface_id TEXT, data TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS buckets (
                  session_id TEXT REFERENCES sessions(id) ON DELETE CASCADE,
                  bucket_at TEXT, data TEXT, PRIMARY KEY(session_id,bucket_at));
                CREATE TABLE IF NOT EXISTS packets (
                  session_id TEXT REFERENCES sessions(id) ON DELETE CASCADE,
                  id INTEGER, data TEXT, PRIMARY KEY(session_id,id));
                CREATE TABLE IF NOT EXISTS alerts (
                  id TEXT PRIMARY KEY, session_id TEXT REFERENCES sessions(id) ON DELETE CASCADE,
                  created_at TEXT, data TEXT);
                CREATE TABLE IF NOT EXISTS diagnostics (id INTEGER PRIMARY KEY, created_at TEXT, data TEXT);
                CREATE TABLE IF NOT EXISTS settings (id INTEGER PRIMARY KEY CHECK(id=1), data TEXT);
            """)
            for row in self.conn.execute("SELECT id,data FROM sessions WHERE state IN ('starting','running','stopping')").fetchall():
                session = json.loads(row["data"])
                session.update(state="error", error="Backend stopped before this session was finalized.")
                self.save_session(session)
            self.conn.commit()

    def settings(self):
        with self.lock:
            row = self.conn.execute("SELECT data FROM settings WHERE id=1").fetchone()
            return DEFAULT_SETTINGS | (json.loads(row[0]) if row else {})

    def save_settings(self, data):
        with self.lock, self.conn:
            self.conn.execute("INSERT OR REPLACE INTO settings VALUES (1,?)", (json.dumps(data),))

    def save_session(self, session, bucket=None, packets=()):
        data = {k: v for k, v in session.items() if k != "recent_packets"}
        with self.lock, self.conn:
            self.conn.execute("""INSERT INTO sessions VALUES (?,?,?,?,?,?,?)
              ON CONFLICT(id) DO UPDATE SET end_at=excluded.end_at,state=excluded.state,data=excluded.data""",
              (data["id"], data["start_at"], data.get("end_at"), data["state"], data["mode"],
               data["interface_id"], json.dumps(data)))
            if bucket:
                self.conn.execute("INSERT OR REPLACE INTO buckets VALUES (?,?,?)",
                                  (data["id"], bucket["timestamp"], json.dumps(bucket)))
            if packets:
                self.conn.executemany("INSERT OR IGNORE INTO packets VALUES (?,?,?)",
                                     [(data["id"], p["id"], json.dumps(p)) for p in packets])

    def sessions(self):
        with self.lock:
            return [json.loads(r[0]) for r in self.conn.execute("SELECT data FROM sessions ORDER BY start_at DESC")]

    def session(self, sid):
        with self.lock:
            row = self.conn.execute("SELECT data FROM sessions WHERE id=?", (sid,)).fetchone()
            return json.loads(row[0]) if row else None

    def buckets(self, sid):
        with self.lock:
            return [json.loads(r[0]) for r in self.conn.execute("SELECT data FROM buckets WHERE session_id=? ORDER BY bucket_at", (sid,))]

    def packets(self, sid):
        with self.lock:
            return [json.loads(r[0]) for r in self.conn.execute("SELECT data FROM packets WHERE session_id=? ORDER BY id DESC", (sid,))]

    def save_alert(self, alert):
        with self.lock, self.conn:
            self.conn.execute("INSERT OR REPLACE INTO alerts VALUES (?,?,?,?)",
                              (alert["id"], alert["session_id"], alert["created_at"], json.dumps(alert)))

    def alerts(self, sid=None):
        with self.lock:
            sql = "SELECT data FROM alerts" + (" WHERE session_id=?" if sid else "") + " ORDER BY created_at DESC"
            return [json.loads(r[0]) for r in self.conn.execute(sql, (sid,) if sid else ())]

    def save_diagnostic(self, data):
        with self.lock, self.conn:
            self.conn.execute("INSERT INTO diagnostics(created_at,data) VALUES (?,?)", (data["created_at"], json.dumps(data)))

    def delete(self, sid):
        with self.lock, self.conn:
            self.conn.execute("DELETE FROM sessions WHERE id=?", (sid,))

    def cleanup(self, before):
        with self.lock, self.conn:
            self.conn.execute("DELETE FROM sessions WHERE start_at < ? AND state NOT IN ('starting','running','stopping')", (before,))
            self.conn.execute("DELETE FROM diagnostics WHERE created_at < ?", (before,))

    def close(self):
        with self.lock:
            self.conn.close()
