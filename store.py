"""SQLite storage: devices as JSON documents, time-series samples, events and settings."""
import json
import sqlite3
import threading
import time


class Store:
    def __init__(self, path):
        self.lock = threading.RLock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.executescript("""
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY, doc TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS samples(key TEXT, ts INTEGER, v REAL, PRIMARY KEY(key, ts)) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, ts INTEGER, device TEXT, kind TEXT, detail TEXT);
            CREATE INDEX IF NOT EXISTS events_device ON events(device, ts);
            CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v BLOB);""")

    def _run(self, sql, args=()):
        with self.lock, self.db:
            return self.db.execute(sql, args).fetchall()

    def devices(self):
        return {i: json.loads(d) for i, d in self._run("SELECT id, doc FROM devices")}

    def save(self, d):
        self._run("INSERT OR REPLACE INTO devices VALUES(?,?)", (d["id"], json.dumps(d)))

    def forget(self, dev):
        self._run("DELETE FROM devices WHERE id=?", (dev,))
        self._run("DELETE FROM samples WHERE key IN (?,?)", ("ms:" + dev, "rssi:" + dev))
        self._run("DELETE FROM events WHERE device=?", (dev,))

    def sample(self, values):
        now = int(time.time())
        with self.lock, self.db:
            self.db.executemany("INSERT OR REPLACE INTO samples VALUES(?,?,?)",
                                [(k, now, v) for k, v in values.items() if v is not None])

    def series(self, key, hours, points=240):
        b = max(30, int(hours * 3600 / points))
        return {"step": b, "points": self._run(
            "SELECT ts/?*?, avg(v) FROM samples WHERE key=? AND ts>? GROUP BY 1 ORDER BY 1",
            (b, b, key, int(time.time() - hours * 3600)))}

    def event(self, device, kind, detail=""):
        self._run("INSERT INTO events(ts,device,kind,detail) VALUES(?,?,?,?)",
                  (int(time.time()), device, kind, detail))

    def events(self, device=None, limit=300):
        where, args = ("WHERE device=?", (device, limit)) if device else ("", (limit,))
        return [dict(zip(("ts", "device", "kind", "detail"), r)) for r in self._run(
            f"SELECT ts,device,kind,detail FROM events {where} ORDER BY id DESC LIMIT ?", args)]

    def prune(self, days=30):
        cut = int(time.time() - days * 86400)
        self._run("DELETE FROM samples WHERE ts<?", (cut,))
        self._run("DELETE FROM events WHERE ts<?", (cut,))

    def meta(self, k, default=None):
        r = self._run("SELECT v FROM meta WHERE k=?", (k,))
        return r[0][0] if r else default

    def set_meta(self, k, v):
        if v is None:
            self._run("DELETE FROM meta WHERE k=?", (k,))
        else:
            self._run("INSERT OR REPLACE INTO meta VALUES(?,?)", (k, v))
