"""SQLite state so every run is resumable and nothing is lost to a rate limit."""
from __future__ import annotations
import json
import sqlite3
import threading
import time
from pathlib import Path


class Store:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path), check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.Lock()
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
        CREATE TABLE IF NOT EXISTS leads(
            fp TEXT PRIMARY KEY, file TEXT, line INTEGER, rule TEXT, source TEXT,
            status TEXT, score REAL, data TEXT);
        CREATE TABLE IF NOT EXISTS calls(ts REAL, day TEXT, provider TEXT, tin INTEGER, tout INTEGER);
        CREATE TABLE IF NOT EXISTS cache(k TEXT PRIMARY KEY, v TEXT);
        """)

    # meta
    def set_meta(self, k, v):
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO meta VALUES(?,?)", (k, json.dumps(v)))
            self.db.commit()

    def get_meta(self, k, default=None):
        r = self.db.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
        return json.loads(r["v"]) if r else default

    # leads
    def add_lead(self, lead: dict) -> bool:
        with self.lock:
            cur = self.db.execute(
                "INSERT OR IGNORE INTO leads VALUES(?,?,?,?,?,?,?,?)",
                (lead["fp"], lead["file"], lead["line"], lead["rule"], lead["source"],
                 "new", lead.get("score", 0), json.dumps(lead)))
            self.db.commit()
            return cur.rowcount == 1

    def leads(self, status=None, order=True):
        q, a = "SELECT * FROM leads", ()
        if status:
            if isinstance(status, str):
                status = [status]
            q += " WHERE status IN (%s)" % ",".join("?" * len(status))
            a = tuple(status)
        if order:
            q += " ORDER BY score DESC, fp ASC"      # deterministic order
        out = []
        for r in self.db.execute(q, a):
            d = json.loads(r["data"])
            d["status"] = r["status"]
            out.append(d)
        return out

    def update_lead(self, fp: str, status: str | None = None, **fields):
        with self.lock:
            r = self.db.execute("SELECT data, status FROM leads WHERE fp=?", (fp,)).fetchone()
            d = json.loads(r["data"])
            d.update(fields)
            self.db.execute("UPDATE leads SET data=?, status=? WHERE fp=?",
                            (json.dumps(d), status or r["status"], fp))
            self.db.commit()

    # llm bookkeeping
    def add_call(self, provider, tin, tout):
        with self.lock:
            self.db.execute("INSERT INTO calls VALUES(?,?,?,?,?)",
                            (time.time(), time.strftime("%Y-%m-%d"), provider, tin, tout))
            self.db.commit()

    def used_today(self, provider) -> int:
        r = self.db.execute("SELECT COUNT(*) c FROM calls WHERE provider=? AND day=?",
                            (provider, time.strftime("%Y-%m-%d"))).fetchone()
        return r["c"]

    def usage_summary(self):
        rows = self.db.execute(
            "SELECT provider, COUNT(*) n, SUM(tin) tin, SUM(tout) tout FROM calls GROUP BY provider")
        return [dict(r) for r in rows]

    def cache_get(self, k):
        r = self.db.execute("SELECT v FROM cache WHERE k=?", (k,)).fetchone()
        return r["v"] if r else None

    def cache_put(self, k, v):
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO cache VALUES(?,?)", (k, v))
            self.db.commit()
