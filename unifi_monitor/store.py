import json
import os
import sqlite3
import threading
import time

from .cef import Event


class Store:
    def __init__(self, path: str):
        parent = os.path.dirname(os.path.abspath(path))
        os.makedirs(parent, exist_ok=True)
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.Lock()
        with self.db:
            self.db.executescript("""
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY, received_at INTEGER NOT NULL,
                    source_addr TEXT NOT NULL, event_id TEXT, name TEXT,
                    severity INTEGER, src TEXT, dst TEXT, dpt INTEGER,
                    category TEXT, fields_json TEXT NOT NULL, raw TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_events_time_src ON events(received_at, src);
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY, created_at INTEGER NOT NULL,
                    alert_key TEXT NOT NULL, kind TEXT NOT NULL, severity TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'open',
                    note TEXT NOT NULL DEFAULT '',
                    updated_at INTEGER
                );
                CREATE INDEX IF NOT EXISTS idx_alert_key_time ON alerts(alert_key, created_at);
            """)
            self._ensure_alert_triage_columns()

    def _ensure_alert_triage_columns(self) -> None:
        columns = {row["name"] for row in self.db.execute("PRAGMA table_info(alerts)").fetchall()}
        migrations = {
            "status": "ALTER TABLE alerts ADD COLUMN status TEXT NOT NULL DEFAULT 'open'",
            "note": "ALTER TABLE alerts ADD COLUMN note TEXT NOT NULL DEFAULT ''",
            "updated_at": "ALTER TABLE alerts ADD COLUMN updated_at INTEGER",
        }
        for column, sql in migrations.items():
            if column not in columns:
                self.db.execute(sql)

    def add_event(self, event: Event, source_addr: str, now: int | None = None) -> int:
        now = now or int(time.time())
        f = event.fields
        dpt = f.get("dpt") or f.get("UNIFIdestinationPort")
        try:
            dpt_value = int(dpt) if dpt else None
        except ValueError:
            dpt_value = None
        with self.lock, self.db:
            cursor = self.db.execute(
                "INSERT INTO events(received_at,source_addr,event_id,name,severity,src,dst,dpt,category,fields_json,raw) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (now, source_addr, event.event_id, event.name, event.severity,
                 f.get("src") or f.get("UNIFIsourceIp"), f.get("dst") or f.get("UNIFIdestinationIp"),
                 dpt_value, f.get("UNIFIcategory"), json.dumps(f, sort_keys=True), event.raw),
            )
            return int(cursor.lastrowid)

    def count_like(self, src: str, since: int, terms: tuple[str, ...]) -> int:
        clauses = " OR ".join("lower(name || ' ' || fields_json) LIKE ?" for _ in terms)
        params = [src, since, *[f"%{term.lower()}%" for term in terms]]
        with self.lock:
            return int(self.db.execute(f"SELECT count(*) FROM events WHERE src=? AND received_at>=? AND ({clauses})", params).fetchone()[0])

    def distinct_ports(self, src: str, since: int) -> int:
        with self.lock:
            return int(self.db.execute("SELECT count(DISTINCT dpt) FROM events WHERE src=? AND received_at>=? AND dpt IS NOT NULL", (src, since)).fetchone()[0])

    def alert_allowed(self, key: str, since: int) -> bool:
        with self.lock:
            return self.db.execute("SELECT 1 FROM alerts WHERE alert_key=? AND created_at>=? LIMIT 1", (key, since)).fetchone() is None

    def add_alert(self, key: str, kind: str, severity: str, details: dict, now: int) -> int:
        with self.lock, self.db:
            cursor = self.db.execute("INSERT INTO alerts(created_at,alert_key,kind,severity,details_json) VALUES(?,?,?,?,?)", (now, key, kind, severity, json.dumps(details, sort_keys=True)))
            return int(cursor.lastrowid)

    def update_alert_status(self, alert_id: int, status: str, note: str = "", now: int | None = None) -> dict | None:
        if status not in {"open", "acknowledged", "resolved"}:
            raise ValueError("status must be open, acknowledged, or resolved")
        now = now or int(time.time())
        clean_note = note.strip()[:500]
        with self.lock, self.db:
            cursor = self.db.execute(
                "UPDATE alerts SET status=?, note=?, updated_at=? WHERE id=?",
                (status, clean_note, now, alert_id),
            )
            if cursor.rowcount == 0:
                return None
            row = self.db.execute(
                "SELECT id,created_at,kind,severity,details_json,status,note,updated_at FROM alerts WHERE id=?",
                (alert_id,),
            ).fetchone()
            item = dict(row)
            item["details"] = json.loads(item.pop("details_json"))
            return item

    def get_alert(self, alert_id: int) -> dict | None:
        with self.lock:
            row = self.db.execute(
                "SELECT id,created_at,kind,severity,details_json,status,note,updated_at FROM alerts WHERE id=?",
                (alert_id,),
            ).fetchone()
            if not row:
                return None
            item = dict(row)
            item["details"] = json.loads(item.pop("details_json"))
            return item

    def alert_timeline(self, alert_id: int, window_seconds: int = 3600, limit: int = 40) -> dict | None:
        alert = self.get_alert(alert_id)
        if not alert:
            return None

        details = alert["details"]
        evidence = details.get("evidence", {})
        source_ip = details.get("source_ip") or evidence.get("source_ip")
        destination_ip = evidence.get("destination_ip")
        target_asset = evidence.get("target_asset")
        start = int(alert["created_at"]) - window_seconds
        end = int(alert["created_at"]) + window_seconds

        clauses = ["received_at BETWEEN ? AND ?"]
        params: list[object] = [start, end]
        related_clauses = []
        if source_ip:
            related_clauses.append("src=?")
            params.append(source_ip)
        if destination_ip:
            related_clauses.append("dst=?")
            params.append(destination_ip)
        if target_asset:
            related_clauses.append("fields_json LIKE ?")
            params.append(f"%{target_asset}%")
        if not related_clauses:
            related_clauses.append("name=?")
            params.append(details.get("event_name") or alert["kind"])

        sql = f"""
            SELECT id,received_at,source_addr,event_id,name,severity,src,dst,dpt,category,fields_json
            FROM events
            WHERE {clauses[0]} AND ({' OR '.join(related_clauses)})
            ORDER BY received_at ASC, id ASC
            LIMIT ?
        """
        params.append(limit)
        with self.lock:
            event_rows = [dict(row) for row in self.db.execute(sql, params).fetchall()]

        items = [{
            "type": "alert",
            "timestamp": alert["created_at"],
            "title": details.get("summary") or alert["kind"],
            "description": f"{alert['severity']} {alert['kind']}",
            "severity": alert["severity"],
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "target_asset": target_asset,
        }]
        for event in event_rows:
            fields = json.loads(event.pop("fields_json"))
            items.append({
                "type": "event",
                "timestamp": event["received_at"],
                "title": event["name"],
                "description": fields.get("msg") or fields.get("UNIFIsubCategory") or event["category"] or "Related UniFi event",
                "severity": event["severity"],
                "source_ip": event.get("src"),
                "destination_ip": event.get("dst"),
                "destination_port": event.get("dpt"),
                "category": event.get("category"),
            })
        if alert.get("updated_at"):
            items.append({
                "type": "triage",
                "timestamp": alert["updated_at"],
                "title": f"Marked {alert['status']}",
                "description": alert.get("note") or "No triage note entered",
                "severity": alert["status"],
            })
        items.sort(key=lambda item: (item["timestamp"], {"event": 0, "alert": 1, "triage": 2}.get(item["type"], 3)))
        summary = self._timeline_summary(alert, items)
        return {"alert": alert, "filters": {"source_ip": source_ip, "destination_ip": destination_ip,
                                            "target_asset": target_asset, "window_seconds": window_seconds},
                "summary": summary, "items": items}

    def _timeline_summary(self, alert: dict, items: list[dict]) -> str:
        events = [item for item in items if item["type"] == "event"]
        source_ips = sorted({item.get("source_ip") for item in events if item.get("source_ip")})
        destinations = sorted({item.get("destination_ip") for item in events if item.get("destination_ip")})
        ports = sorted({str(item.get("destination_port")) for item in events if item.get("destination_port")})
        details = alert["details"]
        summary = details.get("summary") or alert["kind"]
        parts = [summary]
        if events:
            parts.append(f"{len(events)} related event{'s' if len(events) != 1 else ''} found")
        if source_ips:
            parts.append(f"source {', '.join(source_ips[:3])}")
        if destinations:
            parts.append(f"target {', '.join(destinations[:3])}")
        if ports:
            parts.append(f"ports {', '.join(ports[:5])}")
        return "; ".join(parts) + "."

    def close(self) -> None:
        with self.lock:
            self.db.close()

    def dashboard_snapshot(self, limit: int = 50) -> dict:
        with self.lock:
            total = int(self.db.execute("SELECT count(*) FROM events").fetchone()[0])
            threats = int(self.db.execute("SELECT count(*) FROM alerts").fetchone()[0])
            sources = int(self.db.execute("SELECT count(DISTINCT source_addr) FROM events").fetchone()[0])
            high = int(self.db.execute("SELECT count(*) FROM events WHERE severity >= 8").fetchone()[0])
            events = [dict(row) for row in self.db.execute(
                "SELECT received_at,source_addr,event_id,name,severity,src,dst,dpt,category FROM events ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()]
            alerts = []
            for row in self.db.execute(
                "SELECT id,created_at,kind,severity,details_json,status,note,updated_at FROM alerts ORDER BY id DESC LIMIT 20"
            ).fetchall():
                item = dict(row)
                item["details"] = json.loads(item.pop("details_json"))
                alerts.append(item)
            categories = [dict(row) for row in self.db.execute(
                "SELECT coalesce(category,'Other') label,count(*) value FROM events GROUP BY label ORDER BY value DESC LIMIT 8"
            ).fetchall()]
        return {"totals": {"events": total, "alerts": threats, "sources": sources, "high": high},
                "events": events, "alerts": alerts, "categories": categories,
                "generated_at": int(time.time())}
