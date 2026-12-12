"""SQLite-сховище: налаштування та клієнти хотспоту."""
import os
import secrets
import sqlite3
import threading
import time

DB_PATH = os.environ.get("HS_DB") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "hotspot.db"
)

_lock = threading.RLock()
_conn = None

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT
);
CREATE TABLE IF NOT EXISTS clients (
    mac             TEXT PRIMARY KEY,
    ip              TEXT,
    hostname        TEXT DEFAULT '',
    note            TEXT DEFAULT '',
    first_seen      INTEGER,
    last_seen       INTEGER,
    authorized      INTEGER DEFAULT 0,
    blocked         INTEGER DEFAULT 0,
    speed_down_kbit INTEGER DEFAULT 0,
    speed_up_kbit   INTEGER DEFAULT 0,
    quota_mb        INTEGER DEFAULT 0,
    used_up         INTEGER DEFAULT 0,
    used_down       INTEGER DEFAULT 0
);
"""

DEFAULTS = {
    "portal_password": "hotspot123",
    "portal_title": "Wi-Fi Hotspot",
    "default_speed_down_kbit": "0",
    "default_speed_up_kbit": "0",
    "default_quota_mb": "0",
    "iface": "",
    "admin_remote": "0",
    "ssid": "MyHotspot",
    "wifi_security": "wpa2",
    "wifi_password": "",
    "wifi_band": "any",
}

CLIENT_FIELDS = {
    "ip", "hostname", "note", "authorized", "blocked",
    "speed_down_kbit", "speed_up_kbit", "quota_mb", "used_up", "used_down",
}


def _db():
    global _conn
    if _conn is None:
        _conn = sqlite3.connect(DB_PATH, check_same_thread=False, isolation_level=None)
        _conn.row_factory = sqlite3.Row
    return _conn


def init():
    with _lock:
        c = _db()
        c.executescript(SCHEMA)
        for k, v in DEFAULTS.items():
            c.execute("INSERT OR IGNORE INTO settings(key, value) VALUES (?, ?)", (k, v))
        c.execute(
            "INSERT OR IGNORE INTO settings(key, value) VALUES ('secret_key', ?)",
            (secrets.token_hex(32),),
        )


# ---------- налаштування ----------

def get(key, default=None):
    with _lock:
        row = _db().execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default


def get_int(key, default=0):
    try:
        return int(get(key, default))
    except (TypeError, ValueError):
        return default


def set(key, value):  # noqa: A001 - коротка назва зручна: db.set(...)
    with _lock:
        _db().execute(
            "INSERT INTO settings(key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, str(value)),
        )


def settings():
    with _lock:
        rows = _db().execute("SELECT key, value FROM settings").fetchall()
    return {r["key"]: r["value"] for r in rows}


# ---------- клієнти ----------

def all_clients():
    with _lock:
        rows = _db().execute(
            "SELECT * FROM clients ORDER BY authorized DESC, last_seen DESC"
        ).fetchall()
    return [dict(r) for r in rows]


def client(mac):
    with _lock:
        row = _db().execute("SELECT * FROM clients WHERE mac = ?", (mac,)).fetchone()
    return dict(row) if row else None


def client_by_ip(ip):
    with _lock:
        row = _db().execute("SELECT * FROM clients WHERE ip = ?", (ip,)).fetchone()
    return dict(row) if row else None


def client_seen(mac, ip, hostname=""):
    """Пристрій помічено в мережі: оновити або створити запис з лімітами за замовчуванням."""
    now = int(time.time())
    with _lock:
        c = _db()
        # IP міг дістатися іншому пристрою: старий запис його втрачає.
        c.execute("UPDATE clients SET ip = NULL WHERE ip = ? AND mac != ?", (ip, mac))
        if c.execute("SELECT 1 FROM clients WHERE mac = ?", (mac,)).fetchone():
            c.execute(
                "UPDATE clients SET ip = ?, last_seen = ?, "
                "hostname = COALESCE(NULLIF(?, ''), hostname) WHERE mac = ?",
                (ip, now, hostname, mac),
            )
        else:
            c.execute(
                "INSERT INTO clients (mac, ip, hostname, first_seen, last_seen, "
                "speed_down_kbit, speed_up_kbit, quota_mb) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    mac, ip, hostname, now, now,
                    get_int("default_speed_down_kbit"),
                    get_int("default_speed_up_kbit"),
                    get_int("default_quota_mb"),
                ),
            )


def update_client(mac, **fields):
    fields = {k: v for k, v in fields.items() if k in CLIENT_FIELDS}
    if not fields:
        return
    cols = ", ".join(f"{k} = ?" for k in fields)
    with _lock:
        _db().execute(f"UPDATE clients SET {cols} WHERE mac = ?", (*fields.values(), mac))


def add_usage(ip, up, down):
    if not (up or down):
        return
    with _lock:
        _db().execute(
            "UPDATE clients SET used_up = used_up + ?, used_down = used_down + ? WHERE ip = ?",
            (up, down, ip),
        )


def delete_client(mac):
    with _lock:
        _db().execute("DELETE FROM clients WHERE mac = ?", (mac,))


def deauth_all():
    with _lock:
        _db().execute("UPDATE clients SET authorized = 0")
