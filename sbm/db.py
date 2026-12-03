"""SQLite 存储层（标准库 sqlite3，单连接 + 线程锁，足够本地应用使用）。"""
import sqlite3
import threading
import time
from datetime import datetime, timezone, timedelta

from . import config

TZ = timezone(timedelta(hours=8))  # Asia/Hong_Kong / Asia/Shanghai 同为 UTC+8


def now() -> str:
    """当前时间 ISO 格式字符串（东八区）。"""
    return datetime.now(TZ).strftime("%Y-%m-%d %H:%M:%S")


class DB:
    def __init__(self, path: str | None = None):
        self.path = path or config.DB_PATH
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._init_schema()

    # ---------- 基础操作 ----------
    def execute(self, sql: str, params=()) -> int:
        with self._lock:
            cur = self._conn.execute(sql, params)
            self._conn.commit()
            return cur.lastrowid or 0

    def executemany(self, sql: str, seq) -> None:
        with self._lock:
            self._conn.executemany(sql, seq)
            self._conn.commit()

    def query(self, sql: str, params=()) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
            return [dict(r) for r in rows]

    def query_one(self, sql: str, params=()) -> dict | None:
        rows = self.query(sql, params)
        return rows[0] if rows else None

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ---------- 建表 ----------
    def _init_schema(self) -> None:
        with self._lock:
            c = self._conn
            c.executescript(
                """
                CREATE TABLE IF NOT EXISTS subs(
                    id           INTEGER PRIMARY KEY AUTOINCREMENT,
                    name         TEXT NOT NULL,
                    url          TEXT NOT NULL DEFAULT '',
                    kind         TEXT NOT NULL DEFAULT 'remote',
                    interval_min INTEGER NOT NULL DEFAULT 0,
                    enabled      INTEGER NOT NULL DEFAULT 1,
                    remarks      TEXT NOT NULL DEFAULT '',
                    last_update  TEXT NOT NULL DEFAULT '',
                    last_status TEXT NOT NULL DEFAULT '',
                    node_count   INTEGER NOT NULL DEFAULT 0,
                    created_at   TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS nodes(
                    id         INTEGER PRIMARY KEY AUTOINCREMENT,
                    sub_id     INTEGER NOT NULL,
                    name       TEXT NOT NULL,
                    protocol   TEXT NOT NULL,
                    host       TEXT NOT NULL,
                    port       INTEGER NOT NULL,
                    detail     TEXT NOT NULL DEFAULT '{}',
                    raw        TEXT NOT NULL DEFAULT '',
                    dedup_key  TEXT NOT NULL,
                    region     TEXT NOT NULL DEFAULT '',
                    flag       TEXT NOT NULL DEFAULT '',
                    alive      INTEGER NOT NULL DEFAULT 0,
                    latency    INTEGER NOT NULL DEFAULT 0,
                    last_test  TEXT NOT NULL DEFAULT '',
                    hidden     INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL DEFAULT '',
                    -- IP 情报字段（由 probes 任务填充）
                    ip          TEXT NOT NULL DEFAULT '',
                    ip_country  TEXT NOT NULL DEFAULT '',
                    ip_cc       TEXT NOT NULL DEFAULT '',
                    ip_region   TEXT NOT NULL DEFAULT '',
                    ip_city     TEXT NOT NULL DEFAULT '',
                    ip_isp      TEXT NOT NULL DEFAULT '',
                    ip_asn      TEXT NOT NULL DEFAULT '',
                    line_type   TEXT NOT NULL DEFAULT '',
                    risk_score  INTEGER NOT NULL DEFAULT -1,
                    risk_level  TEXT NOT NULL DEFAULT '',
                    ip_error    TEXT NOT NULL DEFAULT '',
                    last_probe  TEXT NOT NULL DEFAULT '',
                    -- 原生/广播判定与风险因子
                    native      TEXT NOT NULL DEFAULT '',
                    ip_reg_cc   TEXT NOT NULL DEFAULT '',
                    is_vpn      INTEGER NOT NULL DEFAULT 0,
                    is_tor      INTEGER NOT NULL DEFAULT 0,
                    is_relay    INTEGER NOT NULL DEFAULT 0,
                    is_anycast  INTEGER NOT NULL DEFAULT 0,
                    ip_sources  TEXT NOT NULL DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_nodes_sub   ON nodes(sub_id);
                CREATE INDEX IF NOT EXISTS idx_nodes_dedup ON nodes(dedup_key);

                CREATE TABLE IF NOT EXISTS settings(
                    key   TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS exports(
                    token          TEXT PRIMARY KEY,
                    name           TEXT NOT NULL,
                    target         TEXT NOT NULL,
                    include_subs   TEXT NOT NULL DEFAULT '[]',
                    alive_only     INTEGER NOT NULL DEFAULT 0,
                    include_hidden INTEGER NOT NULL DEFAULT 0,
                    name_filter    TEXT NOT NULL DEFAULT '',
                    regions        TEXT NOT NULL DEFAULT '[]',
                    created_at     TEXT NOT NULL DEFAULT ''
                );

                -- IP 情报缓存：同一 IP 只查一次，多节点共享
                CREATE TABLE IF NOT EXISTS ip_cache(
                    ip         TEXT PRIMARY KEY,
                    provider   TEXT NOT NULL DEFAULT '',
                    data       TEXT NOT NULL DEFAULT '{}',
                    created_at INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS test_jobs(
                    id         INTEGER PRIMARY KEY AUTOINCREMENT,
                    scope      TEXT NOT NULL DEFAULT '',
                    total      INTEGER NOT NULL DEFAULT 0,
                    done       INTEGER NOT NULL DEFAULT 0,
                    alive_cnt  INTEGER NOT NULL DEFAULT 0,
                    dead_cnt   INTEGER NOT NULL DEFAULT 0,
                    started_at TEXT NOT NULL DEFAULT '',
                    finished   INTEGER NOT NULL DEFAULT 0
                );
                """
            )
            c.commit()
            self._migrate(c)

    # 旧库自动补列：(列名, 列定义)
    _NODE_MIGRATIONS = [
        ("ip", "TEXT NOT NULL DEFAULT ''"),
        ("ip_country", "TEXT NOT NULL DEFAULT ''"),
        ("ip_cc", "TEXT NOT NULL DEFAULT ''"),
        ("ip_region", "TEXT NOT NULL DEFAULT ''"),
        ("ip_city", "TEXT NOT NULL DEFAULT ''"),
        ("ip_isp", "TEXT NOT NULL DEFAULT ''"),
        ("ip_asn", "TEXT NOT NULL DEFAULT ''"),
        ("line_type", "TEXT NOT NULL DEFAULT ''"),
        ("risk_score", "INTEGER NOT NULL DEFAULT -1"),
        ("risk_level", "TEXT NOT NULL DEFAULT ''"),
        ("ip_error", "TEXT NOT NULL DEFAULT ''"),
        ("last_probe", "TEXT NOT NULL DEFAULT ''"),
        ("native", "TEXT NOT NULL DEFAULT ''"),
        ("ip_reg_cc", "TEXT NOT NULL DEFAULT ''"),
        ("is_vpn", "INTEGER NOT NULL DEFAULT 0"),
        ("is_tor", "INTEGER NOT NULL DEFAULT 0"),
        ("is_relay", "INTEGER NOT NULL DEFAULT 0"),
        ("is_anycast", "INTEGER NOT NULL DEFAULT 0"),
        ("ip_sources", "TEXT NOT NULL DEFAULT ''"),
    ]

    def _migrate(self, conn) -> None:
        """对已存在的旧表补齐新增列，保证升级后不报错。"""
        cols = {r[1] for r in conn.execute("PRAGMA table_info(nodes)").fetchall()}
        for name, ddl in self._NODE_MIGRATIONS:
            if name not in cols:
                try:
                    conn.execute(f"ALTER TABLE nodes ADD COLUMN {name} {ddl}")
                except sqlite3.OperationalError:
                    pass
        conn.commit()

    # ---------- IP 情报缓存 ----------
    def cache_get(self, ip: str, max_age: int) -> dict | None:
        """取未过期的缓存；过期或不存在返回 None。"""
        row = self.query_one("SELECT data, created_at FROM ip_cache WHERE ip=?", (ip,))
        if not row:
            return None
        if int(time.time()) - int(row["created_at"]) > max_age:
            return None
        import json
        try:
            return json.loads(row["data"])
        except (ValueError, TypeError):
            return None

    def cache_put(self, ip: str, provider: str, data: dict) -> None:
        import json
        self.execute(
            "INSERT INTO ip_cache(ip,provider,data,created_at) VALUES(?,?,?,?) "
            "ON CONFLICT(ip) DO UPDATE SET provider=excluded.provider, "
            "data=excluded.data, created_at=excluded.created_at",
            (ip, provider, json.dumps(data, ensure_ascii=False), int(time.time())))

    def cache_clear(self, older_than: int | None = None) -> int:
        """清空缓存（可只清过期部分），返回删除条数。"""
        if older_than is None:
            n = self.query_one("SELECT COUNT(*) AS c FROM ip_cache")["c"]
            self.execute("DELETE FROM ip_cache")
            return n
        cutoff = int(time.time()) - older_than
        n = self.query_one("SELECT COUNT(*) AS c FROM ip_cache WHERE created_at < ?",
                           (cutoff,))["c"]
        self.execute("DELETE FROM ip_cache WHERE created_at < ?", (cutoff,))
        return n

    def cache_stats(self) -> dict:
        row = self.query_one("SELECT COUNT(*) AS total, MIN(created_at) AS oldest "
                             "FROM ip_cache")
        return {"total": row["total"] or 0, "oldest": row["oldest"] or 0}

    # ---------- settings ----------
    def get_setting(self, key: str):
        """读取设置，不存在时返回 DEFAULT_SETTINGS 中的默认值。"""
        row = self.query_one("SELECT value FROM settings WHERE key=?", (key,))
        if row is None:
            return config.DEFAULT_SETTINGS.get(key)
        import json
        return json.loads(row["value"])

    def set_setting(self, key: str, value) -> None:
        import json
        self.execute(
            "INSERT INTO settings(key,value) VALUES(?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, json.dumps(value, ensure_ascii=False)),
        )

    def all_settings(self) -> dict:
        import json
        result = dict(config.DEFAULT_SETTINGS)
        for row in self.query("SELECT key,value FROM settings"):
            try:
                result[row["key"]] = json.loads(row["value"])
            except (ValueError, TypeError):
                pass
        return result
