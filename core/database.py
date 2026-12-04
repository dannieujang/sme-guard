import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "sme_guard.db"


def get_connection() -> sqlite3.Connection:
    """Open a SQLite connection configured for safe concurrent reads/writes."""
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    # WAL mode allows the dashboard to read while the honeypot writes without locking errors
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    return conn


def init_db() -> None:
    """Create the attacks table and indexes if they do not exist yet."""
    with get_connection() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS attacks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                country TEXT DEFAULT 'Unknown',
                isp TEXT DEFAULT 'Unknown',
                method TEXT NOT NULL,
                path TEXT NOT NULL,
                query_string TEXT DEFAULT '',
                user_agent TEXT DEFAULT '',
                payload TEXT DEFAULT '',
                category TEXT NOT NULL,
                severity TEXT NOT NULL,
                summary TEXT NOT NULL
            );
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_timestamp ON attacks(timestamp DESC);")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_severity ON attacks(severity);")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_source_ip ON attacks(source_ip);")


def log_attack(event: dict) -> None:
    """Insert a single classified attack event into SQLite."""
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO attacks (
                timestamp, source_ip, country, isp, method, path,
                query_string, user_agent, payload, category, severity, summary
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event["timestamp"],
                event["source_ip"],
                event.get("country", "Unknown"),
                event.get("isp", "Unknown"),
                event["method"],
                event["path"],
                event.get("query_string", ""),
                event.get("user_agent", ""),
                event.get("payload", ""),
                event["category"],
                event["severity"],
                event["summary"],
            ),
        )