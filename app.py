import hashlib
import hmac
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from fastapi import FastAPI, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "soc_events.db"
STATIC_DIR = BASE_DIR / "static"

app = FastAPI(title="SOC Brute-Force Monitor")

# Synthetic lab accounts (PBKDF2-HMAC-SHA256)
SALT = b"soc-lab-salt-2026"


def hash_pw(password: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), SALT, 120_000).hex()


LAB_USERS = {
    "analyst01": hash_pw("CyberLab!2026"),
    "operator02": hash_pw("correct-horse"),
    "guest03": hash_pw("sunshine"),
}


def init_db() -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS login_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                username TEXT NOT NULL,
                password_tried TEXT NOT NULL,
                success INTEGER NOT NULL
            )
            """
        )


init_db()


class LoginPayload(BaseModel):
    username: str
    password: str


@app.get("/")
def serve_dashboard():
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/health")
def health():
    return {"status": "online", "service": "soc-bruteforce-monitor"}


@app.post("/api/login")
def login(payload: LoginPayload, request: Request):
    expected = LAB_USERS.get(payload.username)
    candidate = hash_pw(payload.password)
    authenticated = expected is not None and hmac.compare_digest(expected, candidate)
    source_ip = request.client.host if request.client else "unknown"

    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            INSERT INTO login_events (timestamp, source_ip, username, password_tried, success)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                source_ip,
                payload.username,
                payload.password,
                int(authenticated),
            ),
        )

    return {"authenticated": authenticated}


@app.get("/api/stats")
def get_stats():
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM login_events ORDER BY id DESC LIMIT 150"
        ).fetchall()
        totals = conn.execute(
            """
            SELECT
                COUNT(*) AS total_attempts,
                COALESCE(SUM(success), 0) AS successful_logins,
                COUNT(DISTINCT source_ip) AS unique_ips,
                COUNT(DISTINCT username) AS targeted_users
            FROM login_events
            """
        ).fetchone()
        by_user = conn.execute(
            """
            SELECT username,
                   SUM(CASE WHEN success = 0 THEN 1 ELSE 0 END) AS failed,
                   SUM(CASE WHEN success = 1 THEN 1 ELSE 0 END) AS succeeded
            FROM login_events
            GROUP BY username
            ORDER BY (failed + succeeded) DESC
            """
        ).fetchall()

    return {
        "summary": dict(totals),
        "by_user": [dict(r) for r in by_user],
        "recent": [dict(r) for r in rows],
    }