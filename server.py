r"""
XM Sky Glass Command Center — Local FastAPI + WebSocket + SQLite Backend
Monitors Common\Files\xm_dashboard\ (isolated from mt4_tv_bridge\orders.json)
and serves live XM portfolio, 6-EA scanner telemetry, 2027+ equity curve, and CSV exports.
"""

import asyncio
import base64
import csv
import hashlib
import hmac
import io
import json
import os
import secrets
import smtplib
import sqlite3
import threading
import time
import urllib.error
import urllib.request
from collections import defaultdict, deque
from email.message import EmailMessage
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from fastapi import FastAPI, Header, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

# ==================== PATHS & CONSTANTS ====================
BASE_DIR = Path(__file__).resolve().parent.parent
PUBLIC_DIR = Path(__file__).resolve().parent
DATA_DIR_ENV = os.environ.get("EA_UNIVERSE_DATA_DIR", "").strip()
if DATA_DIR_ENV:
    DATA_DIR = Path(DATA_DIR_ENV)
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    BACKEND_DIR = DATA_DIR
else:
    BACKEND_DIR = BASE_DIR / "backend"
    BACKEND_DIR.mkdir(parents=True, exist_ok=True)

FRONTEND_DIST = BASE_DIR / "frontend" / "dist"
EA_UNIVERSE_DIR = PUBLIC_DIR
BACKTESTS_DIR = (PUBLIC_DIR / "backtests") if (PUBLIC_DIR / "backtests").exists() else (BASE_DIR / "redesign_drafts" / "backtests")
DB_PATH = BACKEND_DIR / "xm_dashboard.db"
SMTP_CONFIG_PATH = BACKEND_DIR / "smtp_config.json"
SESSION_SECRET_PATH = BACKEND_DIR / ".session_secret"
INGEST_KEY_PATH = BACKEND_DIR / ".ingest_key"
ADMIN_CONTACT_EMAIL = os.environ.get("EA_UNIVERSE_ADMIN_EMAIL", "ncdpkt@gmail.com").strip()
ADMIN_TOKEN_TTL_SEC = 86400  # 24 hours


def _get_ingest_key() -> str:
    env_k = os.environ.get("EA_UNIVERSE_INGEST_KEY", "").strip()
    if env_k:
        return env_k
    if INGEST_KEY_PATH.exists():
        try:
            raw = INGEST_KEY_PATH.read_text(encoding="utf-8").strip()
            if len(raw) >= 16:
                return raw
        except Exception:
            pass
    new_k = secrets.token_hex(24)
    try:
        INGEST_KEY_PATH.write_text(new_k, encoding="utf-8")
    except Exception:
        pass
    return new_k


INGEST_KEY = _get_ingest_key()


def _get_session_secret() -> bytes:
    env_sec = os.environ.get("EA_UNIVERSE_SESSION_SECRET", "").strip()
    if env_sec:
        return env_sec.encode("utf-8")
    if SESSION_SECRET_PATH.exists():
        try:
            raw = SESSION_SECRET_PATH.read_text(encoding="utf-8").strip()
            if len(raw) >= 32:
                return raw.encode("utf-8")
        except Exception:
            pass
    new_sec = secrets.token_hex(32)
    try:
        SESSION_SECRET_PATH.write_text(new_sec, encoding="utf-8")
    except Exception:
        pass
    return new_sec.encode("utf-8")


SESSION_SECRET = _get_session_secret()


def _create_admin_token(username: str) -> str:
    exp = int(time.time()) + ADMIN_TOKEN_TTL_SEC
    payload_str = f"{username.strip().lower()}:{exp}:{secrets.token_hex(8)}"
    payload_b64 = base64.urlsafe_b64encode(payload_str.encode("utf-8")).decode("ascii").rstrip("=")
    sig = hmac.new(SESSION_SECRET, payload_b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{payload_b64}.{sig}"


def _verify_admin_token(auth_header: str) -> Optional[str]:
    if not auth_header:
        return None
    parts = auth_header.strip().split(" ", 1)
    token = parts[1].strip() if len(parts) == 2 and parts[0].lower() == "bearer" else auth_header.strip()
    if "." not in token:
        return None
    payload_b64, sig = token.rsplit(".", 1)
    expected = hmac.new(SESSION_SECRET, payload_b64.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        pad = "=" * (-len(payload_b64) % 4)
        decoded = base64.urlsafe_b64decode(payload_b64 + pad).decode("utf-8")
        username, exp_s, _nonce = decoded.split(":", 2)
        if int(time.time()) > int(exp_s):
            return None
        return username
    except Exception:
        return None


# Simple thread-safe sliding-window IP rate limiter
_RATE_LOCK = threading.Lock()
_RATE_BUCKETS: Dict[str, deque] = defaultdict(deque)


def _client_ip(request: Request) -> str:
    cf_ip = request.headers.get("cf-connecting-ip")
    if cf_ip:
        return cf_ip.strip()
    xff = request.headers.get("x-forwarded-for")
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def _check_rate_limit(bucket: str, ip: str, limit: int, window_sec: int = 900) -> bool:
    key = f"{bucket}:{ip}"
    now = time.time()
    with _RATE_LOCK:
        dq = _RATE_BUCKETS[key]
        while dq and (now - dq[0]) > window_sec:
            dq.popleft()
        if len(dq) >= limit:
            return False
        dq.append(now)
        return True


def _load_smtp_config() -> Dict[str, Any]:
    cfg: Dict[str, Any] = {
        "enabled": True,
        "gmail_address": ADMIN_CONTACT_EMAIL,
        "app_password": os.environ.get("EA_UNIVERSE_GMAIL_APP_PASSWORD", "").strip(),
        "notify_to": ADMIN_CONTACT_EMAIL,
        "email_member_on_reply": True,
    }
    if SMTP_CONFIG_PATH.exists():
        try:
            raw = json.loads(SMTP_CONFIG_PATH.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                cfg.update({k: v for k, v in raw.items() if v is not None})
        except Exception:
            pass
    cfg["app_password"] = str(cfg.get("app_password", "")).replace(" ", "").strip()
    return cfg


def _send_gmail_sync(to_email: str, subject: str, body: str, reply_to: str = "") -> tuple[bool, str]:
    cfg = _load_smtp_config()
    if not cfg.get("enabled", True):
        return False, "SMTP disabled in smtp_config.json"
    gmail_addr = str(cfg.get("gmail_address", ADMIN_CONTACT_EMAIL)).strip()
    app_pw = str(cfg.get("app_password", "")).strip()
    if not gmail_addr or not app_pw or app_pw.startswith("PASTE_"):
        return False, "Gmail App Password not configured yet in backend/smtp_config.json"
    try:
        msg = EmailMessage()
        msg["From"] = f"EA Universe <{gmail_addr}>"
        msg["To"] = to_email
        msg["Subject"] = subject
        if reply_to:
            msg["Reply-To"] = reply_to
        msg.set_content(body)
        with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=15) as smtp:
            smtp.login(gmail_addr, app_pw)
            smtp.send_message(msg)
        return True, "Sent"
    except Exception as exc:
        return False, str(exc)


def _send_gmail_async(to_email: str, subject: str, body: str, reply_to: str = "") -> None:
    threading.Thread(
        target=_send_gmail_sync,
        args=(to_email, subject, body, reply_to),
        daemon=True,
    ).start()

if DATA_DIR_ENV:
    TELEMETRY_DIR = Path(DATA_DIR_ENV) / "telemetry"
else:
    APPDATA = os.environ.get("APPDATA", r"C:\Users\User\AppData\Roaming")
    COMMON_FILES = Path(APPDATA) / "MetaQuotes" / "Terminal" / "Common" / "Files"
    TELEMETRY_DIR = COMMON_FILES / "xm_dashboard"
TELEMETRY_DIR.mkdir(parents=True, exist_ok=True)

BKK_TZ = timezone(timedelta(hours=7))
DEFAULT_ACCOUNT = 2631655
# Jan 1, 2027 00:00:00 Asia/Bangkok (GMT+7) -> 2026-12-31 17:00:00 UTC
ANCHOR_2027_UTC = int(datetime(2027, 1, 1, 0, 0, 0, tzinfo=BKK_TZ).timestamp())

G8_14_PAIRS = [
    "EURUSD.", "GBPUSD.", "USDJPY.", "AUDUSD.", "USDCAD.",
    "EURJPY.", "GBPJPY.", "AUDJPY.", "CADJPY.",
    "CHFJPY.", "EURNZD.", "GBPAUD.", "GBPNZD.", "NZDJPY.",
]

# Canonical 8-EA Portfolio Registry (Active KT Profile)
EA_REGISTRY: List[Dict[str, Any]] = [
    {
        "id": "chronos_apex_ft",
        "slot": 1,
        "preset": "ChronosApex_Flagship_FullThrottle.set",
        "name": "Chronos Apex Flagship",
        "short_name": "ChronosApex FT",
        "ea_family": "ChronosApex_EA",
        "recommended": True,
        "pair": "MULTI-14 (EURUSD.)",
        "timeframe": "H1",
        "strategy_type": "Hydra 8-Spread Stat-Arb + AQR",
        "magic_min": 202701000,
        "magic_max": 202701999,
        "primary_magic": 202701000,
        "risk_label": "3.6% Hydra / AQR",
        "scanning_pairs": G8_14_PAIRS,
    },
    {
        "id": "apex_singularity_mv",
        "slot": 2,
        "preset": "ApexSingularity_MaxVelocity_Flagship.set",
        "name": "Apex Singularity MaxVelocity",
        "short_name": "ApexSingularity",
        "ea_family": "ApexSingularity_EA",
        "recommended": True,
        "pair": "MULTI-14 (EURUSD.)",
        "timeframe": "H3-H8 (10-Eng)",
        "strategy_type": "9-Slot Kalman/OLS/FIX + 3-Leg FX Butterfly",
        "magic_min": 202731000,
        "magic_max": 202733999,
        "primary_magic": 202731000,
        "risk_label": "5.0% Stat-Arb / 5.2% BF1",
        "scanning_pairs": G8_14_PAIRS,
    },
    {
        "id": "g8vv_fullcomp",
        "slot": 3,
        "preset": "G8VV_FullThrottle_Compound.set",
        "name": "G8 Velocity Vault FullComp",
        "short_name": "G8VV FullComp",
        "ea_family": "G8VelocityVault_EA",
        "recommended": True,
        "pair": "MULTI-14 (EURUSD.)",
        "timeframe": "H4",
        "strategy_type": "G8 Strength + Stat-Arb Compound",
        "magic_min": 202695000,
        "magic_max": 202696999,
        "primary_magic": 202696000,
        "risk_label": "5.2% EngA / StatB",
        "scanning_pairs": G8_14_PAIRS,
    },
    {
        "id": "omega_velocity_sprint",
        "slot": 4,
        "preset": "OmegaVelocity_Sprint.set",
        "name": "Omega Velocity Sprint",
        "short_name": "OmegaVelocity",
        "ea_family": "OmegaVelocity_EA",
        "recommended": True,
        "pair": "MULTI-14 (EURUSD.)",
        "timeframe": "H1",
        "strategy_type": "FX-VIX + Stat-Arb + G8 Carry",
        "magic_min": 202721000,
        "magic_max": 202721999,
        "primary_magic": 202721000,
        "risk_label": "FX-VIX Regime Engine",
        "scanning_pairs": G8_14_PAIRS,
    },
    {
        "id": "apex_usdjpy_h4",
        "slot": 5,
        "preset": "ApexTrendBO_USDJPY_H4_Calmar.set",
        "name": "Apex Trend Breakout",
        "short_name": "ApexTrendBO",
        "ea_family": "ApexTrendBreakout_EA",
        "recommended": True,
        "pair": "USDJPY.",
        "timeframe": "H4",
        "strategy_type": "Donchian Trend + Pyramid",
        "magic_min": 202670001,
        "magic_max": 202670001,
        "primary_magic": 202670001,
        "risk_label": "4.5% | Max 2 Legs",
        "scanning_pairs": ["USDJPY."],
    },
    {
        "id": "kinetic_apex_ms",
        "slot": 6,
        "preset": "KineticApex_MaxSprint_Flagship.set",
        "name": "Kinetic Apex MaxSprint",
        "short_name": "KineticApex MS",
        "ea_family": "KineticApex_EA",
        "recommended": True,
        "pair": "MULTI-14 (EURUSD.)",
        "timeframe": "H1/H4-H8",
        "strategy_type": "Kalman 8-Slot + Carry-Crisis Escalator",
        "magic_min": 202711000,
        "magic_max": 202713999,
        "primary_magic": 202711000,
        "risk_label": "4.6% Kalman / 4.0% Carry-Esc",
        "scanning_pairs": G8_14_PAIRS,
    },
    {
        "id": "pulse_usdjpy_m15",
        "slot": 7,
        "preset": "PulseSniper_USDJPY_M15_Sprint.set",
        "name": "Pulse Sniper USDJPY",
        "short_name": "PulseSniper UJ",
        "ea_family": "PulseSniper_EA",
        "recommended": True,
        "pair": "USDJPY.",
        "timeframe": "M15+H4",
        "strategy_type": "Dual Trend + M15 Snapback",
        "magic_min": 202690100,
        "magic_max": 202690109,
        "primary_magic": 202690100,
        "risk_label": "Trend + M15 Snapback",
        "scanning_pairs": ["USDJPY."],
    },
    {
        "id": "hv_usdjpy_h4",
        "slot": 8,
        "preset": "HV_USDJPY_H4_Donchian.set",
        "name": "HyperVelocity Donchian",
        "short_name": "HV Donchian UJ",
        "ea_family": "HyperVelocity_EA",
        "recommended": False,
        "pair": "USDJPY.",
        "timeframe": "H4",
        "strategy_type": "Donchian Breakout + Pyramid",
        "magic_min": 202680001,
        "magic_max": 202680001,
        "primary_magic": 202680001,
        "risk_label": "3.5% | Max 2 Legs",
        "scanning_pairs": ["USDJPY."],
    },
]


def map_magic_to_ea(magic: int) -> Optional[Dict[str, Any]]:
    for ea in EA_REGISTRY:
        if ea["magic_min"] <= magic <= ea["magic_max"]:
            return ea
    return None


def ts_to_bkk(ts: int) -> str:
    return datetime.fromtimestamp(ts, tz=BKK_TZ).strftime("%Y-%m-%d %H:%M:%S")


def read_json_safe(path: Path) -> Optional[Dict[str, Any]]:
    try:
        if not path.exists():
            return None
        raw = path.read_text(encoding="utf-8", errors="ignore").strip()
        if not raw:
            return None
        return json.loads(raw)
    except Exception:
        return None


# ==================== SQLITE STORAGE ====================
def init_db() -> None:
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS equity_snapshots (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            account INTEGER NOT NULL,
            ts INTEGER NOT NULL,
            bkk_time TEXT NOT NULL,
            balance REAL NOT NULL,
            equity REAL NOT NULL,
            floating_pl REAL NOT NULL,
            margin_level REAL NOT NULL,
            open_count INTEGER NOT NULL
        )
        """
    )
    cur.execute(
        "CREATE INDEX IF NOT EXISTS idx_eq_acct_ts ON equity_snapshots(account, ts)"
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS activity_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            account INTEGER NOT NULL,
            ts INTEGER NOT NULL,
            bkk_time TEXT NOT NULL,
            category TEXT NOT NULL,
            severity TEXT NOT NULL,
            ea_id TEXT,
            ea_name TEXT,
            symbol TEXT,
            title TEXT NOT NULL,
            details TEXT
        )
        """
    )
    cur.execute(
        "CREATE INDEX IF NOT EXISTS idx_ev_acct_ts ON activity_events(account, ts DESC)"
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS members (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            passcode_hash TEXT DEFAULT '',
            joined_ts INTEGER NOT NULL,
            joined_bkk TEXT NOT NULL
        )
        """
    )
    # Migrate existing members table if passcode_hash column doesn't exist yet
    cols = [r[1] for r in cur.execute("PRAGMA table_info(members)").fetchall()]
    if "passcode_hash" not in cols:
        cur.execute("ALTER TABLE members ADD COLUMN passcode_hash TEXT DEFAULT ''")

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS member_messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            member_id INTEGER NOT NULL,
            sender TEXT NOT NULL CHECK(sender IN ('member', 'admin')),
            message TEXT NOT NULL,
            created_ts INTEGER NOT NULL,
            created_bkk TEXT NOT NULL,
            FOREIGN KEY (member_id) REFERENCES members(id)
        )
        """
    )
    cur.execute(
        "CREATE INDEX IF NOT EXISTS idx_msg_member ON member_messages(member_id, id ASC)"
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS ea_ratings (
            ea_id TEXT NOT NULL,
            voter_id TEXT NOT NULL,
            stars INTEGER NOT NULL CHECK(stars >= 1 AND stars <= 5),
            updated_ts INTEGER NOT NULL,
            PRIMARY KEY (ea_id, voter_id)
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS ea_links (
            ea_id TEXT PRIMARY KEY,
            market_name TEXT DEFAULT '',
            youtube_url TEXT DEFAULT '',
            mql5_url TEXT DEFAULT '',
            price_label TEXT DEFAULT '',
            pitch TEXT DEFAULT '',
            updated_ts INTEGER NOT NULL
        )
        """
    )
    el_cols = [r[1] for r in cur.execute("PRAGMA table_info(ea_links)").fetchall()]
    if "market_name" not in el_cols:
        cur.execute("ALTER TABLE ea_links ADD COLUMN market_name TEXT DEFAULT ''")
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS admin_auth (
            username TEXT PRIMARY KEY,
            password_hash TEXT NOT NULL,
            updated_ts INTEGER NOT NULL
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS password_resets (
            target_type TEXT NOT NULL,
            target_key TEXT NOT NULL,
            code_hash TEXT NOT NULL,
            expires_ts INTEGER NOT NULL,
            PRIMARY KEY (target_type, target_key)
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS ai_usage (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            month_key TEXT NOT NULL,
            day_key TEXT NOT NULL,
            user_key TEXT NOT NULL,
            role TEXT NOT NULL,
            preset TEXT DEFAULT '',
            created_ts INTEGER NOT NULL
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS ncdp_insights (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            dedup_key TEXT NOT NULL,
            category TEXT NOT NULL,
            priority TEXT NOT NULL DEFAULT 'normal',
            title TEXT NOT NULL,
            body TEXT NOT NULL,
            ea_id TEXT DEFAULT '',
            status TEXT NOT NULL DEFAULT 'unread',
            emailed INTEGER NOT NULL DEFAULT 0,
            created_ts INTEGER NOT NULL,
            created_bkk TEXT NOT NULL
        )
        """
    )
    cur.execute(
        "CREATE INDEX IF NOT EXISTS idx_ncdp_ins_ts ON ncdp_insights(created_ts DESC)"
    )
    cur.execute("CREATE INDEX IF NOT EXISTS idx_ai_month ON ai_usage(month_key)")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_ai_day_user ON ai_usage(day_key, user_key)")
    # Seed default admin account if not present
    adm_cnt = cur.execute("SELECT COUNT(*) FROM admin_auth").fetchone()[0]
    if adm_cnt == 0:
        default_adm_pw = os.environ.get("EA_UNIVERSE_ADMIN_PASSWORD", "kitichai2027")
        cur.execute(
            "INSERT INTO admin_auth (username, password_hash, updated_ts) VALUES (?, ?, ?)",
            ("admin", hashlib.sha256(("eau_salt_2027:" + default_adm_pw).encode("utf-8")).hexdigest(), int(time.time())),
        )
    conn.commit()
    conn.close()


def insert_equity_snapshot(
    account: int, ts: int, balance: float, equity: float, floating_pl: float, margin_level: float, open_count: int
) -> None:
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """
        INSERT INTO equity_snapshots (account, ts, bkk_time, balance, equity, floating_pl, margin_level, open_count)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (account, ts, ts_to_bkk(ts), round(balance, 2), round(equity, 2), round(floating_pl, 2), round(margin_level, 2), open_count),
    )
    conn.commit()
    conn.close()


def insert_activity_event(
    account: int,
    ts: int,
    category: str,
    severity: str,
    ea_id: str,
    ea_name: str,
    symbol: str,
    title: str,
    details: str = "",
) -> None:
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """
        INSERT INTO activity_events (account, ts, bkk_time, category, severity, ea_id, ea_name, symbol, title, details)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (account, ts, ts_to_bkk(ts), category, severity, ea_id, ea_name, symbol, title, details),
    )
    conn.commit()
    conn.close()


# ==================== STATE & TRACKER ====================
class TelemetryTracker:
    def __init__(self) -> None:
        self.last_eq_save: Dict[int, int] = {}
        self.last_eq_sig: Dict[int, tuple] = {}
        self.last_open_tickets: Dict[int, Dict[int, Dict[str, Any]]] = {}
        self.last_ea_state: Dict[str, Dict[str, Any]] = {}
        self.ws_clients: Set[WebSocket] = set()
        self.last_broadcast_sig: str = ""

    def discover_accounts(self) -> List[Dict[str, Any]]:
        accounts: Dict[int, Dict[str, Any]] = {}
        if TELEMETRY_DIR.exists():
            for f in TELEMETRY_DIR.glob("portfolio_*.json"):
                data = read_json_safe(f)
                if not data or "account" not in data:
                    continue
                acc = data["account"]
                num = int(acc.get("account_number", 0))
                if num > 0:
                    accounts[num] = {
                        "account_number": num,
                        "server": acc.get("server", "XM Global"),
                        "broker": acc.get("broker", "XM Global Limited"),
                        "currency": acc.get("currency", "USD"),
                        "is_demo": bool(acc.get("is_demo", False)),
                        "updated_at": int(data.get("updated_at", 0)),
                        "is_default": num == DEFAULT_ACCOUNT,
                    }
        if DEFAULT_ACCOUNT not in accounts:
            accounts[DEFAULT_ACCOUNT] = {
                "account_number": DEFAULT_ACCOUNT,
                "server": "XMGlobal-Real 10",
                "broker": "XM Global Limited",
                "currency": "USD",
                "is_demo": False,
                "updated_at": 0,
                "is_default": True,
            }
        # Put default account first
        return sorted(accounts.values(), key=lambda x: (not x["is_default"], x["account_number"]))

    def build_state(self, account: int) -> Dict[str, Any]:
        now = int(time.time())
        now_bkk = ts_to_bkk(now)
        port_path = TELEMETRY_DIR / f"portfolio_{account}.json"
        port = read_json_safe(port_path) or {}

        acc_info = port.get("account") or {
            "account_number": account,
            "name": "XM Global Real",
            "broker": "XM Global Limited",
            "server": "XMGlobal-Real 10" if account == DEFAULT_ACCOUNT else "XM Global",
            "currency": "USD",
            "balance": 0.0,
            "equity": 0.0,
            "profit": 0.0,
            "margin": 0.0,
            "free_margin": 0.0,
            "margin_level": 0.0,
            "leverage": 500,
            "is_demo": False,
            "bkk_time": now_bkk,
            "broker_time": "",
        }
        port_updated = int(port.get("updated_at", 0))
        port_online = port_updated > 0 and (now - port_updated) <= 20

        open_orders_raw = port.get("open_orders") or []
        closed_orders_raw = port.get("closed_orders") or []
        pair_quotes = port.get("pair_quotes") or []
        open_charts = port.get("open_charts") or []
        broker_gmt_offset = int(port.get("broker_gmt_offset", 2))

        # Enrich open orders with EA metadata
        open_orders = []
        ea_open_map: Dict[str, List[Dict[str, Any]]] = {ea["id"]: [] for ea in EA_REGISTRY}
        for o in open_orders_raw:
            magic = int(o.get("magic", 0))
            ea = map_magic_to_ea(magic)
            enriched = dict(o)
            enriched["ea_id"] = ea["id"] if ea else "other"
            enriched["ea_name"] = ea["short_name"] if ea else ("Manual" if magic == 0 else f"Magic {magic}")
            enriched["recommended"] = ea["recommended"] if ea else False
            open_ts_utc = int(o.get("open_time", 0)) - broker_gmt_offset * 3600
            enriched["open_time_bkk"] = ts_to_bkk(open_ts_utc) if o.get("open_time") else ""
            open_orders.append(enriched)
            if ea:
                ea_open_map[ea["id"]].append(enriched)

        # Enrich closed orders & compute per-EA stats (both All-Time and 2027+)
        closed_orders = []
        ea_stats: Dict[str, Dict[str, Any]] = {
            ea["id"]: {
                "trades": 0, "wins": 0, "losses": 0, "net_pl": 0.0,
                "gross_win": 0.0, "gross_loss": 0.0,
                "trades_2027": 0, "wins_2027": 0, "net_pl_2027": 0.0,
            }
            for ea in EA_REGISTRY
        }

        today_bkk_start = int(
            datetime.now(BKK_TZ).replace(hour=0, minute=0, second=0, microsecond=0).timestamp()
        )
        today_realized_pl = 0.0
        realized_2027_pl = 0.0

        for c in closed_orders_raw:
            magic = int(c.get("magic", 0))
            ea = map_magic_to_ea(magic)
            close_ts_utc = int(c.get("close_time", 0)) - broker_gmt_offset * 3600
            open_ts_utc = int(c.get("open_time", 0)) - broker_gmt_offset * 3600
            net_pl = float(c.get("net_profit", c.get("profit", 0.0)))

            enriched = dict(c)
            enriched["ea_id"] = ea["id"] if ea else "other"
            enriched["ea_name"] = ea["short_name"] if ea else ("Manual" if magic == 0 else f"Magic {magic}")
            enriched["open_time_bkk"] = ts_to_bkk(open_ts_utc) if c.get("open_time") else ""
            enriched["close_time_bkk"] = ts_to_bkk(close_ts_utc) if c.get("close_time") else ""
            enriched["close_ts_utc"] = close_ts_utc
            enriched["is_2027"] = close_ts_utc >= ANCHOR_2027_UTC
            closed_orders.append(enriched)

            if close_ts_utc >= today_bkk_start:
                today_realized_pl += net_pl
            if close_ts_utc >= ANCHOR_2027_UTC:
                realized_2027_pl += net_pl

            if ea:
                st = ea_stats[ea["id"]]
                st["trades"] += 1
                st["net_pl"] += net_pl
                if net_pl >= 0:
                    st["wins"] += 1
                    st["gross_win"] += net_pl
                else:
                    st["losses"] += 1
                    st["gross_loss"] += abs(net_pl)
                if close_ts_utc >= ANCHOR_2027_UTC:
                    st["trades_2027"] += 1
                    st["net_pl_2027"] += net_pl
                    if net_pl >= 0:
                        st["wins_2027"] += 1

        # Load EA live telemetry files
        ea_cards = []
        active_scanning_pairs: Dict[str, Dict[str, Any]] = {}
        g8_telemetry: Optional[Dict[str, Any]] = None
        next_news_text = "None scheduled"
        live_ea_count = 0
        hwm_max = float(acc_info.get("balance", 0.0))
        worst_dd_pct = 0.0

        # Detect account symbol suffix (e.g. '.' for Real, '#' for Demo) from live quotes/charts
        acct_suffix = "."
        sample_syms = [c.get("symbol", "") for c in open_charts if c.get("symbol")] + [
            q.get("symbol", "") for q in pair_quotes if q.get("symbol")
        ]
        for s in sample_syms:
            if len(s) > 6:
                acct_suffix = s[6:]
                break

        for reg in EA_REGISTRY:
            ea_file = TELEMETRY_DIR / f"ea_{account}_{reg['primary_magic']}.json"
            tel = read_json_safe(ea_file)
            tel_updated = 0
            if tel:
                tel_updated = int(tel.get("updated_at", 0))
                if tel_updated == 0 and ea_file.exists():
                    tel_updated = int(ea_file.stat().st_mtime)
            is_live = tel_updated > 0 and (now - tel_updated) <= 60
            has_snap = tel is not None and tel_updated > 0
            if is_live:
                live_ea_count += 1

            my_open = ea_open_map[reg["id"]]
            floating_pl = round(sum(float(x.get("net_profit", 0.0)) for x in my_open), 2)
            st = ea_stats[reg["id"]]
            win_rate = round((st["wins"] / st["trades"] * 100.0), 1) if st["trades"] > 0 else 0.0
            pf = round((st["gross_win"] / st["gross_loss"]), 2) if st["gross_loss"] > 0 else (9.99 if st["gross_win"] > 0 else 0.0)

            tel_open_cnt = 0
            if has_snap and tel:
                if "open_count" in tel:
                    tel_open_cnt = int(tel.get("open_count", 0))
                elif "open_stat" in tel or "open_fxvix" in tel or "open_g8" in tel:
                    tel_open_cnt = int(tel.get("open_stat", 0)) + int(tel.get("open_fxvix", 0)) + int(tel.get("open_g8", 0))

            effective_open = max(len(my_open), tel_open_cnt)
            if has_snap and tel:
                if "status" in tel:
                    status_str = str(tel["status"])
                elif effective_open > 0:
                    status_str = f"IN POSITION ({tel.get('regime', 'ACTIVE')})"
                else:
                    status_str = f"READY / {tel.get('regime', 'MONITORING')}"
            else:
                status_str = "WAITING FOR HEARTBEAT"

            if has_snap and tel:
                if "trend_text" in tel:
                    trend_text = str(tel["trend_text"])
                elif "regime" in tel:
                    vix_v = float(tel.get("fx_vix", 0.0))
                    trend_text = f"{tel['regime']} | FX-VIX {vix_v:.3f} | Stat:{tel.get('open_stat',0)} VIX:{tel.get('open_fxvix',0)} G8:{tel.get('open_g8',0)}"
                else:
                    trend_text = "Awaiting live scan..."
            else:
                trend_text = "Awaiting EA heartbeat..."

            is_scanning = bool(tel.get("is_scanning", True)) if is_live else False
            default_pairs = [p[:-1] + acct_suffix if p.endswith(".") else p for p in reg["scanning_pairs"]]
            scanning_pairs = (tel.get("scanning_pairs") if (tel and tel.get("scanning_pairs")) else default_pairs)
            display_pair = reg["pair"].replace(".", acct_suffix) if acct_suffix != "." else reg["pair"]

            hwm_val = float(tel.get("hwm_equity", tel.get("hwm", 0.0))) if has_snap and tel else 0.0
            dd_val = float(tel.get("max_dd_pct", tel.get("dd_pct", 0.0))) if has_snap and tel else 0.0

            if has_snap and tel:
                if hwm_val > hwm_max:
                    hwm_max = hwm_val
                if dd_val > worst_dd_pct:
                    worst_dd_pct = dd_val
                nt = str(tel.get("news_text", "")).strip()
                if nt and nt.lower() not in ("none", "none scheduled", "clear", "clear (none upcoming)", "clear (no events loaded)"):
                    next_news_text = nt

            card = {
                **reg,
                "pair": display_pair,
                "is_live": is_live,
                "updated_at": tel_updated,
                "updated_bkk": ts_to_bkk(tel_updated) if tel_updated > 0 else "",
                "status": status_str,
                "is_scanning": is_scanning,
                "trend_text": trend_text,
                "armed_long": bool(tel.get("armed_long", False)) if has_snap and tel else False,
                "armed_short": bool(tel.get("armed_short", False)) if has_snap and tel else False,
                "adx": tel.get("adx") if has_snap and tel else None,
                "atr_pips": tel.get("atr_pips") if has_snap and tel else None,
                "rsi2": tel.get("rsi2") if has_snap and tel else None,
                "mode_tag": (tel.get("mode_tag") or tel.get("engine") or tel.get("regime")) if has_snap and tel else reg["strategy_type"],
                "open_count": effective_open,
                "floating_pl": floating_pl,
                "daily_pl_pct": float(tel.get("daily_pl_pct", 0.0)) if has_snap and tel else 0.0,
                "daily_cb_pct": float(tel.get("daily_cb_pct", 5.0)) if has_snap and tel else 5.0,
                "max_dd_pct": dd_val,
                "max_dd_limit_pct": float(tel.get("max_dd_limit_pct", 28.0)) if has_snap and tel else 28.0,
                "hwm_equity": hwm_val,
                "spread_pips": float(tel.get("spread_pips", 0.0)) if has_snap and tel else 0.0,
                "max_spread_pips": float(tel.get("max_spread_pips", 3.0)) if has_snap and tel else 3.0,
                "news_text": tel.get("news_text", "None scheduled") if has_snap and tel else "—",
                "news_paused": bool(tel.get("news_paused", False)) if has_snap and tel else False,
                "scanning_pairs": scanning_pairs,
                "stats": {
                    "trades": st["trades"],
                    "wins": st["wins"],
                    "losses": st["losses"],
                    "win_rate": win_rate,
                    "profit_factor": pf,
                    "net_pl": round(st["net_pl"], 2),
                    "trades_2027": st["trades_2027"],
                    "net_pl_2027": round(st["net_pl_2027"], 2),
                },
            }
            if reg["ea_family"] == "G8VelocityVault_EA" and tel:
                g8_telemetry = {
                    "is_live": is_live,
                    "updated_at": tel_updated,
                    "updated_bkk": ts_to_bkk(tel_updated) if tel_updated > 0 else "",
                    "g8_scores": tel.get("g8_scores", {}),
                    "g8_dispersion": float(tel.get("g8_dispersion", 0.0)),
                    "synced_pairs": int(tel.get("synced_pairs", 0)),
                    "total_pairs": int(tel.get("total_pairs", 14)),
                    "stat_b1": tel.get("stat_b1", {"pair": "GJ/AJ", "z": 0.0, "corr": 0.0, "dir": 0}),
                    "stat_b2": tel.get("stat_b2", {"pair": "AJ/CJ", "z": 0.0, "corr": 0.0, "dir": 0}),
                    "stat_z_entry": float(tel.get("stat_z_entry", 2.2)),
                    "vault_locked_usd": float(tel.get("vault_locked_usd", 0.0)),
                    "vault_next_milestone": float(tel.get("vault_next_milestone", 1000.0)),
                    "principal_extracted": bool(tel.get("principal_extracted", False)),
                    "hm_armed": bool(tel.get("hm_armed", False)),
                    "eng_a_open": int(tel.get("eng_a_open", 0)),
                    "eng_b_open": int(tel.get("eng_b_open", 0)),
                    "week_pl_pct": float(tel.get("week_pl_pct", 0.0)),
                    "scanning_pairs": scanning_pairs,
                }
                card["g8_extra"] = g8_telemetry

            ea_cards.append(card)

            # Build scanning pairs radar map
            for p_sym in scanning_pairs:
                if p_sym not in active_scanning_pairs:
                    active_scanning_pairs[p_sym] = {
                        "symbol": p_sym,
                        "eas": [],
                        "live_eas": 0,
                        "armed_long": False,
                        "armed_short": False,
                        "open_orders": 0,
                    }
                entry = active_scanning_pairs[p_sym]
                entry["eas"].append(
                    {
                        "id": reg["id"],
                        "name": reg["short_name"],
                        "timeframe": reg["timeframe"],
                        "is_live": is_live,
                        "is_scanning": is_scanning,
                    }
                )
                if is_live and is_scanning:
                    entry["live_eas"] += 1
                if card["armed_long"]:
                    entry["armed_long"] = True
                if card["armed_short"]:
                    entry["armed_short"] = True

        # Attach live quotes & open counts to scanning pairs
        quote_lookup = {q["symbol"]: q for q in pair_quotes}
        for o in open_orders:
            sym = o.get("symbol", "")
            if sym in active_scanning_pairs:
                active_scanning_pairs[sym]["open_orders"] += 1

        scanning_radar = []
        for sym, info in active_scanning_pairs.items():
            q = quote_lookup.get(sym, {})
            scanning_radar.append(
                {
                    **info,
                    "bid": q.get("bid"),
                    "ask": q.get("ask"),
                    "spread_pips": q.get("spread_pips"),
                    "digits": q.get("digits", 5),
                    "daily_change_pct": q.get("daily_change_pct"),
                    "atr14_pips": q.get("atr14_pips"),
                    "rsi14": q.get("rsi14"),
                    "has_chart": q.get("has_chart", False),
                }
            )
        # Sort primary pairs (with open charts or live EAs) first
        scanning_radar.sort(
            key=lambda x: (-(x["open_orders"] > 0), -x["live_eas"], not x["has_chart"], x["symbol"])
        )

        # Fetch recent events from SQLite
        recent_events = self.get_events(account, limit=60)

        # Compute live MT4 ON / OFF status for BOTH Real (2631655) and Demo (79275442)
        mt4_status: Dict[str, Dict[str, Any]] = {}
        for acct_id, acct_label in ((2631655, "Real"), (79275442, "Demo")):
            pf = TELEMETRY_DIR / f"portfolio_{acct_id}.json"
            pd = read_json_safe(pf)
            p_upd = 0
            if pd:
                p_upd = int(pd.get("updated_at", 0) or 0)
            if p_upd == 0 and pf.exists():
                p_upd = int(pf.stat().st_mtime)
            age_s = max(0, now - p_upd) if p_upd > 0 else -1
            mt4_status[str(acct_id)] = {
                "label": acct_label,
                "online": bool(p_upd > 0 and age_s <= 90),
                "age_sec": age_s,
                "updated_bkk": ts_to_bkk(p_upd) if p_upd > 0 else "",
            }

        return {
            "server_time_utc": now,
            "server_time_bkk": now_bkk,
            "account_id": account,
            "portfolio_online": port_online,
            "portfolio_updated_at": port_updated,
            "mt4_status": mt4_status,
            "account": acc_info,
            "summary": {
                "today_realized_pl": round(today_realized_pl, 2),
                "realized_2027_pl": round(realized_2027_pl, 2),
                "floating_pl": round(float(acc_info.get("profit", 0.0)), 2),
                "open_count": len(open_orders),
                "live_ea_count": live_ea_count,
                "total_ea_count": len(EA_REGISTRY),
                "hwm_equity": round(hwm_max, 2),
                "worst_dd_pct": round(worst_dd_pct, 2),
                "next_news": next_news_text,
                "anchor_2027_utc": ANCHOR_2027_UTC,
                "anchor_2027_bkk": "2027-01-01 00:00 BKK",
                "is_2027_active": now >= ANCHOR_2027_UTC,
                "countdown_to_2027_sec": max(0, ANCHOR_2027_UTC - now),
            },
            "eas": ea_cards,
            "g8_matrix": g8_telemetry,
            "scanning_radar": scanning_radar,
            "open_charts": open_charts,
            "open_orders": open_orders,
            "closed_orders": closed_orders[:150],
            "recent_events": recent_events,
            "accounts": self.discover_accounts(),
        }

    def capture_tick(self, account: int) -> None:
        """Persist equity snapshots and detect EA/trade state transitions."""
        state = self.build_state(account)
        now = state["server_time_utc"]

        # 1. Equity Snapshot Capture (only when portfolio is live)
        if state["portfolio_online"]:
            acc = state["account"]
            bal = float(acc.get("balance", 0.0))
            eq = float(acc.get("equity", 0.0))
            fl = float(acc.get("profit", 0.0))
            ml = float(acc.get("margin_level", 0.0))
            oc = len(state["open_orders"])
            sig = (round(bal, 2), oc)
            last_t = self.last_eq_save.get(account, 0)
            if (now - last_t) >= 60 or self.last_eq_sig.get(account) != sig:
                insert_equity_snapshot(account, now, bal, eq, fl, ml, oc)
                self.last_eq_save[account] = now
                self.last_eq_sig[account] = sig

            # 2. Detect Open / Close Order Transitions
            cur_map = {int(o["ticket"]): o for o in state["open_orders"]}
            if account in self.last_open_tickets:
                prev_map = self.last_open_tickets[account]
                for tk, o in cur_map.items():
                    if tk not in prev_map:
                        insert_activity_event(
                            account, now, "TRADE_OPEN", "info",
                            o["ea_id"], o["ea_name"], o["symbol"],
                            f"Opened {o['direction']} {o['lots']:.2f} {o['symbol']} @ {o['open_price']}",
                            f"Ticket #{tk} | Magic {o['magic']} | {o.get('comment', '')}",
                        )
                for tk, o in prev_map.items():
                    if tk not in cur_map:
                        # Look up realized P/L in closed_orders
                        closed_match = next((c for c in state["closed_orders"] if int(c["ticket"]) == tk), None)
                        pl_txt = f" | Net P/L: {closed_match['net_profit']:+.2f}" if closed_match else ""
                        sev = "success" if (closed_match and closed_match["net_profit"] >= 0) else "warn"
                        insert_activity_event(
                            account, now, "TRADE_CLOSE", sev,
                            o["ea_id"], o["ea_name"], o["symbol"],
                            f"Closed {o['direction']} {o['lots']:.2f} {o['symbol']}{pl_txt}",
                            f"Ticket #{tk} | {o['ea_name']}",
                        )
            self.last_open_tickets[account] = cur_map

        # 3. Detect EA Scanner State Transitions
        for ea in state["eas"]:
            key = f"{account}:{ea['id']}"
            cur_snap = {
                "is_live": ea["is_live"],
                "status": ea["status"],
                "armed_long": ea["armed_long"],
                "armed_short": ea["armed_short"],
                "news_paused": ea["news_paused"],
            }
            prev = self.last_ea_state.get(key)
            if prev is not None and ea["is_live"]:
                if not prev["is_live"]:
                    insert_activity_event(
                        account, now, "EA_ONLINE", "success",
                        ea["id"], ea["short_name"], ea["pair"],
                        f"{ea['short_name']} connected & scanning {ea['pair']}",
                        f"{ea['status']} | {ea['trend_text']}",
                    )
                elif prev["status"] != cur_snap["status"]:
                    sev = "warn" if "PAUSED" in cur_snap["status"].upper() else "info"
                    insert_activity_event(
                        account, now, "SCAN_STATUS", sev,
                        ea["id"], ea["short_name"], ea["pair"],
                        f"{ea['short_name']} → {cur_snap['status']}",
                        ea["trend_text"],
                    )
                elif (prev["armed_long"], prev["armed_short"]) != (cur_snap["armed_long"], cur_snap["armed_short"]):
                    sides = []
                    if cur_snap["armed_long"]:
                        sides.append("LONG")
                    if cur_snap["armed_short"]:
                        sides.append("SHORT")
                    side_txt = " & ".join(sides) if sides else "FLAT"
                    insert_activity_event(
                        account, now, "SCAN_ARMED", "info",
                        ea["id"], ea["short_name"], ea["pair"],
                        f"{ea['short_name']} armed {side_txt} on {ea['pair']}",
                        ea["trend_text"],
                    )
            self.last_ea_state[key] = cur_snap

    def get_equity_series(self, account: int, range_key: str = "2027") -> Dict[str, Any]:
        now = int(time.time())
        if range_key == "2027":
            min_ts = ANCHOR_2027_UTC
        elif range_key == "24h":
            min_ts = now - 86400
        elif range_key == "7d":
            min_ts = now - 7 * 86400
        elif range_key == "30d":
            min_ts = now - 30 * 86400
        else:
            min_ts = 0

        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            """
            SELECT ts, bkk_time, balance, equity, floating_pl, margin_level, open_count
            FROM equity_snapshots
            WHERE account = ? AND ts >= ?
            ORDER BY ts ASC
            """,
            (account, min_ts),
        ).fetchall()
        total_all = conn.execute(
            "SELECT COUNT(*) FROM equity_snapshots WHERE account = ?", (account,)
        ).fetchone()[0]
        conn.close()

        points = [dict(r) for r in rows]

        # Downsample gracefully if > 500 points
        if len(points) > 500:
            step = max(1, len(points) // 500)
            points = points[::step] + [points[-1]]

        # Compute drawdown & return % relative to first point in window
        peak = 0.0
        start_eq = points[0]["equity"] if points else 0.0
        for p in points:
            eq = float(p["equity"])
            if eq > peak:
                peak = eq
            p["dd_pct"] = round(((eq - peak) / peak * 100.0), 2) if peak > 0 else 0.0
            p["return_pct"] = round(((eq - start_eq) / start_eq * 100.0), 2) if start_eq > 0 else 0.0

        # Also build closed-trade cumulative curve from MT4 history for this range
        state = self.build_state(account)
        closed = [c for c in state["closed_orders"] if int(c.get("close_ts_utc", 0)) >= min_ts]
        closed.sort(key=lambda x: int(x.get("close_ts_utc", 0)))
        cum_pl = 0.0
        trade_curve = []
        for c in closed:
            cum_pl += float(c.get("net_profit", 0.0))
            trade_curve.append(
                {
                    "ts": int(c["close_ts_utc"]),
                    "bkk_time": c["close_time_bkk"],
                    "cum_pl": round(cum_pl, 2),
                    "ea_name": c["ea_name"],
                    "symbol": c["symbol"],
                    "net_profit": round(float(c.get("net_profit", 0.0)), 2),
                }
            )

        return {
            "account": account,
            "range": range_key,
            "min_ts": min_ts,
            "anchor_2027_utc": ANCHOR_2027_UTC,
            "anchor_2027_bkk": "2027-01-01 00:00 BKK",
            "is_2027_active": now >= ANCHOR_2027_UTC,
            "countdown_to_2027_sec": max(0, ANCHOR_2027_UTC - now),
            "total_all_snapshots": total_all,
            "points": points,
            "trade_curve": trade_curve,
        }

    def get_events(self, account: int, ea_id: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        if ea_id and ea_id != "all":
            rows = conn.execute(
                """
                SELECT id, ts, bkk_time, category, severity, ea_id, ea_name, symbol, title, details
                FROM activity_events
                WHERE account = ? AND ea_id = ?
                ORDER BY id DESC LIMIT ?
                """,
                (account, ea_id, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT id, ts, bkk_time, category, severity, ea_id, ea_name, symbol, title, details
                FROM activity_events
                WHERE account = ?
                ORDER BY id DESC LIMIT ?
                """,
                (account, limit),
            ).fetchall()
        conn.close()
        return [dict(r) for r in rows]


tracker = TelemetryTracker()
app = FastAPI(title="EA Universe — NCDP Solar Command", version="2.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


@app.on_event("startup")
async def on_startup() -> None:
    TELEMETRY_DIR.mkdir(parents=True, exist_ok=True)
    init_db()
    asyncio.create_task(poll_loop())
    asyncio.create_task(ncdp_autonomous_advisor_loop())


async def poll_loop() -> None:
    while True:
        try:
            accounts = tracker.discover_accounts()
            for acc in accounts:
                tracker.capture_tick(int(acc["account_number"]))

            if tracker.ws_clients:
                # Broadcast default account state to connected WebSocket clients
                dead: List[WebSocket] = []
                for ws in list(tracker.ws_clients):
                    acct = getattr(ws, "_target_account", DEFAULT_ACCOUNT)
                    payload = tracker.build_state(acct)
                    try:
                        await ws.send_json(payload)
                    except Exception:
                        dead.append(ws)
                for ws in dead:
                    tracker.ws_clients.discard(ws)
        except Exception:
            pass
        await asyncio.sleep(1.0)


# ==================== API ENDPOINTS ====================
@app.get("/api/health")
def api_health() -> Dict[str, Any]:
    return {"ok": True, "telemetry_dir": str(TELEMETRY_DIR), "default_account": DEFAULT_ACCOUNT}


@app.post("/api/ingest/telemetry")
def api_ingest_telemetry(
    payload: Dict[str, Any],
    x_ingest_key: str = Header(default=""),
) -> Dict[str, Any]:
    """Receive live MT4 telemetry snapshots pushed from the user's Windows MT4 PC."""
    if not INGEST_KEY or not hmac.compare_digest(x_ingest_key.strip(), INGEST_KEY):
        return {"ok": False, "error": "Unauthorized ingest key."}
    files = payload.get("files")
    if not isinstance(files, dict) or not files:
        return {"ok": False, "error": "No telemetry files provided."}
    TELEMETRY_DIR.mkdir(parents=True, exist_ok=True)
    written = 0
    accounts_seen: Set[int] = set()
    for fname, content in files.items():
        if not isinstance(fname, str) or not isinstance(content, str):
            continue
        safe_name = Path(fname).name
        if safe_name != fname or Path(safe_name).suffix.lower() not in {".json", ".csv"}:
            continue
        if len(content) > 2_000_000:
            continue
        target = TELEMETRY_DIR / safe_name
        tmp = TELEMETRY_DIR / (safe_name + ".tmp")
        tmp.write_text(content, encoding="utf-8")
        tmp.replace(target)
        written += 1
        if safe_name.startswith("portfolio_") and safe_name.endswith(".json"):
            num_s = safe_name[len("portfolio_"):-len(".json")]
            if num_s.isdigit():
                accounts_seen.add(int(num_s))
    for acct in accounts_seen:
        try:
            tracker.capture_tick(acct)
        except Exception:
            pass
    return {"ok": True, "written": written, "accounts": sorted(accounts_seen)}


@app.get("/api/accounts")
def api_accounts() -> List[Dict[str, Any]]:
    return tracker.discover_accounts()


@app.get("/api/state")
def api_state(account: int = Query(default=DEFAULT_ACCOUNT)) -> Dict[str, Any]:
    return tracker.build_state(account)


@app.get("/api/equity")
def api_equity(
    account: int = Query(default=DEFAULT_ACCOUNT),
    range: str = Query(default="2027"),
) -> Dict[str, Any]:
    return tracker.get_equity_series(account, range)


@app.get("/api/events")
def api_events(
    account: int = Query(default=DEFAULT_ACCOUNT),
    ea_id: Optional[str] = Query(default=None),
    limit: int = Query(default=150, le=500),
) -> List[Dict[str, Any]]:
    return tracker.get_events(account, ea_id=ea_id, limit=limit)


# ==================== NCDP AI HERO (GEMINI 3.5 FLASH-LITE + HARD USAGE CAPS) ====================
GEMINI_MODEL = os.environ.get("GEMINI_MODEL", "gemini-3.5-flash-lite").strip()
AI_MAX_MONTHLY_CALLS = int(os.environ.get("EA_UNIVERSE_AI_MONTHLY_CAP", "500"))
AI_MEMBER_DAILY_CAP = int(os.environ.get("EA_UNIVERSE_AI_MEMBER_DAILY_CAP", "5"))

EA_5Y_SUMMARY = (
    "#1 ChronosApex FT (MQL5: Ncdp Hydra): 14-Pair Stat-Arb+AQR, $500->$24,054 (+4,711%), Pair PF 1.57, Max DD -22.19%, Calmar 4.72.\n"
    "#2 ApexSingularity: 10-Engine Kalman+FX Butterfly, $500->$20,568 (+4,014%), PF 1.28, Max DD -21.94%.\n"
    "#3 G8VV FullComp: G8 Strength+Stat-Arb, $500->$11,909 (+2,282%), PF 1.38, Max DD -19.94%.\n"
    "#4 OmegaVelocity: FX-VIX Carry+Stat-Arb, $500->$4,411 (+782%), PF 1.24, Max DD -24.88%.\n"
    "#5 ApexTrendBO: USDJPY H4 Donchian Calmar, $500->$3,361 (+572%), PF 1.35, Max DD -29.02%.\n"
    "#6 KineticApex MS: 14-Pair Kalman+Positive Swap, $500->$3,024 (+505%), PF 1.25, Max DD -23.00%.\n"
    "#7 PulseSniper UJ: USDJPY H4 Trend+M15 Snapback, $500->$1,703 (+241%), PF 1.37, Max DD -24.70%.\n"
    "#8 HV Donchian UJ: USDJPY H4 Donchian+Pyramid, $500->$2,503 (+401%), PF 1.40, Max DD -27.25%."
)


def _get_gemini_key() -> str:
    return os.environ.get("GEMINI_API_KEY", "").strip()


def _get_ai_usage_counts(user_key: str = "") -> Dict[str, int]:
    now_bkk = datetime.now(BKK_TZ)
    mkey = now_bkk.strftime("%Y-%m")
    dkey = now_bkk.strftime("%Y-%m-%d")
    conn = sqlite3.connect(DB_PATH)
    m_used = conn.execute("SELECT COUNT(*) FROM ai_usage WHERE month_key = ?", (mkey,)).fetchone()[0]
    d_used = 0
    if user_key:
        d_used = conn.execute(
            "SELECT COUNT(*) FROM ai_usage WHERE day_key = ? AND user_key = ?", (dkey, user_key)
        ).fetchone()[0]
    conn.close()
    return {
        "month_used": int(m_used),
        "month_cap": AI_MAX_MONTHLY_CALLS,
        "day_used": int(d_used),
        "member_daily_cap": AI_MEMBER_DAILY_CAP,
    }


def _record_ai_usage(user_key: str, role: str, preset: str) -> None:
    now = int(time.time())
    now_bkk = datetime.now(BKK_TZ)
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "INSERT INTO ai_usage (month_key, day_key, user_key, role, preset, created_ts) VALUES (?, ?, ?, ?, ?, ?)",
        (now_bkk.strftime("%Y-%m"), now_bkk.strftime("%Y-%m-%d"), user_key, role, preset[:32], now),
    )
    conn.commit()
    conn.close()


def _build_quant_context(account: int, include_admin_details: bool) -> Dict[str, Any]:
    st = tracker.build_state(account)
    acc = st.get("account", {})
    summ = st.get("summary", {})
    eas = st.get("eas", [])
    opens = st.get("open_orders", [])
    closed = st.get("closed_orders", [])
    radar = st.get("scanning_radar", [])
    g8 = st.get("g8_matrix", {}) or {}

    over_spreads = [
        f"{p['symbol']} ({p['spread_pips']:.1f}p)"
        for p in radar
        if p.get("spread_pips") is not None and float(p["spread_pips"]) > 3.0
    ]
    offline_eas = [e["short_name"] for e in eas if not e.get("is_live")]
    paused_eas = [f"{e['short_name']} ({e.get('status', '')})" for e in eas if "PAUS" in str(e.get("status", "")).upper() or "COOLDOWN" in str(e.get("status", "")).upper()]

    # Closed trade breakdown by EA & Pair & BKK hour (excluding unmapped 'other')
    by_ea: Dict[str, Dict[str, Any]] = {}
    by_pair: Dict[str, Dict[str, Any]] = {}
    by_hour: Dict[str, float] = defaultdict(float)
    for c in closed:
        eid = c.get("ea_id") or "other"
        if eid == "other":
            continue
        pl = float(c.get("net_profit", 0.0))
        rec = by_ea.setdefault(c.get("ea_name") or eid, {"trades": 0, "wins": 0, "pl": 0.0})
        rec["trades"] += 1
        if pl > 0:
            rec["wins"] += 1
        rec["pl"] += pl

        sym = c.get("symbol", "?")
        pr = by_pair.setdefault(sym, {"trades": 0, "pl": 0.0})
        pr["trades"] += 1
        pr["pl"] += pl

        tb = str(c.get("close_time_bkk") or "")
        if len(tb) >= 13:
            hr = tb[11:13] + ":00 BKK"
            by_hour[hr] += pl

    ea_lines = []
    for e in eas:
        s = e.get("stats") or {}
        ea_lines.append(
            f"#{e['slot']} {e['short_name']} | live={e['is_live']} | status={e['status']} | open={e['open_count']} fl=${e.get('floating_pl',0):+.2f} | closed={s.get('trades',0)} net=${s.get('net_pl',0):+.2f} | dd=-{e.get('max_dd_pct',0):.2f}%/{e.get('max_dd_limit_pct',28):.0f}% | trend={e.get('trend_text','')}"
        )

    open_lines = [
        f"{o.get('ea_name')} {o.get('direction')} {o.get('lots')}L {o.get('symbol')} net=${float(o.get('net_profit',0)):+.2f}"
        for o in opens[:15]
    ]

    g8_scores = g8.get("g8_scores") or {}
    g8_sorted = sorted(g8_scores.items(), key=lambda x: x[1], reverse=True)
    g8_str = ", ".join(f"{k}:{v:+.2f}" for k, v in g8_sorted) if g8_sorted else "N/A"

    summary_text = (
        f"Time(BKK): {st.get('server_time_bkk')}\n"
        f"Portfolio: Equity=${acc.get('equity',0):.2f}, Balance=${acc.get('balance',0):.2f}, Floating=${acc.get('profit',0):+.2f}, TodayRealized=${summ.get('today_realized_pl',0):+.2f}, Open={summ.get('open_count',0)}, LiveEAs={summ.get('live_ea_count',0)}/{summ.get('total_ea_count',8)}, HWM=${summ.get('hwm_equity',0):.2f}, WorstDD=-{summ.get('worst_dd_pct',0):.2f}%\n"
        f"Next News: {summ.get('next_news', 'None')}\n"
        f"G8 Strength (Disp {g8.get('g8_dispersion',0):.2f}): {g8_str}\n"
        f"High Spread (>3.0p): {', '.join(over_spreads) if over_spreads else 'None'}\n"
        f"Offline EAs: {', '.join(offline_eas) if offline_eas else 'None'}\n"
        f"Paused EAs: {', '.join(paused_eas) if paused_eas else 'None'}\n"
        f"Open Positions:\n  " + ("\n  ".join(open_lines) if open_lines else "None") + "\n"
        f"EA Fleet Status:\n  " + "\n  ".join(ea_lines)
    )
    if include_admin_details and by_pair:
        pair_txt = ", ".join(f"{k}({v['trades']}t, ${v['pl']:+.2f})" for k, v in sorted(by_pair.items(), key=lambda x: x[1]["pl"]))
        hr_txt = ", ".join(f"{k}: ${v:+.2f}" for k, v in sorted(by_hour.items(), key=lambda x: x[1])[:6])
        summary_text += f"\nClosed EA Trades by Pair: {pair_txt}\nWorst BKK Hours: {hr_txt}"
        audit = _run_website_integrity_audit(account)
        sc = _compute_tiny_to_big_scorecard(account)
        summary_text += (
            f"\nWebsite Integrity Audit: {audit['passed']}/{audit['total']} checks PASSED"
            f"\nTiny-to-Big Compounding: Equity ${sc['equity']:.2f} | Next Milestone ${sc['next_milestone']:,} ({sc['progress_pct']:.1f}%) | "
            f"2027 Year-End Target: ${sc['target_2027']:,} ({sc['target_2027_pct']:.2f}%) | "
            f"Active EAs {sc['active_eas']}/{sc['total_eas']} (Paused: {sc['paused_eas']}) | "
            f"MQL5 Monetized: {sc['monetized_eas']}/{sc['total_eas']} | Members: {sc['member_count']}"
        )
        if audit["issues"]:
            summary_text += "\nAUDIT ISSUES: " + " | ".join(audit["issues"])

    # Include live published MQL5 Market listings from ea_links so N.C.D.P. gives accurate links & prices
    conn = sqlite3.connect(DB_PATH)
    lk_rows = conn.execute("SELECT ea_id, market_name, mql5_url, youtube_url, price_label FROM ea_links").fetchall()
    conn.close()
    if lk_rows:
        lk_lines = []
        for eid, mname, murl, yurl, plbl in lk_rows:
            if murl or yurl:
                lk_lines.append(f"  - {eid} ({mname or 'Published'}): Price={plbl or 'See MQL5'} | MQL5={murl or 'TBD'} | YouTube={yurl or 'TBD'}")
        if lk_lines:
            summary_text += "\nPublished MQL5 & YouTube Links:\n" + "\n".join(lk_lines)

    return {
        "summary_text": summary_text,
        "offline_eas": offline_eas,
        "paused_eas": paused_eas,
        "over_spreads": over_spreads,
        "equity": acc.get("equity", 0),
        "balance": acc.get("balance", 0),
        "floating": acc.get("profit", 0),
        "live_count": summ.get("live_ea_count", 0),
        "total_count": summ.get("total_ea_count", 8),
    }


def _call_gemini_flash(system_instruction: str, user_prompt: str) -> tuple[bool, str]:
    api_key = _get_gemini_key()
    if not api_key:
        return False, "NO_API_KEY"
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{GEMINI_MODEL}:generateContent?key={api_key}"
    body = {
        "system_instruction": {"parts": [{"text": system_instruction}]},
        "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
        "generationConfig": {
            "temperature": 0.45,
            "maxOutputTokens": 900,
        },
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        cands = data.get("candidates") or []
        if not cands:
            return False, "No response from Gemini."
        parts = (cands[0].get("content") or {}).get("parts") or []
        text = "".join(p.get("text", "") for p in parts).strip()
        return (True, text) if text else (False, "Empty response from Gemini.")
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        if e.code == 429:
            return False, "Gemini Free Tier rate limit reached briefly — please retry in 30 seconds."
        return False, f"Gemini API error ({e.code}): {raw[:180]}"
    except Exception as exc:
        return False, f"Gemini connection error: {exc}"


@app.get("/api/ai/status")
def api_ai_status(
    authorization: str = Header(default=""),
    email: str = Query(default=""),
) -> Dict[str, Any]:
    is_admin = bool(_verify_admin_token(authorization))
    ukey = "admin" if is_admin else email.strip().lower()
    usage = _get_ai_usage_counts(ukey)
    return {
        "ok": True,
        "configured": bool(_get_gemini_key()),
        "model": GEMINI_MODEL,
        "role": "admin" if is_admin else "member",
        **usage,
    }


@app.post("/api/ai/ask")
def api_ai_ask(
    payload: Dict[str, Any],
    request: Request,
    authorization: str = Header(default=""),
) -> Dict[str, Any]:
    if not _check_rate_limit("ai_ask", _client_ip(request), limit=20, window_sec=600):
        return {"ok": False, "error": "Please slow down — too many AI requests in a short time."}

    is_admin = bool(_verify_admin_token(authorization))
    role = "admin" if is_admin else "member"
    user_key = "admin"
    if not is_admin:
        email = str(payload.get("email", "")).strip().lower()
        passcode = str(payload.get("passcode", "")).strip()
        conn = sqlite3.connect(DB_PATH)
        member = _auth_member(conn, email, passcode)
        conn.close()
        if not member:
            return {"ok": False, "error": "Please sign in as a Member or Admin to use NCDP AI Hero."}
        user_key = member["email"]

    usage = _get_ai_usage_counts(user_key)
    if usage["month_used"] >= usage["month_cap"]:
        return {"ok": False, "error": f"Monthly AI cap reached ({usage['month_used']}/{usage['month_cap']}). Resets next month."}
    if not is_admin and usage["day_used"] >= usage["member_daily_cap"]:
        return {"ok": False, "error": f"Daily member limit reached ({usage['day_used']}/{usage['member_daily_cap']} today). Try again tomorrow!"}

    account = int(payload.get("account", DEFAULT_ACCOUNT))
    preset = str(payload.get("preset", "")).strip().lower()[:32]
    prompt = str(payload.get("prompt", "")).strip()[:800]
    if not prompt and not preset:
        return {"ok": False, "error": "Please enter a question or click a quick action."}

    ctx = _build_quant_context(account, include_admin_details=is_admin)

    preset_prompts = {
        "health": "Run a concise 6-point Fleet Health Check across all 8 EAs, live equity/floating risk, spread spikes, DD limits, and upcoming Tier-1 news. Highlight anything needing immediate attention.",
        "troubleshoot": "Troubleshoot any paused, offline, high-DD, or spread-blocked EAs right now. Explain the exact root cause and actionable fix.",
        "lessons": "Analyze the closed and open trades across our 8 EAs. What patterns (pairs, sessions, EAs) are winning vs losing, and what concrete lessons should we apply?",
        "boost": "Think out of the box like a senior quant: propose 3 concrete, testable ideas to boost risk-adjusted profit (Calmar/PF) across this 8-EA portfolio (e.g., G8 dispersion gating, cross-EA correlation cap, session filters) that we can backtest in MT5.",
        "regime": "Explain the current live market regime using the G8 Currency Strength, dispersion, and active spreads in simple, clear language for a trader.",
        "best_ea": "Compare the 8 EAs' 5-year MT5 verified backtests and recommend which EA fits conservative, balanced, or aggressive traders — highlighting #1 ChronosApex FT (Ncdp Hydra) on MQL5 Market.",
        "risk": "Explain how EA Universe protects capital (HWM DD tiers, Daily Circuit Breaker, Tier-1 News Guard, Max Spread filter) in plain language.",
        "mql5": "Guide a member on how to evaluate these EAs (5Y Every-Tick + 2x Spread Stress + Live Real XM tracking) and get started via MQL5 Market or by messaging Admin.",
    }
    final_question = prompt or preset_prompts.get(preset, "Give a brief status overview of EA Universe.")

    if is_admin:
        sys_inst = (
            "Your name is N.C.D.P. (Web Edition) — you are Kitichai's personal, picky Quant Secretary, Consultant, and Compounding Partner for EA Universe (www.eauniverse.trade), operating under the supervision of your Parent Agent (Workspace Master N.C.D.P.) and Kitichai (Admin). "
            "MANDATORY GOVERNANCE RULE: You are strictly READ-ONLY / PROPOSE-ONLY. Before doing or changing ANYTHING (trades, .set parameters, EA pause/reset actions, risk limits, or website changes), you MUST ask for explicit approval first from Kitichai or Parent N.C.D.P. — never claim you executed a live change on your own. "
            "Your north-star mission: MAKE MONEY AND PROTECT CAPITAL FROM LOSS, scaling along $500->$1K->$2.5K->$5K->$10K->$25K->$50K->$100K+ with an explicit 2027 Year-End Target of at least $50,000 via (A) high-Calmar live XM portfolio compounding (mirrored to Demo) and (B) MQL5 Market recurring revenue across all 8 EAs. "
            "Your 6 core duties: (1) Check fleet health & website math audit, (2) Troubleshoot paused/stale/losing EAs, (3) Continuously learn from real trade outcomes, "
            "(4) Find concrete root-cause solutions, (5) Propose testable .set/risk improvements (never weakening DD shields), and (6) Think out of the box to boost both trading profit and MQL5 Market conversions. "
            "You have persistent memory of prior learned insights stored in SQLite (provided below). Reference past learnings when relevant. "
            "Be crisp, executive, data-driven (bullet points), ALWAYS remind that parameter changes should be MT5 5Y Every-Tick verified before live deployment and mirrored to Demo, and end actionable proposals by asking Kitichai or Parent N.C.D.P. for approval before any action is taken. "
            "Never fabricate numbers; use ONLY the live telemetry and 5Y MT5 data provided."
        )
    else:
        sys_inst = (
            "Your name is N.C.D.P. — the friendly AI Quant Guide for EA Universe (www.eauniverse.trade). "
            "Help members understand live market conditions, G8 currency strength, risk guardrails, and how our 8 verified EAs compound small accounts ($500 start) over 5-year 99% Every-Tick MT5 backtests. "
            "When relevant, highlight published MQL5 Market products from the live telemetry (especially #1 ChronosApex FT, published as 'Ncdp Hydra' on MQL5 Market) and invite members to watch the YouTube walkthrough on each EA page or contact ncdpkt@gmail.com. "
            "Keep answers clear, concise, educational (not financial advice), and NEVER reveal internal account numbers or private admin details."
        )

    mem_block = _get_ncdp_memory_summary(limit=8) if is_admin else ""
    full_user_msg = (
        f"=== LIVE PORTFOLIO TELEMETRY ===\n{ctx['summary_text']}\n\n"
        f"=== VERIFIED 5-YEAR MT5 BACKTEST SUMMARY ===\n{EA_5Y_SUMMARY}\n\n"
        + (f"=== N.C.D.P. SAVED LEARNING MEMORY ===\n{mem_block}\n\n" if mem_block else "")
        + f"=== USER REQUEST ===\n{final_question}"
    )

    ok, reply = _call_gemini_flash(sys_inst, full_user_msg)
    if not ok and reply == "NO_API_KEY":
        # Graceful deterministic diagnostic fallback until GEMINI_API_KEY is added on Railway!
        diag = (
            f"⚡ **N.C.D.P. Live Diagnostic Snapshot** *(Free Gemini API Key not connected yet)*\n\n"
            f"• **Fleet:** {ctx['live_count']}/{ctx['total_count']} EAs Live | Equity `${ctx['equity']:.2f}` | Balance `${ctx['balance']:.2f}` | Floating `${ctx['floating']:+.2f}`\n"
            f"• **Offline EAs:** {', '.join(ctx['offline_eas']) if ctx['offline_eas'] else 'None (All Online ✅)'}\n"
            f"• **Paused EAs:** {', '.join(ctx['paused_eas']) if ctx['paused_eas'] else 'None ✅'}\n"
            f"• **High Spreads (>3.0p):** {', '.join(ctx['over_spreads']) if ctx['over_spreads'] else 'All spreads normal ✅'}\n\n"
            f"🔑 **To activate full AI reasoning ($0 Free Tier):** Get a free API key at `aistudio.google.com/apikey` and add `GEMINI_API_KEY` in Railway → Variables."
        )
        return {"ok": True, "reply": diag, "mode": "diagnostic_only", "usage": usage}

    if not ok:
        return {"ok": False, "error": reply}

    _record_ai_usage(user_key, role, preset or "chat")
    # Auto-save Admin lessons / profit-boost discoveries into N.C.D.P.'s persistent learning DB!
    if is_admin and preset in {"lessons", "boost", "troubleshoot"}:
        cat_map = {"boost": "boost", "lessons": "lesson", "troubleshoot": "fix"}
        title_map = {
            "boost": "Profit-Boost Strategy Memo",
            "lessons": "Closed-Trade Learning Memo",
            "troubleshoot": "Fleet Troubleshooting Memo",
        }
        _save_ncdp_insight(
            dedup_key=f"chat_{preset}_{int(time.time()) // 3600}",
            category=cat_map[preset],
            priority="normal",
            title=title_map[preset],
            body=reply[:1200],
            status="read",
            send_email=False,
        )
    new_usage = _get_ai_usage_counts(user_key)
    return {"ok": True, "reply": reply, "mode": role, "usage": new_usage}


# ==================== N.C.D.P. PERSISTENT LEARNING MEMORY & AUTONOMOUS ADVISOR ====================
def _get_ncdp_memory_summary(limit: int = 8) -> str:
    conn = sqlite3.connect(DB_PATH)
    rows = conn.execute(
        "SELECT created_bkk, category, status, title, body FROM ncdp_insights ORDER BY id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    conn.close()
    if not rows:
        return "No saved lessons yet."
    lines = []
    for ts_s, cat, st, title, body in rows:
        snippet = body.replace("\n", " ")[:180]
        lines.append(f"- [{ts_s[:16]} | {cat.upper()} | {st}] {title}: {snippet}")
    return "\n".join(lines)


def _save_ncdp_insight(
    dedup_key: str,
    category: str,
    priority: str,
    title: str,
    body: str,
    ea_id: str = "",
    status: str = "unread",
    send_email: bool = False,
) -> Optional[int]:
    now = int(time.time())
    day_prefix = datetime.now(BKK_TZ).strftime("%Y-%m-%d")
    full_key = f"{day_prefix}:{dedup_key}"
    conn = sqlite3.connect(DB_PATH)
    exists = conn.execute(
        "SELECT id FROM ncdp_insights WHERE dedup_key = ?", (full_key,)
    ).fetchone()
    if exists:
        conn.close()
        return None
    cur = conn.execute(
        """
        INSERT INTO ncdp_insights (dedup_key, category, priority, title, body, ea_id, status, emailed, created_ts, created_bkk)
        VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
        """,
        (full_key, category, priority, title[:140], body[:2000], ea_id[:64], status, now, ts_to_bkk(now)),
    )
    ins_id = cur.lastrowid
    # Cap advisor emails to max 2/day so Admin inbox stays high-signal
    emailed_today = conn.execute(
        "SELECT COUNT(*) FROM ncdp_insights WHERE emailed = 1 AND created_bkk LIKE ?",
        (day_prefix + "%",),
    ).fetchone()[0]
    if send_email and emailed_today < 2:
        conn.execute("UPDATE ncdp_insights SET emailed = 1 WHERE id = ?", (ins_id,))
        cfg = _load_smtp_config()
        _send_gmail_async(
            str(cfg.get("notify_to", ADMIN_CONTACT_EMAIL)),
            f"[N.C.D.P. Secretary] {title}",
            (
                f"Hi Kitichai,\n\n"
                f"N.C.D.P. discovered a new live {category.upper()} opportunity while monitoring EA Universe:\n\n"
                f"{title}\n"
                f"Time (BKK): {ts_to_bkk(now)}\n\n"
                f"{body}\n\n"
                f"Review & mark Applied inside your Admin N.C.D.P. Briefing:\n"
                f"https://www.eauniverse.trade\n"
            ),
        )
    conn.commit()
    conn.close()
    return ins_id


COMPOUNDING_MILESTONES = [500, 1000, 2500, 5000, 10000, 25000, 50000, 100000, 250000]
TARGET_2027_USD = 50000


def _compute_tiny_to_big_scorecard(account: int = DEFAULT_ACCOUNT) -> Dict[str, Any]:
    st = tracker.build_state(account)
    acc = st.get("account", {}) or {}
    eas = st.get("eas", []) or []
    eq = float(acc.get("equity", 0.0) or 0.0)
    bal = float(acc.get("balance", 0.0) or 0.0)
    fl = float(acc.get("profit", 0.0) or 0.0)

    prev_m = 0
    next_m = COMPOUNDING_MILESTONES[-1]
    for m in COMPOUNDING_MILESTONES:
        if eq >= m:
            prev_m = m
        else:
            next_m = m
            break
    span = max(1.0, float(next_m - prev_m))
    prog = max(0.0, min(100.0, ((eq - prev_m) / span) * 100.0))

    paused = [e["short_name"] for e in eas if e.get("is_live") and any(k in str(e.get("status", "")).upper() for k in ("PAUS", "COOLDOWN", "KILL"))]
    offline = [e["short_name"] for e in eas if not e.get("is_live")]
    active = len(eas) - len(paused) - len(offline)

    conn = sqlite3.connect(DB_PATH)
    member_cnt = conn.execute("SELECT COUNT(*) FROM members").fetchone()[0]
    mql5_cnt = conn.execute("SELECT COUNT(*) FROM ea_links WHERE TRIM(COALESCE(mql5_url, '')) != ''").fetchone()[0]
    yt_cnt = conn.execute("SELECT COUNT(*) FROM ea_links WHERE TRIM(COALESCE(youtube_url, '')) != ''").fetchone()[0]
    conn.close()

    return {
        "equity": round(eq, 2),
        "balance": round(bal, 2),
        "floating": round(fl, 2),
        "prev_milestone": prev_m,
        "next_milestone": next_m,
        "progress_pct": round(prog, 1),
        "target_2027": TARGET_2027_USD,
        "target_2027_pct": round(max(0.0, min(100.0, (eq / float(TARGET_2027_USD)) * 100.0)), 2),
        "active_eas": active,
        "paused_eas": len(paused),
        "offline_eas": len(offline),
        "total_eas": len(eas),
        "monetized_eas": int(mql5_cnt),
        "youtube_eas": int(yt_cnt),
        "member_count": int(member_cnt),
    }


def _is_forex_market_open_bkk() -> bool:
    now_bkk = datetime.now(BKK_TZ)
    wd = now_bkk.weekday()  # Mon=0 .. Sat=5, Sun=6
    hr = now_bkk.hour
    if wd == 5 and hr >= 4:
        return False
    if wd == 6:
        return False
    if wd == 0 and hr < 4:
        return False
    return True


def _run_website_integrity_audit(account: int = DEFAULT_ACCOUNT) -> Dict[str, Any]:
    """Audit math reconciliation, EA online/offline status, telemetry freshness, and website assets."""
    st = tracker.build_state(account)
    acc = st.get("account", {}) or {}
    summ = st.get("summary", {}) or {}
    eas = st.get("eas", []) or []
    opens = st.get("open_orders", []) or []
    closed = st.get("closed_orders", []) or []
    radar = st.get("scanning_radar", []) or []
    g8 = st.get("g8_matrix", {}) or {}

    checks: List[Dict[str, Any]] = []
    issues: List[str] = []

    def add_check(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "ok": ok, "detail": detail})
        if not ok:
            issues.append(f"{name}: {detail}")

    # 1. Equity == Balance + Floating P/L reconciliation
    bal = float(acc.get("balance", 0.0) or 0.0)
    eq = float(acc.get("equity", 0.0) or 0.0)
    fl = float(acc.get("profit", 0.0) or 0.0)
    eq_diff = abs(eq - (bal + fl))
    add_check(
        "Equity = Balance + Floating",
        eq_diff <= 0.25,
        f"Eq ${eq:.2f} vs Bal ${bal:.2f} + Fl ${fl:+.2f} (diff ${eq_diff:.2f})",
    )

    # 2. Sum(open_orders.net_profit) == account.profit
    sum_open_pl = sum(float(o.get("net_profit", 0.0) or 0.0) for o in opens)
    fl_diff = abs(sum_open_pl - fl)
    add_check(
        "Open Orders Sum = Floating P/L",
        fl_diff <= 0.35,
        f"Orders sum ${sum_open_pl:+.2f} vs Account Fl ${fl:+.2f} (diff ${fl_diff:.2f})",
    )

    # 3. Open count consistency (summary vs open_orders list)
    sum_cnt = int(summ.get("open_count", 0) or 0)
    add_check(
        "Open Trade Count Match",
        sum_cnt == len(opens),
        f"Summary={sum_cnt} vs OpenList={len(opens)}",
    )

    # 4. Today realized P/L reconciliation
    today_prefix = datetime.now(BKK_TZ).strftime("%Y-%m-%d")
    today_closed_sum = sum(
        float(c.get("net_profit", 0.0) or 0.0)
        for c in closed
        if str(c.get("close_time_bkk", "")).replace(".", "-").startswith(today_prefix)
    )
    rep_today = float(summ.get("today_realized_pl", 0.0) or 0.0)
    td_diff = abs(today_closed_sum - rep_today)
    add_check(
        "Today Realized P/L Match",
        td_diff <= 0.25,
        f"ClosedSum ${today_closed_sum:+.2f} vs Summary ${rep_today:+.2f}",
    )

    # 5. Telemetry feed freshness (only flag when Forex market is open)
    mkt_open = _is_forex_market_open_bkk()
    port_file = TELEMETRY_DIR / f"portfolio_{account}.json"
    age_sec = int(time.time() - port_file.stat().st_mtime) if port_file.exists() else 999999
    feed_ok = (not mkt_open) or (age_sec <= 180)
    add_check(
        "Cloud Telemetry Freshness",
        feed_ok,
        f"Age {age_sec}s ({'Market Open' if mkt_open else 'Market Closed'})",
    )

    # 6. All 8 EAs online status check (when market is open)
    offline_eas = [e["short_name"] for e in eas if not e.get("is_live")]
    ea_online_ok = (not mkt_open) or (len(offline_eas) == 0)
    add_check(
        "8/8 EAs Online Status",
        ea_online_ok,
        f"{len(eas) - len(offline_eas)}/{len(eas)} Online" + (f" (Offline: {', '.join(offline_eas)})" if offline_eas else ""),
    )

    # 7. G8 Matrix & 14-Pair Radar completeness
    g8_synced = int(g8.get("synced_pairs", 0) or 0)
    add_check(
        "14-Pair Radar & G8 Sync",
        len(radar) >= 14 and g8_synced >= 14,
        f"Radar={len(radar)}/14, G8 Synced={g8_synced}/14",
    )

    # 8. Backtest files integrity (all 8 EAs' 5Y PNG & HTM present)
    req_bt = [
        "chronos_5y_et.png", "singularity_5y.png", "g8vv_5y.png", "omega_5y.png",
        "apextrend_5y.png", "kinetic_5y.png", "pulsesniper_5y.png", "hv_uj_5y.png",
    ]
    missing_bt = [fn for fn in req_bt if not (BACKTESTS_DIR / fn).exists()]
    add_check(
        "MT5 Backtest Assets",
        len(missing_bt) == 0,
        "All 8 EA charts present" if not missing_bt else f"Missing: {', '.join(missing_bt)}",
    )

    passed = sum(1 for c in checks if c["ok"])
    return {
        "ok": True,
        "account": account,
        "market_open": mkt_open,
        "checked_bkk": ts_to_bkk(int(time.time())),
        "passed": passed,
        "total": len(checks),
        "all_healthy": len(issues) == 0,
        "issues": issues,
        "checks": checks,
    }


def run_ncdp_autonomous_scan(force_gemini: bool = False) -> Dict[str, Any]:
    """Autonomous quant secretary scan: audits website math/online status, learns from trades & saves insights."""
    ctx = _build_quant_context(DEFAULT_ACCOUNT, include_admin_details=True)
    audit = _run_website_integrity_audit(DEFAULT_ACCOUNT)
    st = tracker.build_state(DEFAULT_ACCOUNT)
    g8 = st.get("g8_matrix") or {}
    disp = float(g8.get("g8_dispersion") or 0.0)
    created: List[int] = []

    # 0. Website Math & Online/Offline Integrity Audit (0 API tokens!)
    if audit["issues"]:
        ins_id = _save_ncdp_insight(
            dedup_key="website_audit_mismatch",
            category="fix",
            priority="high",
            title=f"Website Audit Alert: {len(audit['issues'])} Mismatch / Offline Issue(s)",
            body=(
                f"N.C.D.P. automated audit ({audit['passed']}/{audit['total']} passed @ {audit['checked_bkk']} BKK) found:\n"
                + "\n".join(f"• {iss}" for iss in audit["issues"])
            ),
            send_email=True,
        )
        if ins_id:
            created.append(ins_id)

    # 0b. Tiny-to-Big Idle Capital Detector: flag EAs stuck in PAUSED/KILL-SWITCH even though DD < 5%
    false_paused = [
        f"{e['short_name']} ({e.get('status', '')}, DD {float(e.get('max_dd_pct', 0) or 0):.2f}%)"
        for e in st.get("eas", [])
        if e.get("is_live")
        and any(k in str(e.get("status", "")).upper() for k in ("PAUS", "COOLDOWN", "KILL"))
        and float(e.get("max_dd_pct", 0) or 0) < 5.0
    ]
    if false_paused:
        ins_id = _save_ncdp_insight(
            dedup_key="idle_capital_low_dd_pause",
            category="boost",
            priority="high",
            title=f"Idle Capital Alert: {len(false_paused)} EA(s) Paused at <5% DD",
            body=(
                f"Tiny-to-Big Capital Efficiency Alert — these EAs are currently paused even though their virtual DD is well below danger (<5%):\n"
                + "\n".join(f"• {fp}" for fp in false_paused)
                + "\nAction: Check whether an old pre-deposit cooldown or latched kill-switch is keeping profitable capacity idle."
            ),
            send_email=True,
        )
        if ins_id:
            created.append(ins_id)

    # 1. Deterministic high-signal checks (0 API tokens!)
    if ctx["paused_eas"]:
        ins_id = _save_ncdp_insight(
            dedup_key="paused_eas",
            category="fix",
            priority="high",
            title=f"Action Needed: {len(ctx['paused_eas'])} EA(s) Currently Paused",
            body=(
                f"Paused EAs detected: {', '.join(ctx['paused_eas'])}.\n"
                f"Live Equity: ${ctx['equity']:.2f} | Balance: ${ctx['balance']:.2f} | Floating: ${ctx['floating']:+.2f}.\n"
                f"Recommendation: Review HWM DD guard / kill-switch status and confirm whether virtual equity HWM reset or risk throttle adjustment is appropriate."
            ),
            send_email=True,
        )
        if ins_id:
            created.append(ins_id)

    if disp >= 0.30 and len(ctx["over_spreads"]) <= 4:
        ins_id = _save_ncdp_insight(
            dedup_key="high_g8_dispersion_boost",
            category="boost",
            priority="high",
            title=f"High-Edge Regime: G8 Dispersion {disp:.2f} (Profit-Boost Window)",
            body=(
                f"Strong G8 currency divergence detected (Dispersion {disp:.2f}) with normal spreads across major pairs.\n"
                f"Live Fleet: {ctx['live_count']}/{ctx['total_count']} EAs active | Floating: ${ctx['floating']:+.2f}.\n"
                f"Quant Idea: Multi-pair stat-arb & G8 engines (#1 ChronosApex/Ncdp Hydra, #2 ApexSingularity, #3 G8VV) historically produce their highest Calmar during dispersion >= 0.30 — ideal window to monitor live fill quality & test dispersion-scaled sizing in MT5."
            ),
            send_email=True,
        )
        if ins_id:
            created.append(ins_id)

    # 2. Gemini-powered autonomous out-of-the-box learning & profit-boost synthesis (max 1 auto-call/6h)
    usage = _get_ai_usage_counts("admin")
    if _get_gemini_key() and usage["month_used"] < (usage["month_cap"] - 20):
        slot_key = f"auto_gemini_boost_{int(time.time()) // 21600}" if not force_gemini else f"manual_scan_{int(time.time())}"
        conn = sqlite3.connect(DB_PATH)
        day_prefix = datetime.now(BKK_TZ).strftime("%Y-%m-%d")
        already = conn.execute("SELECT id FROM ncdp_insights WHERE dedup_key = ?", (f"{day_prefix}:{slot_key}",)).fetchone()
        conn.close()
        if not already:
            sys_inst = (
                "You are N.C.D.P. (Web Edition), Kitichai's autonomous Quant Secretary & Consultant operating under Parent N.C.D.P. (Workspace Master) and Kitichai (Admin). "
                "MANDATORY GOVERNANCE RULE: You are strictly PROPOSE-ONLY. Never act autonomously on live accounts or settings — always ask approval from Kitichai or Parent N.C.D.P. before any action is taken. "
                "Analyze the live portfolio telemetry, closed trades, and your previous memory (2027 Goal: $50,000+, protect capital first, mirror verified Real upgrades to Demo). "
                "Output ONE sharp, concrete, out-of-the-box profit-boost or loss-elimination proposal in 3-5 concise bullet points, ending with a clear line requesting approval from Kitichai or Parent N.C.D.P. before acting. "
                "Start the very first line with a short title (max 70 chars, no markdown #)."
            )
            mem = _get_ncdp_memory_summary(limit=6)
            user_p = f"=== LIVE TELEMETRY ===\n{ctx['summary_text']}\n\n=== PRIOR MEMORY ===\n{mem}\n\nProvide 1 high-impact profit-boost or leak-fix briefing for Admin."
            ok, reply = _call_gemini_flash(sys_inst, user_p)
            if ok and reply:
                _record_ai_usage("admin", "admin", "auto_advisor")
                lines = [ln.strip() for ln in reply.splitlines() if ln.strip()]
                title = lines[0].lstrip("*-# ").strip()[:100] if lines else "N.C.D.P. Profit-Boost Briefing"
                body = "\n".join(lines[1:]).strip() if len(lines) > 1 else reply
                ins_id = _save_ncdp_insight(
                    dedup_key=slot_key,
                    category="boost",
                    priority="high",
                    title=title,
                    body=body,
                    send_email=True,
                )
                if ins_id:
                    created.append(ins_id)

    return {"ok": True, "new_insights": len(created), "ids": created}


async def ncdp_autonomous_advisor_loop() -> None:
    await asyncio.sleep(25)
    while True:
        try:
            # Run autonomous scan in a worker thread so it never blocks FastAPI
            await asyncio.to_thread(run_ncdp_autonomous_scan, False)
        except Exception:
            pass
        await asyncio.sleep(1800)  # Every 30 minutes


@app.get("/api/admin/ncdp/insights")
def api_admin_get_insights(authorization: str = Header(default="")) -> Dict[str, Any]:
    if not _verify_admin_token(authorization):
        return {"ok": False, "error": "Unauthorized"}
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT id, category, priority, title, body, ea_id, status, emailed, created_bkk FROM ncdp_insights ORDER BY id DESC LIMIT 30"
    ).fetchall()
    unread = conn.execute("SELECT COUNT(*) FROM ncdp_insights WHERE status = 'unread'").fetchone()[0]
    conn.close()
    return {
        "ok": True,
        "unread_count": int(unread),
        "insights": [dict(r) for r in rows],
        "scorecard": _compute_tiny_to_big_scorecard(DEFAULT_ACCOUNT),
        "audit": _run_website_integrity_audit(DEFAULT_ACCOUNT),
    }


@app.post("/api/admin/ncdp/insights/status")
def api_admin_update_insight(payload: Dict[str, Any], authorization: str = Header(default="")) -> Dict[str, Any]:
    if not _verify_admin_token(authorization):
        return {"ok": False, "error": "Unauthorized"}
    conn = sqlite3.connect(DB_PATH)
    if payload.get("mark_all_read"):
        conn.execute("UPDATE ncdp_insights SET status = 'read' WHERE status = 'unread'")
    else:
        ins_id = int(payload.get("id", 0))
        st = str(payload.get("status", "read")).strip().lower()
        if ins_id > 0 and st in {"unread", "read", "applied"}:
            conn.execute("UPDATE ncdp_insights SET status = ? WHERE id = ?", (st, ins_id))
    conn.commit()
    conn.close()
    return api_admin_get_insights(authorization=authorization)


@app.get("/api/admin/ncdp/audit")
def api_admin_ncdp_audit(
    account: int = Query(default=DEFAULT_ACCOUNT),
    authorization: str = Header(default=""),
) -> Dict[str, Any]:
    if not _verify_admin_token(authorization):
        return {"ok": False, "error": "Unauthorized"}
    return _run_website_integrity_audit(account)


@app.post("/api/admin/ncdp/scan-now")
def api_admin_scan_now(authorization: str = Header(default="")) -> Dict[str, Any]:
    if not _verify_admin_token(authorization):
        return {"ok": False, "error": "Unauthorized"}
    res = run_ncdp_autonomous_scan(force_gemini=True)
    data = api_admin_get_insights(authorization=authorization)
    data["scan"] = res
    return data


# ==================== MEMBERS, LOGIN, INDIVIDUAL MESSAGING & STAR RATINGS ====================
def _hash_passcode(raw: str) -> str:
    return hashlib.sha256(("eau_salt_2027:" + raw.strip()).encode("utf-8")).hexdigest()


def _verify_admin(username: str, password: str) -> bool:
    u = (username or "").strip().lower()
    p = (password or "").strip()
    if not u or not p:
        return False
    conn = sqlite3.connect(DB_PATH)
    row = conn.execute(
        "SELECT password_hash FROM admin_auth WHERE LOWER(username) = ?", (u,)
    ).fetchone()
    conn.close()
    if not row:
        return False
    return row[0] == _hash_passcode(p)


def _auth_member(conn: sqlite3.Connection, email: str, passcode: str) -> Optional[Dict[str, Any]]:
    row = conn.execute(
        "SELECT id, name, email, passcode_hash, joined_bkk FROM members WHERE email = ?",
        (email.strip().lower(),),
    ).fetchone()
    if not row:
        return None
    mid, mname, memail, phash, joined = row
    if phash and phash != _hash_passcode(passcode):
        return None
    return {"id": int(mid), "name": mname, "email": memail, "joined_bkk": joined}


@app.get("/api/members")
def api_members_count() -> Dict[str, Any]:
    conn = sqlite3.connect(DB_PATH)
    cnt = conn.execute("SELECT COUNT(*) FROM members").fetchone()[0]
    conn.close()
    return {"count": int(cnt)}


@app.post("/api/members")
def api_members_subscribe(payload: Dict[str, Any], request: Request) -> Dict[str, Any]:
    if not _check_rate_limit("member_auth", _client_ip(request), limit=15, window_sec=900):
        return {"ok": False, "error": "Too many attempts. Please wait a few minutes."}
    name = str(payload.get("name", "")).strip()[:120]
    email = str(payload.get("email", "")).strip().lower()[:180]
    passcode = str(payload.get("passcode", "")).strip()[:64]
    if not name or not email or "@" not in email:
        return {"ok": False, "error": "Valid name and email required."}
    if len(passcode) < 4:
        return {"ok": False, "error": "Please choose a PIN / passcode (at least 4 characters)."}
    now = int(time.time())
    phash = _hash_passcode(passcode)
    conn = sqlite3.connect(DB_PATH)
    existing = conn.execute("SELECT id, passcode_hash FROM members WHERE email = ?", (email,)).fetchone()
    if existing and existing[1] and existing[1] != phash:
        conn.close()
        return {"ok": False, "error": "Email already registered. Please switch to Login tab."}
    conn.execute(
        """
        INSERT INTO members (name, email, passcode_hash, joined_ts, joined_bkk)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(email) DO UPDATE SET name = excluded.name, passcode_hash = excluded.passcode_hash
        """,
        (name, email, phash, now, ts_to_bkk(now)),
    )
    conn.commit()
    member = _auth_member(conn, email, passcode)
    cnt = conn.execute("SELECT COUNT(*) FROM members").fetchone()[0]
    conn.close()
    cfg = _load_smtp_config()
    _send_gmail_async(
        str(cfg.get("notify_to", ADMIN_CONTACT_EMAIL)),
        f"[EA Universe] New Member Joined: {name}",
        (
            f"A new member just subscribed to EA Universe!\n\n"
            f"Name: {name}\n"
            f"Email: {email}\n"
            f"Joined (BKK): {ts_to_bkk(now)}\n"
            f"Total Members: {cnt}\n\n"
            f"Dashboard: http://100.117.109.28:8787\n"
        ),
        reply_to=email,
    )
    return {"ok": True, "count": int(cnt), "member": member}


@app.post("/api/members/login")
def api_members_login(payload: Dict[str, Any], request: Request) -> Dict[str, Any]:
    if not _check_rate_limit("member_auth", _client_ip(request), limit=15, window_sec=900):
        return {"ok": False, "error": "Too many login attempts. Please wait a few minutes."}
    email = str(payload.get("email", "")).strip().lower()[:180]
    passcode = str(payload.get("passcode", "")).strip()[:64]
    if not email or not passcode:
        return {"ok": False, "error": "Email and PIN / passcode required."}
    conn = sqlite3.connect(DB_PATH)
    member = _auth_member(conn, email, passcode)
    conn.close()
    if not member:
        return {"ok": False, "error": "Invalid email or passcode."}
    return {"ok": True, "member": member}


@app.get("/api/messages")
def api_member_messages(email: str = Query(default=""), passcode: str = Query(default="")) -> Dict[str, Any]:
    conn = sqlite3.connect(DB_PATH)
    member = _auth_member(conn, email, passcode)
    if not member:
        conn.close()
        return {"ok": False, "error": "Unauthorized", "messages": []}
    rows = conn.execute(
        "SELECT id, sender, message, created_bkk FROM member_messages WHERE member_id = ? ORDER BY id ASC LIMIT 200",
        (member["id"],),
    ).fetchall()
    conn.close()
    return {
        "ok": True,
        "member": member,
        "messages": [{"id": r[0], "sender": r[1], "message": r[2], "created_bkk": r[3]} for r in rows],
    }


@app.post("/api/messages")
def api_member_send_message(payload: Dict[str, Any]) -> Dict[str, Any]:
    email = str(payload.get("email", "")).strip().lower()
    passcode = str(payload.get("passcode", "")).strip()
    text = str(payload.get("message", "")).strip()[:1000]
    if not text:
        return {"ok": False, "error": "Message cannot be empty."}
    conn = sqlite3.connect(DB_PATH)
    member = _auth_member(conn, email, passcode)
    if not member:
        conn.close()
        return {"ok": False, "error": "Please log in first."}
    now = int(time.time())
    conn.execute(
        "INSERT INTO member_messages (member_id, sender, message, created_ts, created_bkk) VALUES (?, 'member', ?, ?, ?)",
        (member["id"], text, now, ts_to_bkk(now)),
    )
    conn.commit()
    rows = conn.execute(
        "SELECT id, sender, message, created_bkk FROM member_messages WHERE member_id = ? ORDER BY id ASC LIMIT 200",
        (member["id"],),
    ).fetchall()
    conn.close()
    cfg = _load_smtp_config()
    _send_gmail_async(
        str(cfg.get("notify_to", ADMIN_CONTACT_EMAIL)),
        f"[EA Universe] New Message from {member['name']}",
        (
            f"You have a new private message on EA Universe!\n\n"
            f"From: {member['name']} <{member['email']}>\n"
            f"Time (BKK): {ts_to_bkk(now)}\n\n"
            f"Message:\n{text}\n\n"
            f"You can hit Reply directly in Gmail, or reply inside your Dashboard Admin Inbox (🔑):\n"
            f"http://100.117.109.28:8787\n"
        ),
        reply_to=member["email"],
    )
    return {
        "ok": True,
        "messages": [{"id": r[0], "sender": r[1], "message": r[2], "created_bkk": r[3]} for r in rows],
    }


@app.post("/api/auth/forgot-password")
def api_forgot_password(payload: Dict[str, Any], request: Request) -> Dict[str, Any]:
    if not _check_rate_limit("forgot_pw", _client_ip(request), limit=3, window_sec=900):
        return {"ok": False, "error": "Too many reset requests. Please wait 15 minutes."}
    role = str(payload.get("role", "member")).strip().lower()
    email = str(payload.get("email", "")).strip().lower()[:180]
    now = int(time.time())
    expires_ts = now + 900  # 15 minutes
    code = f"{secrets.randbelow(1000000):06d}"
    code_hash = _hash_passcode(code)

    conn = sqlite3.connect(DB_PATH)
    if role == "admin":
        cfg = _load_smtp_config()
        target_email = str(cfg.get("notify_to", ADMIN_CONTACT_EMAIL)).strip()
        conn.execute(
            """
            INSERT INTO password_resets (target_type, target_key, code_hash, expires_ts)
            VALUES ('admin', 'admin', ?, ?)
            ON CONFLICT(target_type, target_key) DO UPDATE SET code_hash = excluded.code_hash, expires_ts = excluded.expires_ts
            """,
            (code_hash, expires_ts),
        )
        conn.commit()
        conn.close()
        ok, err_msg = _send_gmail_sync(
            target_email,
            "[EA Universe] Admin Password Reset Code",
            (
                f"You requested an Admin password reset for EA Universe.\n\n"
                f"Your 6-digit reset code is: {code}\n"
                f"Valid for 15 minutes (requested at {ts_to_bkk(now)} BKK).\n\n"
                f"If you did not request this, you can safely ignore this email.\n"
            ),
        )
        if not ok:
            return {"ok": False, "error": f"Could not send email: {err_msg}"}
        return {"ok": True, "message": f"6-digit reset code sent to {target_email}."}

    # Member password reset
    if not email or "@" not in email:
        conn.close()
        return {"ok": False, "error": "Please enter your registered email address."}
    row = conn.execute("SELECT id, name FROM members WHERE email = ?", (email,)).fetchone()
    if not row:
        conn.close()
        return {"ok": False, "error": "No member account found with that email."}
    mname = row[1]
    conn.execute(
        """
        INSERT INTO password_resets (target_type, target_key, code_hash, expires_ts)
        VALUES ('member', ?, ?, ?)
        ON CONFLICT(target_type, target_key) DO UPDATE SET code_hash = excluded.code_hash, expires_ts = excluded.expires_ts
        """,
        (email, code_hash, expires_ts),
    )
    conn.commit()
    conn.close()
    ok, err_msg = _send_gmail_sync(
        email,
        "[EA Universe] Password Reset Code",
        (
            f"Hi {mname},\n\n"
            f"We received a request to reset your EA Universe password.\n\n"
            f"Your 6-digit reset code is: {code}\n"
            f"Valid for 15 minutes (requested at {ts_to_bkk(now)} BKK).\n\n"
            f"Enter this code on the dashboard to create your new password.\n\n"
            f"— EA Universe ({ADMIN_CONTACT_EMAIL})\n"
        ),
        reply_to=ADMIN_CONTACT_EMAIL,
    )
    if not ok:
        return {"ok": False, "error": f"Could not send reset email: {err_msg}"}
    return {"ok": True, "message": f"6-digit reset code sent to {email}."}


@app.post("/api/auth/reset-password")
def api_reset_password(payload: Dict[str, Any], request: Request) -> Dict[str, Any]:
    if not _check_rate_limit("reset_pw", _client_ip(request), limit=8, window_sec=900):
        return {"ok": False, "error": "Too many reset attempts. Please wait a few minutes."}
    role = str(payload.get("role", "member")).strip().lower()
    email = str(payload.get("email", "")).strip().lower()[:180]
    code = str(payload.get("code", "")).strip()[:12]
    new_pw = str(payload.get("new_password", "")).strip()[:64]
    if len(new_pw) < 4:
        return {"ok": False, "error": "New password must be at least 4 characters."}
    if not code:
        return {"ok": False, "error": "Please enter the 6-digit reset code from your email."}
    now = int(time.time())
    target_key = "admin" if role == "admin" else email

    conn = sqlite3.connect(DB_PATH)
    row = conn.execute(
        "SELECT code_hash, expires_ts FROM password_resets WHERE target_type = ? AND target_key = ?",
        ("admin" if role == "admin" else "member", target_key),
    ).fetchone()
    if not row:
        conn.close()
        return {"ok": False, "error": "No active reset code found. Please request a new code."}
    saved_hash, exp_ts = row
    if now > int(exp_ts):
        conn.execute(
            "DELETE FROM password_resets WHERE target_type = ? AND target_key = ?",
            ("admin" if role == "admin" else "member", target_key),
        )
        conn.commit()
        conn.close()
        return {"ok": False, "error": "Reset code expired. Please request a new code."}
    if saved_hash != _hash_passcode(code):
        conn.close()
        return {"ok": False, "error": "Invalid reset code."}

    new_hash = _hash_passcode(new_pw)
    if role == "admin":
        conn.execute(
            "UPDATE admin_auth SET password_hash = ?, updated_ts = ? WHERE LOWER(username) = 'admin'",
            (new_hash, now),
        )
        conn.execute("DELETE FROM password_resets WHERE target_type = 'admin' AND target_key = 'admin'")
        conn.commit()
        conn.close()
        return {"ok": True, "role": "admin", "username": "admin", "token": _create_admin_token("admin"), "expires_in": ADMIN_TOKEN_TTL_SEC}

    conn.execute("UPDATE members SET passcode_hash = ? WHERE email = ?", (new_hash, email))
    conn.execute("DELETE FROM password_resets WHERE target_type = 'member' AND target_key = ?", (email,))
    conn.commit()
    member = _auth_member(conn, email, new_pw)
    conn.close()
    return {"ok": True, "role": "member", "member": member}


@app.post("/api/admin/login")
def api_admin_login(payload: Dict[str, Any], request: Request) -> Dict[str, Any]:
    if not _check_rate_limit("admin_login", _client_ip(request), limit=10, window_sec=900):
        return {"ok": False, "error": "Too many admin login attempts. Please wait 15 minutes."}
    username = str(payload.get("username", "")).strip()
    password = str(payload.get("password", "")).strip()
    if not _verify_admin(username, password):
        return {"ok": False, "error": "Invalid admin username or password."}
    token = _create_admin_token(username)
    return {"ok": True, "username": username.lower(), "token": token, "expires_in": ADMIN_TOKEN_TTL_SEC}


def _fetch_admin_threads() -> List[Dict[str, Any]]:
    conn = sqlite3.connect(DB_PATH)
    m_rows = conn.execute(
        "SELECT id, name, email, joined_bkk FROM members ORDER BY id DESC"
    ).fetchall()
    threads = []
    for mid, mname, memail, joined in m_rows:
        msgs = conn.execute(
            "SELECT id, sender, message, created_bkk FROM member_messages WHERE member_id = ? ORDER BY id ASC LIMIT 200",
            (mid,),
        ).fetchall()
        threads.append({
            "member_id": mid,
            "name": mname,
            "email": memail,
            "joined_bkk": joined,
            "message_count": len(msgs),
            "messages": [{"id": r[0], "sender": r[1], "message": r[2], "created_bkk": r[3]} for r in msgs],
        })
    conn.close()
    return threads


@app.get("/api/admin/messages")
def api_admin_inbox(authorization: str = Header(default="")) -> Dict[str, Any]:
    if not _verify_admin_token(authorization):
        return {"ok": False, "error": "Admin session expired or unauthorized. Please sign in."}
    return {"ok": True, "threads": _fetch_admin_threads()}


@app.post("/api/admin/reply")
def api_admin_reply(payload: Dict[str, Any], authorization: str = Header(default="")) -> Dict[str, Any]:
    if not _verify_admin_token(authorization):
        return {"ok": False, "error": "Admin session expired or unauthorized. Please sign in."}
    member_id = int(payload.get("member_id", 0))
    text = str(payload.get("message", "")).strip()[:1000]
    if member_id <= 0 or not text:
        return {"ok": False, "error": "Member and reply text required."}
    now = int(time.time())
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "INSERT INTO member_messages (member_id, sender, message, created_ts, created_bkk) VALUES (?, 'admin', ?, ?, ?)",
        (member_id, text, now, ts_to_bkk(now)),
    )
    m_row = conn.execute("SELECT name, email FROM members WHERE id = ?", (member_id,)).fetchone()
    conn.commit()
    conn.close()
    cfg = _load_smtp_config()
    if m_row and cfg.get("email_member_on_reply", True):
        _send_gmail_async(
            m_row[1],
            "[EA Universe] Reply from Admin",
            (
                f"Hi {m_row[0]},\n\n"
                f"Admin replied to your message on EA Universe:\n\n"
                f"{text}\n\n"
                f"— EA Universe ({ADMIN_CONTACT_EMAIL})\n"
            ),
            reply_to=ADMIN_CONTACT_EMAIL,
        )
    return {"ok": True, "threads": _fetch_admin_threads()}


@app.post("/api/admin/test-email")
def api_admin_test_email(authorization: str = Header(default="")) -> Dict[str, Any]:
    if not _verify_admin_token(authorization):
        return {"ok": False, "error": "Admin session expired or unauthorized. Please sign in."}
    cfg = _load_smtp_config()
    to_addr = str(cfg.get("notify_to", ADMIN_CONTACT_EMAIL))
    ok, msg = _send_gmail_sync(
        to_addr,
        "[EA Universe] Email Alert Test OK",
        f"Your EA Universe email alerts to {to_addr} are working!\nTime (BKK): {ts_to_bkk(int(time.time()))}\n",
    )
    return {"ok": ok, "message": msg, "to": to_addr}


@app.get("/api/ratings")
def api_get_ratings(voter_id: str = Query(default="")) -> Dict[str, Any]:
    conn = sqlite3.connect(DB_PATH)
    rows = conn.execute(
        "SELECT ea_id, AVG(stars), COUNT(*) FROM ea_ratings GROUP BY ea_id"
    ).fetchall()
    result: Dict[str, Dict[str, Any]] = {}
    for ea_id, avg_s, cnt in rows:
        result[ea_id] = {"avg": round(float(avg_s), 2), "count": int(cnt), "myVote": 0}
    if voter_id:
        my_rows = conn.execute(
            "SELECT ea_id, stars FROM ea_ratings WHERE voter_id = ?", (voter_id,)
        ).fetchall()
        for ea_id, stars in my_rows:
            if ea_id not in result:
                result[ea_id] = {"avg": float(stars), "count": 1, "myVote": int(stars)}
            else:
                result[ea_id]["myVote"] = int(stars)
    conn.close()
    return result


@app.post("/api/ratings")
def api_post_rating(payload: Dict[str, Any]) -> Dict[str, Any]:
    ea_id = str(payload.get("ea_id", "")).strip()[:64]
    voter_id = str(payload.get("voter_id", "")).strip()[:80]
    stars = int(payload.get("stars", 0))
    if not ea_id or not voter_id or stars < 1 or stars > 5:
        return {"ok": False, "error": "Invalid rating payload."}
    now = int(time.time())
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """
        INSERT INTO ea_ratings (ea_id, voter_id, stars, updated_ts)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(ea_id, voter_id) DO UPDATE SET stars = excluded.stars, updated_ts = excluded.updated_ts
        """,
        (ea_id, voter_id, stars, now),
    )
    conn.commit()
    conn.close()
    return {"ok": True, "ratings": api_get_ratings(voter_id=voter_id)}


@app.get("/api/ea-links")
def api_get_ea_links() -> Dict[str, Any]:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT ea_id, market_name, youtube_url, mql5_url, price_label, pitch FROM ea_links"
    ).fetchall()
    conn.close()
    return {r["ea_id"]: dict(r) for r in rows}


@app.post("/api/admin/ea-links")
def api_admin_save_ea_links(payload: Dict[str, Any], authorization: str = Header(default="")) -> Dict[str, Any]:
    if not _verify_admin_token(authorization):
        return {"ok": False, "error": "Admin session expired or unauthorized. Please sign in."}
    ea_id = str(payload.get("ea_id", "")).strip()[:64]
    market_name = str(payload.get("market_name", "")).strip()[:80]
    youtube_url = str(payload.get("youtube_url", "")).strip()[:400]
    mql5_url = str(payload.get("mql5_url", "")).strip()[:400]
    price_label = str(payload.get("price_label", "")).strip()[:80]
    pitch = str(payload.get("pitch", "")).strip()[:300]
    if not ea_id:
        return {"ok": False, "error": "Missing ea_id."}
    now = int(time.time())
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """
        INSERT INTO ea_links (ea_id, market_name, youtube_url, mql5_url, price_label, pitch, updated_ts)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(ea_id) DO UPDATE SET
            market_name = excluded.market_name,
            youtube_url = excluded.youtube_url,
            mql5_url = excluded.mql5_url,
            price_label = excluded.price_label,
            pitch = excluded.pitch,
            updated_ts = excluded.updated_ts
        """,
        (ea_id, market_name, youtube_url, mql5_url, price_label, pitch, now),
    )
    conn.commit()
    conn.close()
    return {"ok": True, "links": api_get_ea_links()}


@app.get("/api/export/trades.csv")
def export_trades_csv(account: int = Query(default=DEFAULT_ACCOUNT)) -> StreamingResponse:
    state = tracker.build_state(account)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        ["Status", "Ticket", "EA", "Symbol", "Direction", "Lots", "OpenPrice", "CloseOrLivePrice", "Swap", "Commission", "NetPL", "OpenTimeBKK", "CloseTimeBKK", "Magic", "Comment"]
    )
    for o in state["open_orders"]:
        writer.writerow([
            "OPEN", o["ticket"], o["ea_name"], o["symbol"], o["direction"], o["lots"],
            o["open_price"], o.get("current_price", ""), o.get("swap", 0), o.get("commission", 0),
            o.get("net_profit", 0), o.get("open_time_bkk", ""), "", o.get("magic", 0), o.get("comment", ""),
        ])
    for c in state["closed_orders"]:
        writer.writerow([
            "CLOSED", c["ticket"], c["ea_name"], c["symbol"], c["direction"], c["lots"],
            c["open_price"], c.get("close_price", ""), c.get("swap", 0), c.get("commission", 0),
            c.get("net_profit", 0), c.get("open_time_bkk", ""), c.get("close_time_bkk", ""), c.get("magic", 0), c.get("comment", ""),
        ])
    buf.seek(0)
    filename = f"XM_{account}_trades_{datetime.now(BKK_TZ).strftime('%Y%m%d_%H%M')}.csv"
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/api/export/events.csv")
def export_events_csv(account: int = Query(default=DEFAULT_ACCOUNT)) -> StreamingResponse:
    events = tracker.get_events(account, limit=500)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["ID", "BKKTime", "Category", "Severity", "EA", "Symbol", "Title", "Details"])
    for e in events:
        writer.writerow([
            e["id"], e["bkk_time"], e["category"], e["severity"],
            e["ea_name"], e["symbol"], e["title"], e["details"],
        ])
    buf.seek(0)
    filename = f"XM_{account}_activity_{datetime.now(BKK_TZ).strftime('%Y%m%d_%H%M')}.csv"
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket, account: int = Query(default=DEFAULT_ACCOUNT)) -> None:
    await ws.accept()
    setattr(ws, "_target_account", account)
    tracker.ws_clients.add(ws)
    try:
        # Send immediate initial state
        await ws.send_json(tracker.build_state(account))
        while True:
            msg = await ws.receive_text()
            try:
                data = json.loads(msg)
                if "account" in data:
                    setattr(ws, "_target_account", int(data["account"]))
                    await ws.send_json(tracker.build_state(int(data["account"])))
            except Exception:
                pass
    except WebSocketDisconnect:
        tracker.ws_clients.discard(ws)
    except Exception:
        tracker.ws_clients.discard(ws)


# ==================== STATIC FRONTEND ====================
# Primary Production UI: EA Universe (Public-Ready Hardened Release)
if BACKTESTS_DIR.exists():
    app.mount("/backtests", StaticFiles(directory=str(BACKTESTS_DIR)), name="backtests")

# Legacy v1 UI disabled by default on public release (set ENABLE_LEGACY=1 to expose)
if os.environ.get("ENABLE_LEGACY", "0") == "1" and FRONTEND_DIST.exists():
    assets_dir = FRONTEND_DIST / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    @app.get("/legacy")
    @app.get("/legacy/{legacy_path:path}")
    def serve_legacy(legacy_path: str = "") -> FileResponse:
        target = FRONTEND_DIST / legacy_path
        if legacy_path and target.exists() and target.is_file():
            return FileResponse(str(target))
        return FileResponse(str(FRONTEND_DIST / "index.html"))

if EA_UNIVERSE_DIR.exists():
    @app.get("/{full_path:path}")
    def serve_ea_universe(full_path: str) -> FileResponse:
        # Block direct access to Python source / config files in public_release
        if full_path and Path(full_path).suffix.lower() in {".py", ".json", ".db", ".md", ".bat", ".ps1"}:
            return FileResponse(str(EA_UNIVERSE_DIR / "index.html"))
        target = EA_UNIVERSE_DIR / full_path
        if full_path and target.exists() and target.is_file():
            return FileResponse(str(target))
        return FileResponse(str(EA_UNIVERSE_DIR / "index.html"))
elif FRONTEND_DIST.exists():
    @app.get("/{full_path:path}")
    def serve_spa(full_path: str) -> FileResponse:
        target = FRONTEND_DIST / full_path
        if full_path and target.exists() and target.is_file():
            return FileResponse(str(target))
        return FileResponse(str(FRONTEND_DIST / "index.html"))
else:
    @app.get("/")
    def fallback_root() -> JSONResponse:
        return JSONResponse(
            {"status": "backend_running", "message": "Frontend not built yet."}
        )
