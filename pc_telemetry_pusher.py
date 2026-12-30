r"""
EA Universe — Lightweight Windows PC -> Cloud Telemetry Pusher
Reads Common\Files\xm_dashboard\*.json (read-only; never touches mt4_tv_bridge\orders.json)
and pushes changed snapshots every 5 seconds to your 24/7 cloud server.

Usage:
  set EA_UNIVERSE_CLOUD_URL=https://www.eauniverse.com
  set EA_UNIVERSE_INGEST_KEY=<your-secret-ingest-key>
  python pc_telemetry_pusher.py
"""

import hashlib
import json
import os
import time
import urllib.request
import urllib.error
from datetime import datetime
from pathlib import Path

APPDATA = os.environ.get("APPDATA", r"C:\Users\User\AppData\Roaming")
TELEMETRY_DIR = Path(APPDATA) / "MetaQuotes" / "Terminal" / "Common" / "Files" / "xm_dashboard"

CLOUD_URL = os.environ.get("EA_UNIVERSE_CLOUD_URL", "").strip().rstrip("/")
INGEST_KEY = os.environ.get("EA_UNIVERSE_INGEST_KEY", "").strip()
PUSH_INTERVAL_SEC = float(os.environ.get("EA_UNIVERSE_PUSH_INTERVAL", "5"))
HEARTBEAT_SEC = 30.0


def collect_files() -> dict:
    files = {}
    if not TELEMETRY_DIR.exists():
        return files
    for p in TELEMETRY_DIR.iterdir():
        if p.is_file() and p.suffix.lower() in {".json", ".csv"} and p.stat().st_size < 1_500_000:
            try:
                files[p.name] = p.read_text(encoding="utf-8", errors="replace")
            except Exception:
                pass
    return files


def push_once(files: dict) -> tuple:
    endpoint = f"{CLOUD_URL}/api/ingest/telemetry"
    body = json.dumps({"files": files}).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=body,
        headers={
            "Content-Type": "application/json",
            "X-Ingest-Key": INGEST_KEY,
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def main() -> None:
    if not CLOUD_URL or not INGEST_KEY:
        print("ERROR: Set EA_UNIVERSE_CLOUD_URL and EA_UNIVERSE_INGEST_KEY environment variables first.")
        raise SystemExit(1)

    print(f"[{datetime.now().strftime('%H:%M:%S')}] EA Universe Pusher started -> {CLOUD_URL} (every {PUSH_INTERVAL_SEC}s)")
    last_hash = ""
    last_push_ts = 0.0

    while True:
        try:
            files = collect_files()
            if files:
                digest = hashlib.sha256(json.dumps(files, sort_keys=True).encode("utf-8")).hexdigest()
                now = time.time()
                if digest != last_hash or (now - last_push_ts) >= HEARTBEAT_SEC:
                    st, res = push_once(files)
                    if st == 200 and res.get("ok"):
                        last_hash = digest
                        last_push_ts = now
                        print(f"[{datetime.now().strftime('%H:%M:%S')}] Pushed {res.get('written')} files (accts: {res.get('accounts')})")
                    else:
                        print(f"[{datetime.now().strftime('%H:%M:%S')}] Push rejected: {st} {res}")
        except urllib.error.URLError as e:
            print(f"[{datetime.now().strftime('%H:%M:%S')}] Network error (will retry): {e}")
        except Exception as e:
            print(f"[{datetime.now().strftime('%H:%M:%S')}] Error: {e}")
        time.sleep(PUSH_INTERVAL_SEC)


if __name__ == "__main__":
    main()
