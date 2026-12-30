# EA Universe — 24/7 Cloud Hosting Deployment Guide (Option 2)

This `public_release/` folder is a **self-contained, production-hardened Docker app** ready for **Railway**, **Render**, **Fly.io**, or any **Linux VPS** — while leaving your local `http://127.0.0.1:8787` completely untouched.

---

## 1. Environment Variables to Set on Your Cloud Host

| Variable | Example / Value | Purpose |
| :--- | :--- | :--- |
| `EA_UNIVERSE_DATA_DIR` | `/data` | Persistent volume for `xm_dashboard.db` & pushed telemetry |
| `EA_UNIVERSE_ADMIN_EMAIL` | `ncdpkt@gmail.com` | Official contact & Gmail sender |
| `EA_UNIVERSE_ADMIN_PASSWORD` | `kitichai2027` | Initial Admin password (stored hashed in SQLite) |
| `EA_UNIVERSE_GMAIL_APP_PASSWORD` | *(your 16-char Gmail App Password)* | Enables member alerts, Admin replies & Forgot Password codes |
| `EA_UNIVERSE_INGEST_KEY` | *(any random 32+ char secret)* | Authenticates live MT4 telemetry pushed from your Windows PC |
| `EA_UNIVERSE_SESSION_SECRET` | *(any random 32+ char secret)* | Signs 24h Admin Bearer tokens |

> **Important:** Attach a **Persistent Volume** mounted at `/data` (1 GB is plenty) so your SQLite database (`members`, `member_messages`, `ea_ratings`, `ea_links`, `equity_snapshots`) persists across redeploys.

---

## 2. Easiest 5-Minute Cloud Deploy (Railway or Render)

### Option A: Railway (Recommended — ~$5/mo, easiest Docker + Volume + Custom Domain)
1. Push `public_release/` to a private GitHub repo (never commit `.env` or `smtp_config.json`).
2. On [railway.app](https://railway.app), click **New Project → Deploy from GitHub repo**.
3. Railway detects `Dockerfile` automatically.
4. Go to **Volumes → Add Volume** → Mount Path: **`/data`**.
5. Go to **Variables** → add the 6 environment variables above.
6. Go to **Settings → Networking → Custom Domain** → add **`www.eauniverse.com`** and copy the CNAME record into your domain registrar DNS (HTTPS is provisioned automatically!).

### Option B: Render (Alternative — Starter $7/mo + Disk)
1. New **Web Service** → connect your GitHub repo → Runtime: **Docker**.
2. Add a **Persistent Disk** mounted at **`/data`**.
3. Add the 6 environment variables and attach **`www.eauniverse.com`** under **Custom Domains**.

---

## 3. Connect Your Windows MT4 PC to the Cloud (Live 5-Second Sync)

Once your cloud site is live at `https://www.eauniverse.com`, run `pc_telemetry_pusher.py` on your Windows PC (it is 100% read-only on `Common\Files\xm_dashboard\` and never touches `orders.json` or `:8787`):

```powershell
$env:EA_UNIVERSE_CLOUD_URL = "https://www.eauniverse.com"
$env:EA_UNIVERSE_INGEST_KEY = "<same secret key you set in the cloud>"
python "c:\Users\User\iCloudDrive\02_MyTrade\XM_Live_Dashboard\public_release\pc_telemetry_pusher.py"
```

When you're ready, we can also register `pc_telemetry_pusher.py` as a silent Windows Scheduled Task so it runs automatically at logon!
