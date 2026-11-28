# Testing the dashboard on a phone (same Wi-Fi)

The browser **extension cannot run on a phone** (mobile browsers do not support MV3 extensions), so
the mobile surface is the **dashboard** (a responsive web app) and the **scan API**. This shows how
to open the dashboard from a phone on the same Wi-Fi and have it reach the API on your laptop.

Verified working 2026-11-15 with this machine's LAN IP `10.75.107.133` (find yours with `ipconfig`
on Windows / `ip addr` on Linux, and update the two places below if it differs).

## One-time setup (already done in this repo)

1. **CORS** — `.env` allows the phone's dashboard origin:
   `PHISHGUARD_DASHBOARD_ORIGINS=[... ,"http://10.75.107.133:5173"]`.
2. **LAN override** — `docker-compose.lan.yml` republishes the API on all interfaces so the phone
   can reach it (opt-in; trusted networks only).

## Run it

Bring the stack up with the LAN override, building the dashboard image so its baked-in API URL
points at the LAN IP (not `127.0.0.1`, which a phone cannot reach):

```bash
PHISHGUARD_DASHBOARD_API_URL=http://10.75.107.133:8000 \
  docker compose -f docker-compose.yml -f docker-compose.lan.yml up -d --build api dashboard
```

(PowerShell: set the variable first with `$env:PHISHGUARD_DASHBOARD_API_URL="http://10.75.107.133:8000"`,
then run the `docker compose ... up -d --build api dashboard` line.)

Checks from the laptop (all should be reachable):
- API: `http://10.75.107.133:8000/health` -> `{"status":"ok",...}`
- Dashboard: `http://10.75.107.133:5173/`

## On the phone

1. Connect to the **same Wi-Fi** as the laptop.
2. Open `http://10.75.107.133:5173/` in the phone browser.
3. On the dashboard settings, paste the API key (`PHISHGUARD_API_KEY` from `.env`). The API base URL
   is already baked to the LAN IP by the build above.

## Notes

- This exposes the API on your LAN. The API is behind `X-API-Key`; still only do this on a trusted
  network, and stop the LAN binding afterwards (`docker compose up -d api` restores `127.0.0.1`
  only).
- Windows Firewall may prompt the first time Docker binds `0.0.0.0:8000`/`:5173`; allow it on
  private networks.
- The dashboard's API URL is fixed at build time, so if your LAN IP changes, rebuild the dashboard
  image with the new `PHISHGUARD_DASHBOARD_API_URL`.
