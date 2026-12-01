# Live end-to-end simulation loop — evidence (2026-12-01)

A full detect–simulate loop driven on the two controlled test inboxes only
(`laspallan@gmail.com`, `ltmega13@gmail.com`). **None of the 37 enrolled
participants (P001–P037) were contacted; Round 1 remains a draft.**

Campaign: **Staged-test**, template `library-expiry`, fictional org
"Kestrelmoor Institute", sender profile `round1-sender`.

## Stages captured
1. **demo_email_received.png** — the simulated email as received
   (Subject: "Your library account expires in 3 days").
2. **demo_click_debrief.png** — clicking the link opens the debrief page
   immediately: *"This was a simulated phishing email. You are safe…"*
   (no form, nothing to submit). GoPhish records "Clicked Link".
3. **demo_dash_overview.png** — dashboard Overview: 252 scans, block 16 /
   warn 25 / allow 211, median latency 796 ms.
4. **demo_dash_detections.png** — Detections list; top row is this demo's
   phishing link `kestrelmoor-institute.library-renew.account-verify.ru`
   → **block, score 0.999**.
5. **demo_dash_simulation_full.png** — Simulation page: templates and the
   37 consenting participants.

GoPhish timeline after the click:
`Email Sent` x2 → `Clicked Link` laspallan + ltmega. PhishGuard sync:
`{"saved":3}`.

## Issue found (fix before the real Round 1)
The campaign link base was `http://localhost:8080`, but the GoPhish phish
server is published on `:8088` (8080 returns no response). A real click
from the email would not resolve. For Round 1 the launch `url` must be the
reachable landing host (LAN IP or domain), not `localhost:8080`.
