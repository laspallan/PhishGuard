# Demo-pilot — presentable simulation data (2026-12-01)

A live pilot kept on the dashboard for presentation. Sent to three
test inboxes the researcher controls/authorised; the 37 enrolled
participants (P001–P037) were not contacted and Round 1 stays a draft.

- Campaign: **Demo-pilot**, template `library-expiry`, fictional org
  "Kestrelmoor Institute", sender `round1-sender`, landing URL
  `http://127.0.0.1:8088` (reachable this time — the earlier 8080 was dead).
- Recipients: laspallan@gmail.com, ssenyonjodavid13@gmail.com, ltmega13@gmail.com.
- Outcome (dashboard Campaigns page): **Sent 3, Clicked 2 (67%),
  Submitted 0 (0%), Reported 0.** ltmega13 left un-clicked on purpose so a
  click can be shown live.

## Figures (in this folder)
- demo_email_received.png — the simulated email.
- demo_click_debrief.png — click -> immediate "this was a simulation" debrief.
- demo_dash_overview.png — scan totals and verdict split.
- demo_dash_detections.png — latest scans with block/warn/allow and scores.
- demo_dash_campaigns.png — the Demo-pilot click/submit totals (key slide).
- demo_dash_simulation_full.png — templates and consenting participants.

Submitted is always 0 by design: the landing page is a debrief with no form,
so a click is the only "failed-simulation" signal (feeds RQ3 retraining).
