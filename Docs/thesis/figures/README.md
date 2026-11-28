# System testing figures (local demonstration)

Screenshots captured from the running PhishGuard stack during local testing, for use as evidence
figures in the dissertation's system-testing / demonstration section. All verdicts and data are
real output from the deployed system.

| File | Suggested caption |
|---|---|
| `extension_block_warning.png` | The PhishGuard browser extension blocking a phishing URL: on a `block` verdict it replaces the page with its warning ("This page was blocked. PhishGuard rated this address as phishing") before the page loads. |
| `dashboard_detections.png` | The dashboard Detections page: the latest scans with their verdict, calibrated score and latency. Phishing URLs and the phishing email are blocked (score 1.00), while a legitimate site is allowed (score 0.002); the block/warn/allow split and median latency are summarised above. |
| `dashboard_overview.png` | The dashboard Overview page: total scans, the block/warn/allow breakdown and scan latency, read live from the deployed API. |
| `alert_email_inbox.png` | Detection alert emails received for blocked scans (shown in a local MailHog sink during testing). |
| `alert_email_detail.png` | A detection alert email opened: it reports the verdict, scan type, target (URL or sender domain) and calibrated score — here a blocked email scan of sender domain `paypa1-secure.com`, score 0.9996. In the live run these are delivered by Gmail from `laspallan@gmail.com` to the test recipient. |

Notes for the write-up:
- The extension warning, the dashboard logging and the alert email are three views of the same
  event: a scan that returned `block`.
- Result charts (model comparison, RQ2, latency, locked-test) are generated separately and are
  already embedded in `PhishGuard_Thesis.docx`.
