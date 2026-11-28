"""Detection email alerts (local testing).

A single egress point besides threat intelligence and GoPhish: `email_alert` may open an SMTP
connection to the configured sender. It is listed in tests/unit/test_no_target_contact.py exactly
like simulation/gophish.py. Nothing here reads participant data.
"""

from phishguard.services.alerts.email_alert import AlertService, send_alert

__all__ = ["AlertService", "send_alert"]
