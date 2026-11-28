"""Send a detection alert email in the background when a scan is blocked (or warned).

Design constraints:
- This is the only service outside intel/ and simulation/gophish.py allowed to open a network
  connection (SMTP). It is named in tests/unit/test_no_target_contact.py.
- It never reads participant data. `send_alert` receives only the url, scan type, verdict and
  score, and delivers to the single configured alert_email_to, never a participant.
- Every failure is caught and logged. A broken SMTP server must never break a scan.
- A Redis cooldown key suppresses repeated alerts for the same URL, so repeated scans during
  testing do not spam the inbox. Without Redis it falls back to an in-process TTL cache.
"""

from __future__ import annotations

import hashlib
import logging
import smtplib
import threading
import time
from email.message import EmailMessage
from typing import Any

from phishguard.core.config import Settings, get_settings

log = logging.getLogger("phishguard.alerts")

# Verdicts that may trigger an alert. "warn" is included only when alert_on_warn is set.
_BLOCK = "block"
_WARN = "warn"

# Process-local fallback dedup when Redis is not configured (single-worker local testing only).
_local_seen: dict[str, float] = {}
_local_lock = threading.Lock()


class AlertService:
    def __init__(self, settings: Settings | None = None, redis_client: Any = None):
        self.settings = settings or get_settings()
        self._redis = redis_client
        self._redis_tried = redis_client is not None

    def _redis_or_none(self):
        if not self._redis_tried:
            self._redis_tried = True
            url = self.settings.redis_url
            if url:
                try:
                    import redis

                    self._redis = redis.Redis.from_url(url)
                except Exception as error:  # redis missing or bad url: fall back to in-process
                    log.warning("alert dedup: Redis unavailable (%s); using in-process cache", error)
        return self._redis

    def _triggers(self) -> set[str]:
        triggers = {_BLOCK}
        if self.settings.alert_on_warn:
            triggers.add(_WARN)
        return triggers

    def _first_time(self, target: str) -> bool:
        """True if no alert for this target is within the cooldown window; records it when True."""
        cooldown = max(1, int(self.settings.alert_cooldown_seconds))
        key = f"phishguard:alert:cooldown:{hashlib.sha256(target.encode()).hexdigest()}"
        client = self._redis_or_none()
        if client is not None:
            try:
                # Atomic: set only if absent, with expiry. None/False => already alerted recently.
                return bool(client.set(key, b"1", nx=True, ex=cooldown))
            except Exception as error:  # Redis hiccup must not stop the alert; fall through
                log.warning("alert dedup: Redis set failed (%s); allowing alert", error)
                return True
        now = time.time()
        with _local_lock:
            for k, expires in list(_local_seen.items()):
                if expires <= now:
                    del _local_seen[k]
            if _local_seen.get(key, 0) > now:
                return False
            _local_seen[key] = now + cooldown
            return True

    def _build(self, target: str, scan_type: str, verdict: str, score: float) -> EmailMessage:
        msg = EmailMessage()
        # Plain ASCII subject (no em-dash) so it is not MIME word-encoded in the raw message.
        msg["Subject"] = f"[PhishGuard] {verdict.upper()}: {scan_type} scan"
        msg["From"] = self.settings.alert_email_from
        msg["To"] = self.settings.alert_email_to or ""
        try:
            score_text = f"{float(score):.4f}"
        except (TypeError, ValueError):
            score_text = str(score)
        label = "Target URL" if scan_type == "url" else "Sender domain"
        msg.set_content(
            "PhishGuard detection alert\n\n"
            f"Verdict:    {verdict}\n"
            f"Scan type:  {scan_type}\n"
            f"{label + ':':12}{target}\n"
            f"Score:      {score_text}\n\n"
            "This is an automated alert. No action required."
        )
        return msg

    def _send(self, msg: EmailMessage) -> None:
        host = self.settings.alert_smtp_host
        port = int(self.settings.alert_smtp_port)
        with smtplib.SMTP(host, port, timeout=10) as smtp:
            if self.settings.alert_smtp_starttls:
                smtp.starttls()
            user = self.settings.alert_smtp_user
            if user:
                password = self.settings.alert_smtp_password
                smtp.login(user, password.get_secret_value() if password else "")
            smtp.send_message(msg)

    def maybe_send(self, target: str, scan_type: str, verdict: str, score: float) -> bool:
        """Send one alert if enabled, the verdict qualifies, and the target is not on cooldown.

        `target` is the scanned URL for a URL scan, or the sender domain for an email scan.
        Returns True if an email was sent. Never raises: all failures are logged.
        """
        try:
            if not self.settings.alert_email_enabled:
                return False
            if verdict not in self._triggers():
                return False
            if not self.settings.alert_smtp_host or not self.settings.alert_email_to:
                log.warning("alert enabled but SMTP host or recipient not configured; skipping")
                return False
            if not self._first_time(f"{scan_type}:{target}"):
                log.info("alert suppressed by cooldown: %s", scan_type)
                return False
            self._send(self._build(target, scan_type, verdict, score))
            log.info("alert sent: verdict=%s type=%s", verdict, scan_type)
            return True
        except Exception as error:  # a broken mail server must never break a scan
            log.warning("alert send failed (%s): verdict=%s type=%s", error, verdict, scan_type)
            return False


def send_alert(target: str, scan_type: str, verdict: str, score: float) -> bool:
    """Module-level entry point scheduled by the scan view via BackgroundTasks (runs off-thread)."""
    return AlertService().maybe_send(target, scan_type, verdict, score)
