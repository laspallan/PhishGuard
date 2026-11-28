"""Unit tests for the detection email alert (offline: SMTP is faked, Redis is not used)."""

import pytest

from phishguard.core.config import Settings
from phishguard.services.alerts import email_alert
from phishguard.services.alerts.email_alert import AlertService


class FakeSMTP:
    """Records sent messages; stands in for smtplib.SMTP as a context manager."""

    sent: list = []

    def __init__(self, host, port, timeout=None):
        self.host, self.port = host, port

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def starttls(self):
        pass

    def login(self, user, password):
        self.logged_in = (user, password)

    def send_message(self, msg):
        FakeSMTP.sent.append(msg)


@pytest.fixture(autouse=True)
def _isolate(monkeypatch):
    FakeSMTP.sent = []
    email_alert._local_seen.clear()  # fresh in-process dedup per test
    monkeypatch.setattr(email_alert.smtplib, "SMTP", FakeSMTP)
    yield
    email_alert._local_seen.clear()


def _settings(**over):
    base = dict(
        _env_file=None,
        redis_url=None,  # force the in-process dedup fallback
        alert_email_enabled=True,
        alert_on_warn=False,
        alert_smtp_host="mailhog",
        alert_smtp_port=1025,
        alert_email_from="laspallan@gmail.com",
        alert_email_to="laspallan@gmail.com",
        alert_cooldown_seconds=300,
    )
    base.update(over)
    return Settings(**base)


def _service(**over):
    return AlertService(settings=_settings(**over), redis_client=None)


def test_disabled_by_default_sends_nothing():
    settings = Settings(_env_file=None, redis_url=None)  # alert_email_enabled defaults to False
    assert settings.alert_email_enabled is False
    sent = AlertService(settings=settings, redis_client=None).maybe_send(
        "http://x.test/", "url", "block", 0.95
    )
    assert sent is False
    assert FakeSMTP.sent == []


def test_block_alert_contains_url_type_verdict_and_score():
    assert _service().maybe_send("http://evil.test/login", "url", "block", 0.9512) is True
    assert len(FakeSMTP.sent) == 1
    msg = FakeSMTP.sent[0]
    assert msg["To"] == "laspallan@gmail.com"
    assert msg["From"] == "laspallan@gmail.com"
    body = msg.get_content()
    assert "http://evil.test/login" in body
    assert "block" in body
    assert "url" in body
    assert "0.9512" in body


def test_warn_not_sent_unless_toggled():
    assert _service(alert_on_warn=False).maybe_send("http://w.test/", "url", "warn", 0.7) is False
    assert FakeSMTP.sent == []


def test_warn_sent_when_toggled_on():
    assert _service(alert_on_warn=True).maybe_send("http://w.test/", "url", "warn", 0.7) is True
    assert len(FakeSMTP.sent) == 1


def test_allow_never_alerts():
    assert _service(alert_on_warn=True).maybe_send("http://ok.test/", "url", "allow", 0.01) is False
    assert FakeSMTP.sent == []


def test_cooldown_suppresses_repeat_for_same_url():
    svc = _service()
    url = "http://evil.test/login"
    assert svc.maybe_send(url, "url", "block", 0.95) is True
    assert svc.maybe_send(url, "url", "block", 0.95) is False  # within cooldown
    assert len(FakeSMTP.sent) == 1
    # A different URL is not suppressed.
    assert svc.maybe_send("http://other.test/", "url", "block", 0.95) is True
    assert len(FakeSMTP.sent) == 2


def test_smtp_failure_is_swallowed(monkeypatch):
    def boom(*a, **k):
        raise OSError("connection refused")

    monkeypatch.setattr(email_alert.smtplib, "SMTP", boom)
    # Must not raise, and reports no send.
    assert _service().maybe_send("http://evil.test/", "url", "block", 0.95) is False


def test_missing_recipient_skips():
    assert _service(alert_email_to=None).maybe_send("http://e.test/", "url", "block", 0.95) is False
    assert FakeSMTP.sent == []


def test_alert_email_to_accepts_bare_env_alias(monkeypatch):
    monkeypatch.delenv("PHISHGUARD_ALERT_EMAIL_TO", raising=False)
    monkeypatch.setenv("ALERT_EMAIL_TO", "local-inbox@test")
    settings = Settings(_env_file=None)
    assert settings.alert_email_to == "local-inbox@test"
