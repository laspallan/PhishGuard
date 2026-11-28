"""Scan-path threat-intelligence helper (Phase 4 -> Phase 5 wiring).

A live URL scan must stay within its latency budget and must not spend VirusTotal's small quota
(4/min, 500/day) on every request. So the scan path only ever reads `ti_score` from the cache on
the request thread (fast, no network), and any network refresh runs on a dedicated background
event loop. A refresh writes the shared TI cache, so a later scan of the same URL can read it.

`ti_score` is advisory here: it is reported in the scan answer, it is not one of the 140 features,
and it does not change the block/warn/allow verdict (CLAUDE.md keeps it outside the model so RQ2
can test it with and without). Anything that fails returns None ("unknown"), never a number.
"""

import asyncio
import logging
import threading

from phishguard.core.config import get_settings
from phishguard.services.intel.cache import TICache
from phishguard.services.intel.service import IntelService

log = logging.getLogger(__name__)


def cache_key(url: str) -> str:
    return f"ti:url:{url}"  # same key IntelService.lookup_url writes


class LiveIntel:
    """Fast cache reads on the caller's thread; network refreshes on one background loop."""

    def __init__(self, cache: TICache | None = None):
        settings = get_settings()
        self._offline = settings.ti_offline
        self._cache = cache or TICache.from_url(settings.redis_url)
        self._service: IntelService | None = None
        self._inflight: set[str] = set()
        self._lock = threading.Lock()
        self._loop = asyncio.new_event_loop()
        threading.Thread(target=self._run, name="intel-loop", daemon=True).start()

    def _run(self) -> None:
        asyncio.set_event_loop(self._loop)
        self._loop.run_forever()

    def cached_score(self, url: str) -> float | None:
        """The last known ti_score for `url`, or None if offline, uncached or unreadable."""
        if self._offline:
            return None
        try:
            cached = self._cache.get(cache_key(url))
        except Exception as error:  # noqa: BLE001 - a cache failure must not break a scan
            log.warning("ti cache read failed: %s", type(error).__name__)
            return None
        return cached.get("ti_score") if cached else None

    def refresh(self, url: str) -> None:
        """Populate the cache for `url` in the background. No-op if offline or already running."""
        if self._offline:
            return
        with self._lock:
            if url in self._inflight:
                return
            self._inflight.add(url)
        try:
            asyncio.run_coroutine_threadsafe(self._refresh(url), self._loop)
        except RuntimeError as error:  # loop not running (shutdown): drop the refresh
            log.warning("ti refresh not scheduled: %s", error)
            with self._lock:
                self._inflight.discard(url)

    async def _refresh(self, url: str) -> None:
        try:
            if self._service is None:
                # One IntelService on this loop: its rate limiter persists across refreshes.
                self._service = IntelService(cache=self._cache)
            await self._service.lookup_url(url)  # writes the cache on a complete answer
        except Exception as error:  # noqa: BLE001 - advisory only, never raise into the scan
            log.warning("ti refresh failed: %s", type(error).__name__)
        finally:
            with self._lock:
                self._inflight.discard(url)


_live: LiveIntel | None = None
_live_lock = threading.Lock()


def live_intel() -> LiveIntel:
    """Process-wide LiveIntel (one background loop and one rate-limited IntelService)."""
    global _live
    if _live is None:
        with _live_lock:
            if _live is None:
                _live = LiveIntel()
    return _live
