"""Scan views. Answer 503 until a trained model is available (no placeholder verdicts)."""

import hashlib
from typing import Annotated

from fastapi import APIRouter, BackgroundTasks, Depends, Header, HTTPException, status

from phishguard.controllers.scan_controller import ScanController
from phishguard.core.auth import require_api_key
from phishguard.schemas.scan import EmailScanRequest, URLScanRequest, VerdictResponse
from phishguard.services.alerts import send_alert
from phishguard.services.inference.service import ModelNotLoadedError, RateLimitedError

router = APIRouter(prefix="/scan", tags=["scan"], dependencies=[Depends(require_api_key)])
controller = ScanController()


@router.post("/url", response_model=VerdictResponse)
async def scan_url(
    req: URLScanRequest,
    background_tasks: BackgroundTasks,
    x_api_key: Annotated[str | None, Header()] = None,
):
    client_id = hashlib.sha256((x_api_key or "").encode()).hexdigest()[:16]
    try:
        result = await controller.scan_url(req.url, client_id)
    except ModelNotLoadedError as error:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(error)) from error
    except RateLimitedError as error:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, str(error)) from error
    # Non-blocking: runs after the response is sent. Decides on its own whether to alert
    # (enabled? verdict qualifies? not on cooldown?) and never raises.
    background_tasks.add_task(send_alert, req.url, "url", result["verdict"], result["score"])
    return result


@router.post("/email", response_model=VerdictResponse)
async def scan_email(req: EmailScanRequest, background_tasks: BackgroundTasks):
    try:
        result = await controller.scan_email(req.raw_email)
    except ModelNotLoadedError as error:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(error)) from error
    # Same background alert as URL scans; the target is the sender domain (never message content).
    target = result.get("sender_domain") or "(unknown sender)"
    background_tasks.add_task(send_alert, target, "email", result["verdict"], result["score"])
    return result
