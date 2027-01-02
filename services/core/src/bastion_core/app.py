from __future__ import annotations

import asyncio
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, cast, get_args

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from bastion_core import __version__, history, metrics
from bastion_core.ai_copilot import ChatRequest, ChatResponse, LocalAICopilot, OllamaStatus
from bastion_core.alerts import report as alerts_report
from bastion_core.app_logs import AppLogs
from bastion_core.audit_export import integrity, json_entry, safe_details, to_csv
from bastion_core.backup_list import StoredBackups
from bastion_core.diagnostics import to_markdown
from bastion_core.emergency_kit import generate_emergency_kit_pdf
from bastion_core.hosts import HostFilter
from bastion_core.identity import NONCE_HEADER, SIGNATURE_HEADER, SignedResponses
from bastion_core.limits import BodyLimit, RequestLimiter
from bastion_core.models import (
    ActionProposal,
    AlertsReport,
    ApplianceState,
    AppManifest,
    ApproveActionRequest,
    AuditEvent,
    AuditVerification,
    BoxIdentityResponse,
    DeviceSignature,
    DevicesReport,
    EmergencyKitRequest,
    FaultInjectionRequest,
    InviteResponse,
    JoinRequest,
    JoinResponse,
    NewKit,
    ProposeActionRequest,
    RecoveryClaimRequest,
    RecoveryClaimResponse,
    ServiceId,
    WizardCompleteRequest,
    WizardPairRequest,
    WizardPairResponse,
)
from bastion_core.simulator import BastionSimulator, GuardrailError, SignatureError
from bastion_core.tls import TlsOnly

SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
}


def _audit_entry(event: AuditEvent) -> dict[str, object]:
    """One entry for GET /api/audit; details no reply can carry are left out, not the entry."""
    entry = event.model_dump(mode="json", exclude={"details"})
    try:
        entry["details"] = safe_details(event.details)
    except (ValueError, RecursionError):
        entry["details"] = None
    return entry


def create_app(
    catalog_dir: Path | None = None,
    *,
    db_path: str | Path = ":memory:",
    mode: str | None = None,
    snapshot_path: str | Path | None = None,
    agent_secret: str | None = None,
    ollama_url: str | None = None,
    ollama_model: str | None = None,
) -> FastAPI:
    engine = BastionSimulator(
        catalog_dir=catalog_dir,
        db_path=db_path,
        mode=mode,
        snapshot_path=snapshot_path,
        agent_secret=agent_secret,
    )

    @asynccontextmanager
    async def while_serving(_api: FastAPI) -> AsyncIterator[None]:
        looking = asyncio.create_task(history.keep_looking(engine.record_sample))
        yield
        looking.cancel()
        with suppress(asyncio.CancelledError):
            await looking

    api = FastAPI(
        title="BastionOS Core API",
        version=__version__,
        description="Unprivileged appliance control plane with 3-tier guardrails and local AI.",
        lifespan=while_serving,
    )
    # Innermost, so their refusals still go out signed and with the CORS and security headers.
    api.add_middleware(BodyLimit)
    api.add_middleware(HostFilter)
    api.add_middleware(SignedResponses, identity=engine.identity)
    api.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://localhost:1420",
            "http://127.0.0.1:1420",
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "tauri://localhost",
            "http://tauri.localhost",
            "https://tauri.localhost",
        ],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=[SIGNATURE_HEADER],
    )

    @api.exception_handler(RequestValidationError)
    async def invalid_request(_request: Request, exc: RequestValidationError) -> JSONResponse:
        """What is wrong and where, without repeating what was sent.

        It may be the recovery key, or something that no answer can carry (NaN, half an emoji).
        """
        problems = [{key: error[key] for key in ("type", "loc", "msg")} for error in exc.errors()]
        return JSONResponse({"detail": problems}, 422)

    @api.middleware("http")
    async def security_headers(request: Request, call_next):  # type: ignore[no-untyped-def]
        # Responses carry the box fingerprint, device keys and, for the emergency kit, the
        # recovery key: never cache them, never sniff them, never frame them.
        response = await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        return response

    # Outermost: nothing that came in the clear is looked at.
    if engine.mode == "live":
        api.add_middleware(TlsOnly)

    copilot = LocalAICopilot(engine, ollama_url=ollama_url, model=ollama_model)
    api.state.engine = engine
    api.state.copilot = copilot
    # Neither asking nor a refused approval needs a signature, and both write to the database.
    # Two limits, so a flood of proposals does not stop the owner from deciding.
    asking = [Depends(RequestLimiter())]
    deciding = [Depends(RequestLimiter())]
    # These hash the whole chain on every call. The metrics stay open to the monitoring.
    walking = [Depends(RequestLimiter())]
    # Apart from the pairing, so that nobody can use up the attempts of the owner.
    recovering = [Depends(RequestLimiter(limit=5))]
    printing = [Depends(RequestLimiter())]
    searching = [Depends(RequestLimiter())]
    listing = [Depends(RequestLimiter())]
    choosing = [Depends(RequestLimiter())]
    inviting = [Depends(RequestLimiter())]
    joining = [Depends(RequestLimiter(limit=5))]

    @api.get("/api/health")
    @api.head("/api/health", include_in_schema=False)
    async def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__, "mode": engine.mode}

    @api.get("/api/identity", response_model=BoxIdentityResponse)
    def identity() -> BoxIdentityResponse:
        return BoxIdentityResponse(public_key=engine.identity.public_key)

    @api.get("/api/metrics")
    def get_metrics() -> Response:
        """Read-only Prometheus text metrics (zero PII, zero secrets)."""
        state, agent = engine.reading()
        audit = engine.audit.verify_persisted()
        text = metrics.render(state, agent, audit, now=datetime.now(UTC))
        return Response(text, headers={"Content-Type": metrics.CONTENT_TYPE})

    @api.get(
        "/api/metrics/history",
        response_model=history.MetricsHistory,
        response_model_exclude_none=True,
    )
    def get_history(
        hours: int = Query(default=history.MAX_HOURS, ge=1, le=history.MAX_HOURS),
    ) -> history.MetricsHistory:
        """Percentages and when they were measured, and nothing else of the box."""
        return engine.metrics_history(hours)

    @api.get("/api/state", response_model=ApplianceState)
    def get_state() -> ApplianceState:
        return engine.get_state()

    @api.get("/api/alerts", response_model=AlertsReport)
    def get_alerts() -> AlertsReport:
        """What is wrong with the box right now, without names, addresses or paths."""
        return alerts_report(engine.get_state().alerts, now=datetime.now(UTC))

    @api.get("/api/catalog", response_model=list[AppManifest])
    def get_catalog() -> list[AppManifest]:
        return list(engine.manifests.values())

    @api.get("/api/apps/{service}/logs", response_model=AppLogs, dependencies=searching)
    def get_app_logs(
        service: str,
        request: Request,
        device_public_key: str | None = Query(default=None, max_length=256),
        signature: str | None = Query(default=None, max_length=256),
    ) -> AppLogs:
        """The last lines of a certified app, without secrets, for a paired computer."""
        if service not in get_args(ServiceId):
            raise HTTPException(status_code=404, detail="Unknown service")
        try:
            return engine.app_logs(
                cast(ServiceId, service),
                nonce=request.headers.get(NONCE_HEADER, ""),
                device_public_key=device_public_key,
                signature=signature,
            )
        except SignatureError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @api.get("/api/devices", response_model=DevicesReport, dependencies=listing)
    def get_devices(
        request: Request,
        device_public_key: str | None = Query(default=None, max_length=256),
        signature: str | None = Query(default=None, max_length=256),
    ) -> DevicesReport:
        """The paired computers, for one of them."""
        try:
            return engine.devices(
                nonce=request.headers.get(NONCE_HEADER, ""),
                device_public_key=device_public_key,
                signature=signature,
            )
        except SignatureError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @api.get("/api/backups/snapshots", response_model=StoredBackups, dependencies=choosing)
    def get_backups(
        request: Request,
        device_public_key: str | None = Query(default=None, max_length=256),
        signature: str | None = Query(default=None, max_length=256),
    ) -> StoredBackups:
        """The backups that can be restored, without names, paths or keys, for a paired computer."""
        try:
            return engine.stored_backups(
                nonce=request.headers.get(NONCE_HEADER, ""),
                device_public_key=device_public_key,
                signature=signature,
            )
        except SignatureError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @api.post("/api/devices/invite", response_model=InviteResponse, dependencies=inviting)
    def devices_invite(req: DeviceSignature, request: Request) -> InviteResponse:
        """A code for one more computer, shown on a paired one."""
        try:
            return engine.invite(
                nonce=request.headers.get(NONCE_HEADER, ""),
                device_public_key=req.device_public_key,
                signature=req.signature,
            )
        except SignatureError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except GuardrailError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @api.post("/api/devices/join", response_model=JoinResponse, dependencies=joining)
    def devices_join(req: JoinRequest) -> JoinResponse:
        """A new computer with that code asks for access."""
        try:
            return engine.join(req)
        except GuardrailError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @api.post("/api/wizard/pair", response_model=WizardPairResponse)
    def wizard_pair(req: WizardPairRequest) -> WizardPairResponse:
        try:
            return engine.pair_device(req)
        except GuardrailError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @api.post("/api/wizard/complete", response_model=ApplianceState, dependencies=deciding)
    def wizard_complete(req: WizardCompleteRequest) -> ApplianceState:
        try:
            return engine.complete_wizard(req)
        except SignatureError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except GuardrailError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @api.post(
        "/api/recovery/claim", response_model=RecoveryClaimResponse, dependencies=recovering
    )
    def recovery_claim(req: RecoveryClaimRequest) -> RecoveryClaimResponse:
        try:
            return engine.claim_with_kit(req)
        except GuardrailError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @api.post("/api/recovery/renew", response_model=NewKit, dependencies=deciding)
    def recovery_renew(req: DeviceSignature) -> NewKit:
        try:
            return engine.renew_kit(req)
        except GuardrailError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @api.post("/api/recovery/confirm", response_model=ApplianceState, dependencies=deciding)
    def recovery_confirm(req: DeviceSignature) -> ApplianceState:
        try:
            return engine.confirm_kit(req)
        except GuardrailError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @api.post("/api/emergency-kit/pdf", dependencies=printing)
    def emergency_kit_pdf(req: EmergencyKitRequest) -> Response:
        state = engine.get_state()
        pdf_bytes = generate_emergency_kit_pdf(
            box_name=state.box_name,
            box_fingerprint=state.box_fingerprint,
            recovery_key=req.recovery_key,
            language=req.language or state.language,
            backup_target=req.backup_target or state.backup.target,
        )
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": 'attachment; filename="BastionOS-Emergency-Kit.pdf"'},
        )

    @api.post("/api/actions/propose", response_model=ActionProposal, dependencies=asking)
    def propose_action(req: ProposeActionRequest) -> ActionProposal:
        safe_source = req.source if req.source in {"user", "ui"} else "user"
        try:
            return engine.propose_action(
                action=req.action,
                params=req.params,
                source=safe_source,
                reason_pt=None,
                reason_en=None,
            )
        except GuardrailError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @api.post(
        "/api/actions/{proposal_id}/approve",
        response_model=ActionProposal,
        dependencies=deciding,
    )
    def approve_action(proposal_id: str, req: ApproveActionRequest) -> ActionProposal:
        try:
            return engine.approve_action(
                proposal_id,
                biometric_verified=req.biometric_verified,
                double_confirmed=req.double_confirmed,
                device_public_key=req.device_public_key,
                signature=req.signature,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except GuardrailError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @api.post(
        "/api/actions/{proposal_id}/reject",
        response_model=ActionProposal,
        dependencies=deciding,
    )
    def reject_action(proposal_id: str, req: DeviceSignature | None = None) -> ActionProposal:
        by = req or DeviceSignature()
        try:
            return engine.reject_action(
                proposal_id, device_public_key=by.device_public_key, signature=by.signature
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except SignatureError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except GuardrailError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @api.get("/api/queue")
    def get_queue(
        status: str | None = None,
        limit: int = Query(default=50, ge=1, le=500),
    ) -> dict[str, object]:
        items = engine.store.list_queue(status=status, limit=limit)
        return {"mode": engine.mode, "count": len(items), "items": items}

    @api.get("/api/audit")
    def get_audit(limit: int = Query(default=100, ge=1, le=500)) -> JSONResponse:
        engine.sync_results()  # the desktop asks for this and for the state at once
        events: list[AuditEvent] = engine.audit.list_events(limit=limit)
        return JSONResponse(
            {
                "chain_valid": engine.audit.verify_persisted().valid,
                "count": len(events),
                "events": [_audit_entry(e) for e in events],
            }
        )

    @api.get("/api/audit/verify", response_model=AuditVerification, dependencies=walking)
    def verify_audit() -> AuditVerification:
        return engine.audit.verify_persisted()

    @api.get("/api/audit/export", dependencies=walking)
    def export_audit(
        request: Request,
        fmt: Literal["json", "csv"] = Query(default="json", alias="format"),
        device_public_key: str | None = Query(default=None, max_length=256),
        signature: str | None = Query(default=None, max_length=256),
    ) -> Response:
        """The whole persisted chain, for a paired computer to keep away from the box."""
        try:
            report, rows = engine.audit_export(
                fmt,
                nonce=request.headers.get(NONCE_HEADER, ""),
                device_public_key=device_public_key,
                signature=signature,
            )
        except SignatureError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        headers = {
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Content-Disposition": f'attachment; filename="bastion-audit.{fmt}"',
        }
        if fmt == "csv":
            text = to_csv(rows, report)
            return Response(text, media_type="text/csv; charset=utf-8", headers=headers)
        return JSONResponse(
            {
                "valid": report.valid,
                "entries_checked": report.entries_checked,
                "head_hash": report.head_hash,
                "integrity": integrity(report),
                "entries": [json_entry(row) for row in rows],
            },
            headers=headers,
        )

    @api.get("/api/diagnostics", dependencies=walking)
    def get_diagnostics(
        fmt: Literal["md", "json"] = Query(default="md", alias="format"),
    ) -> Response:
        """A report without secrets or personal data, to share when asking for help."""
        report = engine.diagnostics()
        headers = {
            "Content-Disposition": f'attachment; filename="bastion-diagnostics.{fmt}"',
        }
        if fmt == "json":
            return JSONResponse(report.model_dump(mode="json"), headers=headers)
        return Response(
            to_markdown(report), media_type="text/markdown; charset=utf-8", headers=headers
        )

    @api.post("/api/sandbox/fault", response_model=ApplianceState)
    def inject_fault(req: FaultInjectionRequest) -> ApplianceState:
        if engine.mode != "sandbox":
            raise HTTPException(
                status_code=403,
                detail="Sandbox fault injection is disabled in live mode",
            )
        try:
            return engine.inject_fault(req.fault, req.target_app)
        except GuardrailError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @api.post("/api/sandbox/tick", response_model=list[ActionProposal])
    def maintenance_tick() -> list[ActionProposal]:
        if engine.mode != "sandbox":
            raise HTTPException(
                status_code=403,
                detail="Sandbox tick is disabled in live mode",
            )
        return engine.run_maintenance_tick()

    @api.post("/api/sandbox/reset", response_model=ApplianceState)
    def reset_sandbox() -> ApplianceState:
        try:
            return engine.reset_sandbox()
        except GuardrailError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @api.get("/api/ai/status", response_model=OllamaStatus)
    def ai_status() -> OllamaStatus:
        return copilot.status()

    @api.post("/api/ai/chat", response_model=ChatResponse, dependencies=asking)
    def ai_chat(req: ChatRequest) -> ChatResponse:
        return copilot.chat(req)

    return api


DB_PATH = os.environ.get("BASTION_DB_PATH", "bastion-core.db")
app = create_app(db_path=DB_PATH)
