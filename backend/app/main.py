import logging
import time
import uuid

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from backend.app.config import get_settings
from backend.app.monitoring import RequestRateLimiter, apply_api_security_headers, fingerprint_client, security_log
from backend.app.schemas import AlertItem, Assessment, LinkRequest, MessageRequest, ModerationDecision, PaymentRequest, ReportLookupRequest, ScamReportCreate
from backend.app.services.detector import HybridDetector, build_assessment
from backend.app.services.rules import url_signals
from backend.app.services.supabase import SupabaseRepository
from backend.app.services.threat_feeds import ThreatFeedClient
from backend.app.services.web_risk import WebRiskClient
from backend.app.services.url_intelligence import UrlInputValidationError, inspect_url, intelligence_risk_signals, is_trusted_reference_domain, normalize_url, validate_single_submitted_url
from backend.app.services.url_model import UrlPhishingModel

detector, repository, web_risk, threat_feeds, url_model = HybridDetector(), SupabaseRepository(), WebRiskClient(), ThreatFeedClient(), UrlPhishingModel()
app = FastAPI(title="VeriSuri Detection API", version="1.0.0", docs_url="/api/docs", openapi_url="/api/openapi.json")
app.add_middleware(CORSMiddleware, allow_origins=get_settings().origins, allow_credentials=True, allow_methods=["GET", "POST"], allow_headers=["*"])
rate_limiter = RequestRateLimiter(get_settings().api_rate_limit_per_minute, max_keys=get_settings().api_rate_limit_max_keys)
api_log = logging.getLogger("verisuri.api")


@app.middleware("http")
async def monitor_and_limit(request: Request, call_next):
    """Add request IDs and safely observe abuse/errors without request content."""
    request_id = uuid.uuid4().hex
    started = time.perf_counter()
    path = request.url.path
    client = request.client.host if request.client else "unknown"
    client_fingerprint = fingerprint_client(client, get_settings().security_monitoring_salt)
    content_length = request.headers.get("content-length")
    if content_length and content_length.isdigit() and int(content_length) > get_settings().api_max_request_bytes:
        security_log.warning("security_event=request_too_large request_id=%s client=%s path=%s", request_id, client_fingerprint, path)
        return apply_api_security_headers(JSONResponse({"detail": "Request is too large.", "request_id": request_id}, status_code=413))
    if request.method == "POST" and path.startswith("/api/v1/"):
        allowed, retry_after = rate_limiter.allow(client_fingerprint, path)
        if not allowed:
            security_log.warning("security_event=rate_limited request_id=%s client=%s path=%s", request_id, client_fingerprint, path)
            return apply_api_security_headers(JSONResponse({"detail": "Too many requests. Please try again shortly.", "request_id": request_id}, status_code=429, headers={"Retry-After": str(retry_after)}))
    try:
        response = await call_next(request)
    except Exception:
        security_log.exception("security_event=unhandled_error request_id=%s path=%s", request_id, path)
        return apply_api_security_headers(JSONResponse({"detail": "A temporary service error occurred.", "request_id": request_id}, status_code=500))
    response.headers["X-Request-ID"] = request_id
    duration_ms = round((time.perf_counter() - started) * 1000)
    api_log.info("api_request request_id=%s path=%s status=%s duration_ms=%s", request_id, path, response.status_code, duration_ms)
    return apply_api_security_headers(response)

@app.get("/api/v1/health")
async def health() -> dict[str, str | bool]:
    settings = get_settings()
    return {
        "status": "ok",
        "engine": detector.version,
        "model_release_approved": detector.model_release_approved,
        "url_model": url_model.version,
        "url_model_release_approved": url_model.release_approved,
        "url_model_remote_configured": url_model.remote_configured(settings.supabase_url, settings.supabase_service_role_key),
        "web_risk_configured": web_risk.configured,
        "web_risk_enabled": web_risk.enabled,
        "supabase_report_matching_configured": repository.enabled,
        **threat_feeds.status,
    }


@app.get("/api/v1/model-evaluation")
async def model_evaluation() -> dict:
    """Public aggregate evidence for an approved message model, never private samples."""
    return detector.public_evaluation_summary()

@app.post("/api/v1/analyze/message", response_model=Assessment)
async def analyze_message(payload: MessageRequest) -> Assessment: return detector.analyze(payload.text)

@app.post("/api/v1/analyze/link", response_model=Assessment)
async def analyze_link(payload: LinkRequest, request: Request) -> Assessment:
    settings = get_settings()
    try:
        submitted_url, extracted_from_text = validate_single_submitted_url(payload.url)
    except UrlInputValidationError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error
    signals, score = url_signals(submitted_url)
    if extracted_from_text:
        signals.insert(0, "A URL was extracted from pasted text; review the canonical host below")
    intelligence = await inspect_url(submitted_url)
    if not intelligence.canonical_host:
        assessment = build_assessment(score, signals, detector.version, "python-url-rules", "link", submitted_url)
        assessment.link_intelligence = intelligence
        return assessment
    _, canonical_url = normalize_url(submitted_url)
    external_observation = await repository.external_url_observation(canonical_url)
    if external_observation:
        signals.append(f"External source reported this URL as suspicious; pending independent verification ({external_observation.source_name})")
        score = max(score, 40)
    confirmed_url_reports = await repository.report_count("url", canonical_url)
    if confirmed_url_reports:
        signals.append(f"Matched {confirmed_url_reports} confirmed community report(s) for this URL")
        score = max(score, min(95, 62 + confirmed_url_reports * 8))
    confirmed_pattern = await repository.confirmed_url_pattern(intelligence.canonical_host or "")
    if confirmed_pattern == "unsolicited_app_download":
        signals.append("Matched a moderator-confirmed unsolicited app-download pattern for this host")
        score = max(score, 88)
    intelligence_signals, intelligence_score = intelligence_risk_signals(intelligence)
    signals.extend(intelligence_signals)
    score = max(score, intelligence_score)
    if intelligence.redirect_hosts:
        signals.append(f"Server-side redirect chain: {' → '.join(intelligence.redirect_hosts)}")
    if not intelligence.official_domain and intelligence.canonical_host and intelligence.canonical_host.startswith("xn--"):
        signals.append("Uses a punycode domain that can imitate familiar characters"); score = max(score, 55)
    feed_result = await threat_feeds.lookup(submitted_url)
    signals.extend(feed_result.signals)
    score = max(score, feed_result.score)
    await url_model.ensure_loaded(
        supabase_url=settings.supabase_url,
        service_role_key=settings.supabase_service_role_key,
        bucket=settings.url_model_bucket,
        artifact_path=settings.url_model_artifact_path,
        metrics_path=settings.url_model_metrics_path,
    )
    url_model_probability = url_model.predict(canonical_url)
    model_corroborated = bool(confirmed_url_reports or feed_result.score >= 65)
    model_score = url_model.decision_contribution(
        url_model_probability,
        official_domain=intelligence.official_domain or is_trusted_reference_domain(intelligence.canonical_host or ""),
        corroborated=model_corroborated,
    )
    if model_score is not None:
        signals.append("Approved VeriSuri URL model completed a calibrated screening assessment; model-only outcomes remain cautionary")
        score = max(score, model_score)
    elif url_model_probability is not None and (intelligence.official_domain or is_trusted_reference_domain(intelligence.canonical_host or "")):
        signals.append("Host is a verified provider or trusted reference domain; model-only URL screening was not used as risk evidence")
    unsafe, threat_types = None, []
    source = f"{feed_result.source}+external-reported-source" if external_observation else feed_result.source
    if confirmed_pattern:
        source = f"{source}+moderated-url-pattern"
    # Google Web Risk remains implemented for a later billing-enabled release.
    # The zero-fee feeds and Python engine are the default starting architecture.
    if web_risk.enabled:
        token = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
        user_id = await repository.user_id_from_access_token(token)
        if not user_id:
            signals.append("Sign in to use subscription URL scans; local URL rules were used")
        else:
            authorization = await repository.authorize_web_risk_scan(user_id, submitted_url)
            if authorization is None:
                signals.append("URL-scan safety service is unavailable; local URL rules were used")
            elif not authorization.allowed:
                signals.append(f"{authorization.reason}. Local URL rules were used")
            else:
                quota = await repository.consume_web_risk_quota(user_id)
                if quota is None:
                    signals.append("URL-scan quota service is unavailable; local URL rules were used")
                elif not quota.allowed:
                    signals.append(f"{quota.reason}. Local URL rules were used")
                else:
                    unsafe, threat_types = await web_risk.lookup(submitted_url)
                    if unsafe is None:
                        signals.append("Google Web Risk is unavailable; zero-fee feeds and local Python rules were used")
                    else:
                        source = "google-web-risk+zero-fee-threat-feeds+python-rules"
                        signals.append(f"{quota.plan.title()} plan: {quota.remaining_today} of {quota.daily_limit} Google Web Risk scans remain today")
    if unsafe: signals.append(f"Google Web Risk matched: {', '.join(threat_types)}"); score = max(score, 92)
    engine_version = f"{detector.version}+{url_model.version}" if model_score is not None else detector.version
    if model_score is not None:
        source = f"{source}+approved-url-model"
    assessment = build_assessment(score, signals, engine_version, source, "link", submitted_url, calibrated_scam_probability=url_model_probability if model_score is not None and model_corroborated else None, confidence_basis="Calibrated screening estimate from the approved VeriSuri URL model; independent evidence determines high-confidence results." if model_score is not None and model_corroborated else None)
    assessment.link_intelligence = intelligence
    return assessment

async def lookup_entity(identifier: str, entity_type: str, context: str) -> Assessment:
    count = await repository.report_count(entity_type, identifier)
    if count is None: return build_assessment(0, ["Community report matching will activate after Supabase is configured"], detector.version, "community-report-pending", context, identifier)
    if count: return build_assessment(min(95, 62 + count * 8), [f"Matched {count} confirmed community report(s)"], detector.version, "supabase-report-matching", context, identifier)
    return build_assessment(0, ["No confirmed community reports matched this identifier"], detector.version, "supabase-report-matching", context, identifier)

@app.post("/api/v1/check/payment", response_model=Assessment)
async def check_payment(payload: PaymentRequest) -> Assessment: return await lookup_entity(payload.identifier, payload.provider, "payment")

@app.post("/api/v1/reports/lookup", response_model=Assessment)
async def report_lookup(payload: ReportLookupRequest) -> Assessment: return await lookup_entity(payload.identifier, payload.entity_type, "report")

@app.post("/api/v1/reports", status_code=201)
async def create_report(payload: ScamReportCreate, request: Request) -> dict[str, str]:
    """Accept a signed-in user's redacted report for moderation."""
    if not payload.acknowledges_safe_submission:
        raise HTTPException(status_code=422, detail="Confirm that sensitive details were removed before submitting.")
    if payload.redacted_evidence and len(payload.redacted_evidence.strip()) < 20:
        raise HTTPException(status_code=422, detail="Redacted evidence must be at least 20 characters, or leave it blank.")
    if payload.training_consent and (not payload.redacted_training_sample or len(payload.redacted_training_sample.strip()) < 30):
        raise HTTPException(status_code=422, detail="A redacted training sample needs at least 30 characters when consent is selected.")
    token = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
    user_id = await repository.user_id_from_access_token(token)
    if not user_id:
        raise HTTPException(status_code=401, detail="Please sign in before submitting a report.")
    try:
        report_id = await repository.submit_scam_report(user_id, payload.model_dump())
    except RuntimeError as error:
        raise HTTPException(status_code=503, detail=str(error)) from error
    return {"id": report_id, "status": "pending"}

@app.get("/api/v1/reports/mine")
async def my_reports(request: Request) -> list[dict]:
    """Authenticated reporter history; this never exposes other members' reports."""
    token = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
    user_id = await repository.user_id_from_access_token(token)
    if not user_id:
        raise HTTPException(status_code=401, detail="Please sign in to view your reports.")
    try:
        return await repository.reports_for_user(user_id)
    except RuntimeError as error:
        raise HTTPException(status_code=503, detail=str(error)) from error

@app.get("/api/v1/contributors")
async def contributors() -> list[dict]:
    """Public, opt-in, moderator-confirmed contributor acknowledgements only."""
    return await repository.public_contributors()

async def require_moderator(request: Request):
    token = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
    moderator = await repository.moderator_context_from_access_token(token)
    if not moderator:
        raise HTTPException(status_code=403, detail="Moderator or admin access is required.")
    if moderator.aal != "aal2":
        raise HTTPException(status_code=403, detail="Complete authenticator-app MFA in Account Security before opening or moderating reports.")
    return moderator

@app.get("/api/v1/moderation/reports")
async def moderation_queue(request: Request) -> list[dict]:
    await require_moderator(request)
    try:
        return await repository.pending_moderation_reports()
    except RuntimeError as error:
        raise HTTPException(status_code=503, detail=str(error)) from error

@app.post("/api/v1/moderation/reports/{report_id}/decision")
async def moderate_report(report_id: uuid.UUID, payload: ModerationDecision, request: Request) -> dict[str, str]:
    moderator = await require_moderator(request)
    try:
        approved = await repository.moderate_scam_report(str(report_id), moderator.user_id, payload.status, payload.reason)
    except RuntimeError as error:
        raise HTTPException(status_code=503, detail=str(error)) from error
    if not approved:
        raise HTTPException(status_code=409, detail="This report was already reviewed or is no longer available.")
    return {"id": str(report_id), "status": payload.status}

@app.get("/api/v1/alerts", response_model=list[AlertItem])
async def alerts() -> list[AlertItem]:
    live = await repository.published_alerts()
    if live is not None:
        return live
    return []
