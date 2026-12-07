"""
PentestAI v10 — Main Application
FastAPI backend serving API + Web UI on Ubuntu.
"""
import asyncio
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal
from pydantic import BaseModel

from security.redaction import configure_logging
configure_logging()

import structlog
from fastapi import FastAPI, Request, HTTPException, Depends, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from api.auth import (
    LoginRequest, LoginResponse, authenticate_user, create_token, get_current_user, TokenData,
    auth_revision, revoke_credentials,
)
from api.routers import pentest as pentest_router
from api.routers import sessions as sessions_router
from api.routers import reports as reports_router
from api.routers import api_keys as api_keys_router
from api.routers import admin as admin_router
from api.routers import application_map as application_map_router
from api.routers import engagement_profiles as engagement_profiles_router
from api.routers import team as team_router
from api.routers import programs as programs_router
from api.routers import burp as burp_router
from api.routers import tool_registry as tool_registry_router
from api.routers import tool_operations as tool_operations_router
from api.routers import coding as coding_router
from api.routers import mission as mission_router
from api.routers import mission_cognition as cognition_router
from config.settings import settings
from memory.database_models import init_db
from memory.session_manager import session_manager
from memory.knowledge_cache import knowledge_cache

def _source_build_id():
    import hashlib
    root = Path(__file__).resolve().parents[1]
    digest = hashlib.sha256()
    for directory in ('api','agents','memory','orchestrator','config','security','llm','migrations'):
        for source in sorted((root/directory).rglob('*.py')):
            digest.update(str(source.relative_to(root)).encode())
            digest.update(source.read_bytes())
    return digest.hexdigest()[:16]


SERVER_BUILD = _source_build_id()
log = structlog.get_logger(__name__)


async def _shutdown_resources(retention_task: asyncio.Task) -> None:
    """Attempt every cleanup stage; failed reconciliation never means success."""
    from agents.autonomous_engine import autonomous_engine
    from orchestrator.browser_mapping import browser_mapping
    from orchestrator.campaign_supervisor import campaign_supervisor
    from memory.worker_jobs import worker_jobs
    from memory.vector_store import vector_store

    failures = []
    cancelled = False

    async def attempt(name, operation):
        nonlocal cancelled
        try:
            await operation()
        except asyncio.CancelledError:
            cancelled = True
        except Exception as error:
            failures.append(name)
            log.error("shutdown_stage_failed", stage=name, error_type=type(error).__name__)

    async def stop_retention():
        retention_task.cancel()
        await asyncio.gather(retention_task, return_exceptions=True)

    await attempt('campaign_supervisor', campaign_supervisor.stop)
    await attempt('retention', stop_retention)
    await attempt('browser', browser_mapping.close)
    await attempt('autonomous_engine', autonomous_engine.shutdown)
    # Reconciliation preserves uncertain outcomes. Its failure must not skip
    # already scheduled cancellation cleanup or closing local connections.
    await attempt('worker_reconciliation', worker_jobs.recover)
    await attempt('worker_cleanup', worker_jobs.drain_cleanup)
    if session_manager._redis:
        try:
            await vector_store.persist(session_manager._redis)
        except Exception:
            log.warning("vector_cache_flush_failed")
        except asyncio.CancelledError:
            cancelled = True
    await attempt('session_connections', session_manager.close)
    if cancelled:
        raise asyncio.CancelledError
    if failures:
        raise RuntimeError('ARIA shutdown incomplete: ' + ', '.join(failures))
    log.info("ARIA shutdown")


@asynccontextmanager
async def lifespan(app: FastAPI):
    log.info("ARIA starting", version=settings.APP_VERSION)

    # Initialize database
    await init_db()

    # Initialize Redis
    await session_manager.initialize()
    await knowledge_cache.initialize_redis(session_manager._redis)
    from memory.vector_store import vector_store
    if session_manager._redis:
        try:
            await vector_store.load(session_manager._redis)
        except Exception:
            log.warning("vector_cache_restore_failed")

    from memory.worker_jobs import worker_jobs
    await worker_jobs.recover()
    from memory.autonomous_runs import run_store
    await run_store.recover()
    from memory.team_tasks import team_store
    await team_store.recover()
    from memory.web_actions import web_actions
    await web_actions.recover()

    from memory.application_map import application_map
    await application_map.purge_expired()

    # Start the durable campaign supervisor only after run checkpoints and
    # worker jobs have been reconciled.
    from orchestrator.campaign_supervisor import campaign_supervisor
    campaign_supervisor.start()

    # Ensure report directory
    Path(settings.REPORT_OUTPUT_DIR).mkdir(parents=True, exist_ok=True)

    log.info("ARIA ready",
             api_port=settings.API_PORT,
             web_port=settings.WEB_PORT)
    retention_task = asyncio.create_task(application_map.retention_loop())
    reconcile_task = asyncio.create_task(worker_jobs.reconcile_loop())
    background_tasks = [reconcile_task]
    if settings.MISSION_REVIEW_QUEUE_ENABLED:
        from orchestrator.mission_review_queue import relay_forever
        background_tasks.append(asyncio.create_task(relay_forever()))
    try:
        yield
    finally:
        for task in background_tasks:
            task.cancel()
        await asyncio.gather(*background_tasks, return_exceptions=True)
        await _shutdown_resources(retention_task)


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    lifespan=lifespan,
    docs_url="/docs" if settings.DEBUG else None,
    redoc_url=None,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.ALLOWED_ORIGINS,
    allow_methods=["*"],
    allow_headers=["*"],
    allow_credentials=True,
)

@app.middleware("http")
async def request_correlation(request: Request, call_next):
    import uuid
    import time
    from structlog.contextvars import bound_contextvars
    from memory.campaign_observability import correlation_scope
    # Generate locally: arbitrary caller headers never become log fields.
    request_id = uuid.uuid4().hex
    started = time.monotonic_ns()
    with bound_contextvars(request_id=request_id), correlation_scope(
            f"http-{request_id[:24]}"):
        status = None
        try:
            response = await call_next(request)
            status = response.status_code
        finally:
            duration_ms = (time.monotonic_ns() - started) / 1e6
            log.info("http_request", method=request.method, status=status,
                     handler_ms=duration_ms)
    response.headers["X-Request-ID"] = request_id
    response.headers["X-ARIA-Build"] = SERVER_BUILD
    response.headers["X-ARIA-Handler-Ms"] = f"{duration_ms:.6f}"
    return response


# ── Routers ──────────────────────────────────────────────────────────────

app.include_router(application_map_router.router, prefix="/api/application-map", tags=["application-map"])
app.include_router(engagement_profiles_router.router, prefix="/api/engagements", tags=["engagement-profiles"])
app.include_router(team_router.router, prefix="/api/team", tags=["team-tasks"])
app.include_router(programs_router.router, prefix="/api/programs", tags=["program-policies"])
app.include_router(burp_router.router, prefix="/api/burp", tags=["burp-community"])
app.include_router(tool_registry_router.router, prefix="/api", tags=["tool-registry"])
app.include_router(tool_operations_router.router, prefix="/api", tags=["tool-operations"])
app.include_router(coding_router.router, prefix="/api/coding", tags=["coding-review"])
app.include_router(pentest_router.router, prefix="/api", tags=["pentest"])
app.include_router(sessions_router.router, prefix="/api/session", tags=["sessions"])
app.include_router(reports_router.router, prefix="/api/report", tags=["reports"])
app.include_router(api_keys_router.router, prefix="/api/keys", tags=["api-keys"])
app.include_router(admin_router.router, prefix="/api/admin", tags=["admin"])
app.include_router(mission_router.router, prefix="/api/mission", tags=["mission-control"])
app.include_router(cognition_router.router, prefix="/api/mission", tags=["mission-cognition"])


# ── Auth Endpoints ───────────────────────────────────────────────────────

@app.post("/api/login")
async def login(body: LoginRequest, request: Request, response: Response):
    from security.login_throttle import login_throttle
    await login_throttle.reserve(body.username, request.client.host if request.client else "unknown", session_manager._redis)
    user = await authenticate_user(body.username, body.password)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token = create_token(user.id, user.username, user.role.value, user.skill_level.value, auth_revision=auth_revision(user))
    response.set_cookie("pentestai_token", token, httponly=True, samesite="strict",
                        secure=request.url.scheme == "https", max_age=settings.JWT_EXPIRE_MINUTES * 60)
    return LoginResponse(
        token=token,
        user_id=user.id,
        username=user.username,
        role=user.role.value,
        skill_level=user.skill_level.value,
        display_name=user.display_name or user.username,
    )


@app.post("/api/logout")
async def logout(response: Response, user: TokenData = Depends(get_current_user)):
    from memory.database_models import User, async_session
    from sqlalchemy import select
    async with async_session() as db:
        row = (await db.execute(select(User).where(User.id == user.user_id).with_for_update())).scalar_one_or_none()
        if not row:
            raise HTTPException(401, "Account unavailable")
        revoke_credentials(row)
        await db.commit()
    from agents.autonomous_engine import autonomous_engine
    from memory.worker_jobs import worker_jobs
    await autonomous_engine.revoke_principal(user.user_id)
    cancellation = await worker_jobs.revoke_principal(user.user_id)
    from memory.web_actions import web_actions
    cancellation["web_replays"] = await web_actions.revoke_principal(user.user_id)
    response.delete_cookie("pentestai_token", httponly=True, samesite="strict")
    return {"status": "revoked", "cancellation": cancellation}


@app.get("/api/health")
async def health():
    return {"status": "ok", "version": settings.APP_VERSION}


@app.get("/api/capabilities")
async def capabilities(user: TokenData = Depends(get_current_user)) -> dict:
    """Describe supported profiles separately from current worker availability."""
    import asyncio
    from config.security_tool_registry import WorkerAdvertisement
    from memory.worker_jobs import worker_jobs
    worker = {"status": "not_configured", "available_tools": []}
    authenticated_http = False
    if settings.KALI_AGENT_URL:
        worker["status"] = "unreachable"
        try:
            async with asyncio.timeout(3):
                advertised = await worker_jobs.client.capabilities()
            validated = WorkerAdvertisement.model_validate(advertised)
            worker = {"status": "online", "available_tools": sorted(set(validated.tools) & {"curl", "nmap"})}
            version = advertised.get("authenticated_http_version")
            authenticated_http = type(version) is int and version == 1
        except Exception:
            pass  # Never expose endpoint, credentials, or transport errors.
    return {
        "worker": worker,
        "application_mapping": {
            "saved_evidence": True,
            "authenticated_http_worker": authenticated_http,
            "browser_enabled": settings.BROWSER_MAPPING_ENABLED,
            "approval_required": True,
            "methods": ["GET", "HEAD"],
            "max_response_bytes": 32768,
            "max_timeout_seconds": 10,
        },
        "supported_profiles": ["HTTP requests with curl", "Bounded Nmap TCP scans"],
        "unavailable": ["Arbitrary shell commands", "Nmap scripts, raw and UDP scans",
                        "Post-access execution", "Burp Scanner"],
        "burp_connector_enabled": bool(settings.BURP_COMMUNITY_ENABLED
                                      and settings.BURP_CONNECTOR_USER_ID == user.user_id),
        "expertise_validation": "Live specialist expertise has not been established",
    }


@app.get("/api/ready")
async def readiness():
    import asyncio
    from sqlalchemy import text
    from memory.database_models import engine
    try:
        async with asyncio.timeout(3):
            await init_db()
            async with engine.connect() as conn:
                await conn.execute(text("SELECT 1"))
    except Exception:
        return JSONResponse({"status": "unavailable", "database": False}, status_code=503)
    cache = await session_manager.cache_available()
    return {"status": "ready", "database": True, "cache": cache,
            "cache_optional": True, "degraded": not cache, "version": settings.APP_VERSION}


class ProfileUpdate(BaseModel):
    skill_level: Literal['beginner','intermediate','expert']


@app.get('/api/profile')
async def read_profile(user: TokenData=Depends(get_current_user)):
    return {'username':user.username,'skill_level':user.skill_level}


@app.patch('/api/profile')
async def update_profile(body: ProfileUpdate,user: TokenData=Depends(get_current_user)):
    from memory.database_models import User, SkillLevel, async_session
    from sqlalchemy import update
    async with async_session() as db:
        await db.execute(update(User).where(User.id==user.user_id).values(skill_level=SkillLevel(body.skill_level)))
        await db.commit()
    return {'skill_level':body.skill_level}


# ── Web UI Serving ───────────────────────────────────────────────────────

WEB_DIR = Path(__file__).parent.parent / "web"
MISSION_CONTROL_BUILD = WEB_DIR / "static" / "mission"

def render_page(path: Path) -> HTMLResponse:
    """Version local assets by their contents; always revalidate the HTML shell."""
    import hashlib
    import re
    source = path.read_text(encoding="utf-8")
    def version(match):
        asset = WEB_DIR / match.group(1).lstrip("/")
        digest = hashlib.sha256(asset.read_bytes()).hexdigest()[:16]
        return match.group(1) + "?v=" + digest
    source = re.sub(r"(/static/[A-Za-z0-9_./-]+)(?=[\"'])", version, source)
    return HTMLResponse(source, headers={"Cache-Control": "no-cache"})


# Serve /static/* with correct MIME types (JS, CSS, etc.)
app.mount("/static", StaticFiles(directory=str(WEB_DIR / "static")), name="static")


@app.get("/login", response_class=HTMLResponse)
async def serve_login():
    f = WEB_DIR / "login.html"
    if f.exists():
        return render_page(f)
    return HTMLResponse("<h1>Login page not found</h1>", status_code=404)


@app.get("/admin", response_class=HTMLResponse)
async def serve_admin():
    f = WEB_DIR / "admin.html"
    if f.exists():
        return render_page(f)
    return HTMLResponse("<h1>Admin page not found</h1>", status_code=404)


@app.get("/", response_class=HTMLResponse)
async def serve_ui():
    f = WEB_DIR / "index.html"
    if f.exists():
        return render_page(f)
    return HTMLResponse("<h1>PentestAI v9</h1><p>index.html not found</p>", status_code=404)


@app.get("/chat/{session_id}", response_class=HTMLResponse)
async def serve_chat(session_id: str):
    """Session-based routing — serve main UI for /chat/{session_id}"""
    f = WEB_DIR / "index.html"
    if f.exists():
        return render_page(f)
    raise HTTPException(404, "Not found")


@app.get("/dashboard", response_class=HTMLResponse)
async def serve_dashboard():
    built = MISSION_CONTROL_BUILD / "index.html"
    if built.is_file():
        # Vite fingerprints asset URLs. Revalidate the shell on each navigation.
        return HTMLResponse(built.read_text(encoding="utf-8"), headers={"Cache-Control": "no-cache"})
    return await serve_legacy_dashboard()


@app.get("/dashboard/legacy", response_class=HTMLResponse)
async def serve_legacy_dashboard():
    f = WEB_DIR / "dashboard.html"
    if f.exists():
        return render_page(f)
    raise HTTPException(404, "dashboard.html not found")


@app.get("/mission-workspace", response_class=HTMLResponse)
async def serve_mission_workspace():
    built = MISSION_CONTROL_BUILD / "index.html"
    if not built.is_file():
        raise HTTPException(503, "Build Mission Control to open Mission Workspace")
    return HTMLResponse(built.read_text(encoding="utf-8"), headers={"Cache-Control": "no-cache"})


# Only explicit UI routes and the confined StaticFiles mount serve files.
@app.get("/login.html", response_class=HTMLResponse)
async def login_alias():
    return await serve_login()


@app.get("/admin.html", response_class=HTMLResponse)
async def admin_alias():
    return await serve_admin()


@app.get("/index.html", response_class=HTMLResponse)
async def index_alias():
    return await serve_ui()


@app.get("/dashboard.html", response_class=HTMLResponse)
async def dashboard_alias():
    return await serve_dashboard()


@app.get("/{path:path}")
async def catch_all(path: str):
    raise HTTPException(404, "Not found")


# ── Run ──────────────────────────────────────────────────────────────────

def run():
    import uvicorn
    uvicorn.run(
        "api.main:app",
        host=settings.API_HOST,
        port=settings.WEB_PORT,  # Serve everything on port 7000
        workers=1,
        reload=settings.DEBUG,
    )


if __name__ == "__main__":
    run()
