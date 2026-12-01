"""DEEPSIGHT application entrypoint: FastAPI app, bootstrap, scheduler, security headers, static UI."""
import hashlib
import logging
import os
import secrets
import sys
import threading
import time
from contextlib import asynccontextmanager
from datetime import timedelta

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import exc as sa_exc
from sqlalchemy import text

from . import __version__, collector
from . import models  # noqa: F401  (register tables)
from .api import router
from .config import settings
from .connectors import REGISTRY
from .db import Base, SessionLocal, engine, session_scope
from .engines import intel, ml, state
from .models import Asset, Setting, Source, User
from .security import hash_password, limiter
from .util import iso, now

from .observability import JsonFormatter
logging.basicConfig(level=os.getenv("ASIVM_LOG_LEVEL", "INFO"))
for handler in logging.getLogger().handlers:
    handler.setFormatter(JsonFormatter())
log = logging.getLogger("asivm")
STATIC = os.path.join(os.path.dirname(__file__), "static")
with open(os.path.join(STATIC, "app.js"), "rb") as f:
    APP_JS_VERSION = hashlib.sha256(f.read()).hexdigest()[:16]
_stop = threading.Event()


def init_db(retries=60):
    for i in range(retries):
        try:
            with engine.connect() as c:
                c.execute(text("SELECT 1"))
            break
        except Exception as e:  # noqa: BLE001
            log.warning("database not ready (%s); retry %d/%d", type(e).__name__, i + 1, retries)
            time.sleep(2)
    else:
        raise RuntimeError("database unavailable")
    from .migrations import upgrade
    upgrade(engine)


def ensure_admin():
    with session_scope() as db:
        if db.query(User).count():
            return
        generated = not settings.admin_password
        pw = settings.admin_password or secrets.token_urlsafe(14)
        db.add(User(username=settings.admin_user, pw_hash=hash_password(pw), role="administrator"))
    if generated:
        banner = "=" * 64
        print(f"\n{banner}\n DEEPSIGHT first start - administrator account created\n"
              f"   username: {settings.admin_user}\n   password: {pw}\n"
              f" (shown once; set ASIVM_ADMIN_PASSWORD to choose your own)\n{banner}\n", flush=True)
    else:
        log.info("administrator account '%s' created from ASIVM_ADMIN_PASSWORD", settings.admin_user)


def scheduler_loop():
    from .jobs import enqueue
    last_sweep = last_kev = last_epss = 0.0
    while not _stop.is_set():
        try:
            with session_scope() as db:
                row = db.get(Setting, "scheduler_heartbeat")
                if row: row.value = iso(now())
                else: db.add(Setting(key="scheduler_heartbeat", value=iso(now())))
                db.commit()
                paused = db.get(Setting, "scheduler_paused")
                if not (paused and paused.value is True):
                    for src in db.query(Source).filter(Source.enabled.is_(True), Source.frequency_minutes > 0):
                        conn = REGISTRY.get(src.kind)
                        if conn and conn.schedulable and (src.last_attempt is None or now()-src.last_attempt >= timedelta(minutes=src.frequency_minutes)):
                            enqueue(db, "collection", src.id)
                    enqueue(db, "webhooks")
                    if time.time()-last_sweep > 3600:
                        enqueue(db, "maintenance");last_sweep=time.time()
                    if settings.kev_auto_sync and time.time()-last_kev > 86400:
                        enqueue(db, "kev");last_kev=time.time()
                    if settings.epss_auto_sync and time.time()-last_epss > 86400:
                        enqueue(db, "epss");last_epss=time.time()
        except Exception:
            log.exception("scheduler tick failed")
        _stop.wait(20)


@asynccontextmanager
async def lifespan(app: FastAPI):
    _stop.clear()
    init_db()
    ensure_admin()
    with session_scope() as db:
        intel.seed_vulnerabilities(db)
        # a restart while a collection was running leaves it stuck in 'running'
        for s in db.query(Source).filter(Source.status == "running"):
            s.status, s.last_error = "error", "interrupted by restart"
    ml.register_models()
    if settings.ephemeral_secret:
        log.warning("ASIVM_SECRET_KEY is not set: sessions and stored integration secrets will not survive a restart")
    elif len(settings.secret_key) < 32:
        log.warning("ASIVM_SECRET_KEY is shorter than 32 characters; use a long random value (openssl rand -hex 32)")
    if settings.worker_enabled:
        from .jobs import Worker
        threading.Thread(target=Worker(_stop).run, daemon=True, name="collection-worker").start()
    if settings.scheduler_enabled:
        threading.Thread(target=scheduler_loop, daemon=True, name="scheduler").start()
    log.info("DEEPSIGHT ready")
    yield
    _stop.set()


app = FastAPI(title="DEEPSIGHT", description="MACHINE LEARNING-DRIVEN ATTACK SURFACE INTELLIGENCE AND VULNERABILITY MANAGEMENT PLATFORM. See beyond the surface.", version=__version__,
              lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url="/api/openapi.json")
app.include_router(router)

CSP = ("default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; "
       "frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'")


class RejectNul:
    """PostgreSQL cannot store NUL characters; reject them up front (URL or JSON body) with a clean 400
    instead of letting them surface as 500s deep inside a query."""

    def __init__(self, app):
        self.inner = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.inner(scope, receive, send)
        bad = any(b"\x00" in x or b"%00" in x for x in (scope.get("raw_path") or b"", scope.get("query_string") or b""))
        replay = None
        if not bad and scope["method"] in ("POST", "PUT", "PATCH"):
            chunks, more = [], True
            while more:
                msg = await receive()
                if msg["type"] != "http.request":
                    chunks.append(msg)
                    break
                chunks.append(msg)
                more = msg.get("more_body", False)
            bad = any(m.get("type") == "http.request" and (b"\x00" in m.get("body", b"") or b"\\u0000" in m.get("body", b""))
                      for m in chunks)
            it = iter(chunks)

            async def replay():
                try:
                    return next(it)
                except StopIteration:
                    return await receive()
        if bad:
            return await JSONResponse({"detail": "NUL characters are not allowed in requests"}, status_code=400)(scope, receive, send)
        return await self.inner(scope, replay or receive, send)


class _BodyTooLarge(Exception):
    """Raised by the counting receive wrapper when a streamed body exceeds the ceiling."""


class LimitBodySize:
    """Reject request bodies above a ceiling before they are buffered in memory.

    RejectNul reads every POST/PUT/PATCH body in full to look for NUL bytes, so an
    unbounded body would otherwise be an easy memory-exhaustion path. Enforce the
    limit from Content-Length when it is declared, and from the streamed byte count
    when it is not (chunked uploads).
    """

    def __init__(self, app, max_bytes):
        self.inner = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.inner(scope, receive, send)
        declared = dict(scope.get("headers") or []).get(b"content-length")
        if declared is not None:
            try:
                too_large = int(declared) > self.max_bytes
            except ValueError:
                too_large = False
            if too_large:
                return await self._reject(scope, receive, send)
        seen = 0

        async def counted():
            nonlocal seen
            msg = await receive()
            if msg["type"] == "http.request":
                seen += len(msg.get("body", b""))
                if seen > self.max_bytes:
                    raise _BodyTooLarge
            return msg

        try:
            return await self.inner(scope, counted, send)
        except _BodyTooLarge:
            return await self._reject(scope, receive, send)

    @staticmethod
    async def _reject(scope, receive, send):
        response = JSONResponse({"detail": "request body too large"}, status_code=413)
        return await response(scope, receive, send)


app.add_middleware(RejectNul)
# Outermost so oversized bodies are refused before RejectNul buffers them.
app.add_middleware(LimitBodySize, max_bytes=settings.max_body_bytes)


@app.exception_handler(OverflowError)
async def _overflow(request: Request, exc: OverflowError):
    return JSONResponse({"detail": "numeric value out of range"}, status_code=422)


@app.exception_handler(sa_exc.DBAPIError)
@app.exception_handler(sa_exc.StatementError)
async def _db_value_error(request: Request, exc):
    orig = getattr(exc, "orig", None)
    if isinstance(exc, sa_exc.DataError) or isinstance(orig, OverflowError):
        return JSONResponse({"detail": "value out of range or not storable"}, status_code=422)
    request_id = getattr(request.state, "request_id", secrets.token_hex(8))
    log.error("database error request_id=%s on %s %s: %s",
              request_id, request.method, request.url.path, exc)
    return JSONResponse({"detail": "Internal Server Error", "request_id": request_id}, status_code=500,
                        headers={"X-Request-ID": request_id})


@app.exception_handler(Exception)
async def _unexpected_error(request: Request, exc: Exception):
    request_id = getattr(request.state, "request_id", secrets.token_hex(8))
    log.exception("unhandled request failure request_id=%s method=%s path=%s",
                  request_id, request.method, request.url.path)
    return JSONResponse({"detail": "Internal Server Error", "request_id": request_id}, status_code=500,
                        headers={"X-Request-ID": request_id, "Cache-Control": "no-store",
                                 "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
                                 "Referrer-Policy": "no-referrer", "Content-Security-Policy": CSP})


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    request_id = secrets.token_hex(8)
    request.state.request_id = request_id
    ip = request.client.host if request.client else "?"
    if request.url.path.startswith("/api") and not limiter.allow(f"ip:{ip}", settings.rate_limit_per_min):
        return JSONResponse({"detail": "rate limit exceeded"}, status_code=429, headers={"X-Request-ID": request_id})
    resp = await call_next(request)
    resp.headers["X-Request-ID"] = request_id
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    if not request.url.path.startswith("/api/docs"):
        resp.headers["Content-Security-Policy"] = CSP
    if request.url.path.startswith("/api"):
        resp.headers["Cache-Control"] = "no-store"
    elif request.url.path == "/static/app.js":
        resp.headers["Cache-Control"] = "no-cache"
    return resp


app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.get("/", include_in_schema=False)
def index():
    with open(os.path.join(STATIC, "index.html"), encoding="utf-8") as f:
        html = f.read()
    html = html.replace('src="/static/app.js"', f'src="/static/app.js?v={APP_JS_VERSION}"')
    return HTMLResponse(html, headers={"Cache-Control": "no-cache"})




@app.get("/api/docs", include_in_schema=False)
def offline_docs():
    return FileResponse(os.path.join(STATIC, "docs.html"))


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app.main:app", host=os.getenv("ASIVM_HOST", "0.0.0.0"), port=int(os.getenv("ASIVM_PORT", "8000")), workers=1)

