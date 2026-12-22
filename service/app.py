"""Barden DashDB — independent PostgreSQL collectors with bounded latest-value SSE queues."""

import asyncio
from contextlib import asynccontextmanager
import ipaddress
import json
import logging
import os
from pathlib import Path
import socket
import time
from urllib.parse import parse_qs

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from collector import Collector, Db2Reader, History, read_config
from dashdb_auth import (
    COOKIE_NAME,
    LoginRateLimiter,
    LOGIN_PATH,
    LOGIN_POST_PATH,
    LOGOUT_PATH,
    SSO_PATH,
    SsoReplayCache,
    SESSION_TTL_SECONDS,
    check_password,
    issue_sso_token,
    issue_token,
    load_auth,
    load_sso_secret,
    render_login,
    verify_token,
    verify_sso_token,
)
from postgres_collector import PostgresCollector, PostgresReader, empty_sample, unavailable


log = logging.getLogger("dashdb.monitor")
SOURCE_SPECS = {
    "vision": dict(
        sourceId="vision",
        sourceLabel="Vision — PostgreSQL",
        host="Contabo",
        database="postgres",
        platform="PostgreSQL 17",
        location="Contabo",
        engine="postgres",
        credential="pg-vision.json",
        history="history-vision.sqlite",
    ),
    "clube": dict(
        sourceId="clube",
        sourceLabel="Clube de Tiro — PostgreSQL",
        host="Contabo",
        database="postgres",
        platform="PostgreSQL 17",
        location="Contabo",
        engine="postgres",
        credential="pg-clube.json",
        history="history-clube.sqlite",
    ),
    "estateia": dict(
        sourceId="estateia",
        sourceLabel="EstateIA — PostgreSQL",
        host="Contabo",
        database="postgres",
        platform="PostgreSQL 17",
        location="Contabo",
        engine="postgres",
        credential="pg-estateia.json",
        history="history-estateia.sqlite",
    ),
    "n8n": dict(
        sourceId="n8n",
        sourceLabel="n8n — PostgreSQL",
        host="Contabo",
        database="n8n",
        platform="PostgreSQL 17",
        location="Contabo",
        engine="postgres",
        credential="pg-n8n.json",
        history="history-n8n.sqlite",
    ),
}


def public_spec(source_id, config=None):
    result = {
        key: value
        for key, value in SOURCE_SPECS[source_id].items()
        if key not in {"credential", "history"}
    }
    if config and SOURCE_SPECS[source_id].get("engine") == "postgres":
        # Internal Docker hostnames stay in the private credential/config; the
        # public descriptor only exposes the environment label.
        result["host"] = SOURCE_SPECS[source_id].get("host", "Contabo")
    elif config:
        result["host"] = config.get("host", result["host"])
        result["database"] = config.get("database", result["database"])
    return result


subscribers = {source_id: set() for source_id in SOURCE_SPECS}
latest = {
    source_id: empty_sample(source_info=public_spec(source_id))
    for source_id in SOURCE_SPECS
}
collectors = {}
tasks = []
allowed = [
    ipaddress.ip_network(network)
    for network in os.environ.get(
        "ALLOWED_NETWORKS",
        "127.0.0.0/8,172.16.0.0/12,10.0.0.0/8,192.168.0.0/16,::1/128",
    ).split(",")
]


def notify(message):
    address = os.environ.get("NOTIFY_SOCKET")
    if not address:
        return
    if address.startswith("@"):
        address = "\0" + address[1:]
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as client:
        client.sendto(message.encode(), address)


def snapshot(source_id="vision"):
    sample = latest[source_id]
    return (
        unavailable(sample, source_info=public_spec(source_id))
        if int(time.time() * 1000) - sample["collectedAt"] > 10000
        else sample
    )


async def loop(source_id, source_collector):
    while True:
        started = time.monotonic()
        try:
            latest[source_id] = await asyncio.to_thread(source_collector.collect)
            if source_collector.last_error:
                log.warning(
                "Collection unavailable; source=%s category=%s",
                    source_id,
                    source_collector.last_error,
                )
            notify("WATCHDOG=1")
        except Exception as error:
            log.error(
                "Collection failed; source=%s category=%s",
                source_id,
                type(error).__name__,
            )
            latest[source_id] = unavailable(
                latest[source_id], source_info=public_spec(source_id)
            )
        for queue in tuple(subscribers[source_id]):
            if queue.full():
                queue.get_nowait()
            queue.put_nowait(latest[source_id])
        await asyncio.sleep(max(0.1, 2 - (time.monotonic() - started)))


@asynccontextmanager
async def lifespan(app):
    state = Path(os.environ.get("STATE_DIRECTORY", "/var/lib/dashdb"))
    for source_id, spec in SOURCE_SPECS.items():
        try:
            config = read_config(spec["credential"])
        except FileNotFoundError:
            log.warning("Source disabled; source=%s credential=missing", source_id)
            continue
        reader_class = PostgresReader if spec.get("engine") == "postgres" else Db2Reader
        collector_class = PostgresCollector if spec.get("engine") == "postgres" else Collector
        source_collector = collector_class(
            reader_class(config),
            History(state / spec["history"]),
            public_spec(source_id, config),
        )
        collectors[source_id] = source_collector
        tasks.append(asyncio.create_task(loop(source_id, source_collector)))
    notify("READY=1")
    yield
    for task in tasks:
        task.cancel()
    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)
    for source_collector in collectors.values():
        source_collector.reader.close()
        source_collector.history.close()
    tasks.clear()
    collectors.clear()


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)

PUBLIC_BASE_PATH = "/" + os.environ.get("PUBLIC_BASE_PATH", "/dashdb").strip("/")
if PUBLIC_BASE_PATH == "/":
    PUBLIC_BASE_PATH = ""

try:
    AUTH_PASSWORD, AUTH_SECRET = load_auth()
except (OSError, ValueError):
    AUTH_PASSWORD, AUTH_SECRET = None, None
AUTH_SSO_SECRET = load_sso_secret()
LOGIN_LIMITER = LoginRateLimiter()
SSO_REPLAY_CACHE = SsoReplayCache()
MAX_LOGIN_BODY_BYTES = 8192


def _client_key(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for", "")
    # The right-most entry is the address Traefik observed; entries on the left
    # may be attacker-supplied. There is deliberately no global lockout: that
    # would let anyone DoS the direct fallback for the owner.
    values = [value.strip() for value in forwarded.split(",") if value.strip()]
    if values:
        return values[-1]
    return request.client.host if request.client else "unknown"


async def _read_login_body(request: Request) -> bytes | None:
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > MAX_LOGIN_BODY_BYTES:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


@app.middleware("http")
async def require_session(request, call_next):
    path = request.url.path
    if path in {LOGIN_PATH, LOGIN_POST_PATH, LOGOUT_PATH, SSO_PATH, "/api/health"}:
        return await call_next(request)
    token = request.cookies.get(COOKIE_NAME)
    if AUTH_SECRET and token and verify_token(AUTH_SECRET, token):
        return await call_next(request)
    if request.method == "GET" and path in {"/", LOGIN_PATH}:
        return HTMLResponse(render_login(base_path=PUBLIC_BASE_PATH), status_code=200)
    if path.startswith("/api/"):
        return JSONResponse({"detail": "Autenticação necessária"}, status_code=401)
    return RedirectResponse(f"{PUBLIC_BASE_PATH}/", status_code=303)


@app.get("/login")
async def login_page(request: Request):
    token = request.cookies.get(COOKIE_NAME)
    if AUTH_SECRET and token and verify_token(AUTH_SECRET, token):
        return RedirectResponse(f"{PUBLIC_BASE_PATH}/", status_code=303)
    return HTMLResponse(render_login(base_path=PUBLIC_BASE_PATH))


@app.post("/auth/login")
async def login_submit(request: Request):
    key = _client_key(request)
    retry_after = LOGIN_LIMITER.retry_after(key)
    if retry_after:
        minutes = max(1, (retry_after + 59) // 60)
        return HTMLResponse(
            render_login(
                f"Muitas tentativas de login. Tente novamente em {minutes} minuto(s).",
                base_path=PUBLIC_BASE_PATH,
            ),
            status_code=429,
            headers={"Retry-After": str(retry_after)},
        )
    body = await _read_login_body(request)
    if body is None:
        return HTMLResponse(
            render_login("Requisição inválida.", base_path=PUBLIC_BASE_PATH),
            status_code=413,
        )
    raw = body.decode("utf-8", "replace")
    provided = parse_qs(raw).get("password", [""])[0]
    if AUTH_PASSWORD and AUTH_SECRET and check_password(AUTH_PASSWORD, provided):
        LOGIN_LIMITER.reset(key)
        response = RedirectResponse(f"{PUBLIC_BASE_PATH}/", status_code=303)
        response.set_cookie(
            COOKIE_NAME,
            issue_token(AUTH_SECRET),
            max_age=SESSION_TTL_SECONDS,
            path=PUBLIC_BASE_PATH or "/",
            httponly=True,
            secure=True,
            samesite="lax",
        )
        return response
    LOGIN_LIMITER.fail(key)
    return HTMLResponse(
        render_login("Senha inválida. Tente novamente.", base_path=PUBLIC_BASE_PATH),
        status_code=200,
    )


@app.get("/auth/logout")
async def logout():
    response = RedirectResponse(f"{PUBLIC_BASE_PATH}/", status_code=303)
    response.delete_cookie(COOKIE_NAME, path=PUBLIC_BASE_PATH or "/")
    return response


@app.get(SSO_PATH)
async def sso_login(request: Request, token: str = ""):
    """Single sign-on hand-off from Coolify's authenticated sidebar page."""
    token_ok, nonce, expires = verify_sso_token(AUTH_SSO_SECRET or "", token)
    if not (
        AUTH_SSO_SECRET
        and token_ok
        and nonce
        and expires
        and SSO_REPLAY_CACHE.consume(nonce, expires)
    ):
        return HTMLResponse(
            render_login(
                "Link de acesso inválido, expirado ou já utilizado. Entre com a senha do DashDB.",
                base_path=PUBLIC_BASE_PATH,
            ),
            status_code=401,
        )
    if not AUTH_SECRET:
        return JSONResponse({"detail": "Autenticação indisponível"}, status_code=503)
    response = RedirectResponse(f"{PUBLIC_BASE_PATH}/", status_code=303)
    response.headers["Cache-Control"] = "no-store"
    response.set_cookie(
        COOKIE_NAME,
        issue_token(AUTH_SECRET),
        max_age=SESSION_TTL_SECONDS,
        path=PUBLIC_BASE_PATH or "/",
        httponly=True,
        secure=True,
        samesite="lax",
    )
    return response


@app.middleware("http")
async def restrict_network(request, call_next):
    try:
        address = ipaddress.ip_address(request.client.host)
    except ValueError:
        return JSONResponse({"error": "forbidden"}, status_code=403)
    if not any(address in network for network in allowed):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; "
        "worker-src 'self' blob:; frame-ancestors 'self'; form-action 'self'; "
        "base-uri 'none'; object-src 'none'"
    )
    if request.url.path.startswith(("/api/", "/auth/")) or request.url.path == "/login":
        response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/api/sources")
async def sources():
    result = []
    for source_id in SOURCE_SPECS:
        sample = snapshot(source_id)
        descriptor = public_spec(source_id)
        metadata = sample.get("metadata", {})
        for key in ("host", "database", "sourceLabel", "platform", "location"):
            if metadata.get(key):
                descriptor[key] = metadata[key]
        result.append(
            dict(
                **descriptor,
                configured=source_id in collectors,
                collector=sample["collector"],
            )
        )
    return result


@app.get("/api/health")
async def health(request: Request, source: str = "vision"):
    # Detailed health is only for the in-container healthcheck (loopback). The
    # public proxy path gets a minimal status without collector/source details.
    if not (request.client and request.client.host in {"127.0.0.1", "::1"}):
        return JSONResponse({"service": "dashdb", "status": "ok"}, status_code=200)
    if source not in SOURCE_SPECS:
        return JSONResponse({"error": "unknown_source"}, status_code=404)
    sample = snapshot(source)
    return JSONResponse(
        dict(
            service="dashdb",
            source=source,
            configured=source in collectors,
            collector=sample["collector"],
            database=sample["database"],
            collectedAt=sample["collectedAt"],
            lastGoodAt=sample["lastGoodAt"],
            subscribers=len(subscribers[source]),
        ),
        status_code=200 if sample["collector"] == "available" else 503,
    )


@app.get("/api/snapshot")
async def get_snapshot(source: str = "vision"):
    if source not in SOURCE_SPECS:
        return JSONResponse({"error": "unknown_source"}, status_code=404)
    return snapshot(source)


@app.get("/api/events")
async def events(request: Request, source: str = "vision"):
    if source not in SOURCE_SPECS:
        return JSONResponse({"error": "unknown_source"}, status_code=404)
    source_subscribers = subscribers[source]
    if len(source_subscribers) >= 32:
        return JSONResponse({"error": "client_limit"}, status_code=503)
    queue = asyncio.Queue(maxsize=1)
    source_subscribers.add(queue)

    async def stream():
        try:
            yield "retry: 3000\n\n"
            yield "event: snapshot\ndata: " + json.dumps(
                snapshot(source), separators=(",", ":"), allow_nan=False
            ) + "\n\n"
            while not await request.is_disconnected():
                try:
                    sample = await asyncio.wait_for(queue.get(), timeout=5)
                except asyncio.TimeoutError:
                    sample = snapshot(source)
                yield "event: snapshot\ndata: " + json.dumps(
                    sample, separators=(",", ":"), allow_nan=False
                ) + "\n\n"
        finally:
            source_subscribers.discard(queue)

    return StreamingResponse(
        stream(),
        media_type="text/event-stream",
        headers={"X-Accel-Buffering": "no", "Cache-Control": "no-cache, no-transform"},
    )


static = Path(
    os.environ.get("STATIC_DIRECTORY", "/opt/dashdb/current/dist")
)
if static.exists():
    app.mount("/", StaticFiles(directory=static, html=True), name="dashboard")
