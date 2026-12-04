import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from .config import config
from .db import ensure_ready, init_db
from .routers import auth, dashboard, devices, evaluation, events, incidents, lab, locations, ml, notifications, settings

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("sentinelai")


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    if not config.COOKIE_SECURE:
        log.warning("COOKIE_SECURE is off. Fine for localhost; enable it behind HTTPS.")
    yield


app = FastAPI(title="SentinelAI", version="1.0.0", lifespan=lifespan, docs_url="/api/docs", redoc_url=None,
              openapi_url="/api/openapi.json")

for r in (auth, dashboard, events, incidents, devices, locations, notifications, ml, settings, lab, evaluation):
    app.include_router(r.router)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    if request.url.path.startswith("/api/") and request.url.path != "/api/health":
        try:
            ensure_ready()
        except Exception:
            log.exception("database not reachable")
            return JSONResponse({"detail": "The database is not reachable. Check DATABASE_URL.",
                                 "message": "The database is not reachable. Check DATABASE_URL."}, status_code=503)
    resp = await call_next(request)
    h = resp.headers
    h["X-Content-Type-Options"] = "nosniff"
    h["X-Frame-Options"] = "DENY"
    h["Referrer-Policy"] = "same-origin"
    h["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
    if not request.url.path.startswith("/api/docs"):
        h["Content-Security-Policy"] = ("default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                                        "script-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
    if request.url.path.startswith("/api/"):
        h["Cache-Control"] = "no-store"
    if config.COOKIE_SECURE:
        h["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return resp


@app.exception_handler(StarletteHTTPException)
async def http_error(_: Request, exc: StarletteHTTPException):
    detail = exc.detail
    body = detail if isinstance(detail, dict) else {"message": detail}
    return JSONResponse({"detail": body.get("message"), **body}, status_code=exc.status_code, headers=exc.headers)


@app.exception_handler(RequestValidationError)
async def validation_error(_: Request, exc: RequestValidationError):
    fields = {".".join(str(p) for p in e["loc"] if p != "body"): e["msg"] for e in exc.errors()}
    return JSONResponse({"detail": "The request was not valid.", "message": "The request was not valid.", "fields": fields},
                        status_code=422)


@app.exception_handler(Exception)
async def unhandled(_: Request, exc: Exception):
    log.exception("unhandled error")
    return JSONResponse({"detail": "Something went wrong on the server.", "message": "Something went wrong on the server."},
                        status_code=500)


@app.get("/api/health")
def health():
    return {"status": "ok"}


# Serve the built frontend (single-page app) when present.
dist = config.FRONTEND_DIST
if dist.exists():
    app.mount("/assets", StaticFiles(directory=dist / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def spa(path: str):
        if path.startswith("api/"):
            return JSONResponse({"message": "Not found."}, status_code=404)
        f = (dist / path).resolve()
        if path and f.is_file() and dist.resolve() in f.parents:
            return FileResponse(f)
        return FileResponse(dist / "index.html")
