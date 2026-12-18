"""API e interface same-origin para laboratório local, dados fictícios."""

from datetime import datetime, timezone
from pathlib import Path
import re
from fastapi import FastAPI, HTTPException, Request, Query, Path as PathParam
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware
from jinja2 import Environment, FileSystemLoader, select_autoescape
from pydantic import BaseModel, ConfigDict
from typing import Literal, Annotated
from .config import Settings
from .db import DB, csv_report
from .security import token, constant_equal

ROOT = Path(__file__).resolve().parent
env = Environment(loader=FileSystemLoader(ROOT / "templates"), autoescape=select_autoescape(["html"]))
env.filters["utc"] = lambda seconds: datetime.fromtimestamp(seconds, timezone.utc).strftime("%d/%m %H:%M UTC")
JobId = Annotated[int, PathParam(ge=1, le=2147483647)]
COOKIE = "gateway_session"
NONCE = "login_nonce"
CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; "
    "font-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; "
    "base-uri 'none'; form-action 'self'"
)


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: Literal["APPROVED", "REJECTED"]


def create_app(settings=None):
    settings = settings or Settings.from_env()
    db = DB(settings)
    app = FastAPI(title="Secure DataOps Gateway", version="2.0.0", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.db = db
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(settings.allowed_hosts))
    app.mount("/static", StaticFiles(directory=ROOT / "static"), name="static")

    @app.middleware("http")
    async def security_headers(request, call_next):
        if settings.secure_cookie and request.url.scheme != "https":
            response = JSONResponse({"detail": "HTTPS obrigatório neste modo."}, status_code=400)
        elif request.headers.get("content-length", "").isdigit() and int(request.headers["content-length"]) > 65536:
            response = JSONResponse({"detail": "Requisição excede limite."}, status_code=413)
        else:
            response = await call_next(request)
        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
        if settings.secure_cookie and request.url.scheme == "https":
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        return response

    def set_cookie(response, key, value, age):
        response.set_cookie(
            key, value, max_age=age, httponly=True, secure=settings.secure_cookie, samesite="strict", path="/"
        )

    def remove_cookie(response, key):
        response.delete_cookie(key, path="/", httponly=True, samesite="strict", secure=settings.secure_cookie)

    def render(template, **context):
        return HTMLResponse(env.get_template(template).render(**context))

    def login_page(error=None, status=200):
        nonce = token()
        r = render("login.html", nonce=nonce, error=error, tls=settings.secure_cookie)
        r.status_code = status
        set_cookie(r, NONCE, nonce, 300)
        return r

    def actor(request):
        row = db.session(request.cookies.get(COOKIE))
        if not row:
            raise HTTPException(401, "Sessão inválida ou expirada.")
        return row

    def require_admin(user):
        if user["role"] != "admin":
            db.audit("admin_denied", user["username"], "denied")
            raise HTTPException(403, "Operação restrita.")

    def check_origin(request):
        origin = request.headers.get("origin")
        # CSRF token is always required on write; browser origin is additional protection.
        return not origin or constant_equal(origin, str(request.base_url).rstrip("/"))

    def csrf(request, user, supplied):
        if not check_origin(request) or not constant_equal(user["csrf"], supplied):
            db.audit("csrf_rejected", user["username"], "denied")
            raise HTTPException(403, "Token de segurança inválido.")

    def form_type(request):
        if request.headers.get("content-type", "").split(";")[0] != "application/x-www-form-urlencoded":
            raise HTTPException(415, "Formato esperado: formulário.")

    async def fields(request):
        form_type(request)
        form = await request.form(max_fields=12, max_files=0)
        return form

    @app.get("/health")
    def health():
        return {"status": "ok", "mode": "local-demo"}

    @app.get("/login", response_class=HTMLResponse)
    def login(request: Request):
        if db.session(request.cookies.get(COOKIE)):
            return RedirectResponse("/", status_code=303)
        return login_page()

    @app.post("/login")
    async def login_submit(request: Request):
        form = await fields(request)
        nonce = form.get("nonce")
        if not check_origin(request) or not constant_equal(request.cookies.get(NONCE), nonce):
            db.audit("login_csrf_rejected", "anonymous", "denied")
            return login_page("Sessão de formulário inválida. Tente novamente.", 403)
        if db.session(request.cookies.get(COOKIE)):
            return RedirectResponse("/", status_code=303)
        username = str(form.get("username", "")).strip().lower()
        if not re.fullmatch(r"[a-z0-9_-]{1,48}", username):
            username = "invalid-user"
        password = str(form.get("password", ""))
        mfa = str(form.get("mfa", ""))
        sid, status = db.authenticate(username, password, mfa, request.client.host if request.client else "unknown")
        if sid is None:
            return login_page(
                "Credenciais inválidas ou limite temporário de tentativas. Tente novamente mais tarde.", status
            )
        response = RedirectResponse("/", status_code=303)
        set_cookie(response, COOKIE, sid, settings.session_seconds)
        remove_cookie(response, NONCE)
        return response

    @app.post("/logout")
    async def logout(request: Request):
        user = actor(request)
        form = await fields(request)
        csrf(request, user, form.get("csrf"))
        db.logout(request.cookies[COOKIE], user["username"])
        result = RedirectResponse("/login", status_code=303)
        remove_cookie(result, COOKIE)
        return result

    @app.get("/", response_class=HTMLResponse)
    def dashboard(request: Request):
        user = db.session(request.cookies.get(COOKIE))
        if not user:
            return RedirectResponse("/login", status_code=303)
        rows = db.list_jobs(user)
        review = db.list_reviews(user)
        audits = db.audit_rows(15) if user["role"] == "admin" else []
        metrics = {
            "total": len(rows),
            "success": sum(r["state"] == "SUCCESS" for r in rows),
            "issues": sum(r["state"] != "SUCCESS" for r in rows),
            "open": sum(r["state"] == "OPEN" for r in review),
        }
        teams = []
        for team in sorted({r["team"] for r in rows}):
            own = [r for r in rows if r["team"] == team]
            teams.append({"name": team, "ok": sum(r["state"] == "SUCCESS" for r in own), "total": len(own)})
        return render(
            "dashboard.html",
            user=user,
            rows=rows,
            reviews=review,
            audits=audits,
            metrics=metrics,
            teams=teams,
            tls=settings.secure_cookie,
            review_ids={r["job_id"] for r in review},
        )

    @app.post("/reviews/{jid}")
    async def review_ui(jid: JobId, request: Request):
        user = actor(request)
        form = await fields(request)
        csrf(request, user, form.get("csrf"))
        status = db.create_review(user, jid)
        if status != 201:
            raise HTTPException(status, "Solicitação não criada.")
        return RedirectResponse("/", status_code=303)

    @app.post("/reviews/{rid}/resolve")
    async def resolve_ui(rid: str, request: Request):
        user = actor(request)
        require_admin(user)
        form = await fields(request)
        csrf(request, user, form.get("csrf"))
        decision = form.get("decision")
        if decision not in {"APPROVED", "REJECTED"} or not re.fullmatch(r"[A-Za-z0-9]{20,32}", rid):
            raise HTTPException(422, "Decisão ou identificador inválido.")
        status = db.resolve(user, rid, decision)
        if status != 200:
            raise HTTPException(status, "Revisão não alterada.")
        return RedirectResponse("/", status_code=303)

    @app.get("/api/session")
    def session(request: Request):
        user = actor(request)
        return {k: user[k] for k in ("username", "role", "team", "csrf", "expires")}

    @app.get("/api/jobs")
    def get_jobs(request: Request, search: str = Query("", max_length=80)):
        return db.list_jobs(actor(request), search)

    @app.get("/api/jobs/{jid}")
    def get_job(jid: JobId, request: Request):
        user = actor(request)
        result = db.get_job(user, jid)
        if result is None:
            db.audit("access_denied", user["username"], "denied", str(jid)[:64])
            raise HTTPException(404, "Recurso não encontrado.")
        return result

    @app.get("/api/reviews")
    def get_reviews(request: Request):
        return db.list_reviews(actor(request))

    @app.post("/api/jobs/{jid}/review", status_code=201)
    def create_review(jid: JobId, request: Request):
        user = actor(request)
        csrf(request, user, request.headers.get("x-csrf-token"))
        status = db.create_review(user, jid)
        if status != 201:
            raise HTTPException(status, "Solicitação não criada.")
        return {"status": "OPEN", "job_id": jid}

    @app.post("/api/reviews/{rid}/resolve")
    def resolve(rid: str, body: Decision, request: Request):
        user = actor(request)
        csrf(request, user, request.headers.get("x-csrf-token"))
        if not re.fullmatch(r"[A-Za-z0-9]{20,32}", rid):
            raise HTTPException(422, "Identificador inválido.")
        status = db.resolve(user, rid, body.decision)
        if status != 200:
            raise HTTPException(status, "Revisão não alterada.")
        return {"status": body.decision}

    @app.get("/api/audit")
    def audit(request: Request):
        user = actor(request)
        require_admin(user)
        return db.audit_rows()

    @app.get("/api/audit.csv")
    def audit_csv(request: Request):
        user = actor(request)
        require_admin(user)
        return Response(
            csv_report(db.audit_rows()),
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="audit.csv"'},
        )

    return app
