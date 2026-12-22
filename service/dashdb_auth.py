"""Minimal password + signed-cookie gate for the DashDB web interface."""

from __future__ import annotations

import hashlib
import hmac
import html
import json
import os
from pathlib import Path
import secrets
import time

COOKIE_NAME = "dashdb_session"
SESSION_TTL_SECONDS = 7 * 24 * 60 * 60
SSO_TTL_SECONDS = 120
LOGIN_PATH = "/login"
LOGIN_POST_PATH = "/auth/login"
LOGOUT_PATH = "/auth/logout"
SSO_PATH = "/auth/sso"


def auth_file() -> Path:
    configured = os.environ.get("DASHDB_AUTH_FILE")
    if configured:
        return Path(configured)
    return Path(os.environ.get("CREDENTIALS_DIRECTORY", "/etc/dashdb")) / "auth.json"


def load_auth() -> tuple[str, str]:
    data = json.loads(auth_file().read_text(encoding="utf-8"))
    password = str(data.get("password") or "")
    secret = str(data.get("session_secret") or "")
    if not password or not secret:
        raise ValueError("auth.json incompleto")
    return password, secret


def load_sso_secret() -> str | None:
    try:
        data = json.loads(auth_file().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    value = str(data.get("sso_secret") or "")
    return value or None


def check_password(expected: str, provided: str) -> bool:
    return bool(expected) and hmac.compare_digest(
        expected.encode("utf-8"), provided.encode("utf-8")
    )


class LoginRateLimiter:
    """Small in-memory limiter for the single-user direct login fallback.

    Keyed by client IP (the caller supplies the key). Five failures inside
    five minutes lock that key for fifteen minutes. State is intentionally
    process-local: one DashDB worker serves the app.
    """

    def __init__(
        self,
        max_failures: int = 5,
        window_seconds: int = 300,
        lock_seconds: int = 900,
        max_keys: int = 2048,
    ):
        self.max_failures = max_failures
        self.window_seconds = window_seconds
        self.lock_seconds = lock_seconds
        self.max_keys = max_keys
        self._failures: dict[str, list[float]] = {}
        self._locked_until: dict[str, float] = {}

    def _prune(self, now: float) -> None:
        if len(self._failures) + len(self._locked_until) <= self.max_keys:
            return
        self._failures = {
            key: [t for t in times if now - t < self.window_seconds]
            for key, times in self._failures.items()
            if any(now - t < self.window_seconds for t in times)
        }
        self._locked_until = {
            key: until for key, until in self._locked_until.items() if until > now
        }
        # Bound memory even under a flood of unique/spoofed client keys.
        while len(self._failures) + len(self._locked_until) > self.max_keys:
            oldest = next(iter(self._failures), None)
            if oldest is None:
                break
            self._failures.pop(oldest, None)
            self._locked_until.pop(oldest, None)

    def retry_after(self, key: str, now: float | None = None) -> int:
        now = time.time() if now is None else now
        self._prune(now)
        until = self._locked_until.get(key)
        if until is not None:
            if until > now:
                return max(1, int(until - now + 0.999))
            self._locked_until.pop(key, None)
        recent = [t for t in self._failures.get(key, []) if now - t < self.window_seconds]
        self._failures[key] = recent
        if len(recent) >= self.max_failures:
            self._locked_until[key] = now + self.lock_seconds
            return self.lock_seconds
        return 0

    def fail(self, key: str, now: float | None = None) -> None:
        now = time.time() if now is None else now
        recent = [t for t in self._failures.get(key, []) if now - t < self.window_seconds]
        recent.append(now)
        self._failures[key] = recent
        if len(recent) >= self.max_failures:
            self._locked_until[key] = now + self.lock_seconds

    def reset(self, key: str) -> None:
        self._failures.pop(key, None)
        self._locked_until.pop(key, None)


def issue_token(secret: str, now: float | None = None, ttl: int = SESSION_TTL_SECONDS) -> str:
    expires = int((time.time() if now is None else now) + ttl)
    payload = str(expires)
    signature = hmac.new(secret.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}.{signature}"


def verify_token(secret: str, token: str, now: float | None = None) -> bool:
    try:
        payload, signature = token.split(".", 1)
        expires = int(payload)
    except (AttributeError, ValueError):
        return False
    if not secret or expires < (time.time() if now is None else now):
        return False
    expected = hmac.new(secret.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return hmac.compare_digest(signature, expected)


def issue_sso_token(secret: str, now: float | None = None, ttl: int = SSO_TTL_SECONDS) -> str:
    """Create a short-lived, replay-tracked hand-off token: expiry.nonce.signature."""
    expires = str(int((time.time() if now is None else now) + ttl))
    nonce = secrets.token_hex(16)
    payload = f"{expires}.{nonce}"
    signature = hmac.new(secret.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}.{signature}"


def verify_sso_token(
    secret: str, token: str, now: float | None = None
) -> tuple[bool, str | None, int | None]:
    try:
        expires_s, nonce, signature = token.split(".", 2)
        expires = int(expires_s)
    except (AttributeError, ValueError):
        return False, None, None
    if not secret or len(nonce) < 16 or expires < (time.time() if now is None else now):
        return False, None, None
    expected = hmac.new(
        secret.encode(), f"{expires_s}.{nonce}".encode(), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(signature, expected):
        return False, None, None
    return True, nonce, expires


class SsoReplayCache:
    """Consume each SSO nonce once so tokens copied from logs/history cannot be replayed."""

    def __init__(self, max_entries: int = 4096):
        self.max_entries = max_entries
        self._seen: dict[str, int] = {}

    def consume(self, nonce: str, expires: int, now: float | None = None) -> bool:
        now_i = int(time.time() if now is None else now)
        self._seen = {key: exp for key, exp in self._seen.items() if exp >= now_i}
        if nonce in self._seen:
            return False
        if len(self._seen) >= self.max_entries:
            # Evict the entry that expires earliest; tokens live only ~120 s.
            oldest = min(self._seen, key=self._seen.get)
            self._seen.pop(oldest, None)
        self._seen[nonce] = max(expires, now_i + 1)
        return True


def render_login(error: str | None = None, base_path: str = "/dashdb") -> str:
    base = "/" + base_path.strip("/") if base_path.strip("/") else ""
    error_html = (
        f'<div class="error">{html.escape(error)}</div>' if error else ""
    )
    return f"""<!doctype html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="theme-color" content="#050816">
  <title>DashDB · Acesso</title>
  <style>
    :root {{ color-scheme: dark; --blue:#326BFF; --cyan:#25DBFF; --magenta:#D946EF; --muted:#9fb0d0; }}
    * {{ box-sizing: border-box; }}
    body {{ margin:0; min-height:100vh; display:grid; place-items:center; font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
      background: radial-gradient(900px 520px at 18% 5%, #162155 0%, #0a1030 38%, #050816 72%, #03050f 100%); color:#eef4ff; }}
    .grid {{ position:fixed; inset:0; background-image:linear-gradient(rgba(50,107,255,.08) 1px,transparent 1px),linear-gradient(90deg,rgba(50,107,255,.08) 1px,transparent 1px); background-size:44px 44px; pointer-events:none; mask-image:radial-gradient(circle at 50% 40%,#000 20%,transparent 78%); }}
    .card {{ position:relative; width:min(440px,calc(100vw - 36px)); padding:38px 34px 30px; border-radius:22px; border:1px solid rgba(37,219,255,.28);
      background:linear-gradient(155deg,rgba(13,22,58,.92),rgba(5,9,26,.96)); box-shadow:0 0 0 1px rgba(50,107,255,.16),0 28px 90px rgba(0,0,0,.55),0 0 70px rgba(50,107,255,.14); }}
    .eyebrow {{ font-size:11px; letter-spacing:.28em; color:#7de9ff; text-transform:uppercase; }}
    h1 {{ margin:12px 0 6px; font-size:29px; letter-spacing:.06em; font-weight:700; background:linear-gradient(90deg,#fff,#7ee7ff 55%,#c58bff); -webkit-background-clip:text; background-clip:text; color:transparent; }}
    p {{ margin:0 0 22px; color:var(--muted); font-size:13px; line-height:1.55; }}
    label {{ display:block; font-size:11px; letter-spacing:.16em; color:#9cc9ff; text-transform:uppercase; margin-bottom:8px; }}
    input {{ width:100%; padding:14px 15px; border-radius:12px; border:1px solid rgba(120,160,255,.35); background:#070d22; color:#fff; font:inherit; outline:none; }}
    input:focus {{ border-color:var(--cyan); box-shadow:0 0 0 3px rgba(37,219,255,.14); }}
    button {{ width:100%; margin-top:18px; padding:14px; border:0; border-radius:12px; cursor:pointer; font:inherit; font-weight:700; letter-spacing:.12em; color:#03111d;
      background:linear-gradient(90deg,var(--cyan),var(--blue) 55%,var(--magenta)); box-shadow:0 10px 32px rgba(50,107,255,.35); }}
    button:hover {{ filter:brightness(1.08); }}
    .error {{ margin:0 0 16px; padding:10px 12px; border-radius:10px; color:#ffd1dc; background:rgba(255,60,100,.12); border:1px solid rgba(255,60,100,.35); font-size:12px; }}
    .foot {{ margin-top:20px; display:flex; justify-content:space-between; gap:12px; color:#7182a8; font-size:10px; letter-spacing:.08em; text-transform:uppercase; }}
    a {{ color:#8adfff; text-decoration:none; }}
  </style>
</head>
<body>
  <div class="grid" aria-hidden="true"></div>
  <main class="card">
    <div class="eyebrow">Barden Cloud · Observabilidade</div>
    <h1>DASHDB</h1>
    <p>Monitoramento técnico dos bancos PostgreSQL/Supabase da Barden. Informe a senha do DashDB (24 caracteres, arquivo <code>access.txt</code>). <strong>Não é a senha de login do Coolify.</strong></p>
    {error_html}
    <form method="post" action="{base}/auth/login" autocomplete="off">
      <label for="password">Senha do DashDB</label>
      <input id="password" name="password" type="password" required autofocus autocomplete="off" autocapitalize="off" spellcheck="false" data-lpignore="true" data-1p-ignore="true" placeholder="••••••••••••">
      <button type="submit">ENTRAR</button>
    </form>
    <div class="foot"><span>Barden Cloud</span><a href="{base}/">DashDB</a></div>
  </main>
</body>
</html>"""
