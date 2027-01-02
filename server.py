"""Standalone GMN Bot Web Management Panel (aiohttp, read-only SQLite snapshots, secret redaction)."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from aiohttp import web

import collectors
import protected_routes
from napcat_login import NapCatSessionManager
from qqmusic_login import QQMusicQRManager

PANEL_DIR = Path(__file__).resolve().parent
STATIC_DIR = PANEL_DIR / 'static'
SESSION_COOKIE = 'gmn_panel_session'
SESSION_TTL_SECONDS = 7 * 24 * 3600
MAX_LOGIN_FAILS = 8
LOGIN_WINDOW_SECONDS = 300
MAX_TRACKED_IPS = 1024
MAX_REVOKED_SESSIONS = 2048
MAX_AUTH_JSON_BYTES = 4096

ALLOWED_STATIC = {
    'index.html': ('text/html; charset=utf-8', STATIC_DIR / 'index.html'),
    'style.css': ('text/css; charset=utf-8', STATIC_DIR / 'style.css'),
    'app.js': ('application/javascript; charset=utf-8', STATIC_DIR / 'app.js'),
}

QQ_MGR_KEY = web.AppKey('qq_mgr', QQMusicQRManager)
NAPCAT_MGR_KEY = web.AppKey('napcat_mgr', NapCatSessionManager)


class SessionSigner:
    def __init__(self, secret_key: str) -> None:
        self._key = secret_key.encode('utf-8')
        self._revoked: dict[str, int] = {}

    def _prune_revoked(self, now: int) -> None:
        expired = [jti for jti, exp in self._revoked.items() if exp < now]
        for jti in expired:
            self._revoked.pop(jti, None)
        if len(self._revoked) >= MAX_REVOKED_SESSIONS:
            # Discard all sessions rather than revalidate an unexpired revoked cookie.
            self._key = secrets.token_bytes(32)
            self._revoked.clear()

    def create(self) -> tuple[str, str]:
        csrf = secrets.token_urlsafe(24)
        jti = secrets.token_hex(16)
        payload = json.dumps(
            {'exp': int(time.time()) + SESSION_TTL_SECONDS, 'csrf': csrf, 'jti': jti},
            separators=(',', ':'),
        )
        raw = base64.urlsafe_b64encode(payload.encode('utf-8')).decode('ascii')
        sig = hmac.new(self._key, raw.encode('ascii'), hashlib.sha256).hexdigest()
        return f'{raw}.{sig}', csrf

    def revoke(self, token: str | None) -> None:
        data = self.verify(token)
        if not data:
            return
        jti = str(data.get('jti') or '')
        exp = int(data.get('exp', 0))
        now = int(time.time())
        if jti and exp >= now:
            self._prune_revoked(now)
            self._revoked[jti] = exp

    def verify(self, token: str | None) -> dict[str, Any] | None:
        if not token or len(token) > 4096 or '.' not in token:
            return None
        raw, sig = token.rsplit('.', 1)
        if not raw.isascii() or not sig.isascii():
            return None
        expected = hmac.new(self._key, raw.encode('ascii'), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        try:
            data = json.loads(base64.urlsafe_b64decode(raw.encode('ascii')).decode('utf-8'))
        except Exception:
            return None
        now = int(time.time())
        if not isinstance(data, dict) or int(data.get('exp', 0)) < now:
            return None
        jti = str(data.get('jti') or '')
        if jti and self._revoked.get(jti, 0) >= now:
            return None
        return data


class LoginRateLimiter:
    def __init__(self) -> None:
        self._fails: dict[str, deque[float]] = defaultdict(deque)

    def _prune(self, ip: str, now: float) -> deque[float]:
        q = self._fails.get(ip)
        if q is None:
            return deque()
        while q and now - q[0] > LOGIN_WINDOW_SECONDS:
            q.popleft()
        if not q:
            self._fails.pop(ip, None)
        return q

    def _sweep(self, now: float) -> None:
        for ip in list(self._fails.keys()):
            self._prune(ip, now)
        while len(self._fails) >= MAX_TRACKED_IPS:
            self._fails.pop(next(iter(self._fails)))

    def is_blocked(self, ip: str) -> bool:
        return len(self._prune(ip, time.monotonic())) >= MAX_LOGIN_FAILS

    def record_failure(self, ip: str) -> None:
        now = time.monotonic()
        if ip not in self._fails and len(self._fails) >= MAX_TRACKED_IPS:
            self._sweep(now)
        q = self._fails[ip]
        while q and now - q[0] > LOGIN_WINDOW_SECONDS:
            q.popleft()
        q.append(now)

    def reset(self, ip: str) -> None:
        self._fails.pop(ip, None)


def _password_matches(supplied: str, expected: str) -> bool:
    """Constant-time password check safe for arbitrary Unicode and independent of secret length."""
    supplied_digest = hashlib.sha256(supplied.encode('utf-8', errors='surrogatepass')).digest()
    expected_digest = hashlib.sha256(expected.encode('utf-8', errors='surrogatepass')).digest()
    return hmac.compare_digest(supplied_digest, expected_digest)


def _client_ip(request: web.Request) -> str:
    return request.remote or 'unknown'


def _is_https_request(request: web.Request) -> bool:
    if request.scheme == 'https':
        return True
    proto = request.headers.get('X-Forwarded-Proto', '').split(',')[0].strip().lower()
    return (request.remote in {'127.0.0.1', '::1'}) and proto == 'https'


def _safe_https_url(raw: str | None) -> str:
    value = (raw or '').strip()
    if not value or len(value) > 256 or re.search(r'[\x00-\x20\x7f\\"\'<>]', value):
        return ''
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        return ''
    if port is not None and not (1 <= port <= 65535):
        return ''
    host = parts.hostname or ''
    if parts.scheme != 'https' or not host or parts.username is not None or parts.password is not None:
        return ''
    if host.startswith('.') or host.endswith('.'):
        return ''
    labels = host.split('.')
    if any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', lbl, re.IGNORECASE) for lbl in labels):
        return ''
    return value


def create_app(
    *,
    password: str | None = None,
    session_secret: str | None = None,
    bot_dir: Path | None = None,
    qr_manager: QQMusicQRManager | None = None,
    napcat_manager: NapCatSessionManager | None = None,
) -> web.Application:
    panel_password = password if password is not None else os.environ.get('GMN_PANEL_PASSWORD', '')
    if not panel_password:
        raise RuntimeError('GMN_PANEL_PASSWORD must be configured before starting GMN Panel')
    panel_secret = session_secret or os.environ.get('GMN_PANEL_SECRET') or secrets.token_hex(32)
    signer = SessionSigner(panel_secret)
    limiter = LoginRateLimiter()
    resolved_bot_dir = bot_dir or collectors.BOT_DIR
    qq_mgr = qr_manager or QQMusicQRManager()
    napcat_mgr = napcat_manager or NapCatSessionManager()
    ssh_url = _safe_https_url(os.environ.get('GMN_PANEL_SSH_URL', ''))

    def _auth_context(request: web.Request) -> tuple[bool, str | None, bool]:
        """Returns (authenticated, csrf_token, is_bearer)."""
        auth_header = request.headers.get('Authorization', '')
        if auth_header.startswith('Bearer '):
            supplied = auth_header[7:].strip()
            if supplied and len(supplied) <= 1024 and _password_matches(supplied, panel_password):
                return True, None, True
        cookie = request.cookies.get(SESSION_COOKIE)
        session = signer.verify(cookie)
        if session:
            return True, str(session.get('csrf') or ''), False
        return False, None, False

    @web.middleware
    async def security_middleware(request: web.Request, handler):
        resp: web.StreamResponse | None = None
        if request.path.startswith('/api/') and request.path not in {'/api/auth/status', '/api/auth/login', '/api/auth/logout'}:
            authed, csrf_token, is_bearer = _auth_context(request)
            if not authed:
                resp = web.json_response(
                    {'error': 'unauthorized', 'message': 'Please sign in to the management panel first'},
                    status=401,
                )
            elif request.method not in {'GET', 'HEAD', 'OPTIONS'} and not is_bearer:
                header_csrf = request.headers.get('X-CSRF-Token', '')
                if (not csrf_token or not header_csrf.isascii()
                        or len(request.headers.getall('X-CSRF-Token', [])) != 1
                        or not hmac.compare_digest(header_csrf, csrf_token)):
                    resp = web.json_response(
                        {'error': 'csrf_invalid', 'message': 'CSRF token validation failed; reload the page and try again'},
                        status=403,
                    )
        if resp is None:
            resp = await handler(request)
        resp.headers['X-Content-Type-Options'] = 'nosniff'
        resp.headers['X-Frame-Options'] = 'DENY'
        resp.headers['Referrer-Policy'] = 'no-referrer'
        resp.headers['Content-Security-Policy'] = (
            "default-src 'self'; img-src 'self' data: blob:; "
            "style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'"
        )
        if request.path.startswith('/api/'):
            resp.headers['Cache-Control'] = 'no-store'
        return resp

    app = web.Application(middlewares=[security_middleware])
    app[QQ_MGR_KEY] = qq_mgr
    app[NAPCAT_MGR_KEY] = napcat_mgr

    async def index(request: web.Request) -> web.StreamResponse:
        ctype, path = ALLOWED_STATIC['index.html']
        return web.Response(body=path.read_bytes(), headers={'Content-Type': ctype, 'Cache-Control': 'no-cache'})

    async def static_asset(request: web.Request) -> web.StreamResponse:
        name = request.match_info['name']
        entry = ALLOWED_STATIC.get(name)
        if not entry or not entry[1].is_file():
            raise web.HTTPNotFound()
        ctype, path = entry
        return web.Response(body=path.read_bytes(), headers={'Content-Type': ctype, 'Cache-Control': 'no-cache'})

    async def auth_status(request: web.Request) -> web.Response:
        authed, csrf_token, _ = _auth_context(request)
        body: dict[str, Any] = {'authenticated': authed}
        if authed and csrf_token:
            body['csrf_token'] = csrf_token
        if authed and ssh_url:
            body['ssh_url'] = ssh_url
        return web.json_response(body)

    async def small_body(request):
        data = bytearray()
        async for chunk in request.content.iter_chunked(MAX_AUTH_JSON_BYTES + 1):
            data.extend(chunk)
            if len(data) > MAX_AUTH_JSON_BYTES:
                break
        return data

    async def auth_login(request: web.Request) -> web.Response:
        ip = _client_ip(request)
        if ip and limiter.is_blocked(ip):
            return web.json_response(
                {'error': 'rate_limited', 'message': 'Too many failed sign-in attempts; try again in 5 minutes'},
                status=429,
            )
        if request.content_length is not None and request.content_length > MAX_AUTH_JSON_BYTES:
            return web.json_response({'error': 'bad_request', 'message': 'Request body too large'}, status=413)
        try:
            raw_body = await small_body(request)
            if len(raw_body) > MAX_AUTH_JSON_BYTES:
                return web.json_response({'error': 'bad_request', 'message': 'Request body too large'}, status=413)
            data = json.loads(raw_body.decode('utf-8'))
        except Exception:
            return web.json_response({'error': 'bad_request', 'message': 'Malformed JSON request'}, status=400)
        raw_pwd = data.get('password') if isinstance(data, dict) else None
        supplied = raw_pwd if isinstance(raw_pwd, str) else ''
        if not supplied or len(supplied) > 1024 or not _password_matches(supplied, panel_password):
            limiter.record_failure(ip)
            return web.json_response({'error': 'invalid_password', 'message': 'Invalid panel password'}, status=401)
        limiter.reset(ip)
        cookie_val, csrf = signer.create()
        body: dict[str, Any] = {'ok': True, 'csrf_token': csrf}
        if ssh_url:
            body['ssh_url'] = ssh_url
        resp = web.json_response(body)
        resp.set_cookie(
            SESSION_COOKIE,
            cookie_val,
            max_age=SESSION_TTL_SECONDS,
            httponly=True,
            secure=_is_https_request(request),
            samesite='Strict',
            path='/',
        )
        return resp

    async def auth_logout(request: web.Request) -> web.Response:
        cookie = request.cookies.get(SESSION_COOKIE)
        session = signer.verify(cookie)
        if session:
            csrf_token = str(session.get('csrf') or '')
            header_csrf = request.headers.get('X-CSRF-Token', '')
            if (csrf_token and header_csrf.isascii()
                    and len(request.headers.getall('X-CSRF-Token', [])) == 1
                    and hmac.compare_digest(header_csrf, csrf_token)):
                signer.revoke(cookie)
            else:
                return web.json_response(
                    {'error': 'csrf_invalid', 'message': 'CSRF token validation failed; reload the page and try again'},
                    status=403,
                )
        resp = web.json_response({'ok': True})
        resp.del_cookie(
            SESSION_COOKIE,
            path='/',
            httponly=True,
            secure=_is_https_request(request),
            samesite='Strict',
        )
        return resp

    async def api_overview(request: web.Request) -> web.Response:
        host_task = asyncio.to_thread(collectors.collect_host_metrics)
        net_task = collectors.collect_network()
        svc_task = collectors.collect_services()
        docker_task = collectors.collect_docker()
        napcat_task = collectors.collect_napcat_status()
        food_task = asyncio.to_thread(collectors.collect_food_map_summary)
        backup_task = asyncio.to_thread(collectors.collect_backup_and_report, resolved_bot_dir)
        qq_task = asyncio.to_thread(qq_mgr.get_status)
        ha_task = collectors.collect_home_assistant()
        napcat_session_task = napcat_mgr.get_status()
        (
            host,
            network,
            services,
            docker,
            napcat,
            food_map,
            backup_report,
            qqmusic,
            home_assistant,
            napcat_session,
        ) = await asyncio.gather(
            host_task,
            net_task,
            svc_task,
            docker_task,
            napcat_task,
            food_task,
            backup_task,
            qq_task,
            ha_task,
            napcat_session_task,
        )
        return web.json_response({
            'host': host,
            'network': network,
            'services': services,
            'docker': docker,
            'napcat': napcat,
            'napcat_session': napcat_session,
            'food_map': food_map,
            'backup_report': backup_report,
            'qqmusic': qqmusic,
            'home_assistant': home_assistant,
        })

    async def api_autonomy(request: web.Request) -> web.Response:
        data = await asyncio.to_thread(collectors.collect_autonomy_and_usage, resolved_bot_dir)
        return web.json_response(data)

    async def api_autonomy_diagnostics(request: web.Request) -> web.Response:
        data = await asyncio.to_thread(collectors.collect_autonomy_diagnostics, resolved_bot_dir)
        return web.json_response(data)

    async def api_model_routes(request: web.Request) -> web.Response:
        window = collectors.clamp_model_route_lines(request.query.get('lines'))
        data = await collectors.collect_model_routes(lines=window)
        return web.json_response(data)

    async def api_voice_bridge(request: web.Request) -> web.Response:
        window = collectors.clamp_voice_bridge_lines(request.query.get('lines'))
        data = await collectors.collect_voice_bridge(lines=window)
        return web.json_response(data)

    async def api_config(request: web.Request) -> web.Response:
        data = await asyncio.to_thread(collectors.collect_config_summary, resolved_bot_dir)
        return web.json_response(data)

    async def api_activity(request: web.Request) -> web.Response:
        # Count known log markers on the host. Never send log strings to this card.
        rc, output, _ = await collectors._run_cmd(
            'journalctl', '-u', 'gmn-bot.service', '-n', '400', '--no-pager', '-o', 'cat',
            timeout=6.0,
        )
        if rc != 0:
            return web.json_response({'error': 'journal_unavailable'}, status=503)
        lines = [line for line in output.splitlines() if line and not line.startswith('-- ')]
        markers = {
            'vision': '[Vision answer]', 'vision_failed': '[Vision candidate failed]',
            'ocr': '[Vision fallback] local OCR', 'sent': '[TTS sent]',
            'unconfirmed': '[TTS unconfirmed]', 'unavailable': '[TTS unavailable]',
        }
        counts = {key: sum(line.startswith(tag) for line in lines) for key, tag in markers.items()}
        for verdict in ('allow', 'skip'):
            counts[verdict] = sum(
                line.startswith('[Decision chime]:') and line.rstrip().endswith('-> ' + verdict)
                for line in lines
            )
        return web.json_response({'sample': len(lines), 'counts': counts})

    async def api_logs(request: web.Request) -> web.Response:
        unit_key = request.query.get('unit', 'gmn-bot')
        raw_lines = request.query.get('lines', '120')
        query = request.query.get('q', '')
        try:
            lines = int(raw_lines)
        except ValueError:
            lines = 120
        try:
            data = await collectors.collect_logs(unit_key, lines=lines, query=query)
        except ValueError:
            return web.json_response({'error': 'invalid_unit', 'message': 'Unsupported log unit'}, status=400)
        return web.json_response(data)

    async def api_service_restart(request: web.Request) -> web.Response:
        unit = request.match_info['unit']
        if unit not in collectors.RESTARTABLE_UNITS:
            return web.json_response(
                {'error': 'forbidden_unit', 'message': 'Service restart is not permitted from the panel'},
                status=403,
            )
        res = await collectors.restart_service(unit)
        return web.json_response(res, status=200 if res['ok'] else 500)

    async def api_qq_status(request: web.Request) -> web.Response:
        data = await asyncio.to_thread(qq_mgr.get_status)
        return web.json_response(data)

    async def api_qq_check(request: web.Request) -> web.Response:
        res = await asyncio.to_thread(qq_mgr.check_login_live)
        status = await asyncio.to_thread(qq_mgr.get_status)
        return web.json_response({'check': res, 'status': status})

    async def api_qq_qr_start(request: web.Request) -> web.Response:
        mode = 'qq'
        if request.content_length is None or request.content_length <= MAX_AUTH_JSON_BYTES:
            try:
                raw_body = await small_body(request)
                if raw_body and len(raw_body) <= MAX_AUTH_JSON_BYTES:
                    body = json.loads(raw_body.decode('utf-8'))
                    if isinstance(body, dict) and body.get('mode') in {'qq', 'wechat'}:
                        mode = body['mode']
            except Exception:
                pass
        res = await asyncio.to_thread(qq_mgr.start_qr, mode)
        return web.json_response(res)

    async def api_qq_qr_switch(request: web.Request) -> web.Response:
        mode = 'qq'
        if request.content_length is None or request.content_length <= MAX_AUTH_JSON_BYTES:
            try:
                raw_body = await small_body(request)
                if raw_body and len(raw_body) <= MAX_AUTH_JSON_BYTES:
                    body = json.loads(raw_body.decode('utf-8'))
                    if isinstance(body, dict) and body.get('mode') in {'qq', 'wechat'}:
                        mode = body['mode']
            except Exception:
                pass
        res = await asyncio.to_thread(qq_mgr.switch_mode, mode)
        return web.json_response(res, status=200 if res.get('ok') else 409)

    async def api_qq_qr_stop(request: web.Request) -> web.Response:
        res = await asyncio.to_thread(qq_mgr.stop_qr)
        return web.json_response(res)

    async def api_qq_qr_image(request: web.Request) -> web.StreamResponse:
        png = qq_mgr.get_qr_png()
        if not png:
            return web.Response(status=204)
        return web.Response(body=png, headers={'Content-Type': 'image/png', 'Cache-Control': 'no-store'})

    async def _read_optional_json(request: web.Request) -> tuple[dict[str, Any] | None, web.Response | None]:
        if request.content_length is not None and request.content_length > MAX_AUTH_JSON_BYTES:
            return None, web.json_response({'error': 'bad_request', 'message': 'Request body too large'}, status=413)
        raw_body = await small_body(request)
        if len(raw_body) > MAX_AUTH_JSON_BYTES:
            return None, web.json_response({'error': 'bad_request', 'message': 'Request body too large'}, status=413)
        if not raw_body.strip():
            return {}, None
        try:
            parsed = json.loads(raw_body.decode('utf-8'))
        except Exception:
            return None, web.json_response({'error': 'bad_request', 'message': 'Malformed JSON request'}, status=400)
        if not isinstance(parsed, dict):
            return None, web.json_response({'error': 'bad_request', 'message': 'JSON object expected'}, status=400)
        return parsed, None

    async def api_napcat_status(request: web.Request) -> web.Response:
        data = await napcat_mgr.get_status()
        return web.json_response(data)

    async def api_napcat_qr_image(request: web.Request) -> web.StreamResponse:
        png = await napcat_mgr.get_qr_png()
        if not png:
            return web.Response(status=204)
        return web.Response(body=png, headers={'Content-Type': 'image/png', 'Cache-Control': 'no-store'})

    async def api_napcat_reconnect(request: web.Request) -> web.Response:
        body, err_resp = await _read_optional_json(request)
        if err_resp is not None:
            return err_resp
        force = bool((body or {}).get('force', False))
        res = await napcat_mgr.trigger_reconnect(force=force)
        return web.json_response(res, status=int(res.get('status_code', 200)))

    async def api_napcat_qr_refresh(request: web.Request) -> web.Response:
        body, err_resp = await _read_optional_json(request)
        if err_resp is not None:
            return err_resp
        force_relogin = bool((body or {}).get('force_relogin', False))
        res = await napcat_mgr.refresh_qr(force_relogin=force_relogin)
        return web.json_response(res, status=int(res.get('status_code', 200)))

    async def api_napcat_watchdog_unlock(request: web.Request) -> web.Response:
        res = await napcat_mgr.unlock_watchdog()
        return web.json_response(res, status=int(res.get('status_code', 200)))

    async def on_startup(application: web.Application) -> None:
        napcat_mgr.start_watchdog()

    async def on_shutdown(application: web.Application) -> None:
        await napcat_mgr.stop_watchdog()
        await asyncio.to_thread(qq_mgr.stop_qr)

    app.on_startup.append(on_startup)
    app.on_shutdown.append(on_shutdown)

    app.router.add_get('/', index)
    app.router.add_get('/static/{name}', static_asset)
    app.router.add_get('/api/auth/status', auth_status)
    app.router.add_post('/api/auth/login', auth_login)
    app.router.add_post('/api/auth/logout', auth_logout)
    app.router.add_get('/api/overview', api_overview)
    app.router.add_get('/api/autonomy', api_autonomy)
    app.router.add_get('/api/autonomy/diagnostics', api_autonomy_diagnostics)
    app.router.add_get('/api/model-routes', api_model_routes)
    app.router.add_get('/api/voice-bridge', api_voice_bridge)
    app.router.add_get('/api/config', api_config)
    app.router.add_get('/api/activity', api_activity)
    app.router.add_get('/api/logs', api_logs)
    app.router.add_post('/api/services/{unit}/restart', api_service_restart)
    app.router.add_get('/api/qq/status', api_napcat_status)
    app.router.add_get('/api/qq/qr/image', api_napcat_qr_image)
    app.router.add_post('/api/qq/reconnect', api_napcat_reconnect)
    app.router.add_post('/api/qq/qr/refresh', api_napcat_qr_refresh)
    app.router.add_post('/api/qq/watchdog/unlock', api_napcat_watchdog_unlock)
    app.router.add_get('/api/qqmusic/status', api_qq_status)
    app.router.add_post('/api/qqmusic/check', api_qq_check)
    app.router.add_post('/api/qqmusic/qr/start', api_qq_qr_start)
    app.router.add_post('/api/qqmusic/qr/switch', api_qq_qr_switch)
    app.router.add_post('/api/qqmusic/qr/stop', api_qq_qr_stop)
    app.router.add_get('/api/qqmusic/qr/image', api_qq_qr_image)
    protected_routes.install(app)
    return app


def main() -> None:
    bind = os.environ.get('GMN_PANEL_BIND', '127.0.0.1')
    port = int(os.environ.get('GMN_PANEL_PORT', '8790'))
    if os.getenv('GMN_ACCESS_ISSUER') and bind not in ('127.0.0.1', '::1'):
        raise RuntimeError('Access-protected deployments require a loopback bind')
    app = create_app()
    print(f'[GMN Panel] Listening on http://{bind}:{port}', flush=True)
    web.run_app(app, host=bind, port=port, print=None)


if __name__ == '__main__':
    main()
