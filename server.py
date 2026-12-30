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
from qqmusic_login import QQMusicQRManager

PANEL_DIR = Path(__file__).resolve().parent
STATIC_DIR = PANEL_DIR / 'static'
SESSION_COOKIE = 'gmn_panel_session'
SESSION_TTL_SECONDS = 7 * 24 * 3600
MAX_LOGIN_FAILS = 8
LOGIN_WINDOW_SECONDS = 300

ALLOWED_STATIC = {
    'index.html': ('text/html; charset=utf-8', STATIC_DIR / 'index.html'),
    'style.css': ('text/css; charset=utf-8', STATIC_DIR / 'style.css'),
    'app.js': ('application/javascript; charset=utf-8', STATIC_DIR / 'app.js'),
}

QQ_MGR_KEY = web.AppKey('qq_mgr', QQMusicQRManager)


class SessionSigner:
    def __init__(self, secret_key: str) -> None:
        self._key = secret_key.encode('utf-8')

    def create(self) -> tuple[str, str]:
        csrf = secrets.token_urlsafe(24)
        payload = json.dumps({'exp': int(time.time()) + SESSION_TTL_SECONDS, 'csrf': csrf}, separators=(',', ':'))
        raw = base64.urlsafe_b64encode(payload.encode('utf-8')).decode('ascii')
        sig = hmac.new(self._key, raw.encode('ascii'), hashlib.sha256).hexdigest()
        return f'{raw}.{sig}', csrf

    def verify(self, token: str | None) -> dict[str, Any] | None:
        if not token or '.' not in token:
            return None
        raw, sig = token.rsplit('.', 1)
        expected = hmac.new(self._key, raw.encode('ascii'), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        try:
            data = json.loads(base64.urlsafe_b64decode(raw.encode('ascii')).decode('utf-8'))
        except Exception:
            return None
        if not isinstance(data, dict) or int(data.get('exp', 0)) < int(time.time()):
            return None
        return data


class LoginRateLimiter:
    def __init__(self) -> None:
        self._fails: dict[str, deque[float]] = defaultdict(deque)

    def _prune(self, ip: str, now: float) -> deque[float]:
        q = self._fails[ip]
        while q and now - q[0] > LOGIN_WINDOW_SECONDS:
            q.popleft()
        return q

    def is_blocked(self, ip: str) -> bool:
        return len(self._prune(ip, time.monotonic())) >= MAX_LOGIN_FAILS

    def record_failure(self, ip: str) -> None:
        now = time.monotonic()
        q = self._prune(ip, now)
        q.append(now)

    def reset(self, ip: str) -> None:
        self._fails.pop(ip, None)


def _client_ip(request: web.Request) -> str:
    return request.remote or 'unknown'


def _is_https_request(request: web.Request) -> bool:
    if request.scheme == 'https':
        return True
    proto = request.headers.get('X-Forwarded-Proto', '').split(',')[0].strip().lower()
    return (request.remote in {'127.0.0.1', '::1'}) and proto == 'https'


def _safe_https_url(raw: str | None) -> str:
    value = (raw or '').strip()
    if not value or len(value) > 256 or re.search(r'[\s\\"\'<>]', value):
        return ''
    parts = urlsplit(value)
    if parts.scheme != 'https' or not parts.hostname or parts.username is not None or parts.password is not None:
        return ''
    if not re.fullmatch(r'[a-z0-9.-]+', parts.hostname, re.IGNORECASE):
        return ''
    return value


def create_app(
    *,
    password: str | None = None,
    session_secret: str | None = None,
    bot_dir: Path | None = None,
    qr_manager: QQMusicQRManager | None = None,
) -> web.Application:
    panel_password = password if password is not None else os.environ.get('GMN_PANEL_PASSWORD', '')
    if not panel_password:
        raise RuntimeError('GMN_PANEL_PASSWORD must be configured before starting GMN Panel')
    panel_secret = session_secret or os.environ.get('GMN_PANEL_SECRET') or secrets.token_hex(32)
    signer = SessionSigner(panel_secret)
    limiter = LoginRateLimiter()
    resolved_bot_dir = bot_dir or collectors.BOT_DIR
    qq_mgr = qr_manager or QQMusicQRManager()
    ssh_url = _safe_https_url(os.environ.get('GMN_PANEL_SSH_URL', ''))

    def _auth_context(request: web.Request) -> tuple[bool, str | None, bool]:
        """Returns (authenticated, csrf_token, is_bearer)."""
        auth_header = request.headers.get('Authorization', '')
        if auth_header.startswith('Bearer '):
            supplied = auth_header[7:].strip()
            if supplied and hmac.compare_digest(supplied.encode(), panel_password.encode()):
                return True, None, True
        cookie = request.cookies.get(SESSION_COOKIE)
        session = signer.verify(cookie)
        if session:
            return True, str(session.get('csrf') or ''), False
        return False, None, False

    @web.middleware
    async def security_middleware(request: web.Request, handler):
        if request.path.startswith('/api/') and request.path not in {'/api/auth/status', '/api/auth/login', '/api/auth/logout'}:
            authed, csrf_token, is_bearer = _auth_context(request)
            if not authed:
                return web.json_response(
                    {'error': 'unauthorized', 'message': 'Please sign in to the management panel first'},
                    status=401,
                )
            if request.method not in {'GET', 'HEAD', 'OPTIONS'} and not is_bearer:
                header_csrf = request.headers.get('X-CSRF-Token', '')
                if (not csrf_token or not header_csrf.isascii()
                        or len(request.headers.getall('X-CSRF-Token', [])) != 1
                        or not hmac.compare_digest(header_csrf, csrf_token)):
                    return web.json_response(
                        {'error': 'csrf_invalid', 'message': 'CSRF token validation failed; reload the page and try again'},
                        status=403,
                    )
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

    async def auth_login(request: web.Request) -> web.Response:
        ip = _client_ip(request)
        if limiter.is_blocked(ip):
            return web.json_response(
                {'error': 'rate_limited', 'message': 'Too many failed sign-in attempts; try again in 5 minutes'},
                status=429,
            )
        try:
            data = await request.json()
        except Exception:
            return web.json_response({'error': 'bad_request', 'message': 'Malformed JSON request'}, status=400)
        supplied = str(data.get('password') or '') if isinstance(data, dict) else ''
        if not supplied or not hmac.compare_digest(supplied, panel_password):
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
        resp = web.json_response({'ok': True})
        resp.del_cookie(SESSION_COOKIE, path='/')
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
        host, network, services, docker, napcat, food_map, backup_report, qqmusic, home_assistant = await asyncio.gather(
            host_task, net_task, svc_task, docker_task, napcat_task, food_task, backup_task, qq_task, ha_task
        )
        return web.json_response({
            'host': host,
            'network': network,
            'services': services,
            'docker': docker,
            'napcat': napcat,
            'food_map': food_map,
            'backup_report': backup_report,
            'qqmusic': qqmusic,
            'home_assistant': home_assistant,
        })

    async def api_autonomy(request: web.Request) -> web.Response:
        data = await asyncio.to_thread(collectors.collect_autonomy_and_usage, resolved_bot_dir)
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
        try:
            body = await request.json()
            if isinstance(body, dict) and body.get('mode') in {'qq', 'wechat'}:
                mode = body['mode']
        except Exception:
            pass
        res = await asyncio.to_thread(qq_mgr.start_qr, mode)
        return web.json_response(res)

    async def api_qq_qr_switch(request: web.Request) -> web.Response:
        try:
            body = await request.json()
            mode = body.get('mode', 'qq') if isinstance(body, dict) else 'qq'
        except Exception:
            mode = 'qq'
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

    async def on_shutdown(application: web.Application) -> None:
        await asyncio.to_thread(qq_mgr.stop_qr)

    app.on_shutdown.append(on_shutdown)

    app.router.add_get('/', index)
    app.router.add_get('/static/{name}', static_asset)
    app.router.add_get('/api/auth/status', auth_status)
    app.router.add_post('/api/auth/login', auth_login)
    app.router.add_post('/api/auth/logout', auth_logout)
    app.router.add_get('/api/overview', api_overview)
    app.router.add_get('/api/autonomy', api_autonomy)
    app.router.add_get('/api/config', api_config)
    app.router.add_get('/api/activity', api_activity)
    app.router.add_get('/api/logs', api_logs)
    app.router.add_post('/api/services/{unit}/restart', api_service_restart)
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
