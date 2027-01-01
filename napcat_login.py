"""NapCat QQ login status, QR code image retrieval, and bounded self-healing watchdog."""

from __future__ import annotations

import asyncio
import json
import os
import re
import time
from datetime import datetime
from pathlib import Path
from typing import Any

import collectors

DEFAULT_CONTAINER = 'gmn-napcat'
CONTAINER_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$')
QR_CACHE_PATH = '/app/napcat/cache/qrcode.png'
PNG_MAGIC = b'\x89PNG\r\n\x1a\n'
MIN_PNG_BYTES = 64
MAX_PNG_BYTES = 524_288

# Upstream NapCat container stdout/stderr protocol markers (verbatim upstream tokens).
_CHAT_IGNORE_TOKENS = ('群聊', '私聊', '接收 <-', '发送 ->')
_OFFLINE_MARKERS = ('[Core] [Login] 账号已离线',)
_MISSING_Q_MARKERS = ('没有 -q 指令指定快速登录',)
_QR_READY_MARKERS = ('二维码已保存到 /app/napcat/cache/', '请使用手机QQ扫描二维码')
_ONLINE_MARKERS = ('Server Started :::3001',)
_BLOCKED_MARKERS = (
    ('快速登录错误', 'quick_login_error'),
    ('登录需要手Q验证', 'phone_verification_required'),
    ('登录态已失效', 'session_expired'),
    ('被踢下线', 'kicked_offline'),
    ('主动退出', 'manual_logout'),
)


def _now_iso() -> str:
    return datetime.now().strftime('%Y-%m-%d %H:%M:%S')


def _validate_container(name: str) -> str:
    cleaned = (name or '').strip() or DEFAULT_CONTAINER
    if not CONTAINER_RE.fullmatch(cleaned):
        raise ValueError('Invalid NapCat container name')
    return cleaned


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() not in {'0', 'false', 'no', 'off'}


def classify_napcat_logs(log_text: str) -> dict[str, Any]:
    """Classify recent NapCat container logs while resisting chat-message spoofing."""
    offline_seen = False
    missing_q_seen = False
    qr_ready = False
    blocked_reason: str | None = None

    for raw_line in (log_text or '').splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if any(tok in line for tok in _CHAT_IGNORE_TOKENS):
            continue
        if any(tok in line for tok in _ONLINE_MARKERS):
            offline_seen = False
            missing_q_seen = False
            qr_ready = False
            blocked_reason = None
            continue
        for marker, reason in _BLOCKED_MARKERS:
            if marker in line:
                blocked_reason = reason
                missing_q_seen = False
                break
        if any(tok in line for tok in _OFFLINE_MARKERS):
            offline_seen = True
            qr_ready = False
        if any(tok in line for tok in _MISSING_Q_MARKERS):
            missing_q_seen = True
        if any(tok in line for tok in _QR_READY_MARKERS):
            qr_ready = True

    recoverable_auto = bool(missing_q_seen and not blocked_reason)
    return {
        'offline_seen': offline_seen,
        'missing_q_seen': missing_q_seen,
        'qr_ready': qr_ready,
        'blocked_reason': blocked_reason,
        'recoverable_auto': recoverable_auto,
    }


def _validate_png_bytes(data: bytes) -> bytes | None:
    if not data or len(data) < MIN_PNG_BYTES or len(data) > MAX_PNG_BYTES:
        return None
    if not data.startswith(PNG_MAGIC):
        return None
    return data


async def _run_exec_bytes(*args: str, timeout: float = 10.0) -> tuple[int, bytes, str]:
    """Run a command with zero shell expansion and return raw stdout bytes."""
    try:
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        return (proc.returncode if proc.returncode is not None else -1), out, err.decode('utf-8', errors='replace')
    except asyncio.TimeoutError:
        try:
            proc.kill()
        except Exception:
            pass
        return 124, b'', 'command timed out'
    except FileNotFoundError:
        return 127, b'', f'command not found: {args[0]}'
    except Exception as exc:
        return 1, b'', str(exc)


class NapCatSessionManager:
    """Manages NapCat QQ login status, QR code streaming, and bounded watchdog recovery."""

    def __init__(
        self,
        *,
        container: str | None = None,
        state_file: Path | None = None,
        watchdog_enabled: bool | None = None,
        check_interval_s: float = 180.0,
        initial_delay_s: float = 45.0,
        cooldown_s: float = 3600.0,
        manual_cooldown_s: float = 20.0,
        qr_fresh_window_s: float = 130.0,
        verify_delays: tuple[float, ...] = (5.0, 6.0, 8.0),
    ) -> None:
        self.container = _validate_container(container or os.environ.get('GMN_NAPCAT_CONTAINER', DEFAULT_CONTAINER))
        default_state = Path(__file__).resolve().parent / '.napcat-watchdog.json'
        self.state_file = Path(state_file) if state_file is not None else Path(
            os.environ.get('GMN_NAPCAT_STATE_FILE') or default_state
        )
        self.watchdog_enabled = (
            _env_bool('GMN_NAPCAT_WATCHDOG', True) if watchdog_enabled is None else bool(watchdog_enabled)
        )
        self.check_interval_s = max(15.0, float(check_interval_s))
        self.initial_delay_s = max(0.0, float(initial_delay_s))
        self.cooldown_s = max(60.0, float(cooldown_s))
        self.manual_cooldown_s = max(0.0, float(manual_cooldown_s))
        self.qr_fresh_window_s = max(30.0, float(qr_fresh_window_s))
        self.verify_delays = verify_delays

        self._lock = asyncio.Lock()
        self._watchdog_task: asyncio.Task[None] | None = None
        self._restarting = False
        self._last_manual_action_ts = 0.0
        self._state = self._load_state()

    def _default_state(self) -> dict[str, Any]:
        return {
            'manual_locked': False,
            'attempts_since_online': 0,
            'last_check_ts': 0.0,
            'last_check_at': None,
            'last_restart_ts': 0.0,
            'last_restart_at': None,
            'last_outcome': 'idle',
            'last_message': 'Watchdog waiting for initial check',
        }

    def _load_state(self) -> dict[str, Any]:
        state = self._default_state()
        try:
            if self.state_file.is_file():
                raw = json.loads(self.state_file.read_text(encoding='utf-8'))
                if isinstance(raw, dict):
                    for key in state:
                        if key in raw:
                            state[key] = raw[key]
        except Exception:
            pass
        return state

    def _save_state(self) -> None:
        try:
            self.state_file.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.state_file.with_suffix(self.state_file.suffix + '.tmp')
            payload = json.dumps(self._state, ensure_ascii=True, indent=2) + '\n'
            tmp.write_text(payload, encoding='utf-8')
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
            os.replace(tmp, self.state_file)
            try:
                os.chmod(self.state_file, 0o600)
            except OSError:
                pass
        except OSError:
            pass

    async def _container_running(self) -> tuple[bool, str]:
        rc, out, err = await collectors._run_cmd(
            'docker', 'inspect', '-f', '{{.State.Running}}|{{.State.Status}}', self.container, timeout=6.0
        )
        if rc != 0:
            return False, (err.strip() or 'unavailable')
        parts = out.strip().split('|', 1)
        running = parts[0].strip().lower() == 'true'
        status = parts[1].strip() if len(parts) > 1 else ('running' if running else 'stopped')
        return running, status

    async def _read_recent_logs(self, tail: int = 240) -> str:
        rc, out, err = await collectors._run_cmd(
            'docker', 'logs', '--tail', str(tail), self.container, timeout=8.0
        )
        if rc != 0:
            return ''
        return out or err

    async def _probe_qr_meta(self) -> dict[str, Any]:
        rc, out, _ = await collectors._run_cmd(
            'docker', 'exec', self.container, 'stat', '-c', '%Y %s', QR_CACHE_PATH, timeout=6.0
        )
        if rc != 0:
            return {'exists': False, 'mtime': 0, 'size': 0, 'age_seconds': None, 'fresh': False}
        parts = out.strip().split()
        if len(parts) != 2:
            return {'exists': False, 'mtime': 0, 'size': 0, 'age_seconds': None, 'fresh': False}
        try:
            mtime = int(parts[0])
            size = int(parts[1])
        except ValueError:
            return {'exists': False, 'mtime': 0, 'size': 0, 'age_seconds': None, 'fresh': False}
        if size < MIN_PNG_BYTES or size > MAX_PNG_BYTES:
            return {'exists': False, 'mtime': mtime, 'size': size, 'age_seconds': None, 'fresh': False}
        age = max(0, int(time.time()) - mtime)
        return {
            'exists': True,
            'mtime': mtime,
            'size': size,
            'age_seconds': age,
            'fresh': age <= self.qr_fresh_window_s,
        }

    async def _read_qr_bytes(self) -> bytes | None:
        rc, raw, _ = await _run_exec_bytes(
            'docker', 'exec', self.container, 'cat', QR_CACHE_PATH, timeout=6.0
        )
        if rc != 0:
            return None
        return _validate_png_bytes(raw)

    async def _restart_container(self) -> tuple[bool, str]:
        rc, out, err = await collectors._run_cmd('docker', 'restart', self.container, timeout=60.0)
        if rc != 0:
            return False, (err.strip() or out.strip() or f'docker restart exited with {rc}')
        return True, 'restarted'

    async def _probe_napcat(self) -> dict[str, Any]:
        return await collectors.collect_napcat_status()

    def _watchdog_snapshot(self) -> dict[str, Any]:
        now = time.time()
        last_restart = float(self._state.get('last_restart_ts') or 0.0)
        rem = max(0, int(self.cooldown_s - (now - last_restart))) if last_restart > 0 else 0
        return {
            'enabled': self.watchdog_enabled,
            'check_interval_s': int(self.check_interval_s),
            'cooldown_s': int(self.cooldown_s),
            'manual_locked': bool(self._state.get('manual_locked', False)),
            'attempts_since_online': int(self._state.get('attempts_since_online', 0)),
            'last_check_at': self._state.get('last_check_at'),
            'last_restart_at': self._state.get('last_restart_at'),
            'last_outcome': self._state.get('last_outcome', 'idle'),
            'last_message': self._state.get('last_message', ''),
            'cooldown_remaining_s': rem,
        }

    async def get_status(self) -> dict[str, Any]:
        running, container_status = await self._container_running()
        napcat = await self._probe_napcat()
        online = bool(napcat.get('online'))
        port_listening = bool(online or napcat.get('user_id'))

        log_text = await self._read_recent_logs() if running else ''
        diag = classify_napcat_logs(log_text) if log_text else {
            'offline_seen': False,
            'missing_q_seen': False,
            'qr_ready': False,
            'blocked_reason': None,
            'recoverable_auto': False,
        }

        qr_meta = {'exists': False, 'mtime': 0, 'size': 0, 'age_seconds': None, 'fresh': False}
        if running and not online:
            qr_meta = await self._probe_qr_meta()

        qr_available = bool(not online and qr_meta['exists'] and qr_meta['fresh'])
        qr_remaining_s = (
            max(0, int(self.qr_fresh_window_s - qr_meta['age_seconds']))
            if qr_available and qr_meta['age_seconds'] is not None
            else 0
        )

        if self._restarting:
            state = 'restarting'
            message = 'Restarting NapCat container and checking login state...'
        elif online:
            state = 'online'
            message = 'QQ is online and OneBot WebSocket (:3001) is active.'
        elif not running:
            state = 'container_stopped'
            message = f'NapCat container is not running ({container_status}).'
        elif diag['blocked_reason']:
            state = 'blocked_manual'
            message = f"Auto-restart paused ({diag['blocked_reason']}); scan QR or verify in mobile QQ."
        elif qr_available:
            state = 'qr_ready'
            message = 'QQ is offline and a fresh login QR code is ready to scan.'
        elif diag['recoverable_auto']:
            state = 'offline_missing_q'
            message = 'NapCat worker dropped quick-login (-q); ready for quick reconnect or QR sign-in.'
        else:
            state = 'offline'
            message = napcat.get('error') or 'QQ is offline; try Quick Reconnect or Refresh QR.'

        return {
            'container': self.container,
            'container_running': running,
            'container_status': container_status,
            'online': online,
            'port_3001_listening': port_listening,
            'user_id': napcat.get('user_id'),
            'nickname': napcat.get('nickname'),
            'state': state,
            'message': message,
            'restarting': self._restarting,
            'qr_available': qr_available,
            'qr_updated_at': qr_meta['mtime'] if qr_available else 0,
            'qr_age_seconds': qr_meta['age_seconds'] if qr_available else None,
            'qr_remaining_seconds': qr_remaining_s,
            'diagnostics': diag,
            'watchdog': self._watchdog_snapshot(),
        }

    async def get_qr_png(self) -> bytes | None:
        napcat = await self._probe_napcat()
        if napcat.get('online'):
            return None
        running, _ = await self._container_running()
        if not running:
            return None
        meta = await self._probe_qr_meta()
        if not (meta['exists'] and meta['fresh']):
            return None
        return await self._read_qr_bytes()

    async def trigger_reconnect(self, *, force: bool = False) -> dict[str, Any]:
        async with self._lock:
            now = time.time()
            napcat = await self._probe_napcat()
            if napcat.get('online') and not force:
                return {
                    'ok': False,
                    'status_code': 409,
                    'error': 'already_online',
                    'message': 'QQ is already online; pass force=true after confirmation to reconnect.',
                    'status': await self.get_status(),
                }
            wait_s = int(self.manual_cooldown_s - (now - self._last_manual_action_ts))
            if self._last_manual_action_ts > 0 and wait_s > 0:
                return {
                    'ok': False,
                    'status_code': 429,
                    'error': 'cooldown_active',
                    'message': f'Please wait {wait_s}s before triggering another NapCat action.',
                    'status': await self.get_status(),
                }
            running, container_status = await self._container_running()
            if not running:
                return {
                    'ok': False,
                    'status_code': 409,
                    'error': 'container_stopped',
                    'message': f'Container is not running ({container_status}); start it manually first.',
                    'status': await self.get_status(),
                }

            self._last_manual_action_ts = now
            self._restarting = True
            try:
                ok, err = await self._restart_container()
                if not ok:
                    return {
                        'ok': False,
                        'status_code': 500,
                        'error': 'restart_failed',
                        'message': f'Container restart failed: {err}',
                        'status': await self.get_status(),
                    }
                recovered = False
                for delay in self.verify_delays:
                    await asyncio.sleep(delay)
                    probe = await self._probe_napcat()
                    if probe.get('online'):
                        recovered = True
                        break
                if recovered:
                    self._state['manual_locked'] = False
                    self._state['attempts_since_online'] = 0
                    self._state['last_outcome'] = 'manual_recovered'
                    self._state['last_message'] = 'Recovered online via panel quick reconnect'
                    self._save_state()
                    return {
                        'ok': True,
                        'status_code': 200,
                        'recovered': True,
                        'message': 'QQ reconnected and is back online.',
                        'status': await self.get_status(),
                    }
                return {
                    'ok': True,
                    'status_code': 200,
                    'recovered': False,
                    'message': 'NapCat restarted; still offline — check QR code below to complete sign-in.',
                    'status': await self.get_status(),
                }
            finally:
                self._restarting = False

    async def refresh_qr(self, *, force_relogin: bool = False) -> dict[str, Any]:
        async with self._lock:
            now = time.time()
            napcat = await self._probe_napcat()
            if napcat.get('online') and not force_relogin:
                return {
                    'ok': False,
                    'status_code': 409,
                    'error': 'already_online',
                    'message': 'QQ is already online; confirm force re-login before refreshing QR.',
                    'status': await self.get_status(),
                }
            running, container_status = await self._container_running()
            if not running:
                return {
                    'ok': False,
                    'status_code': 409,
                    'error': 'container_stopped',
                    'message': f'Container is not running ({container_status}).',
                    'status': await self.get_status(),
                }

            if not napcat.get('online') and not force_relogin:
                meta = await self._probe_qr_meta()
                if meta['exists'] and meta['age_seconds'] is not None and meta['age_seconds'] < 90:
                    return {
                        'ok': True,
                        'status_code': 200,
                        'restarted': False,
                        'message': 'Fresh QR code is already available below.',
                        'status': await self.get_status(),
                    }

            wait_s = int(self.manual_cooldown_s - (now - self._last_manual_action_ts))
            if self._last_manual_action_ts > 0 and wait_s > 0:
                return {
                    'ok': False,
                    'status_code': 429,
                    'error': 'cooldown_active',
                    'message': f'Please wait {wait_s}s before refreshing QR again.',
                    'status': await self.get_status(),
                }

            self._last_manual_action_ts = now
            self._restarting = True
            try:
                ok, err = await self._restart_container()
                if not ok:
                    return {
                        'ok': False,
                        'status_code': 500,
                        'error': 'restart_failed',
                        'message': f'Container restart failed: {err}',
                        'status': await self.get_status(),
                    }
                for delay in self.verify_delays:
                    await asyncio.sleep(delay)
                    probe = await self._probe_napcat()
                    if probe.get('online'):
                        self._state['manual_locked'] = False
                        self._state['attempts_since_online'] = 0
                        self._state['last_outcome'] = 'manual_recovered'
                        self._state['last_message'] = 'Recovered online during QR refresh'
                        self._save_state()
                        return {
                            'ok': True,
                            'status_code': 200,
                            'restarted': True,
                            'message': 'QQ signed back in automatically; no QR scan needed.',
                            'status': await self.get_status(),
                        }
                    meta = await self._probe_qr_meta()
                    if meta['exists'] and meta['fresh']:
                        return {
                            'ok': True,
                            'status_code': 200,
                            'restarted': True,
                            'message': 'New QR code generated; scan with mobile QQ.',
                            'status': await self.get_status(),
                        }
                return {
                    'ok': True,
                    'status_code': 200,
                    'restarted': True,
                    'message': 'NapCat restarted; waiting for QR code to appear.',
                    'status': await self.get_status(),
                }
            finally:
                self._restarting = False

    async def unlock_watchdog(self) -> dict[str, Any]:
        """Clear manual_locked and reset cooldown after operator confirmation without restarting."""
        async with self._lock:
            self._state['manual_locked'] = False
            self._state['attempts_since_online'] = 0
            self._state['last_restart_ts'] = 0.0
            self._state['last_outcome'] = 'manual_unlocked'
            self._state['last_message'] = 'Watchdog lock and cooldown cleared by operator (no restart triggered)'
            self._save_state()
            return {
                'ok': True,
                'status_code': 200,
                'unlocked': True,
                'message': 'Watchdog lock and cooldown cleared. No container restart was triggered.',
                'status': await self.get_status(),
            }

    async def run_watchdog_once(self) -> dict[str, Any]:
        """Execute one bounded, anti-risk-control watchdog check."""
        async with self._lock:
            now = time.time()
            self._state['last_check_ts'] = now
            self._state['last_check_at'] = _now_iso()

            napcat = await self._probe_napcat()
            if napcat.get('online'):
                self._state['manual_locked'] = False
                self._state['attempts_since_online'] = 0
                self._state['last_outcome'] = 'online'
                self._state['last_message'] = 'QQ online; watchdog idle'
                self._save_state()
                return {'action': 'none', 'outcome': 'online'}

            running, container_status = await self._container_running()
            if not running:
                self._state['last_outcome'] = 'container_stopped'
                self._state['last_message'] = f'Container stopped ({container_status}); skipping auto-restart'
                self._save_state()
                return {'action': 'none', 'outcome': 'container_stopped'}

            logs = await self._read_recent_logs()
            diag = classify_napcat_logs(logs)

            if diag['blocked_reason']:
                self._state['manual_locked'] = True
                self._state['last_outcome'] = 'blocked_risk_control'
                self._state['last_message'] = (
                    f"Auto-restart blocked ({diag['blocked_reason']}); manual QR or mobile QQ verification required"
                )
                self._save_state()
                return {'action': 'blocked', 'outcome': 'blocked_risk_control', 'reason': diag['blocked_reason']}

            if not diag['recoverable_auto']:
                self._state['last_outcome'] = 'offline_waiting_manual'
                self._state['last_message'] = 'Offline without missing -q worker marker; waiting for manual check'
                self._save_state()
                return {'action': 'none', 'outcome': 'offline_waiting_manual'}

            if self._state.get('manual_locked'):
                self._state['last_outcome'] = 'manual_locked'
                self._state['last_message'] = 'Previous auto-restart did not recover; locked until QQ is online again'
                self._save_state()
                return {'action': 'none', 'outcome': 'manual_locked'}

            last_restart = float(self._state.get('last_restart_ts') or 0.0)
            if last_restart > 0 and (now - last_restart) < self.cooldown_s:
                rem = int(self.cooldown_s - (now - last_restart))
                self._state['last_outcome'] = 'cooldown_active'
                self._state['last_message'] = f'Cooldown active ({rem}s remaining); skipping auto-restart'
                self._save_state()
                return {'action': 'none', 'outcome': 'cooldown_active', 'cooldown_remaining_s': rem}

            self._state['attempts_since_online'] = int(self._state.get('attempts_since_online', 0)) + 1
            self._state['last_restart_ts'] = now
            self._state['last_restart_at'] = _now_iso()
            self._state['last_outcome'] = 'restarting'
            self._state['last_message'] = 'Detected worker missing -q; running single bounded restart'
            self._save_state()

            self._restarting = True
            try:
                ok, err = await self._restart_container()
                if not ok:
                    self._state['manual_locked'] = True
                    self._state['last_outcome'] = 'restart_failed'
                    self._state['last_message'] = f'Auto-restart failed ({err}); locked for manual intervention'
                    self._save_state()
                    return {'action': 'restarted', 'outcome': 'restart_failed'}

                for delay in self.verify_delays:
                    await asyncio.sleep(delay)
                    probe = await self._probe_napcat()
                    if probe.get('online'):
                        self._state['manual_locked'] = False
                        self._state['attempts_since_online'] = 0
                        self._state['last_outcome'] = 'recovered'
                        self._state['last_message'] = 'Auto-recovered online after missing -q worker stall'
                        self._save_state()
                        return {'action': 'restarted', 'outcome': 'recovered'}

                self._state['manual_locked'] = True
                self._state['last_outcome'] = 'restart_unconfirmed'
                self._state['last_message'] = 'Still offline after single auto-restart; locked for QR sign-in'
                self._save_state()
                return {'action': 'restarted', 'outcome': 'restart_unconfirmed'}
            finally:
                self._restarting = False

    async def _watchdog_loop(self) -> None:
        try:
            if self.initial_delay_s > 0:
                await asyncio.sleep(self.initial_delay_s)
            while True:
                try:
                    await self.run_watchdog_once()
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    self._state['last_outcome'] = 'error'
                    self._state['last_message'] = f'Watchdog error: {exc}'
                    self._save_state()
                await asyncio.sleep(self.check_interval_s)
        except asyncio.CancelledError:
            return

    def start_watchdog(self) -> None:
        if not self.watchdog_enabled:
            return
        if self._watchdog_task is None or self._watchdog_task.done():
            self._watchdog_task = asyncio.create_task(self._watchdog_loop(), name='napcat-watchdog')

    async def stop_watchdog(self) -> None:
        task = self._watchdog_task
        self._watchdog_task = None
        if task is not None and not task.done():
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
