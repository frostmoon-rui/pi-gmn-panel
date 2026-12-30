"""Interactive QQ Music QR login & session manager for headless Raspberry Pi."""

from __future__ import annotations

import os
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

BEIJING = timezone(timedelta(hours=8))
BOT_DIR = Path(os.environ.get('GMN_BOT_DIR', '/opt/homelab/gmn_bot'))

# Upstream DOM button labels rendered by the official y.qq.com login modal (must match Chinese UI text).
UPSTREAM_WECHAT_TAB_LABEL = '微信登录'
UPSTREAM_QQ_TAB_LABEL = 'QQ登录'

if str(BOT_DIR) not in sys.path:
    sys.path.insert(0, str(BOT_DIR))


def _import_music_capture():
    import music_capture
    return music_capture


def _fmt_ts(ts: float | None) -> str | None:
    if not ts:
        return None
    try:
        return datetime.fromtimestamp(float(ts), tz=BEIJING).strftime('%Y-%m-%d %H:%M:%S')
    except (OSError, ValueError, OverflowError):
        return None


def _bot_capture_enabled() -> bool:
    dropin = Path('/etc/systemd/system/gmn-bot.service.d/qqmusic.conf')
    if dropin.is_file():
        try:
            text = dropin.read_text(encoding='utf-8')
            if 'QQMUSIC_BROWSER_CAPTURE=true' in text:
                return True
            if 'QQMUSIC_BROWSER_CAPTURE=false' in text:
                return False
        except OSError:
            pass
    return str(os.environ.get('QQMUSIC_BROWSER_CAPTURE', 'false')).lower() == 'true'


class QQMusicQRManager:
    """Manages a single interactive headless Playwright QR login session with cross-process locking."""

    SESSION_TIMEOUT_S = 180

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self._switch_mode: str | None = None
        self._state: str = 'idle'  # idle | starting | waiting_qr | signed_in | timeout | error | stopped
        self._mode: str = 'qq'  # qq | wechat
        self._message: str = 'QR sign-in session is idle'
        self._qr_png: bytes | None = None
        self._qr_updated_at: float = 0.0
        self._started_at: float = 0.0
        self._expires_at: float = 0.0
        self._last_check_status: str | None = None
        self._last_check_at: float = 0.0

    def _session_snapshot(self) -> tuple[dict[str, Any], dict[str, Any]]:
        with self._lock:
            qr_active = self._thread is not None and self._thread.is_alive()
            now = time.time()
            remaining_s = max(0, int(self._expires_at - now)) if qr_active and self._expires_at else 0
            session = {
                'active': qr_active,
                'state': self._state,
                'mode': self._mode,
                'message': self._message,
                'has_qr': self._qr_png is not None,
                'qr_updated_at': self._qr_updated_at,
                'remaining_seconds': remaining_s,
            }
            last_check = {
                'status': self._last_check_status,
                'checked_at': _fmt_ts(self._last_check_at) if self._last_check_at else None,
            }
        return session, last_check

    def get_status(self) -> dict[str, Any]:
        session, last_check = self._session_snapshot()
        try:
            mc = _import_music_capture()
        except ImportError:
            return {
                'capture_enabled': _bot_capture_enabled(),
                'profile_dir': None,
                'profile_initialized': False,
                'cookies_present': False,
                'browser_executable': None,
                'browser_ready': False,
                'cookie_expiry': None,
                'cookie_remaining_hours': None,
                'cookie_valid': False,
                'last_check': last_check,
                'qr_session': session,
                'error': 'music_capture module unavailable',
            }

        profile = mc.qqmusic_profile()
        exe = mc.qqmusic_browser_executable()
        cookies_exists = bool(
            profile and (
                (profile / 'Default' / 'Network' / 'Cookies').is_file()
                or (profile / 'Default' / 'Cookies').is_file()
            )
        )
        local_state = mc.qqmusic_profile_ready(profile) if hasattr(mc, 'qqmusic_profile_ready') else bool(
            profile and ((profile / 'Local State').is_file() or cookies_exists)
        )
        expiry = mc.qqmusic_session_expiry()
        remaining_hours = round((expiry - time.time()) / 3600.0, 1) if expiry else None
        return {
            'capture_enabled': _bot_capture_enabled(),
            'profile_dir': str(profile) if profile else None,
            'profile_initialized': local_state,
            'cookies_present': cookies_exists,
            'browser_executable': str(exe) if exe else None,
            'browser_ready': exe is not None,
            'cookie_expiry': _fmt_ts(expiry),
            'cookie_remaining_hours': remaining_hours,
            'cookie_valid': bool(expiry and expiry > time.time()),
            'last_check': last_check,
            'qr_session': session,
        }

    def get_qr_png(self) -> bytes | None:
        with self._lock:
            return self._qr_png

    def check_login_live(self) -> dict[str, Any]:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return {'status': 'busy', 'message': 'A QR sign-in session is currently active; finish or cancel it first'}
        try:
            mc = _import_music_capture()
        except ImportError:
            return {'status': 'unavailable', 'message': 'music_capture module is not available under GMN_BOT_DIR'}
        profile = mc.qqmusic_profile()
        ready = mc.qqmusic_profile_ready(profile) if hasattr(mc, 'qqmusic_profile_ready') else bool(
            profile and (
                (profile / 'Local State').is_file()
                or (profile / 'Default' / 'Network' / 'Cookies').is_file()
                or (profile / 'Default' / 'Cookies').is_file()
            )
        )
        if not ready:
            with self._lock:
                self._last_check_status = 'not_initialized'
                self._last_check_at = time.time()
            return {'status': 'not_initialized', 'message': 'Linux browser profile is not initialized yet; sign in via QR first'}
        status = mc.check_qqmusic_login()
        with self._lock:
            self._last_check_status = status
            self._last_check_at = time.time()
        labels = {
            'signed_in': 'Signed in (active session)',
            'signed_out': 'Signed out or session expired',
            'unknown': 'Status unknown (network error or profile lock busy)',
        }
        return {'status': status, 'message': labels.get(status, status)}

    def start_qr(self, mode: str = 'qq') -> dict[str, Any]:
        mode = 'wechat' if mode == 'wechat' else 'qq'
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                self._switch_mode = mode
                self._mode = mode
                self._message = 'Switching QR sign-in provider...'
                self._wake_event.set()
                return {'ok': True, 'state': self._state, 'mode': self._mode, 'message': 'Switched QR sign-in provider'}
            self._stop_event.clear()
            self._wake_event.clear()
            self._switch_mode = None
            self._mode = mode
            self._state = 'starting'
            self._message = 'Launching headless Chromium on host and loading official login QR...'
            self._qr_png = None
            self._qr_updated_at = 0.0
            self._started_at = time.time()
            self._expires_at = self._started_at + self.SESSION_TIMEOUT_S
            self._thread = threading.Thread(target=self._worker, args=(mode,), daemon=True, name='qqmusic-qr')
            self._thread.start()
        return {'ok': True, 'state': 'starting', 'mode': mode, 'message': 'Started QR sign-in session'}

    def switch_mode(self, mode: str) -> dict[str, Any]:
        mode = 'wechat' if mode == 'wechat' else 'qq'
        with self._lock:
            if self._thread is None or not self._thread.is_alive():
                return {'ok': False, 'message': 'No active QR sign-in session'}
            self._switch_mode = mode
            self._mode = mode
            self._message = f'Switching to {"WeChat" if mode == "wechat" else "QQ"} QR sign-in...'
            self._wake_event.set()
        return {'ok': True, 'mode': mode}

    def stop_qr(self) -> dict[str, Any]:
        self._stop_event.set()
        self._wake_event.set()
        thread = None
        with self._lock:
            thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=8.0)
        with self._lock:
            if self._state in ('starting', 'waiting_qr'):
                self._state = 'stopped'
                self._message = 'Cancelled QR sign-in session and released browser memory'
            self._qr_png = None
        return {'ok': True, 'state': self._state}

    def _select_tab(self, page, mode: str) -> None:
        label = UPSTREAM_WECHAT_TAB_LABEL if mode == 'wechat' else UPSTREAM_QQ_TAB_LABEL
        tab = page.get_by_text(label).filter(visible=True)
        if tab.count():
            try:
                tab.first.click(timeout=3000)
                page.wait_for_timeout(2000)
            except Exception:
                pass

    def _capture_modal_png(self, page) -> bytes | None:
        try:
            # Official centered login modal on 1280x800 viewport
            return page.screenshot(
                type='png',
                clip={'x': 295, 'y': 160, 'width': 710, 'height': 530},
                timeout=6000,
            )
        except Exception:
            try:
                return page.screenshot(type='png', timeout=6000)
            except Exception:
                return None

    def _is_logged_in(self, page, context, mc) -> bool:
        try:
            header = page.locator('.mod_player_login')
            avatar = header.locator('img.player_login__cover')
            if avatar.count() and avatar.first.is_visible():
                return True
        except Exception:
            pass
        try:
            cookies = context.cookies([mc.QQ_PLAYER_PAGE])
            has_key = any(c['name'] in {'qqmusic_key', 'qm_keyst'} and c.get('value') for c in cookies)
            if has_key:
                header = page.locator('.mod_player_login')
                login_btn = header.get_by_text(mc.QQ_LOGIN_LABEL).filter(visible=True)
                if login_btn.count() == 0:
                    return True
        except Exception:
            pass
        return False

    def _clear_notice_markers(self, profile: Path) -> None:
        for name in ('login-notified', 'expiry-notified'):
            try:
                (profile.parent / name).unlink(missing_ok=True)
            except OSError:
                pass

    def _worker(self, initial_mode: str) -> None:
        try:
            mc = _import_music_capture()
        except ImportError:
            with self._lock:
                self._state = 'error'
                self._message = 'music_capture module is not available under GMN_BOT_DIR'
            return
        profile = mc.qqmusic_profile()
        if profile is None:
            with self._lock:
                self._state = 'error'
                self._message = 'Unable to resolve QQ Music browser profile directory'
            return
        profile.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(profile, 0o700)
        except OSError:
            pass

        with mc._profile_file_lock(profile, timeout=15.0) as acquired:
            if not acquired:
                with self._lock:
                    self._state = 'error'
                    self._message = 'Browser profile is currently locked by GMN Bot; retry in a few seconds'
                return
            try:
                from playwright.sync_api import sync_playwright

                args = ['--disable-background-networking', '--mute-audio', '--no-first-run']
                opts = mc._launch_kwargs(args, headless=True, timeout=20000)
                opts['viewport'] = {'width': 1280, 'height': 800}

                with sync_playwright() as runtime:
                    context = runtime.chromium.launch_persistent_context(profile, **opts)
                    try:
                        page = context.pages[0] if context.pages else context.new_page()
                        resp = page.goto(mc.QQ_PLAYER_PAGE, wait_until='domcontentloaded', timeout=20000)
                        if not resp or not resp.ok:
                            with self._lock:
                                self._state = 'error'
                                self._message = 'Failed to load official QQ Music web player; retry later'
                            return

                        page.wait_for_timeout(1500)
                        if self._is_logged_in(page, context, mc):
                            page.wait_for_timeout(2000)
                            self._clear_notice_markers(profile)
                            with self._lock:
                                self._state = 'signed_in'
                                self._last_check_status = 'signed_in'
                                self._last_check_at = time.time()
                                self._qr_png = None
                                self._message = 'Browser profile is already signed in.'
                            return

                        mc._login_panel(page)
                        page.wait_for_timeout(3000)
                        current_mode = initial_mode
                        if current_mode == 'wechat':
                            self._select_tab(page, 'wechat')

                        with self._lock:
                            self._state = 'waiting_qr'
                            self._message = (
                                'Scan the QR code with WeChat on your phone to sign in to QQ Music'
                                if current_mode == 'wechat'
                                else 'Scan the QR code with QQ on your phone to sign in to QQ Music'
                            )

                        while not self._stop_event.is_set():
                            if time.time() >= self._expires_at:
                                with self._lock:
                                    self._state = 'timeout'
                                    self._qr_png = None
                                    self._message = 'QR session timed out after 3 minutes; browser closed automatically.'
                                return

                            with self._lock:
                                pending = self._switch_mode
                                self._switch_mode = None
                            if pending and pending != current_mode:
                                self._select_tab(page, pending)
                                current_mode = pending
                                with self._lock:
                                    self._message = (
                                        'Scan the QR code with WeChat on your phone to sign in to QQ Music'
                                        if current_mode == 'wechat'
                                        else 'Scan the QR code with QQ on your phone to sign in to QQ Music'
                                    )

                            if self._is_logged_in(page, context, mc):
                                # Let QQ Music finish silent token/cookie flush before closing
                                page.wait_for_timeout(2500)
                                self._clear_notice_markers(profile)
                                with self._lock:
                                    self._state = 'signed_in'
                                    self._last_check_status = 'signed_in'
                                    self._last_check_at = time.time()
                                    self._qr_png = None
                                    self._message = 'Signed in! Session cookies were saved to the host profile and Chromium was closed.'
                                return

                            png = self._capture_modal_png(page)
                            if png:
                                with self._lock:
                                    self._qr_png = png
                                    self._qr_updated_at = time.time()

                            self._wake_event.wait(1.5)
                            self._wake_event.clear()

                        with self._lock:
                            self._state = 'stopped'
                            self._qr_png = None
                            self._message = 'QR sign-in cancelled'
                    finally:
                        try:
                            context.close()
                        except Exception:
                            pass
            except Exception as err:
                with self._lock:
                    self._state = 'error'
                    self._qr_png = None
                    self._message = f'QR session error: {type(err).__name__}'
