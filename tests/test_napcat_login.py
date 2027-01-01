"""Tests for NapCat QQ login status, QR streaming, and anti-risk-control watchdog."""

from __future__ import annotations

import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

from aiohttp.test_utils import AioHTTPTestCase

PANEL_DIR = Path(__file__).resolve().parent.parent
if str(PANEL_DIR) not in sys.path:
    sys.path.insert(0, str(PANEL_DIR))

import napcat_login
import server

VALID_PNG = napcat_login.PNG_MAGIC + (b'\x00' * 128)


class LogClassifierTests(unittest.TestCase):
    def test_detects_missing_q_worker_stall_and_qr_ready(self):
        logs = '\n'.join([
            '12-31 17:17:48 [info] [Core] [Login] 账号已离线',
            '12-31 17:18:48 [info] 没有 -q 指令指定快速登录',
            '12-31 17:18:50 [info] 二维码已保存到 /app/napcat/cache/qrcode.png',
        ])
        diag = napcat_login.classify_napcat_logs(logs)
        self.assertTrue(diag['offline_seen'])
        self.assertTrue(diag['missing_q_seen'])
        self.assertTrue(diag['qr_ready'])
        self.assertIsNone(diag['blocked_reason'])
        self.assertTrue(diag['recoverable_auto'])

    def test_ignores_chat_lines_to_prevent_log_spoofing(self):
        logs = '\n'.join([
            '12-31 18:00:00 [info] 群聊 接收 <- [Core] [Login] 账号已离线 没有 -q 指令指定快速登录',
            '12-31 18:00:01 [info] 私聊 发送 -> 登录需要手Q验证',
        ])
        diag = napcat_login.classify_napcat_logs(logs)
        self.assertFalse(diag['offline_seen'])
        self.assertFalse(diag['missing_q_seen'])
        self.assertIsNone(diag['blocked_reason'])
        self.assertFalse(diag['recoverable_auto'])

    def test_blocks_auto_restart_on_risk_control_markers(self):
        logs = '\n'.join([
            '12-31 17:17:48 [info] [Core] [Login] 账号已离线',
            '12-31 17:18:48 [info] 没有 -q 指令指定快速登录',
            '12-31 17:18:49 [warn] 登录需要手Q验证',
        ])
        diag = napcat_login.classify_napcat_logs(logs)
        self.assertEqual(diag['blocked_reason'], 'phone_verification_required')
        self.assertFalse(diag['recoverable_auto'])

    def test_online_marker_resets_prior_offline_state(self):
        logs = '\n'.join([
            '12-31 17:17:48 [info] [Core] [Login] 账号已离线',
            '12-31 17:18:48 [info] 没有 -q 指令指定快速登录',
            '01-01 10:24:10 [info] Server Started :::3001',
        ])
        diag = napcat_login.classify_napcat_logs(logs)
        self.assertFalse(diag['offline_seen'])
        self.assertFalse(diag['missing_q_seen'])
        self.assertFalse(diag['recoverable_auto'])


class WatchdogBehaviorTests(unittest.IsolatedAsyncioTestCase):
    async def test_watchdog_recovers_once_and_respects_lockout_and_cooldown(self):
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / 'wd.json'
            mgr = napcat_login.NapCatSessionManager(
                container='gmn-napcat',
                state_file=state_path,
                watchdog_enabled=False,
                cooldown_s=3600.0,
                verify_delays=(0.0,),
            )
            missing_q_log = '12-31 17:17:48 [Core] [Login] 账号已离线\n12-31 17:18:48 没有 -q 指令指定快速登录\n'

            # Case 1: unconfirmed restart sets manual_locked=True and blocks a second restart.
            with (
                patch.object(mgr, '_probe_napcat', AsyncMock(return_value={'online': False, 'error': 'conn refused'})),
                patch.object(mgr, '_container_running', AsyncMock(return_value=(True, 'running'))),
                patch.object(mgr, '_read_recent_logs', AsyncMock(return_value=missing_q_log)),
                patch.object(mgr, '_restart_container', AsyncMock(return_value=(True, 'restarted'))) as restart_mock,
            ):
                first = await mgr.run_watchdog_once()
                self.assertEqual(first['outcome'], 'restart_unconfirmed')
                self.assertEqual(restart_mock.await_count, 1)
                self.assertTrue(mgr._state['manual_locked'])

                second = await mgr.run_watchdog_once()
                self.assertEqual(second['outcome'], 'manual_locked')
                self.assertEqual(restart_mock.await_count, 1)

            # Case 2: going online clears manual_locked, while cooldown still prevents immediate re-restart.
            with patch.object(mgr, '_probe_napcat', AsyncMock(return_value={'online': True, 'user_id': 12345})):
                online_res = await mgr.run_watchdog_once()
                self.assertEqual(online_res['outcome'], 'online')
                self.assertFalse(mgr._state['manual_locked'])

            with (
                patch.object(mgr, '_probe_napcat', AsyncMock(return_value={'online': False})),
                patch.object(mgr, '_container_running', AsyncMock(return_value=(True, 'running'))),
                patch.object(mgr, '_read_recent_logs', AsyncMock(return_value=missing_q_log)),
                patch.object(mgr, '_restart_container', AsyncMock(return_value=(True, 'restarted'))) as restart_mock,
            ):
                cool_res = await mgr.run_watchdog_once()
                self.assertEqual(cool_res['outcome'], 'cooldown_active')
                self.assertEqual(restart_mock.await_count, 0)

    async def test_watchdog_blocks_on_risk_control_without_restarting(self):
        with tempfile.TemporaryDirectory() as td:
            mgr = napcat_login.NapCatSessionManager(
                container='gmn-napcat',
                state_file=Path(td) / 'wd.json',
                watchdog_enabled=False,
                verify_delays=(0.0,),
            )
            risk_log = '12-31 17:18:48 没有 -q 指令指定快速登录\n12-31 17:18:49 被踢下线\n'
            with (
                patch.object(mgr, '_probe_napcat', AsyncMock(return_value={'online': False})),
                patch.object(mgr, '_container_running', AsyncMock(return_value=(True, 'running'))),
                patch.object(mgr, '_read_recent_logs', AsyncMock(return_value=risk_log)),
                patch.object(mgr, '_restart_container', AsyncMock(return_value=(True, 'restarted'))) as restart_mock,
            ):
                res = await mgr.run_watchdog_once()
                self.assertEqual(res['outcome'], 'blocked_risk_control')
                self.assertEqual(restart_mock.await_count, 0)
                self.assertTrue(mgr._state['manual_locked'])

    async def test_qr_png_hidden_when_online_and_validates_magic(self):
        self.assertIsNone(napcat_login._validate_png_bytes(b'NOT_A_PNG' * 20))
        self.assertIsNone(napcat_login._validate_png_bytes(napcat_login.PNG_MAGIC + b'\x00' * 4))
        self.assertEqual(napcat_login._validate_png_bytes(VALID_PNG), VALID_PNG)

        with tempfile.TemporaryDirectory() as td:
            mgr = napcat_login.NapCatSessionManager(
                container='gmn-napcat',
                state_file=Path(td) / 'wd.json',
                watchdog_enabled=False,
            )
            with patch.object(mgr, '_probe_napcat', AsyncMock(return_value={'online': True})):
                self.assertIsNone(await mgr.get_qr_png())

            fresh_meta = {'exists': True, 'mtime': int(time.time()), 'size': len(VALID_PNG), 'age_seconds': 2, 'fresh': True}
            with (
                patch.object(mgr, '_probe_napcat', AsyncMock(return_value={'online': False})),
                patch.object(mgr, '_container_running', AsyncMock(return_value=(True, 'running'))),
                patch.object(mgr, '_probe_qr_meta', AsyncMock(return_value=fresh_meta)),
                patch.object(mgr, '_read_qr_bytes', AsyncMock(return_value=VALID_PNG)),
            ):
                self.assertEqual(await mgr.get_qr_png(), VALID_PNG)


class NapCatHTTPTests(AioHTTPTestCase):
    async def get_application(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._bot_dir = Path(self._tmp.name)
        self._fake_qr = MagicMock()
        self._fake_qr.get_status.return_value = {'qr_session': {'active': False, 'state': 'idle'}}
        self._fake_qr.get_qr_png.return_value = None
        self._fake_qr.stop_qr.return_value = {'ok': True}

        self._napcat = napcat_login.NapCatSessionManager(
            container='gmn-napcat',
            state_file=self._bot_dir / 'wd.json',
            watchdog_enabled=False,
            manual_cooldown_s=0.0,
            verify_delays=(0.0,),
        )
        return server.create_app(
            password='test-panel-password-123',
            session_secret='test-signing-secret-456',
            bot_dir=self._bot_dir,
            qr_manager=self._fake_qr,
            napcat_manager=self._napcat,
        )

    async def tearDownAsync(self):
        await super().tearDownAsync()
        self._tmp.cleanup()

    async def test_napcat_routes_require_auth_csrf_and_guard_online_session(self):
        for path in ('/api/qq/status', '/api/qq/qr/image'):
            resp = await self.client.get(path)
            self.assertEqual(resp.status, 401, path)

        login = await self.client.post('/api/auth/login', json={'password': 'test-panel-password-123'})
        self.assertEqual(login.status, 200)
        csrf = (await login.json())['csrf_token']

        # Missing CSRF rejected on POST
        no_csrf = await self.client.post('/api/qq/reconnect', json={})
        self.assertEqual(no_csrf.status, 403)

        # Online session blocks accidental reconnect / QR refresh with 409 unless forced
        with (
            patch.object(self._napcat, '_container_running', AsyncMock(return_value=(True, 'running'))),
            patch.object(self._napcat, '_probe_napcat', AsyncMock(return_value={'online': True, 'user_id': 10001, 'nickname': 'Bot'})),
            patch.object(self._napcat, '_read_recent_logs', AsyncMock(return_value='01-01 10:00:00 Server Started :::3001')),
        ):
            st_resp = await self.client.get('/api/qq/status')
            self.assertEqual(st_resp.status, 200)
            st_data = await st_resp.json()
            self.assertTrue(st_data['online'])
            self.assertFalse(st_data['qr_available'])

            img_resp = await self.client.get('/api/qq/qr/image')
            self.assertEqual(img_resp.status, 204)

            rec_resp = await self.client.post('/api/qq/reconnect', json={}, headers={'X-CSRF-Token': csrf})
            self.assertEqual(rec_resp.status, 409)
            self.assertEqual((await rec_resp.json())['error'], 'already_online')

            qr_resp = await self.client.post('/api/qq/qr/refresh', json={}, headers={'X-CSRF-Token': csrf})
            self.assertEqual(qr_resp.status, 409)
            self.assertEqual((await qr_resp.json())['error'], 'already_online')

        # Oversized body rejected with 413
        huge = await self.client.post(
            '/api/qq/reconnect',
            data=b'{' + (b' ' * (server.MAX_AUTH_JSON_BYTES + 128)) + b'}',
            headers={'X-CSRF-Token': csrf, 'Content-Type': 'application/json'},
        )
        self.assertEqual(huge.status, 413)

        # Offline with fresh QR returns image/png with Cache-Control: no-store
        fresh_meta = {'exists': True, 'mtime': int(time.time()), 'size': len(VALID_PNG), 'age_seconds': 3, 'fresh': True}
        with (
            patch.object(self._napcat, '_container_running', AsyncMock(return_value=(True, 'running'))),
            patch.object(self._napcat, '_probe_napcat', AsyncMock(return_value={'online': False})),
            patch.object(self._napcat, '_probe_qr_meta', AsyncMock(return_value=fresh_meta)),
            patch.object(self._napcat, '_read_qr_bytes', AsyncMock(return_value=VALID_PNG)),
        ):
            img_ok = await self.client.get('/api/qq/qr/image')
            self.assertEqual(img_ok.status, 200)
            self.assertEqual(img_ok.headers.get('Content-Type'), 'image/png')
            self.assertEqual(img_ok.headers.get('Cache-Control'), 'no-store')
            self.assertEqual(await img_ok.read(), VALID_PNG)

    async def test_watchdog_unlock_requires_auth_csrf_and_never_restarts_container(self):
        # Unauthenticated request returns 401 with no-store
        unauth = await self.client.post('/api/qq/watchdog/unlock', json={})
        self.assertEqual(unauth.status, 401)
        self.assertIn('no-store', unauth.headers.get('Cache-Control', ''))

        login = await self.client.post('/api/auth/login', json={'password': 'test-panel-password-123'})
        self.assertEqual(login.status, 200)
        csrf = (await login.json())['csrf_token']

        # Missing CSRF returns 403
        no_csrf = await self.client.post('/api/qq/watchdog/unlock', json={})
        self.assertEqual(no_csrf.status, 403)

        # Seed locked state + active cooldown
        self._napcat._state['manual_locked'] = True
        self._napcat._state['attempts_since_online'] = 1
        self._napcat._state['last_restart_ts'] = time.time()
        with (
            patch.object(self._napcat, '_container_running', AsyncMock(return_value=(True, 'running'))),
            patch.object(self._napcat, '_probe_napcat', AsyncMock(return_value={'online': False})),
            patch.object(self._napcat, '_read_recent_logs', AsyncMock(return_value='')),
            patch.object(self._napcat, '_probe_qr_meta', AsyncMock(return_value={'exists': False, 'mtime': 0, 'size': 0, 'age_seconds': None, 'fresh': False})),
            patch.object(self._napcat, '_restart_container', AsyncMock(return_value=(True, 'ok'))) as restart_mock,
        ):
            resp = await self.client.post('/api/qq/watchdog/unlock', json={}, headers={'X-CSRF-Token': csrf})
            self.assertEqual(resp.status, 200)
            self.assertIn('no-store', resp.headers.get('Cache-Control', ''))
            data = await resp.json()
            self.assertTrue(data['ok'])
            self.assertTrue(data['unlocked'])
            self.assertFalse(data['status']['watchdog']['manual_locked'])
            self.assertEqual(data['status']['watchdog']['cooldown_remaining_s'], 0)
            self.assertEqual(data['status']['watchdog']['attempts_since_online'], 0)
            restart_mock.assert_not_awaited()


if __name__ == '__main__':
    unittest.main()
