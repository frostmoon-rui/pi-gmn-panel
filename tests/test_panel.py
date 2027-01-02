"""Standalone unit, HTTP security, and repository hygiene tests for Pi GMN Panel."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest.mock import MagicMock, patch

from aiohttp.test_utils import AioHTTPTestCase

PANEL_DIR = Path(__file__).resolve().parent.parent
if str(PANEL_DIR) not in sys.path:
    sys.path.insert(0, str(PANEL_DIR))

import collectors
import qqmusic_login
import server


class RedactionAndCollectorTests(unittest.TestCase):
    def test_redact_text_strips_common_secrets(self):
        sample = (
            'key=AIza' 'SyAbCdEfGhIjKlMnOpQrStUvWxYz123456 '
            'openai=sk-proj-' 'abcdefghijklmnopqrstuvwxyz1234 '
            'gh=ghp_' '1234567890abcdefghijklmnopqrstuv '
            'Authorization: Bearer superSecretTokenValue12345 '
            'qqmusic_key=MySecretCookieVal; next=ok'
        )
        redacted = collectors.redact_text(sample)
        self.assertNotIn('AIzaSy', redacted)
        self.assertNotIn('sk-proj-', redacted)
        self.assertNotIn('ghp_12345', redacted)
        self.assertNotIn('superSecretTokenValue', redacted)
        self.assertNotIn('MySecretCookieVal', redacted)
        self.assertIn('[REDACTED]', redacted)
        self.assertIn('next=ok', redacted)

    def test_config_summary_redacts_secret_keys(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / 'local_settings.json').write_text(
                json.dumps({
                    'GEMINI_API_KEY': 'AIzaSuperSecretValue',
                    'AMAP_JS_SECURITY_CODE': 'secret-code-123',
                    'ENABLE_AUTONOMY': True,
                    'MASTER_QQ': 123456,
                }),
                encoding='utf-8',
            )
            summary = collectors.collect_config_summary(root)
            by_key = {row['key']: row for row in summary['settings']}
            self.assertTrue(by_key['GEMINI_API_KEY']['redacted'])
            self.assertNotIn('AIzaSuperSecretValue', str(by_key['GEMINI_API_KEY']['value']))
            self.assertTrue(by_key['AMAP_JS_SECURITY_CODE']['redacted'])
            self.assertFalse(by_key['ENABLE_AUTONOMY']['redacted'])
            self.assertIs(by_key['ENABLE_AUTONOMY']['value'], True)

    def test_backup_collector_requires_explicit_group_id_and_blocks_traversal(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with patch.dict(os.environ, {'GMN_ALBUM_GROUP_ID': ''}, clear=False):
                empty = collectors.collect_backup_and_report(root)
                self.assertIsNone(empty['album_group_id'])
                self.assertIsNone(empty['album_backup'])

            (root / 'local_settings.json').write_text(
                json.dumps({'ALBUM_BACKUP_GROUP_ID': '../escape'}),
                encoding='utf-8',
            )
            unsafe = collectors.collect_backup_and_report(root)
            self.assertIsNone(unsafe['album_group_id'])
            self.assertIsNone(unsafe['album_backup'])

            backup_dir = root / 'album-backups' / 'demo-group-01'
            backup_dir.mkdir(parents=True)
            (backup_dir / 'daily-backup.json').write_text(
                json.dumps({'date': '2026-12-30', 'albums': 3, 'existing': 42, 'failed': 0}),
                encoding='utf-8',
            )
            (root / 'local_settings.json').write_text(
                json.dumps({'ALBUM_BACKUP_GROUP_ID': 'demo-group-01'}),
                encoding='utf-8',
            )
            loaded = collectors.collect_backup_and_report(root)
            self.assertEqual(loaded['album_group_id'], 'demo-group-01')
            self.assertEqual(loaded['album_backup']['existing'], 42)

    def test_read_only_autonomy_and_usage_collector(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            con = sqlite3.connect(root / 'autonomy.local.sqlite3')
            con.executescript(
                '''
                CREATE TABLE autonomy_desires(bot INTEGER, topic TEXT, source TEXT, kind TEXT, actor TEXT, day INTEGER, at REAL, tier TEXT);
                CREATE TABLE memories(id INTEGER PRIMARY KEY, bot INTEGER, actor INTEGER, text TEXT, expires REAL);
                CREATE TABLE social_memories_v3(bot INTEGER, kind TEXT, owner INTEGER, speaker INTEGER, tier TEXT, fact_key TEXT, text TEXT, topic TEXT, updated REAL, expires REAL);
                CREATE TABLE social_profiles(bot INTEGER, kind TEXT, owner INTEGER, updated REAL, warmth INTEGER, style TEXT, room TEXT);
                CREATE TABLE social_reviews(id INTEGER PRIMARY KEY, bot INTEGER, kind TEXT, owner INTEGER, at REAL, turns INTEGER, ai_tone INTEGER, engagement TEXT, mood_shift TEXT, speaker INTEGER);
                CREATE TABLE social_outreach_v3(bot INTEGER, kind TEXT, owner INTEGER, consent INTEGER, last_in REAL, due REAL, topic TEXT, sent REAL, awaiting INTEGER, positive_reply INTEGER);
                CREATE TABLE social_outreach_outcomes(bot INTEGER, day TEXT, event TEXT, kind TEXT, owner INTEGER, at REAL);
                CREATE TABLE social_permissions_v3(bot INTEGER, kind TEXT, owner INTEGER, speaker INTEGER, enabled INTEGER);
                CREATE TABLE social_pending_delivery(bot INTEGER, token TEXT, expires REAL, kind TEXT, owner INTEGER, due REAL, topic TEXT);
                INSERT INTO autonomy_desires VALUES (1, 'tool_recovery', 'friction', 'internal', '', 1, 1798000000.0, 'self');
                '''
            )
            con.commit()
            con.close()

            data = collectors.collect_autonomy_and_usage(root)
            self.assertEqual(data['autonomy']['counts']['autonomy_desires'], 1)
            self.assertEqual(data['autonomy']['desires'][0]['topic'], 'tool_recovery')
            self.assertEqual(data['autonomy']['diagnostics']['status'], 'degraded')

    def test_autonomy_diagnostics_aggregates_counts_timestamps_and_telemetry_schemas(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            con = sqlite3.connect(root / 'autonomy.local.sqlite3')
            con.executescript(
                '''
                CREATE TABLE social_reviews(id INTEGER PRIMARY KEY, owner INTEGER, at REAL, summary TEXT);
                CREATE TABLE social_memories_v3(id INTEGER PRIMARY KEY, speaker INTEGER, text TEXT, updated REAL);
                CREATE TABLE autonomy_desire_proposals(id INTEGER PRIMARY KEY, status TEXT, created_at REAL, detail TEXT);
                CREATE TABLE autonomy_telemetry_daily(day TEXT, metric TEXT, count INTEGER);
                INSERT INTO social_reviews VALUES (1, 10001, 1798000000.0, 'PRIVATE_REVIEW_BODY');
                INSERT INTO social_memories_v3 VALUES (1, 20002, 'PRIVATE_MEMORY_FACT', 1798000600.0);
                INSERT INTO autonomy_desire_proposals VALUES (1, 'approved', 1798001200.0, 'PRIVATE_PROPOSAL_NOTE');
                INSERT INTO autonomy_desire_proposals VALUES (2, 'pending', 1798001800.0, 'ANOTHER_PRIVATE_NOTE');
                INSERT INTO autonomy_telemetry_daily VALUES ('2026-12-30', 'quiet_hours_skip', 5);
                INSERT INTO autonomy_telemetry_daily VALUES ('2026-12-31', 'quiet_hours_skip', 3);
                INSERT INTO autonomy_telemetry_daily VALUES ('2026-12-31', 'chime_allow', 2);
                '''
            )
            con.commit()
            con.close()

            diag = collectors.collect_autonomy_diagnostics(root)
            self.assertEqual(diag['status'], 'ok')
            self.assertTrue(diag['db_available'])
            self.assertEqual(diag['tables']['social_reviews']['count'], 1)
            self.assertEqual(diag['tables']['social_memories_v3']['count'], 1)
            self.assertEqual(diag['tables']['autonomy_desire_proposals']['count'], 2)
            self.assertEqual(diag['tables']['autonomy_telemetry_daily']['count'], 3)
            self.assertIsNotNone(diag['tables']['social_reviews']['latest_at'])
            self.assertEqual(diag['tables']['autonomy_telemetry_daily']['latest_at'], '2026-12-31')
            self.assertEqual(diag['proposal_statuses'], {'approved': 1, 'pending': 1})
            metrics = {row['metric']: row['total'] for row in diag['gating_counts']}
            self.assertEqual(metrics['quiet_hours_skip'], 8)
            self.assertEqual(metrics['chime_allow'], 2)
            self.assertEqual(diag['detail_counts'], [])
            self.assertTrue(all('details' not in row for row in diag['gating_counts']))
            serialized = json.dumps(diag)
            for secret_text in ('PRIVATE_REVIEW_BODY', 'PRIVATE_MEMORY_FACT', 'PRIVATE_PROPOSAL_NOTE', '10001', '20002'):
                self.assertNotIn(secret_text, serialized)

        # Wide numeric counter schema in autonomy_telemetry_daily
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            con = sqlite3.connect(root / 'autonomy.local.sqlite3')
            con.executescript(
                '''
                CREATE TABLE social_reviews(id INTEGER PRIMARY KEY, at REAL);
                CREATE TABLE social_memories_v3(id INTEGER PRIMARY KEY, updated REAL);
                CREATE TABLE autonomy_desire_proposals(id INTEGER PRIMARY KEY, status TEXT, updated_at TEXT);
                CREATE TABLE autonomy_telemetry_daily(day TEXT, chime_allowed INTEGER, quiet_blocked INTEGER, note TEXT);
                INSERT INTO social_reviews VALUES (1, 1798000000.0);
                INSERT INTO autonomy_desire_proposals VALUES (1, 'approved', '2026-12-31T10:20:30Z');
                INSERT INTO autonomy_telemetry_daily VALUES ('2026-12-31', 4, 9, 'PRIVATE_WIDE_TEXT');
                '''
            )
            con.commit()
            con.close()
            diag = collectors.collect_autonomy_diagnostics(root)
            self.assertEqual(diag['status'], 'ok')
            self.assertEqual(diag['tables']['autonomy_desire_proposals']['latest_at'], '2026-12-31 10:20:30')
            metrics = {row['metric']: row['total'] for row in diag['gating_counts']}
            self.assertEqual(metrics, {'quiet_blocked': 9, 'chime_allowed': 4})
            self.assertNotIn('PRIVATE_WIDE_TEXT', json.dumps(diag))

        # New schema with detail column preserves gating_counts and adds detail_counts
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            con = sqlite3.connect(root / 'autonomy.local.sqlite3')
            con.executescript(
                '''
                CREATE TABLE social_reviews(id INTEGER PRIMARY KEY, at REAL);
                CREATE TABLE social_memories_v3(id INTEGER PRIMARY KEY, updated REAL);
                CREATE TABLE autonomy_desire_proposals(id INTEGER PRIMARY KEY, status TEXT, created_at REAL);
                CREATE TABLE autonomy_telemetry_daily(day TEXT, metric TEXT, detail TEXT, count INTEGER);
                INSERT INTO social_reviews VALUES (1, 1798000000.0);
                INSERT INTO autonomy_telemetry_daily VALUES ('2027-01-01', 'review_skipped', 'single_turn_casual', 6);
                INSERT INTO autonomy_telemetry_daily VALUES ('2027-01-02', 'memory_filtered', 'topic', 1);
                INSERT INTO autonomy_telemetry_daily VALUES ('2027-01-02', 'memory_filtered', '', 2);
                INSERT INTO autonomy_telemetry_daily VALUES ('2027-01-02', 'memory_filtered', NULL, 1);
                '''
            )
            con.commit()
            con.close()
            diag = collectors.collect_autonomy_diagnostics(root)
            self.assertEqual(diag['status'], 'ok')
            by_metric = {row['metric']: row for row in diag['gating_counts']}
            self.assertEqual(by_metric['review_skipped']['total'], 6)
            self.assertEqual(by_metric['review_skipped']['details'], [
                {'detail': 'single_turn_casual', 'total': 6, 'latest_day': '2027-01-01'},
            ])
            self.assertEqual(by_metric['memory_filtered']['total'], 4)
            self.assertEqual(by_metric['memory_filtered']['details'], [
                {'detail': 'topic', 'total': 1, 'latest_day': '2027-01-02'},
            ])
            self.assertEqual(diag['detail_counts'], [
                {'metric': 'review_skipped', 'detail': 'single_turn_casual', 'total': 6, 'latest_day': '2027-01-01'},
                {'metric': 'memory_filtered', 'detail': 'topic', 'total': 1, 'latest_day': '2027-01-02'},
            ])

    def test_parse_nameservers_and_xiaoai_log_unit(self):
        sample = '# generated\nnameserver 192.0.2.1\nnameserver 1.1.1.1\n'
        self.assertEqual(collectors._parse_nameservers(sample), ['192.0.2.1', '1.1.1.1'])
        self.assertEqual(collectors.LOG_UNITS['xiaoai-gemini'], 'xiaoai-gemini.service')

    def test_qqmusic_manager_handles_missing_music_capture(self):
        mgr = qqmusic_login.QQMusicQRManager()
        with patch.object(qqmusic_login, '_import_music_capture', side_effect=ImportError('no module')):
            st = mgr.get_status()
            self.assertFalse(st['browser_ready'])
            self.assertEqual(st['error'], 'music_capture module unavailable')
            chk = mgr.check_login_live()
            self.assertEqual(chk['status'], 'unavailable')


class PanelHTTPTests(AioHTTPTestCase):
    async def get_application(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._bot_dir = Path(self._tmp.name)
        (self._bot_dir / 'local_settings.json').write_text(
            json.dumps({'GEMINI_API_KEY': 'AIza' 'HiddenSecretKey1234567890', 'ENABLE_AUTONOMY': True}),
            encoding='utf-8',
        )
        self._fake_qr = MagicMock()
        self._fake_qr.get_status.return_value = {
            'capture_enabled': True,
            'profile_dir': '/tmp/profile',
            'profile_initialized': False,
            'cookies_present': False,
            'browser_executable': '/usr/bin/chromium',
            'browser_ready': True,
            'cookie_expiry': None,
            'cookie_remaining_hours': None,
            'cookie_valid': False,
            'last_check': {'status': None, 'checked_at': None},
            'qr_session': {
                'active': False,
                'state': 'idle',
                'mode': 'qq',
                'message': 'idle',
                'has_qr': False,
                'qr_updated_at': 0,
                'remaining_seconds': 0,
            },
        }
        self._fake_qr.get_qr_png.return_value = None
        self._fake_qr.stop_qr.return_value = {'ok': True}
        return server.create_app(
            password='test-panel-password-123',
            session_secret='test-signing-secret-456',
            bot_dir=self._bot_dir,
            qr_manager=self._fake_qr,
        )

    async def tearDownAsync(self):
        await super().tearDownAsync()
        self._tmp.cleanup()

    async def test_unauthenticated_endpoints_return_401(self):
        for path in ('/api/overview', '/api/autonomy', '/api/autonomy/diagnostics', '/api/config', '/api/logs?unit=gmn-bot', '/api/qqmusic/status'):
            resp = await self.client.get(path)
            self.assertEqual(resp.status, 401, path)

    async def test_autonomy_diagnostics_endpoint_auth_and_degraded_fallback(self):
        auth = {'Authorization': 'Bearer test-panel-password-123'}
        resp = await self.client.get('/api/autonomy/diagnostics', headers=auth)
        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.headers.get('Cache-Control'), 'no-store')
        payload = await resp.json()
        self.assertEqual(payload['status'], 'unavailable')
        self.assertFalse(payload['db_available'])
        self.assertEqual(
            set(payload['tables'].keys()),
            {'social_reviews', 'social_memories_v3', 'autonomy_desire_proposals', 'autonomy_telemetry_daily'},
        )

    async def test_static_assets_and_path_traversal_blocked(self):
        idx = await self.client.get('/')
        self.assertEqual(idx.status, 200)
        self.assertEqual(idx.headers.get('X-Frame-Options'), 'DENY')
        self.assertIn("default-src 'self'", idx.headers.get('Content-Security-Policy', ''))

        bad = await self.client.get('/static/../server.py')
        self.assertEqual(bad.status, 404)

    async def test_login_csrf_bearer_and_whitelisted_restart_protection(self):
        bad = await self.client.post('/api/auth/login', json={'password': 'wrong'})
        self.assertEqual(bad.status, 401)

        ok = await self.client.post('/api/auth/login', json={'password': 'test-panel-password-123'})
        self.assertEqual(ok.status, 200)
        body = await ok.json()
        csrf = body['csrf_token']
        self.assertTrue(csrf)

        cfg = await self.client.get('/api/config')
        self.assertEqual(cfg.status, 200)
        text = await cfg.text()
        self.assertNotIn('AIzaHiddenSecretKey', text)
        self.assertIn('Configured (hidden)', text)

        no_csrf = await self.client.post('/api/services/gmn-bot.service/restart')
        self.assertEqual(no_csrf.status, 403)

        forbidden = await self.client.post(
            '/api/services/ssh.service/restart',
            headers={'X-CSRF-Token': csrf},
        )
        self.assertEqual(forbidden.status, 403)

        bad_log = await self.client.get('/api/logs?unit=sshd')
        self.assertEqual(bad_log.status, 400)

        https_login = await self.client.post(
            '/api/auth/login',
            json={'password': 'test-panel-password-123'},
            headers={'X-Forwarded-Proto': 'https'},
        )
        self.assertEqual(https_login.status, 200)
        self.assertIn('Secure', https_login.headers.get('Set-Cookie', ''))

        bearer = await self.client.get(
            '/api/qqmusic/status',
            headers={'Authorization': 'Bearer test-panel-password-123'},
        )
        self.assertEqual(bearer.status, 200)

    async def test_activity_is_authenticated_and_returns_only_counts(self):
        denied = await self.client.get('/api/activity')
        self.assertEqual(denied.status, 401)
        events = [
            '[Vision candidate failed] hidden',
            '[Vision answer] hidden',
            '[Vision fallback] local OCR',
            '[TTS sent]: hidden',
            '[TTS unconfirmed]: hidden',
            '[TTS unavailable]: hidden',
            '[Decision chime]: welcome=0.90 -> allow',
            '[Decision chime]: quiet=1.00 -> skip',
            'unrelated message [TTS sent]: hidden',
        ]
        auth = {'Authorization': 'Bearer test-panel-password-123'}
        with patch.object(collectors, '_run_cmd', return_value=(0, chr(10).join(events), '')) as run:
            response = await self.client.get('/api/activity?unit=other', headers=auth)
            self.assertEqual(response.status, 200)
            self.assertEqual(response.headers['Cache-Control'], 'no-store')
            self.assertEqual(await response.json(), {
                'sample': 9, 'counts': dict(vision=1, vision_failed=1, ocr=1, sent=1,
                                           unconfirmed=1, unavailable=1, allow=1, skip=1),
            })
            self.assertIn('gmn-bot.service', run.call_args.args)
        with patch.object(collectors, '_run_cmd', return_value=(1, '', 'hidden')):
            unavailable = await self.client.get('/api/activity', headers=auth)
            self.assertEqual(unavailable.status, 503)
            self.assertNotIn('hidden', await unavailable.text())

    async def test_login_rate_limiter_blocks_after_repeated_failures(self):
        for _ in range(server.MAX_LOGIN_FAILS):
            resp = await self.client.post('/api/auth/login', json={'password': 'wrong'})
            self.assertEqual(resp.status, 401)
        blocked = await self.client.post('/api/auth/login', json={'password': 'test-panel-password-123'})
        self.assertEqual(blocked.status, 429)

    async def test_optional_ssh_url_validated_and_auth_gated(self):
        self.assertEqual(server._safe_https_url('https://ssh.example.org/'), 'https://ssh.example.org/')
        for bad in ('', 'http://ssh.example.org/', 'javascript:alert(1)', 'https://user@ssh.example.org/', 'https://ssh.example.org/ "bad'):
            self.assertEqual(server._safe_https_url(bad), '')
        with patch.dict(os.environ, {'GMN_PANEL_SSH_URL': 'https://ssh.example.org'}):
            app = server.create_app(password='test-panel-password-123', session_secret='s' * 32, qr_manager=MagicMock())
            async with self.client.__class__(self.server.__class__(app)) as cli:
                await cli.start_server()
                anon = await (await cli.get('/api/auth/status')).json()
                self.assertEqual(anon, {'authenticated': False})
                login = await (await cli.post('/api/auth/login', json={'password': 'test-panel-password-123'})).json()
                self.assertEqual(login.get('ssh_url'), 'https://ssh.example.org')
                authed = await (await cli.get('/api/auth/status')).json()
                self.assertEqual(authed.get('ssh_url'), 'https://ssh.example.org')


class ModelRouteTelemetryTests(unittest.IsolatedAsyncioTestCase):
    def test_parse_model_routes_buckets_quantiles_and_fallbacks(self):
        lines = [
            '[Model route] gemini-helium chat ok 200 1200 ms',
            '[Model route] gemini-helium chat ok 200 1400 ms',
            '[Model route] gemini-helium chat timeout TimeoutError 8005 ms',
            '[Model route] gemini-helium chat error 429 310 ms',
            '[Model route] gemini-helium chat error 503 450 ms',
            '[Model route] gemini-helium chat error budget 0 ms',
            '[Model route] gemini-helium chat error ServerDisconnectedError 420 ms',
            '[Model route] gemini-helium chat error ValueError 90 ms',
            '[Model route] mimo chat ok 200 2100.5 ms',
            '[Model route] mimo chat ok 200 2500.5 ms',
            '[Model route] mimo chat ok 200 2900.5 ms',
            '[Model route] mimo chat ok 200 3100.5 ms',
            '[Chat fallback] mimo after gemini timeout',
            '[Chat fallback] paid-helium',
            '[Chat fallback] mimo',
            '[Model circuit] gemini-helium opened 180s',
            '[Model circuit] gemini-helium half_open',
            '[Model circuit] gemini-helium open',
            '[Model circuit] scope=gemini-helium/chat state=open seconds=120',
            '[Model circuit] scope=free state=half-open',
            '[Model circuit] scope=free state=recovered',
        ]
        res = collectors.parse_model_routes('\n'.join(lines))
        self.assertTrue(res['available'])
        self.assertEqual(res['status'], 'degraded')
        self.assertEqual(res['sample_lines'], len(lines))
        circuit_map = {(c['model'], c['state']): c['count'] for c in res['circuits']}
        self.assertEqual(circuit_map[('gemini-helium/chat', 'open')], 1)
        self.assertEqual(circuit_map[('free', 'half-open')], 1)
        self.assertEqual(circuit_map[('free', 'recovered')], 1)
        by_model = {row['model']: row for row in res['models']}

        gh = by_model['gemini-helium']
        self.assertEqual(gh['total'], 8)
        self.assertEqual(gh['ok'], 2)
        self.assertEqual(gh['timeout'], 1)
        self.assertEqual(gh['rate_limited'], 1)
        self.assertEqual(gh['server_error'], 1)
        self.assertEqual(gh['budget_exhausted'], 1)
        self.assertEqual(gh['transport_error'], 1)
        self.assertEqual(gh['other_error'], 1)
        self.assertEqual(gh['p50_ms'], 435)
        self.assertEqual(gh['max_ms'], 8005)

        mimo = by_model['mimo']
        self.assertEqual(mimo['total'], 4)
        self.assertEqual(mimo['ok'], 4)
        self.assertEqual(mimo['p50_ms'], 2700.5)
        self.assertEqual(mimo['max_ms'], 3100.5)

        self.assertEqual(res['fallbacks'], [
            {'provider': 'mimo', 'count': 2},
            {'provider': 'paid-helium', 'count': 1},
        ])
        self.assertEqual(res['circuits'], [
            {'model': 'gemini-helium', 'state': 'open', 'count': 2},
            {'model': 'free', 'state': 'half-open', 'count': 1},
            {'model': 'free', 'state': 'recovered', 'count': 1},
            {'model': 'gemini-helium', 'state': 'half-open', 'count': 1},
            {'model': 'gemini-helium/chat', 'state': 'open', 'count': 1},
        ])
        self.assertEqual(res['totals']['routes'], 12)
        self.assertEqual(res['totals']['transport_error'], 1)
        self.assertEqual(res['totals']['fallbacks'], 3)
        self.assertEqual(res['totals']['circuits'], 6)

    def test_transport_error_classification_and_degraded_status(self):
        codes = (
            'ServerDisconnectedError',
            'ConnectionResetError',
            'RemoteProtocolError',
            'ClientConnectorError',
            'ClientOSError',
            'ReadError',
            'ConnectError',
            'BrokenPipeError',
            'ProtocolError',
            'URLError',
        )
        lines = [f'[Model route] free-model chat error {code} 150 ms' for code in codes]
        res = collectors.parse_model_routes('\n'.join(lines))
        self.assertEqual(res['status'], 'degraded')
        row = res['models'][0]
        self.assertEqual(row['transport_error'], len(codes))
        self.assertEqual(row['other_error'], 0)
        self.assertEqual(row['timeout'], 0)
        self.assertEqual(res['totals']['transport_error'], len(codes))

        # Single transport error out of 2 calls (50% >= 15%) also marks degraded
        pair = '\n'.join([
            '[Model route] free-model chat ok 200 100 ms',
            '[Model route] free-model chat error ServerDisconnectedError 200 ms',
        ])
        pair_res = collectors.parse_model_routes(pair)
        self.assertEqual(pair_res['status'], 'degraded')
        self.assertEqual(pair_res['totals']['transport_error'], 1)

        # Timeout still takes precedence over transport markers
        self.assertEqual(collectors._classify_route_outcome('timeout', 'ConnectTimeout'), 'timeout')


class VoiceBridgeTelemetryTests(unittest.TestCase):
    def test_parse_voice_bridge_structured_and_legacy_lines(self):
        lines = [
            '[voice] stage=cloud reason=non_json cooldown=5',
            '[voice] stage=model reason=timeout cooldown=15',
            '[voice] stage=model reason=rate_limited cooldown=30',
            '[voice] stage=model reason=timeout cooldown=45',
            '[FastMiGPT] Mi Cloud returned a non-JSON payload, refreshing session',
            'Mi Cloud login refresh failed: transient network error',
        ]
        res = collectors.parse_voice_bridge('\n'.join(lines))
        self.assertTrue(res['available'])
        self.assertEqual(res['status'], 'degraded')
        self.assertEqual(res['sample_lines'], len(lines))
        self.assertEqual(res['total_events'], 6)
        self.assertEqual(res['by_stage'], {'cloud': 3, 'model': 3})
        self.assertEqual(res['max_cooldown_s'], 45)
        self.assertEqual(res['last_event'], {'stage': 'cloud', 'reason': 'login_refresh_failed', 'cooldown_s': 0})
        by_key = {(r['stage'], r['reason']): (r['count'], r['max_cooldown_s']) for r in res['by_reason']}
        self.assertEqual(by_key[('cloud', 'non_json')], (2, 5))
        self.assertEqual(by_key[('model', 'timeout')], (2, 45))
        self.assertEqual(by_key[('model', 'rate_limited')], (1, 30))
        self.assertEqual(by_key[('cloud', 'login_refresh_failed')], (1, 0))

        # Recovery marker returns status to healthy while keeping aggregate counts
        recovered = collectors.parse_voice_bridge('\n'.join(lines + ['Mi Cloud connection restored']))
        self.assertEqual(recovered['status'], 'healthy')
        self.assertEqual(recovered['total_events'], 7)
        self.assertEqual(recovered['last_event'], {'stage': 'cloud', 'reason': 'recovered', 'cooldown_s': 0})

    def test_voice_bridge_empty_unavailable_and_line_clamping(self):
        empty = collectors.parse_voice_bridge('-- Journal begins --\nStarted xiaoai-gemini.service\n')
        self.assertTrue(empty['available'])
        self.assertEqual(empty['status'], 'healthy')
        self.assertEqual(empty['total_events'], 0)
        self.assertIsNone(empty['last_event'])

        self.assertEqual(collectors.clamp_voice_bridge_lines(None), 400)
        self.assertEqual(collectors.clamp_voice_bridge_lines(''), 400)
        self.assertEqual(collectors.clamp_voice_bridge_lines('bad'), 400)
        self.assertEqual(collectors.clamp_voice_bridge_lines('50'), 200)
        self.assertEqual(collectors.clamp_voice_bridge_lines('350'), 350)
        self.assertEqual(collectors.clamp_voice_bridge_lines('9999'), 600)

        from unittest.mock import AsyncMock
        import asyncio
        with patch.object(collectors, '_run_cmd', new=AsyncMock(return_value=(1, '', 'journalctl failed'))):
            unavail = asyncio.run(collectors.collect_voice_bridge(300))
        self.assertFalse(unavail['available'])
        self.assertEqual(unavail['status'], 'unavailable')
        self.assertEqual(unavail['window_lines'], 300)
        self.assertEqual(unavail['total_events'], 0)

        rich_log = '\n'.join([
            '[01/02/27 12:20:56] WARNING  Mi Cloud returned a non-JSON        run_fast.py:206',
            '                             payload; preparing login refresh',
            '[01/02/27 12:21:10] INFO     Mi Cloud connection restored (after 2 consecutive failures)',
        ])
        rich_parsed = collectors.parse_voice_bridge(rich_log)
        self.assertEqual(rich_parsed['total_events'], 2)
        self.assertEqual(rich_parsed['status'], 'healthy')
        self.assertEqual(rich_parsed['last_event'], {'stage': 'cloud', 'reason': 'recovered', 'cooldown_s': 0})

    def test_empty_sample_and_unavailable_journal_are_distinct(self):
        empty = collectors.parse_model_routes('-- Journal begins --\nStarted bot service\n')
        self.assertTrue(empty['available'])
        self.assertEqual(empty['status'], 'healthy')
        self.assertEqual(empty['models'], [])
        self.assertEqual(empty['sample_lines'], 1)

        from unittest.mock import AsyncMock
        with patch.object(collectors, '_run_cmd', new=AsyncMock(return_value=(1, '', 'journalctl failed'))):
            import asyncio
            unavail = asyncio.run(collectors.collect_model_routes())
        self.assertFalse(unavail['available'])
        self.assertEqual(unavail['status'], 'unavailable')
        self.assertEqual(unavail['error'], 'journal_unavailable')

    def test_large_sample_latency_median_accuracy(self):
        samples = [float(i * 10) for i in range(1, 501)]
        reversed_lines = [f'[Model route] fast-model chat ok 200 {int(ms)} ms' for ms in reversed(samples)]
        res = collectors.parse_model_routes('\n'.join(reversed_lines))
        self.assertEqual(res['status'], 'healthy')
        row = res['models'][0]
        self.assertEqual(row['total'], 500)
        self.assertEqual(row['p50_ms'], 2505)
        self.assertEqual(row['max_ms'], 5000)

    def test_clamp_model_route_lines_strict_whitelist(self):
        self.assertEqual(collectors.clamp_model_route_lines(None), 600)
        self.assertEqual(collectors.clamp_model_route_lines(''), 600)
        self.assertEqual(collectors.clamp_model_route_lines('abc'), 600)
        self.assertEqual(collectors.clamp_model_route_lines('300'), 300)
        self.assertEqual(collectors.clamp_model_route_lines('600'), 600)
        self.assertEqual(collectors.clamp_model_route_lines('1000'), 1000)
        self.assertEqual(collectors.clamp_model_route_lines('-5'), 300)
        self.assertEqual(collectors.clamp_model_route_lines('0'), 300)
        self.assertEqual(collectors.clamp_model_route_lines('120'), 300)
        self.assertEqual(collectors.clamp_model_route_lines('99999'), 1000)
        self.assertEqual(collectors.clamp_model_route_lines('400'), 300)
        self.assertEqual(collectors.clamp_model_route_lines('850'), 1000)


class RepositoryHygieneTests(unittest.TestCase):
    def test_architecture_svg_is_valid_xml(self):
        svg_path = PANEL_DIR / 'docs' / 'architecture.svg'
        root = ET.fromstring(svg_path.read_text(encoding='utf-8'))
        self.assertTrue(root.tag.endswith('svg'))
        self.assertEqual(root.attrib.get('viewBox'), '0 0 1200 480')

    def test_no_leaked_private_ids_lan_ips_or_real_users(self):
        forbidden = [
            re.compile(r'AIza[0-9A-Za-z_-]{20,}'),
            re.compile(r'ghp_[0-9A-Za-z]{20,}|github_pat_[0-9A-Za-z_]{20,}'),
            re.compile(r'sk-(?:proj-|ant-)?[0-9A-Za-z_-]{20,}'),
            re.compile(r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----'),
            re.compile(r'\b(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}\b'),
            re.compile(r'[A-Za-z]:\\Users\\[^\s"\'<>]+|/home/[A-Za-z0-9._-]+/'),
            re.compile(r'(?i:\b(?:User|Group)=(?!gmn\b|nobody\b|root\b)[a-z_][a-z0-9_-]+)'),
        ]
        for path in sorted(PANEL_DIR.rglob('*')):
            if not path.is_file() or '.git' in path.parts or '__pycache__' in path.parts:
                continue
            text = path.read_text(encoding='utf-8', errors='ignore')
            for pattern in forbidden:
                self.assertFalse(pattern.search(text), f'{pattern.pattern} leaked in {path}')


if __name__ == '__main__':
    unittest.main()
