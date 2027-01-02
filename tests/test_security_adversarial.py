"""Adversarial security, boundary, redaction, and DOM-XSS tests for Pi GMN Panel."""

from __future__ import annotations

import asyncio
import base64
import gzip
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import aiohttp
from aiohttp.test_utils import AioHTTPTestCase
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import jwt

PANEL_DIR = Path(__file__).resolve().parent.parent
if str(PANEL_DIR) not in sys.path:
    sys.path.insert(0, str(PANEL_DIR))

import collectors
import library
import protected_routes as routes
import qqmusic_login
import server


class AuthSessionAndRateLimitAdversarialTests(AioHTTPTestCase):
    async def get_application(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._bot_dir = Path(self._tmp.name)
        (self._bot_dir / 'local_settings.json').write_text('{}', encoding='utf-8')
        self._qr = MagicMock()
        self._qr.get_status.return_value = {'qr_session': {'active': False}}
        self._qr.stop_qr.return_value = {'ok': True}
        self._password = 'panel-secret-passphrase'
        return server.create_app(
            password=self._password,
            session_secret='a' * 64,
            bot_dir=self._bot_dir,
            qr_manager=self._qr,
        )

    async def tearDownAsync(self):
        await super().tearDownAsync()
        self._tmp.cleanup()

    async def test_unicode_passwords_never_raise_500_and_count_toward_rate_limit(self):
        for candidate in ('é-non-ascii', '\u0436-cyrillic', '🔑-emoji', '\u00e9' * 80):
            resp = await self.client.post('/api/auth/login', json={'password': candidate})
            self.assertEqual(resp.status, 401)
            bearer = await self.client.get(
                '/api/qqmusic/status',
                headers={'Authorization': f'Bearer {candidate}'},
            )
            self.assertEqual(bearer.status, 401)

    async def test_oversized_login_payload_rejected_with_413(self):
        huge = '{"password":"' + ('x' * (server.MAX_AUTH_JSON_BYTES + 512)) + '"}'
        resp = await self.client.post(
            '/api/auth/login',
            data=huge.encode('utf-8'),
            headers={'Content-Type': 'application/json'},
        )
        self.assertEqual(resp.status, 413)

    async def test_xff_spoofing_cannot_bypass_login_rate_limiter(self):
        for i in range(server.MAX_LOGIN_FAILS):
            resp = await self.client.post(
                '/api/auth/login',
                json={'password': 'wrong-password'},
                headers={
                    'X-Forwarded-For': f'198.51.100.{i + 1}',
                    'CF-Connecting-IP': f'203.0.113.{i + 1}',
                },
            )
            self.assertEqual(resp.status, 401)

        blocked = await self.client.post(
            '/api/auth/login',
            json={'password': self._password},
            headers={'X-Forwarded-For': '192.0.2.99', 'CF-Connecting-IP': '192.0.2.100'},
        )
        self.assertEqual(blocked.status, 429)

    async def test_logout_enforces_csrf_and_revokes_session_server_side(self):
        login = await self.client.post('/api/auth/login', json={'password': self._password})
        self.assertEqual(login.status, 200)
        csrf = (await login.json())['csrf_token']
        captured_cookie = login.cookies[server.SESSION_COOKIE].value

        # Cross-site logout without CSRF token must fail closed and keep session active
        bad_logout = await self.client.post('/api/auth/logout')
        self.assertEqual(bad_logout.status, 403)
        still_ok = await self.client.get('/api/config')
        self.assertEqual(still_ok.status, 200)

        # Valid logout revokes the session token server-side
        ok_logout = await self.client.post('/api/auth/logout', headers={'X-CSRF-Token': csrf})
        self.assertEqual(ok_logout.status, 200)

        # Replaying the captured session cookie after logout must return 401
        self.client.session.cookie_jar.update_cookies({server.SESSION_COOKIE: captured_cookie})
        replayed = await self.client.get('/api/config')
        self.assertEqual(replayed.status, 401)

    async def test_rate_limiter_and_session_revocation_maps_are_bounded(self):
        limiter = server.LoginRateLimiter()
        for idx in range(server.MAX_TRACKED_IPS + 300):
            limiter.record_failure(f'198.51.100.{idx}')
        self.assertLessEqual(len(limiter._fails), server.MAX_TRACKED_IPS)

        signer = server.SessionSigner('b' * 64)
        for _ in range(server.MAX_REVOKED_SESSIONS + 50):
            tok, _ = signer.create()
            signer.revoke(tok)
        self.assertLessEqual(len(signer._revoked), server.MAX_REVOKED_SESSIONS)


class AccessStage5AdversarialTests(AioHTTPTestCase):
    async def get_application(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.music = self.root / 'music'
        self.secrets_dir = self.root / 'ha_secret'
        self.music.mkdir()
        self.secrets_dir.mkdir()
        self.origin = 'https://panel.example.org'
        self.issuer = 'https://team-test.cloudflareaccess.com'
        self.audience = 'aud-tag-fixture-123'
        self.password = secrets.token_hex(20)
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        now = int(time.time())
        self.claims = {'aud': self.audience, 'iss': self.issuer, 'iat': now, 'exp': now + 300}

        self._jwk_patcher = patch('jwt.PyJWKClient')
        self.mock_jwk_cls = self._jwk_patcher.start()
        self.mock_jwk = self.mock_jwk_cls.return_value
        self.mock_jwk.get_signing_key_from_jwt.return_value.key = self.key.public_key()

        with patch.dict(
            os.environ,
            GMN_PANEL_CONTROLS='1',
            GMN_ACCESS_ISSUER=self.issuer,
            GMN_ACCESS_AUDIENCE=self.audience,
            GMN_PANEL_ORIGIN=self.origin,
            AUTHORIZED_MUSIC_DIR=str(self.music),
            GMN_HA_SECRET_DIR=str(self.secrets_dir),
            GMN_HA_ENTITIES='light.desk_lamp,climate.study_ac',
        ):
            return server.create_app(password=self.password, qr_manager=MagicMock())

    async def tearDownAsync(self):
        await super().tearDownAsync()
        self._jwk_patcher.stop()
        self._tmp.cleanup()

    async def _authed_headers(self) -> dict[str, str]:
        login = await self.client.post('/api/auth/login', json={'password': self.password})
        csrf = (await login.json())['csrf_token']
        assertion = jwt.encode(
            self.claims,
            self.key,
            algorithm='RS256',
            headers={'kid': 'key-2026-01'},
        )
        return {
            'Origin': self.origin,
            'X-CSRF-Token': csrf,
            'Cf-Access-Jwt-Assertion': assertion,
        }

    async def test_alg_none_hs256_and_bad_claims_rejected_before_jwks_network_fetch(self):
        h = await self._authed_headers()
        self.mock_jwk.get_signing_key_from_jwt.reset_mock()

        pub_pem = self.key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        # Craft raw HS256 key-confusion token manually (PyJWT blocks asymmetric PEM secrets client-side)
        b64url = lambda raw: base64.urlsafe_b64encode(raw).rstrip(b'=').decode('ascii')
        hs_head = b64url(json.dumps({'alg': 'HS256', 'typ': 'JWT', 'kid': 'unknown-hs'}).encode('utf-8'))
        hs_body = b64url(json.dumps(self.claims).encode('utf-8'))
        hs_sig = b64url(hmac.new(pub_pem, f'{hs_head}.{hs_body}'.encode('ascii'), hashlib.sha256).digest())
        hs256_confusion = f'{hs_head}.{hs_body}.{hs_sig}'
        alg_none = f"{b64url(b'{\"alg\":\"none\",\"typ\":\"JWT\"}')}.{hs_body}."
        bad_kid = jwt.encode(self.claims, self.key, algorithm='RS256', headers={'kid': '../../etc/passwd'})
        wrong_iss = jwt.encode(self.claims | {'iss': 'https://other.cloudflareaccess.com'}, self.key, algorithm='RS256', headers={'kid': 'unknown-1'})
        wrong_aud = jwt.encode(self.claims | {'aud': 'other-aud'}, self.key, algorithm='RS256', headers={'kid': 'unknown-2'})
        expired = jwt.encode(self.claims | {'exp': int(time.time()) - 120}, self.key, algorithm='RS256', headers={'kid': 'unknown-3'})
        future_iat = jwt.encode(self.claims | {'iat': int(time.time()) + 600}, self.key, algorithm='RS256', headers={'kid': 'unknown-4'})
        oversized = 'a.' + ('b' * 5000) + '.c'

        for bad_tok in (hs256_confusion, alg_none, bad_kid, wrong_iss, wrong_aud, expired, future_iat, oversized):
            resp = await self.client.get('/api/music-library', headers=h | {'Cf-Access-Jwt-Assertion': bad_tok})
            self.assertEqual(resp.status, 403)

        # None of the pre-check failures may trigger a synchronous JWKS lookup!
        self.mock_jwk.get_signing_key_from_jwt.assert_not_called()

    async def test_duplicate_access_headers_and_mismatched_origin_referer_rejected(self):
        h = await self._authed_headers()
        dup_headers = [
            ('Origin', self.origin),
            ('X-CSRF-Token', h['X-CSRF-Token']),
            ('Cf-Access-Jwt-Assertion', h['Cf-Access-Jwt-Assertion']),
            ('Cf-Access-Jwt-Assertion', h['Cf-Access-Jwt-Assertion']),
        ]
        dup_resp = await self.client.get('/api/music-library', headers=dup_headers)
        self.assertEqual(dup_resp.status, 403)

        mismatch = h | {'Referer': 'https://evil.example.org/panel'}
        mis_resp = await self.client.post(
            '/api/music-library/delete',
            json={'filename': 'song.mp3'},
            headers=mismatch,
        )
        self.assertEqual(mis_resp.status, 403)

    async def test_bearer_header_rejected_with_403_on_all_six_protected_routes(self):
        h = await self._authed_headers()
        with_bearer = h | {'Authorization': f'Bearer {self.password}'}
        for get_route in ('/api/ha/overview', '/api/music-library'):
            resp = await self.client.get(get_route, headers=with_bearer)
            self.assertEqual(resp.status, 403, get_route)
        for post_route in ('/api/ha/token', '/api/ha/call', '/api/music-library/upload', '/api/music-library/delete'):
            resp = await self.client.post(post_route, json={}, headers=with_bearer)
            self.assertEqual(resp.status, 403, post_route)

    async def test_multipart_upload_streaming_bounds_and_encoding_rejection(self):
        h = await self._authed_headers()

        # Valid gzip Content-Encoding must still be rejected with 400 by _json() (anti-zip-bomb)
        enc_resp = await self.client.post(
            '/api/music-library/delete',
            data=gzip.compress(b'{"filename":"a.mp3"}'),
            headers=h | {'Content-Type': 'application/json', 'Content-Encoding': 'gzip'},
        )
        self.assertEqual(enc_resp.status, 400)

        def raw_multipart(parts_spec: list[tuple[str, bytes, str | None]]) -> tuple[bytes, str]:
            boundary = '----PanelAdversarialBoundary7MA4YWxkTrZu0gW'
            chunks: list[bytes] = []
            for name, content, fname in parts_spec:
                disp = f'Content-Disposition: form-data; name="{name}"'
                if fname is not None:
                    disp += f'; filename="{fname}"'
                chunks.append(
                    f'--{boundary}\r\n{disp}\r\nContent-Type: application/octet-stream\r\n\r\n'.encode('utf-8')
                    + content
                    + b'\r\n'
                )
            chunks.append(f'--{boundary}--\r\n'.encode('utf-8'))
            return b''.join(chunks), f'multipart/form-data; boundary={boundary}'

        # Oversized metadata field (> 1024 bytes) aborts with 400 without leaving temp files
        bad_body, bad_ct = raw_multipart([
            ('title', b'T' * 2048, None),
            ('file', b'ID3-small-audio', 'demo.mp3'),
        ])
        resp = await self.client.post(
            '/api/music-library/upload',
            data=bad_body,
            headers=h | {'Content-Type': bad_ct},
        )
        self.assertEqual(resp.status, 400)
        self.assertEqual(list(self.music.iterdir()), [])

        # Raw Content-Disposition traversal filename must be rejected with 400 (never silently basename-normalized)
        trav_body, trav_ct = raw_multipart([
            ('title', b'Traversal', None),
            ('file', b'ID3-small-audio', '../traverse.mp3'),
        ])
        trav_resp = await self.client.post(
            '/api/music-library/upload',
            data=trav_body,
            headers=h | {'Content-Type': trav_ct},
        )
        self.assertEqual(trav_resp.status, 400)
        self.assertEqual(list(self.music.iterdir()), [])


class FilesystemCollectorAndFrontendXSSAdversarialTests(unittest.IsolatedAsyncioTestCase):
    def test_unicode_nfc_normalization_and_bidi_control_rejection_in_library(self):
        with tempfile.TemporaryDirectory() as td:
            nfc_name = 'caf\u00e9.mp3'
            nfd_name = 'cafe\u0301.mp3'
            res = library.library(
                td,
                'upload',
                {'filename': nfd_name, 'title': 'Cafe\u0301 Song', 'creator': 'Artist', 'license': 'CC0', 'aliases': []},
                b'audio-bytes',
            )
            self.assertTrue(res['ok'])
            self.assertEqual(res['track']['filename'], nfc_name)

            # Uploading visually identical NFC after NFD must fail closed as duplicate
            with self.assertRaises(ValueError):
                library.library(
                    td,
                    'upload',
                    {'filename': nfc_name, 'title': 'Duplicate', 'creator': '', 'license': '', 'aliases': []},
                    b'audio-bytes-2',
                )

            # Bidirectional override (RLO \u202e) and C1/DEL controls must be rejected
            for bad_meta in ('Track \u202egp3.exe', 'Bad\x7fTitle', 'C1\x85Control'):
                with self.assertRaises(ValueError):
                    library._label(bad_meta, required=True)
            for bad_file in ('.hidden.mp3', '../escape.mp3', 'con.mp3', 'aux.opus', 'rlo\u202e.mp3'):
                with self.assertRaises(ValueError):
                    library._audio_name(bad_file)

            # Atomic rollback on index failure leaves zero orphan audio or .pending-* files
            with patch.object(library, '_index', side_effect=OSError('disk full')):
                with self.assertRaises(OSError):
                    library.library(
                        td,
                        'upload',
                        {'filename': 'rollback.mp3', 'title': 'Rollback', 'creator': '', 'license': '', 'aliases': []},
                        b'data',
                    )
            remaining = {p.name for p in Path(td).iterdir()}
            self.assertEqual(remaining, {nfc_name, 'catalog.json'})

    def test_separate_storage_rejects_realpath_alias_between_audio_and_credentials(self):
        with tempfile.TemporaryDirectory() as td:
            real_dir = Path(td) / 'shared_real'
            real_dir.mkdir()
            alias_dir = Path(td) / 'cred_link'
            linked = False
            try:
                os.symlink(real_dir, alias_dir, target_is_directory=True)
                linked = True
            except OSError:
                pass
            env = {
                'AUTHORIZED_MUSIC_DIR': str(real_dir),
                'GMN_HA_SECRET_DIR': str(alias_dir),
            }
            if linked:
                with patch.dict(os.environ, env):
                    with self.assertRaises(ValueError):
                        routes.install(aiohttp.web.Application())
            else:
                orig_realpath = os.path.realpath
                with patch.dict(os.environ, env), patch(
                    'os.path.realpath',
                    side_effect=lambda p: str(real_dir) if str(p) in {str(real_dir), str(alias_dir)} else orig_realpath(p),
                ):
                    with self.assertRaises(ValueError):
                        routes.install(aiohttp.web.Application())

    async def test_collector_redacts_json_quoted_url_encoded_multiline_pem_and_nested_configs(self):
        pem_begin = '-----BEGIN ' + 'RSA PRIVATE KEY-----'
        pem_end = '-----END ' + 'RSA PRIVATE KEY-----'
        samples = (
            '{"api_key": "myJsonQuotedSecretValue999", "ok": true}\n'
            "password='singleQuotedPassword123' token=\"doubleQuotedToken456\"\n"
            'GET /callback?access_token%3DurlEncodedSecret789&next=1\n'
            'Authorization: Bearer%20eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.secretPayload\n'
            'Cookie: gmn_panel_session=rawSessionTokenValue12345; qqmusic_key="qmSecret888"\n'
            'aws=AKIAIOSFODNN7EXAMPLE\n'
            f'{pem_begin}\nMIIEpAIBAAKCAQEA7589secretKeyBodyLine\n{pem_end}'
        )
        scrubbed = collectors.redact_text(samples)
        for leaked in (
            'myJsonQuotedSecretValue999',
            'singleQuotedPassword123',
            'doubleQuotedToken456',
            'urlEncodedSecret789',
            'secretPayload',
            'rawSessionTokenValue12345',
            'qmSecret888',
            'AKIAIOSFODNN7EXAMPLE',
            'MIIEpAIBAAKCAQEA7589secretKeyBodyLine',
        ):
            self.assertNotIn(leaked, scrubbed)

        # Nested non-secret top-level key in local_settings.json must still scrub inner secret keys
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / 'local_settings.json').write_text(
                json.dumps({
                    'UPSTREAM_PROVIDERS': {
                        'primary': {'api_key': 'nestedSecretKey12345', 'model': 'flash'},
                    },
                    'CUSTOM_HEADER': 'Authorization: Bearer inlineBearerSecret987654321',
                }),
                encoding='utf-8',
            )
            cfg = collectors.collect_config_summary(root)
            serialized = json.dumps(cfg)
            self.assertNotIn('nestedSecretKey12345', serialized)
            self.assertNotIn('inlineBearerSecret987654321', serialized)

    async def test_run_cmd_timeout_kills_child_and_loopback_food_url_enforced(self):
        t0 = time.monotonic()
        rc, out, err = await collectors._run_cmd(
            sys.executable, '-c', 'import time; time.sleep(30)',
            timeout=0.25,
        )
        elapsed = time.monotonic() - t0
        self.assertEqual(rc, 1)
        self.assertEqual(out, '')
        self.assertLess(elapsed, 5.0)

        with patch.object(collectors, 'FOOD_MAP_URL', 'https://evil.example.org/api/foods'):
            res = collectors.collect_food_map_summary()
            self.assertFalse(res['available'])
            self.assertEqual(res['error'], 'NonLoopbackFoodMapUrl')

    def test_ro_sqlite_snapshot_cleans_up_temp_dir_on_wal_fallback(self):
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / 'test.sqlite3'
            con = sqlite3.connect(db_path)
            con.execute('CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT)')
            con.execute("INSERT INTO items(name) VALUES ('ok')")
            con.commit()
            con.close()

            orig_connect = sqlite3.connect
            calls = 0

            def flaky_ro_connect(target, *args, **kwargs):
                nonlocal calls
                calls += 1
                if calls == 1:
                    raise sqlite3.OperationalError('unable to open database file')
                return orig_connect(target, *args, **kwargs)

            created_Watch = []
            orig_tmp = tempfile.TemporaryDirectory

            def track_tmp(*args, **kwargs):
                t = orig_tmp(*args, **kwargs)
                created_Watch.append(Path(t.name))
                return t

            with patch('collectors.sqlite3.connect', side_effect=flaky_ro_connect), \
                    patch('collectors.tempfile.TemporaryDirectory', side_effect=track_tmp):
                with collectors._open_ro_sqlite(db_path) as ro_conn:
                    self.assertIsNotNone(ro_conn)
                    row = ro_conn.execute('SELECT name FROM items').fetchone()
                    self.assertEqual(row['name'], 'ok')

            self.assertEqual(len(created_Watch), 1)
            self.assertFalse(created_Watch[0].exists())

    def test_safe_https_url_and_static_frontend_dom_xss_audit(self):
        for bad in (
            'javascript:alert(1)',
            'data:text/html,<script>alert(1)</script>',
            'http://ssh.example.org',
            'https://user:pass@ssh.example.org',
            'https://.example.org',
            'https://example..org',
            'https://-bad.example.org',
            'https://ssh.example.org:99999',
            'https://ssh.example.org/\r\nInjected: 1',
        ):
            self.assertEqual(server._safe_https_url(bad), '', bad)
        self.assertEqual(server._safe_https_url('https://ssh.example.org:8443/term'), 'https://ssh.example.org:8443/term')

        app_js = (PANEL_DIR / 'static' / 'app.js').read_text(encoding='utf-8')
        index_html = (PANEL_DIR / 'static' / 'index.html').read_text(encoding='utf-8')
        self.assertTrue(app_js.startswith("'use strict';"))
        for forbidden_sink in ('innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write', 'eval(', 'new Function'):
            self.assertNotIn(forbidden_sink, app_js)
        self.assertIsNone(re.search(r'\bon[a-z]+\s*=', index_html, re.IGNORECASE))
        for required_ux in ('AbortController', 'conn-banner', 'renderAutonomyDiagnostics', 'reconnectPanel'):
            self.assertIn(required_ux, app_js)
        for required_id in ('conn-banner', 'btn-conn-retry', 'diag-tables-grid', 'diag-gating-list'):
            self.assertIn(required_id, index_html)

    def test_autonomy_diagnostics_resists_corrupt_missing_symlink_and_untrusted_rows(self):
        # Missing database degrades cleanly
        with tempfile.TemporaryDirectory() as td:
            res = collectors.collect_autonomy_diagnostics(Path(td))
            self.assertEqual(res['status'], 'unavailable')
            self.assertFalse(res['db_available'])

        # Corrupt / malformed non-SQLite database file degrades cleanly without throwing
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / 'autonomy.local.sqlite3').write_bytes(b'NOT A VALID SQLITE DATABASE\x00\xff' * 16)
            res = collectors.collect_autonomy_diagnostics(root)
            self.assertEqual(res['status'], 'unavailable')
            self.assertFalse(res['db_available'])

        # Symlinked database pointing outside bot_dir must be refused
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / 'bot'
            outside = Path(td) / 'outside.sqlite3'
            root.mkdir()
            con = sqlite3.connect(outside)
            con.execute('CREATE TABLE social_reviews(id INTEGER PRIMARY KEY, at REAL)')
            con.execute('INSERT INTO social_reviews VALUES (1, 1798000000.0)')
            con.commit()
            con.close()
            db_link = root / 'autonomy.local.sqlite3'
            linked = False
            try:
                os.symlink(outside, db_link)
                linked = True
            except OSError:
                pass
            if linked:
                res = collectors.collect_autonomy_diagnostics(root)
                self.assertEqual(res['status'], 'unavailable')
                self.assertFalse(res['db_available'])
            else:
                with patch.object(Path, 'is_symlink', return_value=True):
                    res = collectors.collect_autonomy_diagnostics(root)
                    self.assertEqual(res['status'], 'unavailable')
                    self.assertFalse(res['db_available'])

        # Injection-like telemetry metric names and private memory text must never leak
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            con = sqlite3.connect(root / 'autonomy.local.sqlite3')
            con.executescript(
                """
                CREATE TABLE social_reviews(id INTEGER PRIMARY KEY, at REAL);
                CREATE TABLE social_memories_v3(id INTEGER PRIMARY KEY, text TEXT, updated REAL);
                CREATE TABLE autonomy_desire_proposals(id INTEGER PRIMARY KEY, status TEXT, created_at REAL);
                CREATE TABLE autonomy_telemetry_daily(day TEXT, metric TEXT, detail TEXT, count INTEGER);
                INSERT INTO social_memories_v3 VALUES (1, 'TOP_SECRET_CHAT_TRANSCRIPT', 1798000000.0);
                INSERT INTO autonomy_desire_proposals VALUES (1, '<script>evil</script>', 1798000000.0);
                INSERT INTO autonomy_telemetry_daily VALUES ('2026-12-31', '''; DROP TABLE social_reviews; --', 'bad', 99);
                INSERT INTO autonomy_telemetry_daily VALUES ('2026-12-31', 'safe_gate_reason', 'topic', 7);
                INSERT INTO autonomy_telemetry_daily VALUES ('2026-12-31', 'safe_gate_reason', '<script>alert(1)</script>', 5);
                INSERT INTO autonomy_telemetry_daily VALUES ('2026-12-31', 'safe_gate_reason', 'a'' OR 1=1 --', 4);
                INSERT INTO autonomy_telemetry_daily VALUES ('2026-12-31', 'safe_gate_reason', 'x', 1);
                INSERT INTO autonomy_telemetry_daily VALUES ('2026-12-31', 'safe_gate_reason', 'has space', 2);
                INSERT INTO autonomy_telemetry_daily VALUES ('2026-12-31', 'safe_gate_reason', ' leading', 2);
                INSERT INTO autonomy_telemetry_daily VALUES ('2026-12-31', 'safe_gate_reason', 'ctrl\x07char', 3);
                INSERT INTO autonomy_telemetry_daily VALUES ('2026-12-31', 'safe_gate_reason', 'overlong_detail_0123456789012345678901234567890123456789', 8);
                INSERT INTO autonomy_telemetry_daily VALUES ('2026-12-31', 'safe_gate_reason', '', 6);
                """
            )
            con.commit()
            con.close()
            res = collectors.collect_autonomy_diagnostics(root)
            serialized = json.dumps(res)
            self.assertNotIn('TOP_SECRET_CHAT_TRANSCRIPT', serialized)
            self.assertNotIn('DROP TABLE', serialized)
            self.assertNotIn('<script>', serialized)
            self.assertNotIn('OR 1=1', serialized)
            self.assertNotIn('has space', serialized)
            self.assertNotIn(' leading', serialized)
            self.assertNotIn('ctrl', serialized)
            self.assertNotIn('overlong_detail_', serialized)
            self.assertEqual(res['proposal_statuses'], {'other': 1})
            self.assertEqual([m['metric'] for m in res['gating_counts']], ['safe_gate_reason'])
            self.assertEqual([d['detail'] for d in res['detail_counts']], ['topic', 'x'])
            self.assertEqual([d['detail'] for d in res['gating_counts'][0]['details']], ['topic', 'x'])


class ModelRouteAdversarialTests(AioHTTPTestCase):
    async def get_application(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._password = secrets.token_hex(16)
        return server.create_app(
            password=self._password,
            session_secret='c' * 64,
            bot_dir=Path(self._tmp.name),
            qr_manager=MagicMock(),
        )

    async def tearDownAsync(self):
        await super().tearDownAsync()
        self._tmp.cleanup()

    async def test_model_routes_requires_auth_and_sets_no_store(self):
        unauth = await self.client.get('/api/model-routes')
        self.assertEqual(unauth.status, 401)
        self.assertIn('no-store', unauth.headers.get('Cache-Control', ''))

        login = await self.client.post('/api/auth/login', json={'password': self._password})
        self.assertEqual(login.status, 200)
        fake_logs = '\n'.join([
            '[Model route] gemini-helium chat ok 200 950 ms',
            '[Model route] gemini-helium chat timeout TimeoutError 8000 ms',
            '[Chat fallback] mimo SECRET_CHAT_BODY_MUST_NOT_APPEAR',
            '[Group 99999] [Model route] spoofed chat error 503 10 ms',
            ' [Model route] leading-space chat error 429 10 ms',
            '[Model route] <script>alert(1)</script> chat ok 200 10 ms',
            '[Model route] ok-model chat ok 200 10 ms extra-injected-text',
            '[Model route] huge-ms chat ok 200 999999 ms',
            '[Model route] ' + ('x' * 520) + ' chat ok 200 10 ms',
            '[Model route] ctrl\x07model chat ok 200 10 ms',
        ])
        from unittest.mock import AsyncMock
        with patch.object(collectors, '_run_cmd', new=AsyncMock(return_value=(0, fake_logs, ''))):
            resp = await self.client.get('/api/model-routes')
            self.assertEqual(resp.status, 200)
            self.assertIn('no-store', resp.headers.get('Cache-Control', ''))
            payload = await resp.json()

        serialized = json.dumps(payload)
        for forbidden in ('SECRET_CHAT_BODY_MUST_NOT_APPEAR', 'spoofed', 'leading-space', '<script>', 'extra-injected-text', 'huge-ms', '99999', 'ctrl'):
            self.assertNotIn(forbidden, serialized)
        self.assertEqual([m['model'] for m in payload['models']], ['gemini-helium'])
        self.assertEqual(payload['models'][0]['total'], 2)
        self.assertEqual(payload['fallbacks'], [{'provider': 'mimo', 'count': 1}])

    def test_model_route_ui_uses_safe_dom_and_abort_controller(self):
        html = (PANEL_DIR / 'static' / 'index.html').read_text(encoding='utf-8')
        js = (PANEL_DIR / 'static' / 'app.js').read_text(encoding='utf-8')
        css = (PANEL_DIR / 'static' / 'style.css').read_text(encoding='utf-8')
        for required_id in (
            'routes-heading', 'routes-status-pill', 'routes-summary', 'routes-tbody',
            'routes-fallbacks-list', 'routes-circuits-list',
            'routes-lines', 'btn-routes-refresh',
            'voice-heading', 'voice-status-pill', 'voice-summary', 'voice-reasons-list',
            'usage-alert-bar', 'usage-alert-text', 'usage-alert-pill',
            'btn-napcat-unlock',
        ):
            self.assertIn(f'id="{required_id}"', html)
        for required_fn in (
            'renderModelRoutes', 'loadModelRoutes', 'void loadModelRoutes(signal, seq)',
            'renderVoiceBridge', 'loadVoiceBridge', 'void loadVoiceBridge(signal, seq)', '/api/voice-bridge',
            'renderUsageAlertBar', 'routesAbortController', '/api/qq/watchdog/unlock',
            'detail_counts', 'transport_error',
        ):
            self.assertIn(required_fn, js)
        self.assertIn('<th>Transport</th>', html)
        for forbidden_sink in ('innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write'):
            self.assertNotIn(forbidden_sink, js)
        self.assertIn('aspect-ratio: 1 / 1', css)

    async def test_model_routes_lines_query_clamping(self):
        login = await self.client.post('/api/auth/login', json={'password': self._password})
        self.assertEqual(login.status, 200)
        from unittest.mock import AsyncMock
        with patch.object(collectors, '_run_cmd', new=AsyncMock(return_value=(0, '', ''))) as cmd_mock:
            for query, expected in [('300', '300'), ('600', '600'), ('1000', '1000'), ('1', '300'), ('99999', '1000'), ('bad', '600')]:
                resp = await self.client.get(f'/api/model-routes?lines={query}')
                self.assertEqual(resp.status, 200)
                body = await resp.json()
                self.assertEqual(str(body['window_lines']), expected)
                self.assertIn(expected, cmd_mock.call_args.args)

    async def test_voice_bridge_requires_auth_and_blocks_injected_lines(self):
        unauth = await self.client.get('/api/voice-bridge')
        self.assertEqual(unauth.status, 401)
        self.assertIn('no-store', unauth.headers.get('Cache-Control', ''))

        login = await self.client.post('/api/auth/login', json={'password': self._password})
        self.assertEqual(login.status, 200)
        fake_logs = '\n'.join([
            '[voice] stage=tts reason=timeout cooldown=20',
            'Mi Cloud returned a non-JSON payload PRIVATE_SPOKEN_QUESTION_TOKEN=AIzaSecret123',
            '[voice] stage=<script> reason=xss cooldown=10',
            '[voice] stage=model reason=bad cooldown=9999',
            '[voice] stage=model reason=ok cooldown=0 extra=SECRET_VOICE_TRANSCRIPT',
            'spoofed [voice] stage=cloud reason=fake cooldown=12',
            '[voice] stage=ctrl\x07 reason=bad cooldown=1',
            '[voice] stage=' + ('a' * 520) + ' reason=long cooldown=1',
        ])
        from unittest.mock import AsyncMock
        with patch.object(collectors, '_run_cmd', new=AsyncMock(return_value=(0, fake_logs, ''))) as cmd_mock:
            resp = await self.client.get('/api/voice-bridge?lines=9999')
            self.assertEqual(resp.status, 200)
            self.assertIn('no-store', resp.headers.get('Cache-Control', ''))
            payload = await resp.json()
            self.assertIn('600', cmd_mock.call_args.args)

        serialized = json.dumps(payload)
        for forbidden in (
            'PRIVATE_SPOKEN_QUESTION', 'AIzaSecret123', '<script>', 'SECRET_VOICE_TRANSCRIPT',
            'spoofed', 'fake', '9999', 'ctrl',
        ):
            self.assertNotIn(forbidden, serialized)
        self.assertEqual(payload['total_events'], 2)
        self.assertEqual(payload['status'], 'degraded')
        self.assertEqual(payload['max_cooldown_s'], 20)
        self.assertEqual(payload['window_lines'], 600)
        self.assertEqual(payload['by_stage'], {'tts': 1, 'cloud': 1})


if __name__ == '__main__':
    unittest.main()
