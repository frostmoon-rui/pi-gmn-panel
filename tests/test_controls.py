"""Local HTTP tests. No real credentials, external HA requests or Access keys."""
import json
import os
from pathlib import Path
import secrets
import tempfile
import time
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

import aiohttp
from aiohttp.test_utils import AioHTTPTestCase
from cryptography.hazmat.primitives.asymmetric import rsa
import jwt

import library
import protected_routes as routes
import server


class ControlTests(AioHTTPTestCase):
    async def get_application(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.music = self.root / 'audio'
        self.music.mkdir()
        self.origin = 'https://panel.example.org'
        self.password = secrets.token_hex(20)
        issuer = 'https://test.cloudflareaccess.com'
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.claims = dict(aud='test', iss=issuer, iat=int(time.time()), exp=int(time.time())+300)
        keys = patch('jwt.PyJWKClient')
        self.addCleanup(keys.stop)
        keys.start().return_value.get_signing_key_from_jwt.return_value.key = self.key.public_key()
        with patch.dict(os.environ, GMN_ACCESS_ISSUER=issuer, GMN_ACCESS_AUDIENCE='test',
                        GMN_PANEL_ORIGIN=self.origin, AUTHORIZED_MUSIC_DIR=str(self.music),
                        GMN_HA_SECRET_DIR=str(self.root), GMN_HA_ENTITIES='light.fixture'):
            return server.create_app(password=self.password, qr_manager=MagicMock())

    async def headers(self):
        login = await self.client.post('/api/auth/login', json={'password': self.password})
        csrf = (await login.json())['csrf_token']
        return {'Origin': self.origin, 'X-CSRF-Token': csrf,
                'Cf-Access-Jwt-Assertion': jwt.encode(self.claims, self.key, algorithm='RS256')}

    async def test_each_write_requires_cookie_csrf_origin_and_access(self):
        paths = ['/api/ha/call', '/api/ha/token', '/api/music-library/upload', '/api/music-library/delete']
        for path in paths + ['/api/ha/overview', '/api/music-library']:
            method = self.client.post if path in paths else self.client.get
            self.assertEqual((await method(path)).status, 401)
        h = await self.headers()
        for path in paths:
            for k in h:
                headers = {key: val for key, val in h.items() if key != k}
                self.assertEqual((await self.client.post(path, headers=headers)).status, 403)
            for extra in [{'Origin': 'null'}, {'Origin': self.origin+'.invalid'},
                          {'Referer': self.origin+'@example.net/'}, {'X-CSRF-Token': 'other'},
                          {'Authorization': 'Bearer ' + self.password}]:
                self.assertEqual((await self.client.post(path, headers=h | extra)).status, 403)
        for path in ['/api/ha/overview', '/api/music-library']:
            self.assertEqual((await self.client.get(path)).status, 403)
            for change in [dict(exp=1), dict(iss='https://example.net'), dict(aud='wrong')]:
                invalid = jwt.encode(self.claims | change, self.key, algorithm='RS256')
                bad = h | {'Cf-Access-Jwt-Assertion': invalid}
                self.assertEqual((await self.client.get(path, headers=bad)).status, 403)

    async def test_invalid_signature_and_disabled_config(self):
        h = await self.headers()
        forged = jwt.encode(self.claims, rsa.generate_private_key(public_exponent=65537, key_size=2048),
                            algorithm='RS256')
        h['Cf-Access-Jwt-Assertion'] = forged
        self.assertEqual((await self.client.get('/api/music-library', headers=h)).status, 403)
        with patch.dict(os.environ, {}, clear=True):
            self.assertFalse(routes.Access().verify(forged))

    async def test_ha_redirect_not_followed(self):
        with patch.object(aiohttp.ClientSession, 'request') as request:
            request.return_value.__aenter__.return_value.status = 302
            with self.assertRaises(routes.web.HTTPBadGateway):
                await routes._ha(secrets.token_urlsafe(32), '')
            self.assertFalse(request.call_args.kwargs['allow_redirects'])
            self.assertEqual(request.call_count, 1)

    async def test_home_allowlist_only(self):
        h = await self.headers()
        token = secrets.token_urlsafe(32)
        credential = patch.object(routes, '_credential', return_value=token)
        with credential, patch.object(routes, '_ha', new_callable=AsyncMock, return_value='on') as api:
            valid = {'entity_id': 'light.fixture', 'service': 'turn_on'}
            for bad in [dict(service='restart'), dict(service='../turn_on'), dict(entity_id='light.unknown'),
                        dict(entity_id='light.fixture/..'), dict(entity_id='script.fixture'),
                        dict(url='https://invalid.example'), dict(data={})]:
                result = await self.client.post('/api/ha/call', json=valid | bad, headers=h)
                self.assertIn(result.status, (400, 403))
            api.assert_not_awaited()
            result = await self.client.post('/api/ha/call', json=valid, headers=h)
            self.assertEqual(result.status, 200)
            api.assert_awaited_once_with(token, 'services/light/turn_on', {'entity_id': 'light.fixture'})
            r = await self.client.get('/api/ha/overview', headers=h)
            self.assertEqual((await r.json())['entities'][0]['state'], 'on')
            self.assertNotIn(token, await r.text())

    @unittest.skipUnless(os.name == 'posix', 'HA credential storage requires POSIX')
    async def test_manual_credential_lifecycle(self):
        h = await self.headers()
        secret = secrets.token_urlsafe(32)
        path = '/api/ha/token'
        with patch.object(routes, '_ha', new_callable=AsyncMock) as api:
            result = await self.client.post(path, json={'token': secret}, headers=h)
            self.assertEqual(result.status, 200)
            api.assert_awaited_once_with(secret, '')
            self.assertNotIn(secret, await result.text())
            f = self.root / routes.SECRET
            self.assertEqual(f.stat().st_mode & 0o777, 0o600)
            result = await self.client.post(path, json={'clear': True}, headers=h)
            self.assertEqual(result.status, 200)
            self.assertFalse(f.exists())

    async def test_upload_list_delete(self):
        h = await self.headers()
        path = '/api/music-library'
        def form():
            data = aiohttp.FormData()
            data.add_field('file', b'fixture', filename='sample.wav')
            data.add_field('title', 'Example')
            return data
        self.assertEqual((await self.client.post(path+'/upload', headers=h, data=form())).status, 200)
        self.assertEqual((await self.client.post(path+'/upload', headers=h, data=form())).status, 400)
        result = await self.client.get(path, headers=h)
        self.assertNotIn(str(self.root), await result.text())
        self.assertEqual((await result.json())['count'], 1)
        h.pop('Origin')
        h['Referer'] = self.origin + '/controls'
        for name in ['../sample.wav', 'catalog.json', '/sample.wav', 'a\\b.wav', 'sample.wav:other']:
            r = await self.client.post(path+'/delete', headers=h, json={'filename': name})
            self.assertEqual(r.status, 400)
        r = await self.client.post(path+'/delete', headers=h, json={'filename': 'sample.wav'})
        self.assertEqual(r.status, 200)
        self.assertFalse((self.music / 'sample.wav').exists())

    def test_reject_links_and_oversize(self):
        fields = dict(filename='clip.wav', title='Fixture')
        with patch.object(library, 'AUDIO_LIMIT', 2), self.assertRaises(ValueError):
            library.library(self.music, 'upload', fields, b'large')
        outside = self.root / 'outside'
        outside.write_text('[]')
        index = self.music / 'catalog.json'
        try:
            index.symlink_to(outside)
        except OSError:
            self.skipTest('Symlink privileges unavailable')
        with self.assertRaises((ValueError, OSError)):
            library.library(self.music, 'upload', fields, b'file')
        index.unlink()
        index.write_text(json.dumps([fields]))
        (self.music / 'clip.wav').symlink_to(outside)
        self.assertEqual(library.library(self.music)['count'], 0)
        with self.assertRaises((ValueError, OSError)):
            library.library(self.music, 'delete', fields)
        link = self.root / 'linked'
        link.symlink_to(self.music, target_is_directory=True)
        with self.assertRaises((ValueError, OSError)):
            library.library(link)
        self.assertEqual(outside.read_text(), '[]')
