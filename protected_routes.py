"""Opt-in management routes for a loopback Cloudflare Tunnel origin."""
import asyncio
import errno
import stat
import os
import json
import re
import time
from urllib.parse import urlsplit

import aiohttp
from aiohttp import web
import jwt

from library import AUDIO_LIMIT, _directory, _leaf, _read_file, _size, _write, library

SERVICES = {
    'light': ('turn_on', 'turn_off', 'toggle'),
    'switch': ('turn_on', 'turn_off', 'toggle'),
    'fan': ('turn_on', 'turn_off', 'toggle'),
    'climate': ('turn_on', 'turn_off'),
    'input_boolean': ('turn_on', 'turn_off', 'toggle'),
}
HA_ORIGIN = 'http://localhost:8123'
SECRET = 'ha-credential'


def _entity(value):
    if not isinstance(value, str) or not re.fullmatch(r'[a-z_]{1,32}\.[a-z0-9_]{1,96}', value):
        raise ValueError
    domain = value.split('.')[0]
    if domain not in SERVICES:
        raise ValueError
    return domain


def _source(request, origin):
    if not origin or not re.fullmatch(r'https://[a-z0-9.-]+(?::\d{1,5})?', origin):
        return False
    headers = request.headers
    found = False
    for name in ('Origin', 'Referer'):
        values = headers.getall(name, [])
        if not values:
            continue
        if len(values) != 1 or re.search(r'[\s\\]', values[0]):
            return False
        if name == 'Origin':
            if values[0] != origin:
                return False
        else:
            parts = urlsplit(values[0])
            if f'{parts.scheme}://{parts.netloc}' != origin:
                return False
        found = True
    return found


class Access:
    def __init__(self):
        self.origin = os.getenv('GMN_PANEL_ORIGIN', '')
        self.issuer = os.getenv('GMN_ACCESS_ISSUER', '')
        self.audience = os.getenv('GMN_ACCESS_AUDIENCE', '')
        self.keys = None
        if (self.audience and re.fullmatch(r'https://[a-z0-9-]+\.cloudflareaccess\.com', self.issuer)
                and re.fullmatch(r'https://[a-z0-9.-]+(?::\d{1,5})?', self.origin)):
            self.keys = jwt.PyJWKClient(self.issuer + '/cdn-cgi/access/certs', timeout=4)

    def verify(self, assertion):
        if not self.keys or not isinstance(assertion, str) or not assertion or len(assertion) > 4096:
            return False
        if not assertion.isascii() or assertion.count('.') != 2:
            return False
        try:
            header = jwt.get_unverified_header(assertion)
            if not isinstance(header, dict) or header.get('alg') != 'RS256':
                return False
            kid = header.get('kid')
            if kid is not None and (not isinstance(kid, str) or not re.fullmatch(r'[A-Za-z0-9._-]{1,128}', kid)):
                return False
            # Pre-check unverified claims before PyJWKClient performs any network JWKS lookup on unknown kid.
            unverified = jwt.decode(
                assertion,
                options={'verify_signature': False, 'require': ['exp', 'iat', 'aud', 'iss']},
            )
            now = time.time()
            if unverified.get('iss') != self.issuer:
                return False
            aud = unverified.get('aud')
            aud_ok = (aud == self.audience) if isinstance(aud, str) else (
                isinstance(aud, list) and self.audience in aud
            )
            if not aud_ok:
                return False
            exp = unverified.get('exp')
            iat = unverified.get('iat')
            if type(exp) is not int or type(iat) is not int or iat >= exp:
                return False
            if exp <= now - 30 or iat > now + 60:
                return False
            key = self.keys.get_signing_key_from_jwt(assertion).key
            jwt.decode(assertion, key, algorithms=['RS256'], audience=self.audience,
                       issuer=self.issuer, options={'require': ['exp', 'iat', 'aud', 'iss']})
            return True
        except (jwt.PyJWTError, OSError, ValueError, TypeError, OverflowError, RecursionError):
            return False


def _credential(directory, value=None):
    with _directory(directory) as base:
        if os.name != 'posix':
            raise ValueError
        info = os.fstat(base[1])
        if stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != os.geteuid():
            raise ValueError
        if value:
            _write(base, SECRET, value.encode())
            return
        try:
            if value == '':
                _size(base, SECRET, 4096)
                os.unlink(_leaf(base, SECRET), dir_fd=base[1])
                return
            return _read_file(base, SECRET, 4096, private=True).decode()
        except FileNotFoundError:
            return None


async def _ha(token, path, data=None):
    # Only server-built relative paths. Never forward credentials on redirects.
    timeout = aiohttp.ClientTimeout(total=5)
    async with aiohttp.ClientSession(timeout=timeout, trust_env=False) as client:
        async with client.request('POST' if data else 'GET', HA_ORIGIN + '/api/' + path,
                                  json=data, headers={'Authorization': 'Bearer ' + token},
                                  allow_redirects=False) as resp:
            if resp.status != 200:
                raise web.HTTPBadGateway(text='Home Assistant request rejected')
            if path.startswith('states/'):
                body = bytearray()
                async for chunk in resp.content.iter_chunked(8192):
                    body.extend(chunk)
                    if len(body) > 65536:
                        raise ValueError
                state = json.loads(body).get('state')
                return state if state in {'on', 'off', 'unavailable', 'heat', 'cool', 'auto', 'idle'} else 'unknown'


async def _json(request):
    if (request.content_type != 'application/json' or request.content_length is None
            or request.content_length > 8192 or 'Content-Encoding' in request.headers
            or 'Transfer-Encoding' in request.headers):
        raise ValueError
    raw = await request.content.readexactly(request.content_length)
    body = json.loads(raw.decode('utf-8'))
    if not isinstance(body, dict):
        raise ValueError
    return body


async def _upload(request):
    if (request.content_length is None or request.content_length > AUDIO_LIMIT + 32768
            or request.content_type != 'multipart/form-data' or 'Content-Encoding' in request.headers
            or 'Transfer-Encoding' in request.headers):
        raise ValueError
    fields = {}
    reader = await request.multipart()
    parts_seen = 0
    async for part in reader:
        parts_seen += 1
        if parts_seen > 8 or not isinstance(part, aiohttp.BodyPartReader):
            raise ValueError
        # Reject paths before multipart parsing can silently strip components.
        dispositions = part.headers.getall('Content-Disposition', [])
        if (len(dispositions) != 1
                or re.search(r'(?:\.\.|[/\\]|%2[fF]|%5[cC]|filename\s*\*)', dispositions[0], re.I)
                or len(re.findall(r'(?:^|;)\s*filename\s*=', dispositions[0], re.I)) > 1
                or 'Content-Transfer-Encoding' in part.headers or 'Content-Encoding' in part.headers):
            raise ValueError
        key = part.name
        if key not in {'title', 'creator', 'aliases', 'license', 'file'} or key in fields:
            raise ValueError
        limit = AUDIO_LIMIT if key == 'file' else 1024
        payload = bytearray()
        while chunk := await part.read_chunk(65536):
            if len(payload) + len(chunk) > limit:
                raise ValueError
            payload.extend(chunk)
        if key == 'file':
            if not isinstance(part.filename, str) or not part.filename:
                raise ValueError
            fields['filename'] = part.filename
            fields['file'] = payload
        else:
            fields[key] = payload.decode('utf-8')
    if 'file' not in fields:
        raise ValueError
    fields['aliases'] = [x.strip() for x in fields.get('aliases', '').split(',') if x.strip()]
    audio = fields.pop('file')
    return fields, audio


def install(app):
    access = Access()
    controls = os.getenv('GMN_PANEL_CONTROLS') == '1'
    directory = os.getenv('AUTHORIZED_MUSIC_DIR', '')
    credentials = os.getenv('GMN_HA_SECRET_DIR', '')
    entities = {e.strip() for e in os.getenv('GMN_HA_ENTITIES', '').split(',') if e.strip()}
    if directory and credentials and (
        os.path.normcase(os.path.abspath(directory)) == os.path.normcase(os.path.abspath(credentials))
        or os.path.normcase(os.path.realpath(directory)) == os.path.normcase(os.path.realpath(credentials))
    ):
        raise ValueError('Separate audio and credential storage required')
    for eid in entities:
        _entity(eid)
    if len(entities) > 32:
        raise ValueError('Too many enabled entities')

    async def handle(request):
        if request.path.startswith('/api/music-library'):
            if not directory:
                raise web.HTTPServiceUnavailable(text='Library disabled')
            if request.method in ('GET', 'HEAD'):
                return await asyncio.to_thread(library, directory)
            if request.path.endswith('/upload'):
                fields, payload = await _upload(request)
                return await asyncio.to_thread(library, directory, 'upload', fields, payload)
            fields = await _json(request)
            if set(fields) != {'filename'}:
                raise ValueError
            return await asyncio.to_thread(library, directory, 'delete', fields)
        if not credentials:
            raise web.HTTPServiceUnavailable(text='Home control disabled')
        if request.path.endswith('/token'):
            fields = await _json(request)
            if fields == {'clear': True} and fields['clear'] is True:
                await asyncio.to_thread(_credential, credentials, '')
            else:
                token = fields.get('token')
                if (set(fields) != {'token'} or not isinstance(token, str)
                        or not re.fullmatch(r'[A-Za-z0-9._~-]{20,4096}', token)):
                    raise ValueError
                await _ha(token, '')
                await asyncio.to_thread(_credential, credentials, token)
            return {'ok': True}
        token = await asyncio.to_thread(_credential, credentials)
        if request.method in ('GET', 'HEAD'):
            async def describe(eid):
                state = await _ha(token, 'states/' + eid) if token else 'unknown'
                return dict(entity_id=eid, services=SERVICES[_entity(eid)], state=state)
            return dict(configured=bool(token), entities=await asyncio.gather(*map(describe, sorted(entities))))
        fields = await _json(request)
        if set(fields) != {'entity_id', 'service'}:
            raise ValueError
        eid, service = fields['entity_id'], fields['service']
        domain = _entity(eid)
        if not token or eid not in entities or service not in SERVICES[domain]:
            raise web.HTTPForbidden()
        await _ha(token, f'services/{domain}/{service}', {'entity_id': eid})
        return {'ok': True}

    async def protected(request):
        try:
            claims = request.headers.getall('Cf-Access-Jwt-Assertion', [])
            if (request.remote not in {'127.0.0.1', '::1'} or len(claims) != 1
                    or 'Authorization' in request.headers
                    or (request.method not in {'GET', 'HEAD'} and not _source(request, access.origin))
                    or not await asyncio.to_thread(access.verify, claims[0])):
                raise web.HTTPForbidden()
            if request.method not in {'GET', 'HEAD'} and not controls:
                raise web.HTTPForbidden()
            return web.json_response(await handle(request))
        except web.HTTPException as exc:
            return web.json_response({'error': exc.reason}, status=exc.status)
        except (OSError, aiohttp.ClientError) as exc:
            if getattr(exc, 'errno', None) in {errno.ENOTDIR, errno.ELOOP}:
                return web.json_response({'error': 'Invalid storage configuration'}, status=400)
            return web.json_response({'error': 'Service unavailable'}, status=503)
        except (KeyError, TypeError, ValueError, AttributeError, AssertionError, RecursionError):
            return web.json_response({'error': 'Invalid request or storage configuration'}, status=400)

    for route in ('ha/overview', 'music-library'):
        app.router.add_get('/api/' + route, protected)
    for route in ('ha/token', 'ha/call', 'music-library/upload', 'music-library/delete'):
        app.router.add_post('/api/' + route, protected)
