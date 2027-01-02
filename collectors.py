"""Read-only system, service, database, and redacted log collectors for GMN Panel."""

from __future__ import annotations

import asyncio
import importlib.metadata
import json
import os
import re
import shutil
import sqlite3
import tempfile
import urllib.request
from contextlib import contextmanager, suppress
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

BEIJING = timezone(timedelta(hours=8))

BOT_DIR = Path(os.environ.get('GMN_BOT_DIR', '/opt/homelab/gmn_bot'))
HA_DIR = Path(os.environ.get('GMN_HA_DIR', '/opt/homelab/homeassistant'))
FOOD_MAP_URL = os.environ.get('GMN_FOOD_MAP_URL', 'http://127.0.0.1:8788/api/foods')
ONEBOT_WS_URL = os.environ.get('GMN_ONEBOT_WS_URL', 'ws://127.0.0.1:3001')

MONITORED_UNITS = (
    ('gmn-bot.service', 'GMN Bot Core', True),
    ('gmn-proxy.service', 'Isolated Proxy (mihomo)', True),
    ('xiaoai-gemini.service', 'XiaoAi Pro -> Gemini Bridge', False),
    ('gmn-napcat.service', 'NapCat OneBot Bridge', False),
    ('gmn-dress.path', 'Dress Auto-Submission Watcher', False),
    ('cloudflared.service', 'Cloudflare Tunnel', False),
    ('gmn-panel.service', 'GMN Web Panel', False),
)

RESTARTABLE_UNITS = frozenset({'gmn-bot.service', 'gmn-proxy.service'})

LOG_UNITS = {
    'gmn-bot': 'gmn-bot.service',
    'gmn-proxy': 'gmn-proxy.service',
    'xiaoai-gemini': 'xiaoai-gemini.service',
    'gmn-napcat': 'gmn-napcat.service',
    'gmn-dress': 'gmn-dress.service',
    'cloudflared': 'cloudflared.service',
    'gmn-panel': 'gmn-panel.service',
}

SECRET_KEY_MARKERS = ('KEY', 'TOKEN', 'SECRET', 'PASS', 'COOKIE', 'AUTH', 'CREDENTIAL', 'CODE', 'PSK')

REDACT_PATTERNS = (
    re.compile(r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----'),
    re.compile(r'AIza[0-9A-Za-z_-]{20,}'),
    re.compile(r'\bsk-(?:proj-|ant-)?[0-9A-Za-z_-]{16,}'),
    re.compile(r'\b(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{20,}'),
    re.compile(r'\bgithub_pat_[0-9A-Za-z_]{20,}'),
    re.compile(r'\bAKIA[0-9A-Z]{16}\b'),
    re.compile(r'(?i)(Bearer(?:\s+|%20|\+))[0-9A-Za-z._~+/=-]{12,}'),
    re.compile(
        r'(?i)((?:qqmusic_key|qm_keyst|p_skey|skey|gmn_panel_session|cf-access-jwt-assertion|'
        r'access_token|refresh_token|client_secret|api_key|apikey|auth_token|token|secret|password|passwd|pwd)'
        r'[\"\']?\s*(?:[=:]|%3[dD]|%3[aA])\s*(?:\\?[\"\'])?)'
        r'[^\s,;\"\'&\\<>}\]]+'
    ),
)

SAFE_GROUP_ID_RE = re.compile(r'^[A-Za-z0-9_-]{1,64}$')
SAFE_METRIC_RE = re.compile(r'^[A-Za-z0-9_.:/-]{1,64}$')
SAFE_DETAIL_RE = re.compile(r'^[A-Za-z0-9_:-]{1,48}$')
SAFE_STATUS_RE = re.compile(r'^[A-Za-z0-9_-]{1,32}$')
SAFE_DAY_RE = re.compile(r'^\d{4}-\d{2}-\d{2}$')

TRANSPORT_ERROR_MARKERS = (
    'disconnect',
    'connection',
    'remoteprotocol',
    'clientconnector',
    'clientoserror',
    'readerror',
    'connecterror',
    'brokenpipe',
    'protocolerror',
    'reset',
    'urlerror',
)

MAX_ROUTE_LOG_LINE_LEN = 512
MAX_ROUTE_LATENCY_MS = 600_000.0
ALLOWED_ROUTE_WINDOWS = (300, 600, 1000)
VOICE_BRIDGE_DEFAULT_LINES = 400
VOICE_BRIDGE_MIN_LINES = 200
VOICE_BRIDGE_MAX_LINES = 600
VOICE_BRIDGE_MAX_COOLDOWN_S = 3600
VOICE_BRIDGE_LINE_RE = re.compile(
    r'^\[voice\]\s+'
    r'stage=(?P<stage>[A-Za-z0-9_-]{1,32})\s+'
    r'reason=(?P<reason>[A-Za-z0-9_-]{1,32})\s+'
    r'cooldown=(?P<cooldown>\d{1,4})$'
)
_VOICE_LEGACY_PREFIX = r'^(?:\[\d{2}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2}\]\s+(?:WARNING|INFO|ERROR)\s+|\[[A-Za-z0-9_-]{1,32}\]\s+)?'
VOICE_LEGACY_PATTERNS = (
    (re.compile(_VOICE_LEGACY_PREFIX + r'Mi Cloud returned a non-JSON\b'), 'cloud', 'non_json'),
    (re.compile(_VOICE_LEGACY_PREFIX + r'Mi Cloud login refresh failed\b'), 'cloud', 'login_refresh_failed'),
    (re.compile(_VOICE_LEGACY_PREFIX + r'Mi Cloud connection restored\b'), 'cloud', 'recovered'),
)
VOICE_HEALTHY_REASONS = frozenset({'ok', 'recovered', 'restored', 'ready', 'started'})
MODEL_ROUTE_LINE_RE = re.compile(
    r'^\[Model route\]\s+'
    r'(?P<model>[A-Za-z0-9][A-Za-z0-9_.:/-]{0,63})\s+'
    r'(?P<kind>[A-Za-z][A-Za-z0-9_-]{0,31})\s+'
    r'(?P<status>[A-Za-z0-9_-]{1,32})\s+'
    r'(?P<code>[A-Za-z0-9_.:/-]{1,48})\s+'
    r'(?P<ms>\d{1,7}(?:\.\d{1,3})?)\s*ms$'
)
CHAT_FALLBACK_LINE_RE = re.compile(
    r'^\[Chat fallback\]\s+'
    r'(?P<provider>[A-Za-z0-9][A-Za-z0-9_.:/-]{0,63})'
    r'(?:\s+[^<>]{0,160})?$'
)
MODEL_CIRCUIT_LINE_RE = re.compile(
    r'^\[Model circuit\]\s+'
    r'(?:scope=(?P<kv_model>[A-Za-z0-9][A-Za-z0-9_.:/-]{0,63})\s+'
    r'state=(?P<kv_state>open|opened|closed|half-open|half_open|cooldown|tripped|recovered)'
    r'|(?P<model>[A-Za-z0-9][A-Za-z0-9_.:/-]{0,63})\s+'
    r'(?P<state>open|opened|closed|half-open|half_open|cooldown|tripped|recovered))'
    r'(?:\s+[^<>]{0,120})?$',
    re.IGNORECASE,
)
_CTRL_CHAR_RE = re.compile(r'[\x00-\x1f\x7f]')

DIAGNOSTIC_TABLES = (
    'social_reviews',
    'social_memories_v3',
    'autonomy_desire_proposals',
    'autonomy_telemetry_daily',
)

DIAGNOSTIC_TS_COLUMNS = (
    'updated_at',
    'created_at',
    'at',
    'updated',
    'recorded_at',
    'ts',
    'timestamp',
    'day',
)


def redact_text(text: str) -> str:
    result = text
    for pattern in REDACT_PATTERNS:
        if pattern.groups:
            result = pattern.sub(r'\1[REDACTED]', result)
        else:
            result = pattern.sub('[REDACTED]', result)
    return result


def is_secret_key(key: str) -> bool:
    upper = str(key).upper()
    return any(marker in upper for marker in SECRET_KEY_MARKERS)


def _fmt_ts(ts: float | int | None) -> str | None:
    if not ts:
        return None
    try:
        return datetime.fromtimestamp(float(ts), tz=BEIJING).strftime('%Y-%m-%d %H:%M:%S')
    except (OSError, ValueError, OverflowError, TypeError):
        return None


def _read_json(path: Path, default: Any = None) -> Any:
    if not path.is_file():
        return default
    try:
        return json.loads(path.read_text(encoding='utf-8-sig'))
    except (OSError, ValueError):
        return default


def _path_is_confined(path: Path, base_dir: Path | None) -> bool:
    """Reject symlinks and verify that path stays strictly inside base_dir when provided."""
    try:
        if path.is_symlink():
            return False
        if base_dir is None:
            return True
        base_resolved = base_dir.resolve(strict=True)
        # Check every intermediate component between base_dir and path for symlinks.
        cur = path
        while True:
            if cur.is_symlink():
                return False
            if cur == base_dir or cur.parent == cur:
                break
            cur = cur.parent
        resolved = path.resolve(strict=True)
        return resolved == base_resolved or base_resolved in resolved.parents
    except OSError:
        return False


@contextmanager
def _open_ro_sqlite(path: Path, *, base_dir: Path | None = None):
    """Yield a read-only SQLite connection; snapshot-copies WAL DBs into PrivateTmp when dir is read-only."""
    if not _path_is_confined(path, base_dir) or not path.is_file():
        yield None
        return
    conn = None
    tmp_dir = None
    try:
        ro_uri = f'{path.resolve().as_uri()}?mode=ro'
        try:
            conn = sqlite3.connect(ro_uri, uri=True, timeout=1.5)
            conn.row_factory = sqlite3.Row
            conn.execute('PRAGMA query_only = ON')
            conn.execute('SELECT 1 FROM sqlite_master LIMIT 1').fetchone()
        except sqlite3.OperationalError:
            if conn is not None:
                with suppress(sqlite3.Error):
                    conn.close()
                conn = None
            tmp_dir = tempfile.TemporaryDirectory(prefix='gmn-rodb-')
            dst = Path(tmp_dir.name) / path.name
            shutil.copy2(path, dst)
            wal = Path(f'{path}-wal')
            if _path_is_confined(wal, base_dir) and wal.is_file() and wal.stat().st_size <= 32 * 1024 * 1024:
                shutil.copy2(wal, Path(f'{dst}-wal'))
            conn = sqlite3.connect(str(dst), timeout=2.0)
            conn.row_factory = sqlite3.Row
            conn.execute('PRAGMA query_only = ON')
            conn.execute('SELECT 1 FROM sqlite_master LIMIT 1').fetchone()
        yield conn
    except (OSError, sqlite3.Error, ValueError):
        yield None
    finally:
        if conn is not None:
            with suppress(sqlite3.Error):
                conn.close()
        if tmp_dir is not None:
            with suppress(OSError):
                tmp_dir.cleanup()


async def _run_cmd(*args: str, timeout: float = 5.0) -> tuple[int, str, str]:
    proc = None
    try:
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        return (
            proc.returncode if proc.returncode is not None else 1,
            stdout.decode('utf-8', errors='replace'),
            stderr.decode('utf-8', errors='replace'),
        )
    except asyncio.CancelledError:
        if proc is not None and proc.returncode is None:
            with suppress(ProcessLookupError, OSError):
                proc.kill()
            with suppress(Exception):
                await proc.wait()
        raise
    except (OSError, asyncio.TimeoutError) as err:
        if proc is not None and proc.returncode is None:
            with suppress(ProcessLookupError, OSError):
                proc.kill()
            with suppress(Exception):
                await proc.wait()
        return 1, '', str(err)


def collect_host_metrics() -> dict[str, Any]:
    mem_total = mem_avail = swap_total = swap_free = 0
    try:
        for line in Path('/proc/meminfo').read_text(encoding='utf-8').splitlines():
            parts = line.split()
            if len(parts) < 2:
                continue
            key, val = parts[0].rstrip(':'), int(parts[1]) * 1024
            if key == 'MemTotal':
                mem_total = val
            elif key == 'MemAvailable':
                mem_avail = val
            elif key == 'SwapTotal':
                swap_total = val
            elif key == 'SwapFree':
                swap_free = val
    except OSError:
        pass

    load1 = load5 = load15 = 0.0
    try:
        load1, load5, load15 = os.getloadavg()
    except (OSError, AttributeError):
        pass

    uptime_s = 0.0
    try:
        uptime_s = float(Path('/proc/uptime').read_text(encoding='utf-8').split()[0])
    except (OSError, ValueError):
        pass

    temp_c = None
    try:
        raw = Path('/sys/class/thermal/thermal_zone0/temp').read_text(encoding='utf-8').strip()
        temp_c = round(int(raw) / 1000.0, 1)
    except (OSError, ValueError):
        pass

    disk = shutil.disk_usage(Path.cwd().anchor or '/')
    return {
        'hostname': os.uname().nodename if hasattr(os, 'uname') else 'localhost',
        'cpu_count': os.cpu_count() or 1,
        'load': [round(load1, 2), round(load5, 2), round(load15, 2)],
        'temp_c': temp_c,
        'uptime_seconds': int(uptime_s),
        'memory': {
            'total_bytes': mem_total,
            'used_bytes': max(0, mem_total - mem_avail),
            'available_bytes': mem_avail,
            'used_pct': round((mem_total - mem_avail) * 100.0 / mem_total, 1) if mem_total else 0.0,
        },
        'swap': {
            'total_bytes': swap_total,
            'used_bytes': max(0, swap_total - swap_free),
            'used_pct': round((swap_total - swap_free) * 100.0 / swap_total, 1) if swap_total else 0.0,
        },
        'disk': {
            'total_bytes': disk.total,
            'used_bytes': disk.used,
            'free_bytes': disk.free,
            'used_pct': round(disk.used * 100.0 / disk.total, 1) if disk.total else 0.0,
        },
        'server_time': datetime.now(BEIJING).strftime('%Y-%m-%d %H:%M:%S'),
    }


async def collect_network() -> dict[str, Any]:
    active_wifi = None
    saved_wifi: list[dict[str, Any]] = []
    ip_addr = None

    rc, out, _ = await _run_cmd('nmcli', '-t', '-f', 'ACTIVE,SSID,SIGNAL,FREQ,DEVICE', 'dev', 'wifi', 'list', '--rescan', 'no')
    if rc == 0:
        for line in out.splitlines():
            parts = line.split(':')
            if len(parts) >= 5 and parts[0] == 'yes':
                active_wifi = {
                    'ssid': parts[1],
                    'signal': int(parts[2]) if parts[2].isdigit() else None,
                    'freq': parts[3],
                    'device': parts[4],
                }
                break

    rc, out, _ = await _run_cmd('nmcli', '-t', '-f', 'NAME,TYPE,AUTOCONNECT-PRIORITY,DEVICE', 'con', 'show')
    if rc == 0:
        for line in out.splitlines():
            parts = line.split(':')
            if len(parts) >= 4 and parts[1] == '802-11-wireless':
                saved_wifi.append({
                    'name': parts[0],
                    'priority': int(parts[2]) if parts[2].lstrip('-').isdigit() else 0,
                    'device': parts[3],
                    'active': bool(parts[3]),
                })
        saved_wifi.sort(key=lambda item: (-item['priority'], item['name']))

    rc, out, _ = await _run_cmd('hostname', '-I')
    if rc == 0 and out.strip():
        ips = [tok for tok in out.split() if '.' in tok and not tok.startswith('172.') and not tok.startswith('127.')]
        ip_addr = ips[0] if ips else out.split()[0]

    return {
        'ip': ip_addr,
        'active_wifi': active_wifi,
        'saved_wifi': saved_wifi,
    }


async def collect_services() -> list[dict[str, Any]]:
    results = []
    props = 'ActiveState,SubState,MainPID,ActiveEnterTimestamp,MemoryCurrent,Description'
    for unit, label, restartable in MONITORED_UNITS:
        rc, out, _ = await _run_cmd('systemctl', 'show', unit, '-p', props)
        info: dict[str, str] = {}
        if rc == 0:
            for line in out.splitlines():
                if '=' in line:
                    k, v = line.split('=', 1)
                    info[k] = v
        mem_raw = info.get('MemoryCurrent', '')
        mem_bytes = int(mem_raw) if mem_raw.isdigit() else None
        pid_raw = info.get('MainPID', '0')
        pid = int(pid_raw) if pid_raw.isdigit() and int(pid_raw) > 0 else None
        # Fall back to /proc/<pid>/status VmRSS when cgroup memory accounting is off
        if mem_bytes is None and pid:
            try:
                for line in Path(f'/proc/{pid}/status').read_text(encoding='utf-8').splitlines():
                    if line.startswith('VmRSS:'):
                        mem_bytes = int(line.split()[1]) * 1024
                        break
            except (OSError, ValueError):
                pass
        results.append({
            'unit': unit,
            'label': label,
            'active_state': info.get('ActiveState', 'unknown'),
            'sub_state': info.get('SubState', 'unknown'),
            'pid': pid,
            'since': info.get('ActiveEnterTimestamp', ''),
            'memory_bytes': mem_bytes,
            'restartable': restartable,
        })
    return results


async def collect_docker() -> list[dict[str, Any]]:
    rc, out, _ = await _run_cmd('docker', 'ps', '-a', '--format', '{{.Names}}\t{{.State}}\t{{.Status}}\t{{.Image}}')
    containers = []
    if rc == 0:
        for line in out.splitlines():
            parts = line.split('\t')
            if len(parts) >= 4:
                containers.append({
                    'name': parts[0],
                    'state': parts[1],
                    'status': parts[2],
                    'image': parts[3],
                })
    return containers


async def collect_napcat_status() -> dict[str, Any]:
    try:
        import websockets
    except ImportError:
        return {'connected': False, 'online': False, 'error': 'websockets unavailable'}

    try:
        async with asyncio.timeout(3.5):
            async with websockets.connect(ONEBOT_WS_URL, close_timeout=1) as ws:
                out: dict[str, Any] = {'connected': True, 'online': False, 'user_id': None, 'nickname': None}
                for action in ('get_login_info', 'get_status'):
                    echo = f'panel-{action}'
                    await ws.send(json.dumps({'action': action, 'params': {}, 'echo': echo}))
                    for _ in range(12):
                        raw = await ws.recv()
                        msg = json.loads(raw)
                        if msg.get('echo') == echo:
                            data = msg.get('data') or {}
                            if action == 'get_login_info':
                                out['user_id'] = data.get('user_id')
                                out['nickname'] = data.get('nickname')
                            elif action == 'get_status':
                                out['online'] = bool(data.get('online'))
                                out['good'] = bool(data.get('good'))
                            break
                return out
    except Exception as err:
        return {'connected': False, 'online': False, 'error': type(err).__name__}


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, 'Redirects disabled', headers, fp)


def _local_http_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())


def _is_loopback_http_url(raw_url: str) -> bool:
    parts = urlsplit(raw_url)
    return parts.scheme in {'http', 'https'} and (parts.hostname or '').lower() in {'127.0.0.1', 'localhost', '::1'}


def collect_food_map_summary() -> dict[str, Any]:
    try:
        if not _is_loopback_http_url(FOOD_MAP_URL):
            return {'available': False, 'total': 0, 'error': 'NonLoopbackFoodMapUrl'}
        req = urllib.request.Request(FOOD_MAP_URL, headers={'Accept': 'application/json'})
        with _local_http_opener().open(req, timeout=2.0) as resp:
            raw = resp.read(1024 * 1024 + 1)
            if len(raw) > 1024 * 1024:
                raise ValueError('Food map response exceeded 1 MiB')
            payload = json.loads(raw.decode('utf-8'))
        foods = payload.get('foods') if isinstance(payload, dict) else []
        by_source: dict[str, int] = {}
        cities: set[str] = set()
        for item in foods:
            if isinstance(item, dict):
                src = str(item.get('source_name') or 'Unknown')
                by_source[src] = by_source.get(src, 0) + 1
                if item.get('city'):
                    cities.add(str(item['city']))
        return {
            'available': True,
            'total': len(foods),
            'cities': len(cities),
            'by_source': by_source,
        }
    except Exception as err:
        return {'available': False, 'total': 0, 'error': type(err).__name__}


def collect_backup_and_report(bot_dir: Path = BOT_DIR) -> dict[str, Any]:
    settings = _read_json(bot_dir / 'local_settings.json', {}) or {}
    raw_group = settings.get('ALBUM_BACKUP_GROUP_ID') or os.environ.get('GMN_ALBUM_GROUP_ID', '')
    group_id = str(raw_group).strip()
    backup = None
    safe_group_id = group_id if SAFE_GROUP_ID_RE.fullmatch(group_id) else None
    if safe_group_id:
        backup_file = bot_dir / 'album-backups' / safe_group_id / 'daily-backup.json'
        backup = _read_json(backup_file, None)
    report_state = _read_json(bot_dir / 'logs' / 'daily_report_state.json', None)
    return {
        'album_backup': backup,
        'album_group_id': safe_group_id,
        'daily_report': report_state,
    }


def _parse_nameservers(text: str) -> list[str]:
    return [line.split()[1] for line in text.splitlines() if line.strip().startswith('nameserver') and len(line.split()) >= 2]


async def collect_home_assistant(ha_dir: Path = HA_DIR) -> dict[str, Any]:
    http_ok = False
    try:
        req = urllib.request.Request('http://127.0.0.1:8123/manifest.json', headers={'Accept': 'application/json'})

        def _probe():
            with _local_http_opener().open(req, timeout=2.0) as resp:
                return resp.status == 200

        http_ok = await asyncio.to_thread(_probe)
    except Exception:
        http_ok = False

    exposed_count = 0
    cfg = ha_dir / 'config' / 'configuration.yaml'
    if cfg.is_file():
        try:
            exposed_count = sum(
                1 for line in cfg.read_text(encoding='utf-8').splitlines() if line.strip() == 'expose: true'
            )
        except OSError:
            pass

    dns_in_sync: bool | None = None
    container_dns: list[str] = []
    try:
        host_dns = _parse_nameservers(Path('/etc/resolv.conf').read_text(encoding='utf-8'))
        rc, out, _ = await _run_cmd('docker', 'exec', 'homeassistant', 'cat', '/etc/resolv.conf', timeout=3.0)
        if rc == 0:
            container_dns = _parse_nameservers(out)
            dns_in_sync = bool(host_dns) and host_dns == container_dns
    except OSError:
        pass

    xiaomi_recent_errors = 0
    ha_log = ha_dir / 'config' / 'home-assistant.log'
    if ha_log.is_file():
        try:
            lines = ha_log.read_text(encoding='utf-8', errors='replace').splitlines()[-120:]
            xiaomi_recent_errors = sum(
                1 for ln in lines if 'ERROR' in ln and ('xiaomi_home' in ln or 'ha.api.io.mi.com' in ln or '__mips_connect' in ln)
            )
        except OSError:
            pass

    return {
        'http_ok': http_ok,
        'exposed_entities': exposed_count,
        'dns_in_sync': dns_in_sync,
        'container_dns': container_dns,
        'xiaomi_recent_errors': xiaomi_recent_errors,
    }


def _fmt_diag_ts(value: Any) -> str | None:
    if value is None or value == '':
        return None
    if isinstance(value, (int, float)):
        return _fmt_ts(value)
    text = str(value).strip()
    if SAFE_DAY_RE.fullmatch(text):
        return text
    if re.fullmatch(r'\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?', text):
        return text[:19].replace('T', ' ')
    try:
        return _fmt_ts(float(text))
    except ValueError:
        return None


def _table_columns(conn: sqlite3.Connection, table_name: str) -> list[tuple[str, str]]:
    if table_name not in DIAGNOSTIC_TABLES:
        return []
    try:
        rows = conn.execute(f'PRAGMA table_info("{table_name}")').fetchall()
        return [(str(r['name']), str(r['type'] or '').upper()) for r in rows]
    except sqlite3.Error:
        return []


def collect_autonomy_diagnostics(bot_dir: Path = BOT_DIR) -> dict[str, Any]:
    """Collect privacy-safe aggregate counts and latest timestamps from autonomy.local.sqlite3."""
    tables: dict[str, dict[str, Any]] = {
        name: {'available': False, 'count': 0, 'latest_at': None}
        for name in DIAGNOSTIC_TABLES
    }
    proposal_statuses: dict[str, int] = {}
    gating_counts: list[dict[str, Any]] = []
    detail_counts: list[dict[str, Any]] = []
    recent_days: list[dict[str, Any]] = []
    db_available = False

    with _open_ro_sqlite(bot_dir / 'autonomy.local.sqlite3', base_dir=bot_dir) as conn:
        if conn is not None:
            db_available = True
            for tbl in DIAGNOSTIC_TABLES:
                try:
                    exists = conn.execute(
                        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
                        (tbl,),
                    ).fetchone()
                    if not exists:
                        continue
                    cols = _table_columns(conn, tbl)
                    col_names = [name for name, _ in cols]
                    row = conn.execute(f'SELECT COUNT(*) FROM "{tbl}"').fetchone()
                    count = int(row[0]) if row and row[0] is not None else 0
                    latest_at = None
                    ts_col = next((c for c in DIAGNOSTIC_TS_COLUMNS if c in col_names), None)
                    if ts_col and count > 0:
                        max_row = conn.execute(f'SELECT MAX("{ts_col}") FROM "{tbl}"').fetchone()
                        if max_row:
                            latest_at = _fmt_diag_ts(max_row[0])
                    tables[tbl] = {'available': True, 'count': count, 'latest_at': latest_at}

                    if tbl == 'autonomy_desire_proposals':
                        status_col = next((c for c in ('status', 'state') if c in col_names), None)
                        if status_col:
                            for srow in conn.execute(
                                f'SELECT "{status_col}" AS st, COUNT(*) AS cnt FROM "autonomy_desire_proposals" '
                                f'GROUP BY "{status_col}" ORDER BY cnt DESC LIMIT 16'
                            ):
                                raw_st = str(srow['st'] or 'unknown').strip().lower()
                                key = raw_st if SAFE_STATUS_RE.fullmatch(raw_st) else 'other'
                                proposal_statuses[key] = proposal_statuses.get(key, 0) + int(srow['cnt'] or 0)

                    if tbl == 'autonomy_telemetry_daily' and count > 0:
                        day_col = next((c for c in ('day', 'date', 'bucket_day') if c in col_names), None)
                        key_col = next((c for c in ('metric', 'event', 'reason', 'gate', 'key', 'kind') if c in col_names), None)
                        val_col = next((c for c in ('count', 'total', 'hits', 'value', 'n') if c in col_names), None)
                        if key_col and val_col:
                            day_expr = f'MAX("{day_col}")' if day_col else 'NULL'
                            details_by_metric: dict[str, list[dict[str, Any]]] = {}
                            if 'detail' in col_names:
                                for drow in conn.execute(
                                    f'SELECT "{key_col}" AS k, "detail" AS d, SUM(CAST("{val_col}" AS INTEGER)) AS total, '
                                    f'{day_expr} AS last_day FROM "autonomy_telemetry_daily" '
                                    f'GROUP BY "{key_col}", "detail" ORDER BY total DESC LIMIT 200'
                                ):
                                    raw_metric = str(drow['k'] or '').strip()
                                    raw_detail = drow['d']
                                    if not SAFE_METRIC_RE.fullmatch(raw_metric):
                                        continue
                                    if not isinstance(raw_detail, str) or not SAFE_DETAIL_RE.fullmatch(raw_detail):
                                        continue
                                    total_val = int(drow['total'] or 0)
                                    last_day = _fmt_diag_ts(drow['last_day'])
                                    detail_counts.append({
                                        'metric': raw_metric,
                                        'detail': raw_detail,
                                        'total': total_val,
                                        'latest_day': last_day,
                                    })
                                    details_by_metric.setdefault(raw_metric, []).append({
                                        'detail': raw_detail,
                                        'total': total_val,
                                        'latest_day': last_day,
                                    })
                                detail_counts.sort(key=lambda item: (-item['total'], item['metric'], item['detail']))
                                detail_counts = detail_counts[:40]
                                for items in details_by_metric.values():
                                    items.sort(key=lambda item: (-item['total'], item['detail']))
                            for trow in conn.execute(
                                f'SELECT "{key_col}" AS k, SUM(CAST("{val_col}" AS INTEGER)) AS total, '
                                f'{day_expr} AS last_day FROM "autonomy_telemetry_daily" '
                                f'GROUP BY "{key_col}" ORDER BY total DESC LIMIT 20'
                            ):
                                raw_metric = str(trow['k'] or '').strip()
                                if not SAFE_METRIC_RE.fullmatch(raw_metric):
                                    continue
                                total_val = int(trow['total'] or 0)
                                entry: dict[str, Any] = {
                                    'metric': raw_metric,
                                    'total': total_val,
                                    'latest_day': _fmt_diag_ts(trow['last_day']),
                                }
                                if raw_metric in details_by_metric:
                                    entry['details'] = details_by_metric[raw_metric][:12]
                                gating_counts.append(entry)
                            if day_col:
                                for drow in conn.execute(
                                    f'SELECT "{day_col}" AS d, SUM(CAST("{val_col}" AS INTEGER)) AS total '
                                    f'FROM "autonomy_telemetry_daily" GROUP BY "{day_col}" ORDER BY "{day_col}" DESC LIMIT 7'
                                ):
                                    day_str = _fmt_diag_ts(drow['d'])
                                    if day_str:
                                        recent_days.append({'day': day_str, 'total': int(drow['total'] or 0)})
                        else:
                            # Wide schema: aggregate numeric counter columns safely by column name.
                            skip_cols = {'id', 'bot', 'day', 'date', 'bucket_day', 'updated', 'updated_at', 'created_at', 'at'}
                            numeric_cols = [
                                name for name, ctype in cols
                                if name not in skip_cols
                                and SAFE_METRIC_RE.fullmatch(name)
                                and (not ctype or any(tok in ctype for tok in ('INT', 'REAL', 'NUM')))
                            ][:24]
                            latest_day = None
                            if day_col:
                                dmax = conn.execute(f'SELECT MAX("{day_col}") FROM "autonomy_telemetry_daily"').fetchone()
                                latest_day = _fmt_diag_ts(dmax[0]) if dmax else None
                            for col in numeric_cols:
                                srow = conn.execute(
                                    f'SELECT COALESCE(SUM(CAST("{col}" AS INTEGER)), 0) FROM "autonomy_telemetry_daily"'
                                ).fetchone()
                                total_val = int(srow[0] or 0) if srow else 0
                                if total_val > 0:
                                    gating_counts.append({
                                        'metric': col,
                                        'total': total_val,
                                        'latest_day': latest_day,
                                    })
                            gating_counts.sort(key=lambda item: (-item['total'], item['metric']))
                except sqlite3.Error:
                    tables[tbl] = {'available': False, 'count': 0, 'latest_at': None}

    available_count = sum(1 for item in tables.values() if item['available'])
    if not db_available:
        status = 'unavailable'
        summary_hint = 'Autonomy database is missing, unreadable, or blocked by safety checks.'
    elif available_count == 0:
        status = 'unavailable'
        summary_hint = 'Autonomy database opened read-only, but none of the diagnostic tables exist yet.'
    elif available_count < len(DIAGNOSTIC_TABLES):
        status = 'degraded'
        summary_hint = 'Some v0.4.0 autonomy tables are not present yet; available tables are shown read-only.'
    elif tables['social_reviews']['count'] > 0 and tables['social_memories_v3']['count'] == 0:
        status = 'ok'
        summary_hint = 'Social reviews are recorded while v3 long-term memories are still empty (strict retain filters or mostly quiet/group traffic).'
    else:
        status = 'ok'
        summary_hint = 'All autonomy diagnostic tables are readable in read-only mode.'

    return {
        'status': status,
        'db_available': db_available,
        'tables': tables,
        'proposal_statuses': proposal_statuses,
        'gating_counts': gating_counts,
        'detail_counts': detail_counts,
        'recent_days': recent_days,
        'summary_hint': summary_hint,
    }


def collect_autonomy_and_usage(bot_dir: Path = BOT_DIR) -> dict[str, Any]:
    try:
        autonomy_version = importlib.metadata.version('gmn-autonomy')
    except importlib.metadata.PackageNotFoundError:
        autonomy_version = 'unknown'

    diagnostics = collect_autonomy_diagnostics(bot_dir)
    autonomy: dict[str, Any] = {
        'version': autonomy_version,
        'counts': {},
        'desires': [],
        'profiles': [],
        'recent_reviews': [],
        'outreach': [],
        'outreach_outcomes': [],
        'evolution_control': None,
        'diagnostics': diagnostics,
    }

    with _open_ro_sqlite(bot_dir / 'autonomy.local.sqlite3', base_dir=bot_dir) as conn:
        if conn is not None:
            for tbl in (
                'memories', 'social_memories_v3', 'social_profiles', 'social_reviews',
                'autonomy_desires', 'autonomy_desire_proposals', 'autonomy_telemetry_daily',
                'social_outreach_v3', 'social_outreach_outcomes',
                'social_permissions_v3', 'social_pending_delivery',
            ):
                try:
                    row = conn.execute(f'SELECT COUNT(*) FROM "{tbl}"').fetchone()
                    autonomy['counts'][tbl] = row[0] if row else 0
                except sqlite3.Error:
                    autonomy['counts'][tbl] = 0

            try:
                for r in conn.execute(
                    'SELECT topic, source, kind, actor, day, at, tier FROM autonomy_desires ORDER BY at DESC LIMIT 30'
                ):
                    autonomy['desires'].append({
                        'topic': r['topic'],
                        'source': r['source'],
                        'kind': r['kind'],
                        'actor': r['actor'],
                        'tier': r['tier'],
                        'at': _fmt_ts(r['at']),
                    })
            except sqlite3.Error:
                pass

            try:
                for r in conn.execute(
                    'SELECT kind, owner, updated, warmth, style, room FROM social_profiles ORDER BY updated DESC LIMIT 30'
                ):
                    autonomy['profiles'].append({
                        'kind': r['kind'],
                        'owner': r['owner'],
                        'warmth': r['warmth'],
                        'style': r['style'],
                        'room': r['room'],
                        'updated': _fmt_ts(r['updated']),
                    })
            except sqlite3.Error:
                pass

            try:
                for r in conn.execute(
                    'SELECT id, kind, owner, at, turns, ai_tone, engagement, mood_shift, speaker '
                    'FROM social_reviews ORDER BY at DESC LIMIT 20'
                ):
                    autonomy['recent_reviews'].append({
                        'id': r['id'],
                        'kind': r['kind'],
                        'owner': r['owner'],
                        'turns': r['turns'],
                        'ai_tone': r['ai_tone'],
                        'engagement': r['engagement'],
                        'mood_shift': r['mood_shift'],
                        'speaker': r['speaker'],
                        'at': _fmt_ts(r['at']),
                    })
            except sqlite3.Error:
                pass

            try:
                for r in conn.execute(
                    'SELECT kind, owner, consent, due, topic, sent, awaiting, positive_reply '
                    'FROM social_outreach_v3 ORDER BY sent DESC LIMIT 20'
                ):
                    autonomy['outreach'].append({
                        'kind': r['kind'],
                        'owner': r['owner'],
                        'consent': r['consent'],
                        'topic': r['topic'],
                        'sent': _fmt_ts(r['sent']),
                        'due': _fmt_ts(r['due']),
                        'awaiting': r['awaiting'],
                        'positive_reply': r['positive_reply'],
                    })
            except sqlite3.Error:
                pass

            try:
                for r in conn.execute(
                    'SELECT day, event, kind, owner, at FROM social_outreach_outcomes ORDER BY at DESC LIMIT 20'
                ):
                    autonomy['outreach_outcomes'].append({
                        'day': r['day'],
                        'event': r['event'],
                        'kind': r['kind'],
                        'owner': r['owner'],
                        'at': _fmt_ts(r['at']),
                    })
            except sqlite3.Error:
                pass

    with _open_ro_sqlite(bot_dir / 'auto_evolution.local.sqlite3') as evo_conn:
        if evo_conn is not None:
            try:
                row = evo_conn.execute('SELECT paused, checked_day, triggered_at FROM control LIMIT 1').fetchone()
                if row:
                    autonomy['evolution_control'] = {
                        'paused': bool(row['paused']),
                        'checked_day': row['checked_day'],
                        'triggered_at': _fmt_ts(row['triggered_at']),
                    }
            except sqlite3.Error:
                pass

    usage: dict[str, Any] = {'daily': [], 'hourly': [], 'daily_budget_points': 100}
    settings = _read_json(bot_dir / 'local_settings.json', {}) or {}
    if isinstance(settings.get('GEMINI_PAID_DAILY_POINTS'), (int, float)):
        usage['daily_budget_points'] = settings['GEMINI_PAID_DAILY_POINTS']

    with _open_ro_sqlite(bot_dir / 'paid_gemini_usage.sqlite3') as usage_conn:
        if usage_conn is not None:
            try:
                rows = usage_conn.execute('SELECT day, calls FROM daily_calls ORDER BY day DESC LIMIT 20').fetchall()
                usage['daily'] = [{'day': r['day'], 'points': round(float(r['calls']), 2)} for r in rows]
                hrows = usage_conn.execute(
                    'SELECT hour, purpose, model, attempts, points, settled, input_tokens, output_tokens '
                    'FROM hourly_usage ORDER BY hour DESC LIMIT 30'
                ).fetchall()
                usage['hourly'] = [
                    {
                        'hour': r['hour'],
                        'purpose': r['purpose'],
                        'model': r['model'],
                        'attempts': r['attempts'],
                        'points': round(float(r['points']), 2),
                        'settled': bool(r['settled']),
                        'input_tokens': r['input_tokens'],
                        'output_tokens': r['output_tokens'],
                    }
                    for r in hrows
                ]
            except sqlite3.Error:
                pass

    media_stats: dict[str, Any] = {'vision_cache_rows': 0, 'stickers': {}}
    with _open_ro_sqlite(bot_dir / 'vision_cache.sqlite3') as vis_conn:
        if vis_conn is not None:
            try:
                row = vis_conn.execute('SELECT COUNT(*) FROM vision_results').fetchone()
                media_stats['vision_cache_rows'] = row[0] if row else 0
            except sqlite3.Error:
                pass

    with _open_ro_sqlite(bot_dir / 'stickers' / 'index.sqlite3') as stk_conn:
        if stk_conn is not None:
            try:
                for tbl in ('stickers', 'aliases', 'blocked_images', 'sent_images'):
                    row = stk_conn.execute(f'SELECT COUNT(*) FROM "{tbl}"').fetchone()
                    media_stats['stickers'][tbl] = row[0] if row else 0
            except sqlite3.Error:
                pass

    return {
        'autonomy': autonomy,
        'usage': usage,
        'media': media_stats,
    }


def _sanitize_config_value(value: Any) -> Any:
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for k, v in value.items():
            if is_secret_key(k):
                sanitized[str(k)] = 'Configured (hidden)' if v else 'Not set'
            else:
                sanitized[str(k)] = _sanitize_config_value(v)
        return sanitized
    if isinstance(value, list):
        return [_sanitize_config_value(item) for item in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


def collect_config_summary(bot_dir: Path = BOT_DIR) -> dict[str, Any]:
    raw_settings = _read_json(bot_dir / 'local_settings.json', {}) or {}
    safe_settings: list[dict[str, Any]] = []
    for k, v in sorted(raw_settings.items()):
        if is_secret_key(k):
            safe_settings.append({'key': k, 'value': 'Configured (hidden)' if v else 'Not set', 'redacted': True})
        else:
            safe_settings.append({'key': k, 'value': _sanitize_config_value(v), 'redacted': False})

    admins = _read_json(bot_dir / 'admins.json', {}) or {}
    whitelist = _read_json(bot_dir / 'whitelist.json', []) or []
    blacklist = _read_json(bot_dir / 'blacklist.json', []) or []
    triggers = _read_json(bot_dir / 'triggers.json', []) or []
    schedule = _read_json(bot_dir / 'schedule.json', []) or []
    reminders = _read_json(bot_dir / 'reminders.json', []) or []
    regions = _read_json(bot_dir / 'regions.json', {}) or {}
    people = _read_json(bot_dir / 'people.json', {}) or {}
    model_mode = _read_json(bot_dir / 'model_mode.json', {}) or {}
    language = _read_json(bot_dir / 'language_settings.json', {}) or {}

    return {
        'model_mode': model_mode,
        'language': language,
        'settings': safe_settings,
        'admins': admins.get('superadmins', {}) if isinstance(admins, dict) else {},
        'whitelist': whitelist if isinstance(whitelist, list) else [],
        'blacklist': blacklist if isinstance(blacklist, list) else [],
        'triggers': triggers if isinstance(triggers, list) else [],
        'schedule': schedule if isinstance(schedule, list) else [],
        'reminders': [
            {
                'id': item.get('id'),
                'user': item.get('user'),
                'kind': item.get('kind'),
                'group': item.get('group'),
                'due': _fmt_ts(item.get('due')),
                'content': item.get('content'),
                'status': item.get('status'),
            }
            for item in (reminders if isinstance(reminders, list) else [])
            if isinstance(item, dict)
        ],
        'regions_count': len(regions) if isinstance(regions, dict) else 0,
        'people_count': len(people) if isinstance(people, dict) else 0,
    }


async def collect_logs(unit_key: str, lines: int = 120, query: str = '') -> dict[str, Any]:
    unit = LOG_UNITS.get(unit_key)
    if not unit:
        raise ValueError('Unsupported log unit')
    lines = max(10, min(int(lines), 400))
    rc, out, err = await _run_cmd(
        'journalctl', '-u', unit, '-n', str(lines), '--no-pager', '-o', 'short-iso',
        timeout=6.0,
    )
    raw_text = redact_text(out) if rc == 0 else redact_text(err or 'journalctl unavailable')
    raw_lines = raw_text.splitlines()
    needle = query.strip().lower()
    filtered = []
    for line in raw_lines:
        if not needle or needle in line.lower():
            filtered.append(line)
    return {
        'unit': unit,
        'unit_key': unit_key,
        'lines': filtered[-lines:],
        'total_matched': len(filtered),
    }


async def restart_service(unit: str) -> dict[str, Any]:
    if unit not in RESTARTABLE_UNITS:
        raise PermissionError('Service restart not allowed')
    rc, out, err = await _run_cmd('systemctl', 'restart', unit, timeout=25.0)
    return {
        'ok': rc == 0,
        'unit': unit,
        'message': (out or err or ('Restarted ' + unit)).strip(),
    }


def _classify_route_outcome(status: str, code: str) -> str:
    st = status.strip().lower()
    cd = code.strip().lower()
    if st in ('ok', 'success'):
        return 'ok'
    if 'budget' in st or 'budget' in cd or 'quota' in st or 'quota' in cd:
        return 'budget_exhausted'
    if cd == '429' or st == '429' or 'rate' in st:
        return 'rate_limited'
    if re.fullmatch(r'5\d\d', cd) or st in ('5xx', 'server_error', 'servererror'):
        return 'server_error'
    if 'timeout' in st or 'timeout' in cd or cd == '408':
        return 'timeout'
    combined = f'{st} {cd}'
    if any(marker in combined for marker in TRANSPORT_ERROR_MARKERS):
        return 'transport_error'
    return 'other_error'


def _median_ms(samples: list[float]) -> float | int | None:
    if not samples:
        return None
    ordered = sorted(samples)
    mid = len(ordered) // 2
    val = ordered[mid] if len(ordered) % 2 == 1 else (ordered[mid - 1] + ordered[mid]) / 2.0
    rounded = round(val, 1)
    return int(rounded) if rounded.is_integer() else rounded


def _max_ms(samples: list[float]) -> float | int | None:
    if not samples:
        return None
    rounded = round(max(samples), 1)
    return int(rounded) if rounded.is_integer() else rounded


def parse_model_routes(output: str) -> dict[str, Any]:
    """Parse strictly anchored model route, fallback, and circuit markers without exposing raw logs."""
    lines = [line for line in output.splitlines() if line and not line.startswith('-- ')]
    per_model: dict[str, dict[str, Any]] = {}
    latencies: dict[str, list[float]] = {}
    fallback_counts: dict[str, int] = {}
    circuit_counts: dict[tuple[str, str], int] = {}

    for line in lines:
        if len(line) > MAX_ROUTE_LOG_LINE_LEN or _CTRL_CHAR_RE.search(line):
            continue
        rm = MODEL_ROUTE_LINE_RE.fullmatch(line)
        if rm:
            model = rm.group('model')
            try:
                ms = float(rm.group('ms'))
            except ValueError:
                continue
            if not (0.0 <= ms <= MAX_ROUTE_LATENCY_MS):
                continue
            bucket = _classify_route_outcome(rm.group('status'), rm.group('code'))
            stats = per_model.setdefault(
                model,
                {
                    'model': model,
                    'total': 0,
                    'ok': 0,
                    'timeout': 0,
                    'rate_limited': 0,
                    'server_error': 0,
                    'budget_exhausted': 0,
                    'transport_error': 0,
                    'other_error': 0,
                },
            )
            stats['total'] += 1
            stats[bucket] += 1
            latencies.setdefault(model, []).append(ms)
            continue

        fm = CHAT_FALLBACK_LINE_RE.fullmatch(line)
        if fm:
            provider = fm.group('provider')
            fallback_counts[provider] = fallback_counts.get(provider, 0) + 1
            continue

        cm = MODEL_CIRCUIT_LINE_RE.fullmatch(line)
        if cm:
            model = cm.group('kv_model') or cm.group('model')
            raw_state = (cm.group('kv_state') or cm.group('state')).lower()
            norm_state = {
                'opened': 'open',
                'half_open': 'half-open',
            }.get(raw_state, raw_state)
            key = (model, norm_state)
            circuit_counts[key] = circuit_counts.get(key, 0) + 1

    models: list[dict[str, Any]] = []
    totals = {
        'routes': 0,
        'ok': 0,
        'timeout': 0,
        'rate_limited': 0,
        'server_error': 0,
        'budget_exhausted': 0,
        'transport_error': 0,
        'other_error': 0,
        'fallbacks': sum(fallback_counts.values()),
        'circuits': sum(circuit_counts.values()),
    }
    for model, stats in per_model.items():
        ms_list = latencies.get(model, [])
        row = dict(stats, p50_ms=_median_ms(ms_list), max_ms=_max_ms(ms_list))
        models.append(row)
        totals['routes'] += stats['total']
        for k in ('ok', 'timeout', 'rate_limited', 'server_error', 'budget_exhausted', 'transport_error', 'other_error'):
            totals[k] += stats[k]
    models.sort(key=lambda item: (-item['total'], item['model']))

    fallbacks = [
        {'provider': provider, 'count': count}
        for provider, count in sorted(fallback_counts.items(), key=lambda kv: (-kv[1], kv[0]))
    ]
    circuits = [
        {'model': model, 'state': state, 'count': count}
        for (model, state), count in sorted(circuit_counts.items(), key=lambda kv: (-kv[1], kv[0][0], kv[0][1]))
    ]

    total_errors = (
        totals['timeout']
        + totals['rate_limited']
        + totals['server_error']
        + totals['budget_exhausted']
        + totals['transport_error']
        + totals['other_error']
    )
    has_open_circuit = any(c['state'] in ('open', 'tripped', 'cooldown') for c in circuits)
    if (
        (totals['routes'] > 0 and (total_errors / totals['routes'] >= 0.15 or total_errors >= 3))
        or totals['fallbacks'] > 0
        or has_open_circuit
    ):
        status = 'degraded'
    else:
        status = 'healthy'

    return {
        'available': True,
        'status': status,
        'sample_lines': len(lines),
        'models': models,
        'fallbacks': fallbacks,
        'circuits': circuits,
        'totals': totals,
    }


def clamp_model_route_lines(raw: Any) -> int:
    """Strictly clamp requested journalctl sample window to (300, 600, 1000)."""
    if raw is None or raw == '':
        return 600
    try:
        val = int(str(raw).strip())
    except (ValueError, TypeError):
        return 600
    if val in ALLOWED_ROUTE_WINDOWS:
        return val
    if val < ALLOWED_ROUTE_WINDOWS[0]:
        return ALLOWED_ROUTE_WINDOWS[0]
    if val > ALLOWED_ROUTE_WINDOWS[-1]:
        return ALLOWED_ROUTE_WINDOWS[-1]
    return min(ALLOWED_ROUTE_WINDOWS, key=lambda w: (abs(w - val), w))


async def collect_model_routes(lines: int = 600) -> dict[str, Any]:
    """Read last N lines of gmn-bot.service journalctl and return aggregated route telemetry only."""
    bounded = clamp_model_route_lines(lines)
    rc, output, _ = await _run_cmd(
        'journalctl', '-u', 'gmn-bot.service', '-n', str(bounded), '--no-pager', '-o', 'cat',
        timeout=6.0,
    )
    if rc != 0:
        return {
            'available': False,
            'status': 'unavailable',
            'error': 'journal_unavailable',
            'window_lines': bounded,
            'sample_lines': 0,
            'models': [],
            'fallbacks': [],
            'circuits': [],
            'totals': {
                'routes': 0,
                'ok': 0,
                'timeout': 0,
                'rate_limited': 0,
                'server_error': 0,
                'budget_exhausted': 0,
                'transport_error': 0,
                'other_error': 0,
                'fallbacks': 0,
                'circuits': 0,
            },
        }
    parsed = parse_model_routes(output)
    parsed['window_lines'] = bounded
    return parsed


def clamp_voice_bridge_lines(raw: Any) -> int:
    """Strictly clamp requested xiaoai-gemini journalctl window to [200, 600] (default 400)."""
    if raw is None or raw == '':
        return VOICE_BRIDGE_DEFAULT_LINES
    try:
        val = int(str(raw).strip())
    except (ValueError, TypeError):
        return VOICE_BRIDGE_DEFAULT_LINES
    return max(VOICE_BRIDGE_MIN_LINES, min(VOICE_BRIDGE_MAX_LINES, val))


def parse_voice_bridge(output: str) -> dict[str, Any]:
    """Parse strictly anchored [voice] markers and legacy Mi Cloud status lines with zero raw log leakage."""
    lines = [line for line in output.splitlines() if line and not line.startswith('-- ')]
    by_stage: dict[str, int] = {}
    reason_stats: dict[tuple[str, str], dict[str, int]] = {}
    total_events = 0
    error_events = 0
    max_cooldown_s = 0
    last_event: dict[str, Any] | None = None

    for line in lines:
        if len(line) > MAX_ROUTE_LOG_LINE_LEN or _CTRL_CHAR_RE.search(line):
            continue
        stage: str | None = None
        reason: str | None = None
        cooldown_s = 0

        vm = VOICE_BRIDGE_LINE_RE.fullmatch(line)
        if vm:
            raw_cd = int(vm.group('cooldown'))
            if raw_cd > VOICE_BRIDGE_MAX_COOLDOWN_S:
                continue
            stage = vm.group('stage')
            reason = vm.group('reason')
            cooldown_s = raw_cd
        else:
            for pat, legacy_stage, legacy_reason in VOICE_LEGACY_PATTERNS:
                if pat.search(line):
                    stage = legacy_stage
                    reason = legacy_reason
                    cooldown_s = 0
                    break
        if not stage or not reason:
            continue

        total_events += 1
        by_stage[stage] = by_stage.get(stage, 0) + 1
        entry = reason_stats.setdefault((stage, reason), {'count': 0, 'max_cooldown_s': 0})
        entry['count'] += 1
        if cooldown_s > entry['max_cooldown_s']:
            entry['max_cooldown_s'] = cooldown_s
        if cooldown_s > max_cooldown_s:
            max_cooldown_s = cooldown_s
        if reason.lower() not in VOICE_HEALTHY_REASONS:
            error_events += 1
        last_event = {
            'stage': stage,
            'reason': reason,
            'cooldown_s': cooldown_s,
        }

    by_reason = [
        {
            'stage': stage,
            'reason': reason,
            'count': stats['count'],
            'max_cooldown_s': stats['max_cooldown_s'],
        }
        for (stage, reason), stats in sorted(
            reason_stats.items(),
            key=lambda kv: (-kv[1]['count'], kv[0][0], kv[0][1]),
        )
    ]

    if last_event is not None and str(last_event['reason']).lower() not in VOICE_HEALTHY_REASONS:
        status = 'degraded'
    elif error_events >= 3 and (last_event is None or str(last_event['reason']).lower() not in VOICE_HEALTHY_REASONS):
        status = 'degraded'
    else:
        status = 'healthy'

    return {
        'available': True,
        'status': status,
        'sample_lines': len(lines),
        'total_events': total_events,
        'by_stage': by_stage,
        'by_reason': by_reason,
        'max_cooldown_s': max_cooldown_s,
        'last_event': last_event,
    }


async def collect_voice_bridge(lines: int = VOICE_BRIDGE_DEFAULT_LINES) -> dict[str, Any]:
    """Read last N lines of xiaoai-gemini.service journalctl and return aggregated voice bridge telemetry only."""
    bounded = clamp_voice_bridge_lines(lines)
    rc, output, _ = await _run_cmd(
        'journalctl', '-u', 'xiaoai-gemini.service', '-n', str(bounded), '--no-pager', '-o', 'cat',
        timeout=6.0,
    )
    if rc != 0:
        return {
            'available': False,
            'status': 'unavailable',
            'error': 'journal_unavailable',
            'window_lines': bounded,
            'sample_lines': 0,
            'total_events': 0,
            'by_stage': {},
            'by_reason': [],
            'max_cooldown_s': 0,
            'last_event': None,
        }
    parsed = parse_voice_bridge(output)
    parsed['window_lines'] = bounded
    return parsed
