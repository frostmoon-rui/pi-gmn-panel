"""Bounded, operator-authorized local audio storage."""
from contextlib import contextmanager, suppress
import json
import os
from pathlib import Path
import re
import secrets
import stat
from threading import Lock
import unicodedata

AUDIO_TYPES = frozenset({'.mp3', '.flac', '.ogg', '.wav', '.m4a', '.aac', '.opus'})
AUDIO_LIMIT = 40 * 1024 * 1024
INDEX_LIMIT = 2 * 1024 * 1024


def _has_unsafe_unicode(value: str) -> bool:
    return any(unicodedata.category(ch) in {'Cc', 'Cf'} for ch in value)


def _audio_name(name):
    if not isinstance(name, str):
        raise ValueError('Invalid audio filename')
    name = unicodedata.normalize('NFC', name)
    if (_has_unsafe_unicode(name)
            or not re.fullmatch(r'[\w()-][\w ().-]{0,148}', name)
            or '..' in name or Path(name).suffix.lower() not in AUDIO_TYPES
            or len(name.encode('utf-8')) > 240
            or re.fullmatch(r'(?i)con|prn|aux|nul|com[0-9]|lpt[0-9]', name.split('.')[0].strip())):
        raise ValueError('Invalid audio filename')
    return name


@contextmanager
def _directory(directory):
    """Anchor operations to a trusted, existing directory without following links."""
    root = Path(directory)
    if not root.is_absolute() or '..' in root.parts or root == root.parent:
        raise ValueError('Invalid directory')
    if os.name == 'nt':
        for part in [*reversed(root.parents), root]:
            if part.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise ValueError('Directory link not permitted')
        yield root, None
        return
    flags = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW
    fd = os.open(root.anchor, flags)
    try:
        for part in root.parts[1:]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield root, fd
    finally:
        os.close(fd)


def _leaf(base, name):
    root, fd = base
    path = root / name
    if (name in ('', '.', '..') or '/' in name or '\\' in name
            or not path.is_relative_to(root) or path.parent != root):
        raise ValueError('Path outside storage')
    return path if fd is None else name


def _regular(info, limit):
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
            or not 0 < info.st_size <= limit):
        raise ValueError('Invalid file type or size')
    return info.st_size


def _size(base, name, limit):
    return _regular(os.stat(_leaf(base, name), dir_fd=base[1], follow_symlinks=False), limit)


def _read_file(base, name, limit, *, private=False):
    size = _size(base, name, limit)
    fd = os.open(_leaf(base, name), os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
                 | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_BINARY', 0), dir_fd=base[1])
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(fd)
        if private and (stat.S_IMODE(info.st_mode) != 0o600 or info.st_uid != os.geteuid()):
            raise ValueError('Unsafe credential file')
        if _regular(info, limit) != size:
            raise ValueError('File changed')
        data = stream.read(size + 1)
        if len(data) != size:
            raise ValueError('File changed')
        return data


def _catalog(base):
    try:
        rows = json.loads(_read_file(base, 'catalog.json', INDEX_LIMIT).decode('utf-8-sig'))
    except FileNotFoundError:
        return []
    if not isinstance(rows, list) or len(rows) > 2000:
        raise ValueError('Invalid catalog')
    return rows


def _label(value, required=False):
    if not isinstance(value, str):
        raise ValueError('Invalid metadata')
    value = unicodedata.normalize('NFC', value)
    if (len(value) > 160 or (required and not value.strip())
            or _has_unsafe_unicode(value)
            or re.search(r'[/\\:\[\]\x00-\x1f\x7f]', value)):
        raise ValueError('Invalid metadata')
    return value.strip()


def _track(row):
    if not isinstance(row, dict):
        raise ValueError('Invalid catalog entry')
    aliases = row.get('aliases', [])
    if not isinstance(aliases, list) or len(aliases) > 16:
        raise ValueError('Invalid aliases')
    return dict(filename=_audio_name(row.get('filename')), title=_label(row.get('title'), True),
                creator=_label(row.get('creator', '')), license=_label(row.get('license', '')),
                aliases=[_label(alias, True) for alias in aliases])

_lock = Lock()


def _write(base, name, data, exclusive=False):
    target = _leaf(base, name)
    if not exclusive:
        try:
            _size(base, name, INDEX_LIMIT)
        except FileNotFoundError:
            pass
    tmp = target if exclusive else _leaf(base, '.pending-' + secrets.token_hex(16))
    fd = base[1]
    handle = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_BINARY', 0),
                     0o600, dir_fd=fd)
    try:
        with os.fdopen(handle, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if not exclusive:
            os.replace(tmp, target, src_dir_fd=fd, dst_dir_fd=fd)
    except BaseException:
        with suppress(FileNotFoundError):
            os.unlink(tmp, dir_fd=fd)
        raise


def _index(base, rows):
    data = json.dumps(rows, ensure_ascii=False).encode()
    if len(rows) > 2000 or len(data) > INDEX_LIMIT:
        raise ValueError('Library full')
    _write(base, 'catalog.json', data)


def library(root, action='list', fields=None, audio=None):
    with _lock, _directory(root) as base:
        rows = _catalog(base)
        if action == 'list':
            tracks = []
            for row in rows:
                try:
                    item = _track(row)
                    tracks.append(dict(item, size=_size(base, item['filename'], AUDIO_LIMIT)))
                except (ValueError, OSError):
                    continue
            return {'tracks': tracks, 'count': len(tracks)}
        name = _audio_name(fields['filename'])
        matches = [r for r in rows if isinstance(r, dict) and r.get('filename') == name]
        if action == 'upload':
            if matches or not audio or len(audio) > AUDIO_LIMIT:
                raise ValueError('Invalid upload')
            item = _track(fields)
            _write(base, name, audio, exclusive=True)
            try:
                _index(base, rows + [item])
            except BaseException:
                os.unlink(_leaf(base, name), dir_fd=base[1])
                raise
            return {'ok': True, 'track': item}
        if action != 'delete' or len(matches) != 1:
            raise ValueError('Unknown track')
        _size(base, name, AUDIO_LIMIT)
        _index(base, [r for r in rows if r not in matches])
        try:
            os.unlink(_leaf(base, name), dir_fd=base[1])
        except OSError:
            _index(base, rows)
            raise
        return {'ok': True}
