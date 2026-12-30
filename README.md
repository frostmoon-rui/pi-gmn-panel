# Pi GMN Panel

Standalone `aiohttp` operations dashboard and headless QQ Music QR sign-in service for a Raspberry Pi CM4 running [GMN Bot](https://github.com/frostmoon-rui/gmn_bot).

- **Documentation & notes:** [frostmoonrui.com/en/notes/pi-gmn-panel/](https://frostmoonrui.com/en/notes/pi-gmn-panel/)
- **Companion clients:** [gmn_bot_apps](https://github.com/frostmoon-rui/gmn_bot_apps) (Desktop Electron, Android APK, and single-file HTML launcher)
- **Host deployment hub:** [raspberry-pi-linux](https://github.com/frostmoon-rui/raspberry-pi-linux)

![Pi GMN Panel architecture](docs/architecture.svg)

## Features

- **Conversation diagnostics** under Autonomy & Models show vision attempts, local OCR fallback, speech receipts and chime decisions from the last 400 journal entries. The authenticated activity endpoint sends only counts. A retry can produce multiple events. A missing journal is shown separately from an empty sample.

- **Read-only host & bot overview**: CPU load/temperature, memory/swap/disk meters, NetworkManager Wi-Fi priority, systemd service state, Docker containers, NapCat OneBot online status, food atlas probe, Home Assistant DNS/entity health, album backup status, and nightly report state.
- **Read-only SQLite WAL snapshots**: Inspects `autonomy.local.sqlite3`, `auto_evolution.local.sqlite3`, `paid_gemini_usage.sqlite3`, `vision_cache.sqlite3`, and `stickers/index.sqlite3` with `mode=ro` and `PRAGMA query_only = ON`, falling back to temporary snapshot copies when the bot directory is mounted read-only.
- **Auto-redacted logs & settings**: Reads `journalctl` for 7 allowlisted units and masks API keys (`AIza*`, `sk-*`, GitHub PATs, `Bearer` tokens, cookie values, and secret setting keys) before returning responses.
- **Scoped service restarts**: Restricts panel-triggered restarts to `gmn-bot.service` and `gmn-proxy.service` behind CSRF verification and an explicit confirmation dialog.
- **On-demand headless QQ Music QR login**: Launches a time-boxed (180 s) headless Chromium session using `gmn_bot`'s `music_capture` module and `fcntl` profile lock, streams the official login modal PNG (QQ or WeChat tab), persists cookies to the host profile (`chmod 700`), and exits immediately to free RAM.
- **Defense in depth**: HMAC-SHA256 signed `HttpOnly` + `SameSite=Strict` cookies (`Secure` when behind HTTPS / `X-Forwarded-Proto: https`), CSRF tokens on state-changing requests, per-IP sign-in rate limiting (8 failures / 5 minutes), strict CSP, `X-Frame-Options: DENY`, and `Cache-Control: no-store` on API routes.

## Quick start

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

cp gmn-panel.env.example /etc/gmn-panel.env
chmod 600 /etc/gmn-panel.env
# Edit /etc/gmn-panel.env and set GMN_PANEL_PASSWORD and GMN_PANEL_SECRET

set -a && . /etc/gmn-panel.env && set +a
.venv/bin/python server.py
```

By default, `server.py` binds to `127.0.0.1:8790`. Publish remotely through a **Cloudflare Tunnel** protected by **Cloudflare Access** (Zero Trust) rather than exposing port `8790` directly to the public internet.

## Systemd deployment

A hardened template is included at [`systemd/gmn-panel.service`](systemd/gmn-panel.service) using a dedicated `gmn` service account and `EnvironmentFile=/etc/gmn-panel.env`. Adjust `User`/`Group`, polkit restart permissions, and optional `docker` / `systemd-journal` group membership to match your host policy.

## Home and authorized audio (disabled by default)

Publish the whole panel through a local Cloudflare Tunnel with an Access policy
restricted to approved operators. Use a loopback bind. Do not expose the origin
to the LAN. Configure these variables in the private environment file:

- `GMN_PANEL_ORIGIN` is the exact public HTTPS origin without a trailing slash.
- `GMN_ACCESS_ISSUER` is the team's HTTPS issuer on cloudflareaccess.com.
- `GMN_ACCESS_AUDIENCE` is the Access application audience tag.

The six routes below require a loopback transport, a signed, current RS256
[Access assertion](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/validating-json/)
and a panel session. The panel obtains public signing keys from the configured
issuer. Missing configuration or failed validation denies access. All four
writes require X-CSRF-Token plus matching Origin or Referer. If both are sent,
both must match. Authorization headers are rejected on all six routes.
An existing API bearer credential cannot perform these operations.

### Home Assistant

Set `GMN_HA_SECRET_DIR` to a separate existing POSIX directory outside all
repositories, owned by the service user with mode 0700. Set `GMN_HA_ENTITIES`
to a comma-separated list of at most 32 explicitly approved entity IDs.
Lights, fans, switches and input booleans support on, off and toggle. Climate
devices support on and off. No scripts or arbitrary service data are accepted.
The only target is Home Assistant on localhost port 8123. No redirects or
environment proxies are used. Verify Access before manually entering a
least-privilege credential under **Home & Library**. Storage is atomic, mode
0600. Keep the directory out of backups and never put the credential in Git.

- GET `/api/ha/overview` returns approved entities and limited state labels.
- POST `/api/ha/token` verifies and stores a token or clears it with the clear flag.
- POST `/api/ha/call` accepts only entity_id and service.

### Authorized audio

Only register recordings you have permission to distribute to Bot users.
Give the panel and Bot the same existing private `AUTHORIZED_MUSIC_DIR` outside
the source tree. Run under a common service account with no untrusted writers.
For a hardened systemd unit, add only the two dedicated storage directories
to ReadWritePaths in a local drop-in, never the entire Bot tree.

- GET `/api/music-library` lists regular files explicitly registered in catalog.json.
- POST `/api/music-library/upload` accepts multipart file and title, optionally
  creator, comma-separated aliases and license. Use a plain basename, at most
  40 MiB, with MP3, FLAC, OGG, WAV, M4A, AAC or Opus extension. Duplicate names
  are refused. Registration checks storage limits, not audio decodability.
- POST `/api/music-library/delete` takes only filename. It cannot delete unlisted
  files. Symlinks and hard-linked files are refused. Use a single panel writer.

The Bot resolves a unique title or alias and optional artist, rechecks the
catalog on delivery and converts a private copy. Unlisted files are not shared.

## Verification

```sh
python3 -m unittest discover -s tests -q
node --check static/app.js
sha256sum -c SHA256SUMS.txt
```

## Privacy & scope

This public repository contains zero credentials, private account numbers, LAN addresses, or runtime databases. The optional `ALBUM_BACKUP_GROUP_ID` / `GMN_ALBUM_GROUP_ID` setting defaults to empty and validates against strict path-safe characters.
