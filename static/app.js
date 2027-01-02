'use strict';

const state = {
  csrfToken: '',
  activeTab: 'overview',
  qrPollTimer: null,
  lastQrUpdatedAt: 0,
  napcatPollTimer: null,
  lastNapcatQrUpdatedAt: 0,
  napcatOnline: false,
  confirmAction: null,
  tabAbortController: null,
  tabRequestSeq: 0,
  routesAbortController: null,
  routesRequestSeq: 0,
  needsPageReloadOnReconnect: false,
};

function $(id) {
  return document.getElementById(id);
}

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'className') node.className = v;
    else if (k === 'text') node.textContent = v;
    else if (k.startsWith('on') && typeof v === 'function') node.addEventListener(k.slice(2).toLowerCase(), v);
    else if (v !== null && v !== undefined) node.setAttribute(k, String(v));
  }
  for (const child of Array.isArray(children) ? children : [children]) {
    if (child === null || child === undefined) continue;
    node.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
  }
  return node;
}

function showToast(msg) {
  const t = $('toast');
  t.textContent = msg;
  t.classList.remove('hidden');
  clearTimeout(showToast._timer);
  showToast._timer = setTimeout(() => t.classList.add('hidden'), 3600);
}

function fmtBytes(n) {
  if (!n && n !== 0) return '-';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let val = Number(n);
  let i = 0;
  while (val >= 1024 && i < units.length - 1) {
    val /= 1024;
    i++;
  }
  return `${val.toFixed(i >= 2 ? 1 : 0)} ${units[i]}`;
}

function fmtUptime(sec) {
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  return d > 0 ? `${d}d ${h}h ${m}m` : `${h}h ${m}m`;
}

function showConnectionBanner(title, message, options = {}) {
  const banner = $('conn-banner');
  if (!banner) return;
  $('conn-banner-title').textContent = title;
  $('conn-banner-text').textContent = message;
  state.needsPageReloadOnReconnect = Boolean(options.reloadOnRetry);
  banner.classList.toggle('conn-banner-danger', Boolean(options.danger));
  banner.classList.remove('hidden');
}

function hideConnectionBanner() {
  const banner = $('conn-banner');
  if (!banner) return;
  state.needsPageReloadOnReconnect = false;
  banner.classList.add('hidden');
  banner.classList.remove('conn-banner-danger');
}

function isAbortError(err) {
  return Boolean(err && (err.name === 'AbortError' || err.message === 'aborted'));
}

async function apiFetch(url, options = {}) {
  const headers = Object.assign({ Accept: 'application/json' }, options.headers || {});
  if (options.method && options.method !== 'GET' && state.csrfToken) {
    headers['X-CSRF-Token'] = state.csrfToken;
  }
  let resp;
  try {
    resp = await fetch(url, Object.assign({}, options, { headers, credentials: 'same-origin' }));
  } catch (err) {
    if (isAbortError(err)) throw err;
    showConnectionBanner(
      'Offline or Host Unreachable',
      'Could not reach the panel backend. Check your network or Cloudflare Tunnel and click Reconnect.',
      { danger: true }
    );
    throw new Error('Network error');
  }
  const ctype = (resp.headers.get('content-type') || '').toLowerCase();
  if (resp.redirected && !ctype.includes('application/json')) {
    showConnectionBanner(
      'Cloudflare Access Session Expired',
      'Your gateway session expired and redirected to sign-in. Click Reconnect to re-authenticate.',
      { danger: true, reloadOnRetry: true }
    );
    throw new Error('access_expired');
  }
  if (resp.status === 401 && url !== '/api/auth/login') {
    showConnectionBanner(
      'Panel Session Expired (HTTP 401)',
      'Your panel session is no longer active. Sign in again to resume live monitoring.',
      { danger: false }
    );
    showLogin();
    throw new Error('unauthorized');
  }
  const data = ctype.includes('application/json') ? await resp.json().catch(() => ({})) : {};
  if (resp.status === 403 && !url.startsWith('/api/ha/') && !url.startsWith('/api/music-library')) {
    showConnectionBanner(
      'Access or CSRF Verification Required (HTTP 403)',
      data.message || 'Cloudflare Access or session CSRF token may have expired. Click Reconnect to refresh.',
      { danger: true, reloadOnRetry: true }
    );
  }
  if (!resp.ok) {
    throw new Error(data.message || data.error || `HTTP ${resp.status}`);
  }
  if (url !== '/api/auth/login') {
    hideConnectionBanner();
  }
  return data;
}

function showLogin() {
  $('ha-save').reset();
  $('ha-items').replaceChildren();
  $('music-items').replaceChildren();
  stopQrPolling();
  stopNapCatQrPolling();
  $('app-view').classList.add('hidden');
  $('login-view').classList.remove('hidden');
}

function showApp() {
  $('login-view').classList.add('hidden');
  $('app-view').classList.remove('hidden');
}

function openConfirm(title, desc, fn) {
  $('confirm-title').textContent = title;
  $('confirm-desc').textContent = desc;
  state.confirmAction = fn;
  $('confirm-modal').classList.remove('hidden');
}

function closeConfirm() {
  $('confirm-modal').classList.add('hidden');
  state.confirmAction = null;
}

/* ---------- Render Overview ---------- */
function renderOverview(data) {
  const { host, network, services, docker, napcat, food_map, backup_report, qqmusic, home_assistant } = data;
  $('topbar-sub').textContent = `${host.hostname} · ${network.ip || 'Unknown IP'} · Up ${fmtUptime(host.uptime_seconds)}`;
  $('host-time').textContent = host.server_time;
  $('last-updated').textContent = `Updated ${host.server_time.slice(11)}`;

  const botSvc = services.find((s) => s.unit === 'gmn-bot.service');
  const kpis = [
    {
      label: 'GMN Bot Core',
      val: botSvc && botSvc.active_state === 'active' ? 'Running' : (botSvc ? botSvc.active_state : 'Unknown'),
      sub: botSvc && botSvc.memory_bytes ? `Mem ${fmtBytes(botSvc.memory_bytes)} · PID ${botSvc.pid || '-'}` : '-',
      cls: botSvc && botSvc.active_state === 'active' ? 'pill-ok' : 'pill-bad',
    },
    {
      label: 'QQ Connection',
      val: napcat.online ? 'Online' : 'Offline',
      sub: napcat.user_id ? `${napcat.nickname || 'GMN Bot'} (${napcat.user_id})` : (napcat.error || 'Disconnected'),
      cls: napcat.online ? 'pill-ok' : 'pill-bad',
    },
    {
      label: 'Host Memory',
      val: `${host.memory.used_pct}%`,
      sub: `${fmtBytes(host.memory.used_bytes)} / ${fmtBytes(host.memory.total_bytes)}`,
      cls: host.memory.used_pct > 85 ? 'pill-bad' : host.memory.used_pct > 70 ? 'pill-warn' : 'pill-ok',
    },
    {
      label: 'QQ Music Profile',
      val: qqmusic.cookie_valid ? 'Ready' : qqmusic.profile_initialized ? 'Needs Check' : 'Not Signed In',
      sub: qqmusic.cookie_remaining_hours ? `~${qqmusic.cookie_remaining_hours}h remaining` : 'Open QQ Music Login tab to scan',
      cls: qqmusic.cookie_valid ? 'pill-ok' : 'pill-warn',
    },
  ];
  const kpiWrap = $('overview-kpis');
  kpiWrap.textContent = '';
  for (const item of kpis) {
    kpiWrap.appendChild(
      el('div', { className: 'kpi-card' }, [
        el('div', { className: 'kpi-label', text: item.label }),
        el('div', { className: 'kpi-val' }, [el('span', { className: `pill ${item.cls}`, text: item.val })]),
        el('div', { className: 'kpi-sub', text: item.sub }),
      ])
    );
  }

  // Meters
  const meters = $('host-meters');
  meters.textContent = '';
  const meterItems = [
    { label: `Memory (${fmtBytes(host.memory.used_bytes)} / ${fmtBytes(host.memory.total_bytes)})`, pct: host.memory.used_pct },
    { label: `Swap (${fmtBytes(host.swap.used_bytes)} / ${fmtBytes(host.swap.total_bytes)})`, pct: host.swap.used_pct },
    { label: `Disk / (${fmtBytes(host.disk.used_bytes)} / ${fmtBytes(host.disk.total_bytes)}, ${fmtBytes(host.disk.free_bytes)} free)`, pct: host.disk.used_pct },
  ];
  for (const m of meterItems) {
    const safePct = Math.min(100, Math.max(0, Number(m.pct) || 0));
    const fillCls = safePct >= 85 ? 'meter-fill bad' : safePct >= 70 ? 'meter-fill warn' : 'meter-fill';
    meters.appendChild(
      el('div', { className: 'meter-row' }, [
        el('div', { className: 'meter-top' }, [
          el('span', { text: m.label }),
          el('span', { className: 'mono', text: `${safePct}%` }),
        ]),
        el('div', { className: 'meter-bar' }, [
          el('div', { className: fillCls, style: `width:${safePct}%` }),
        ]),
      ])
    );
  }
  meters.appendChild(
    el('div', { className: 'kv-item' }, [
      el('span', { className: 'kv-key', text: 'CPU Load / Temp' }),
      el('span', { className: 'kv-val mono', text: `${host.load.join(' / ')} (${host.cpu_count} cores) · ${host.temp_c !== null ? host.temp_c + ' °C' : '-'}` }),
    ])
  );

  // Network
  const netBox = $('network-info');
  netBox.textContent = '';
  const wifi = network.active_wifi;
  netBox.appendChild(
    el('div', { className: 'kv-list' }, [
      el('div', { className: 'kv-item' }, [
        el('span', { className: 'kv-key', text: 'Active Wi-Fi' }),
        el('span', { className: 'kv-val', text: wifi ? `${wifi.ssid} (${wifi.freq}, signal ${wifi.signal}%)` : 'No active Wi-Fi detected' }),
      ]),
      el('div', { className: 'kv-item' }, [
        el('span', { className: 'kv-key', text: 'Saved Priority' }),
        el('span', {
          className: 'kv-val',
          text: network.saved_wifi.map((w) => `${w.name}(P${w.priority}${w.active ? '·active' : ''})`).join(' / ') || '-',
        }),
      ]),
    ])
  );

  // Highlights
  const nb = $('napcat-badge');
  nb.textContent = napcat.online ? 'QQ Online' : 'QQ Offline';
  nb.className = `pill ${napcat.online ? 'pill-ok' : 'pill-bad'}`;

  const hl = $('bot-highlights');
  hl.textContent = '';
  const b = backup_report.album_backup;
  const r = backup_report.daily_report;
  const rows = [
    ['Bot QQ Account', napcat.user_id ? `${napcat.user_id} (${napcat.nickname || '-'})` : '-'],
    [
      'Album Backup',
      b ? `${b.date} · ${b.albums} albums / ${b.existing} saved / ${b.failed} failed` : 'No backup record',
    ],
    [
      'Nightly Report',
      r ? `Last sent ${r.last_sent_day} (${(r.sent_at || '').slice(0, 19).replace('T', ' ')})` : 'No report record',
    ],
    [
      'Food Atlas Service',
      food_map.available ? `Healthy · ${food_map.total} entries (${food_map.cities} cities)` : `Unavailable (${food_map.error || '-'})`,
    ],
    [
      'Food Sources',
      food_map.by_source
        ? Object.entries(food_map.by_source).map(([k, v]) => `${k}: ${v}`).join(' / ')
        : '-',
    ],
    [
      'Home Assistant / Xiaomi',
      home_assistant
        ? `${home_assistant.http_ok ? 'Web OK' : 'Web Down'} · DNS ${home_assistant.dns_in_sync === true ? 'In Sync' : home_assistant.dns_in_sync === false ? 'Out of Sync' : 'Unknown'} · Exposed ${home_assistant.exposed_entities} · Recent Xiaomi Errors ${home_assistant.xiaomi_recent_errors}`
        : '-',
    ],
  ];
  for (const [k, v] of rows) {
    hl.appendChild(
      el('div', { className: 'kv-item' }, [
        el('span', { className: 'kv-key', text: k }),
        el('span', { className: 'kv-val', text: v }),
      ])
    );
  }

  // Services table
  const stbody = $('services-tbody');
  stbody.textContent = '';
  for (const s of services) {
    const ok = s.active_state === 'active';
    const actionCell = el('td');
    if (s.restartable) {
      actionCell.appendChild(
        el('button', {
          className: 'btn btn-ghost btn-sm',
          text: 'Restart',
          onClick: () =>
            openConfirm(`Restart ${s.label}?`, `Restart ${s.unit}? The service will briefly pause for a few seconds.`, async () => {
              try {
                const res = await apiFetch(`/api/services/${encodeURIComponent(s.unit)}/restart`, { method: 'POST' });
                showToast(res.message || `Restarted ${s.unit}`);
                await loadOverview();
              } catch (err) {
                showToast(`Restart failed: ${err.message}`);
              }
            }),
        })
      );
    } else {
      actionCell.appendChild(el('span', { className: 'muted', text: 'Read-only' }));
    }
    stbody.appendChild(
      el('tr', {}, [
        el('td', {}, [el('div', { text: s.label }), el('div', { className: 'muted mono', text: s.unit })]),
        el('td', {}, [el('span', { className: `pill ${ok ? 'pill-ok' : 'pill-bad'}`, text: `${s.active_state}/${s.sub_state}` })]),
        el('td', { className: 'mono', text: s.memory_bytes ? fmtBytes(s.memory_bytes) : '-' }),
        actionCell,
      ])
    );
  }

  // Docker table
  const dtbody = $('docker-tbody');
  dtbody.textContent = '';
  if (!docker.length) {
    dtbody.appendChild(el('tr', {}, [el('td', { colspan: '3', className: 'muted', text: 'No containers found or docker unavailable' })]));
  } else {
    for (const c of docker) {
      const ok = c.state === 'running';
      dtbody.appendChild(
        el('tr', {}, [
          el('td', {}, [el('div', { text: c.name }), el('div', { className: 'muted mono', text: c.image })]),
          el('td', {}, [el('span', { className: `pill ${ok ? 'pill-ok' : 'pill-bad'}`, text: c.state })]),
          el('td', { text: c.status }),
        ])
      );
    }
  }

  if (data.napcat_session) {
    renderNapCatLogin(data.napcat_session);
  }
}

/* ---------- Render NapCat QQ Login & Watchdog ---------- */
function renderNapCatLogin(info) {
  const badge = $('napcat-login-badge');
  const meta = $('napcat-login-meta');
  const msg = $('napcat-login-msg');
  const timer = $('napcat-qr-timer');
  const ph = $('napcat-qr-placeholder');
  const frame = $('napcat-qr-frame');
  const img = $('napcat-qr-img');
  const qrMsg = $('napcat-qr-msg');
  if (!badge || !meta) return;

  const online = Boolean(info.online);
  state.napcatOnline = online;
  const st = info.state || (online ? 'online' : 'offline');
  const labels = {
    online: ['QQ Online', 'pill-ok'],
    qr_ready: ['Awaiting QR Scan', 'pill-warn'],
    restarting: ['Reconnecting...', 'pill-warn'],
    offline_missing_q: ['Offline (Missing -q)', 'pill-warn'],
    blocked_manual: ['Manual Check Needed', 'pill-bad'],
    container_stopped: ['Container Stopped', 'pill-bad'],
    offline: ['QQ Offline', 'pill-bad'],
  };
  const [labelText, pillCls] = labels[st] || ['Unknown', 'pill-muted'];
  badge.textContent = labelText;
  badge.className = `pill ${pillCls}`;

  const wd = info.watchdog || {};
  let wdSummary = wd.enabled ? `Enabled (${Math.round((wd.check_interval_s || 180) / 60)}m check / ${Math.round((wd.cooldown_s || 3600) / 60)}m cooldown)` : 'Disabled';
  if (wd.manual_locked) {
    wdSummary += ' · Locked (manual verification required)';
  } else if (wd.cooldown_remaining_s > 0) {
    wdSummary += ` · Cooldown ${wd.cooldown_remaining_s}s`;
  } else if (wd.last_outcome && wd.last_outcome !== 'idle') {
    wdSummary += ` · ${wd.last_outcome}`;
  }

  meta.textContent = '';
  const rows = [
    ['QQ Account', info.user_id ? `${info.nickname || 'GMN Bot'} (${info.user_id})` : 'Not signed in'],
    ['NapCat Container', `${info.container || 'gmn-napcat'} (${info.container_running ? info.container_status || 'running' : 'stopped'})`],
    ['OneBot :3001', info.port_3001_listening ? 'Listening' : 'Not listening'],
    ['Self-Healing Watchdog', wdSummary],
    ['Last Watchdog Check', wd.last_check_at ? `${wd.last_check_at} (${wd.last_message || wd.last_outcome})` : 'Pending initial check'],
  ];
  for (const [k, v] of rows) {
    meta.appendChild(
      el('div', { className: 'kv-item' }, [
        el('span', { className: 'kv-key', text: k }),
        el('span', { className: 'kv-val mono', text: v }),
      ])
    );
  }
  msg.textContent = info.message || '';
  const unlockBtn = $('btn-napcat-unlock');
  if (unlockBtn) {
    unlockBtn.classList.toggle('hidden', !Boolean(wd.manual_locked));
  }

  if (online) {
    timer.textContent = 'Signed In';
    timer.className = 'pill pill-ok';
    frame.classList.add('hidden');
    img.removeAttribute('src');
    ph.classList.remove('hidden');
    qrMsg.textContent = 'QQ is online. QR code image is hidden automatically.';
    state.lastNapcatQrUpdatedAt = 0;
    stopNapCatQrPolling();
    return;
  }

  if (info.qr_available) {
    timer.textContent = `Ready · ~${info.qr_remaining_seconds || 0}s left`;
    timer.className = 'pill pill-warn';
    ph.classList.add('hidden');
    frame.classList.remove('hidden');
    if (info.qr_updated_at && info.qr_updated_at !== state.lastNapcatQrUpdatedAt) {
      state.lastNapcatQrUpdatedAt = info.qr_updated_at;
      img.src = `/api/qq/qr/image?t=${Date.now()}`;
    } else if (!img.getAttribute('src')) {
      img.src = `/api/qq/qr/image?t=${Date.now()}`;
    }
    qrMsg.textContent = 'Scan with mobile QQ. Status refreshes automatically every 3 seconds.';
    startNapCatQrPolling();
  } else if (info.restarting) {
    timer.textContent = 'Starting...';
    timer.className = 'pill pill-warn';
    frame.classList.add('hidden');
    ph.classList.remove('hidden');
    qrMsg.textContent = 'Waiting for NapCat to reconnect or emit a fresh QR code...';
    startNapCatQrPolling();
  } else {
    timer.textContent = 'No Active QR';
    timer.className = 'pill pill-muted';
    frame.classList.add('hidden');
    ph.classList.remove('hidden');
    qrMsg.textContent = 'Click "QR Sign-In / Refresh QR" to request a fresh login QR code.';
    stopNapCatQrPolling();
  }
}

async function loadNapCatLogin() {
  const info = await apiFetch('/api/qq/status');
  renderNapCatLogin(info);
}

function startNapCatQrPolling() {
  if (state.napcatPollTimer || state.activeTab !== 'overview') return;
  state.napcatPollTimer = setInterval(async () => {
    if (state.activeTab !== 'overview') {
      stopNapCatQrPolling();
      return;
    }
    try {
      const info = await apiFetch('/api/qq/status');
      renderNapCatLogin(info);
      if (info.online) {
        stopNapCatQrPolling();
        await loadOverview();
      }
    } catch (_) {
      stopNapCatQrPolling();
    }
  }, 3000);
}

function stopNapCatQrPolling() {
  if (state.napcatPollTimer) {
    clearInterval(state.napcatPollTimer);
    state.napcatPollTimer = null;
  }
}

/* ---------- Render QQ Music ---------- */
function renderQQStatus(q) {
  const badge = $('qq-status-badge');
  const qr = q.qr_session || {};
  if (q.last_check && q.last_check.status === 'signed_in') {
    badge.textContent = 'Signed In (Verified)';
    badge.className = 'pill pill-ok';
  } else if (q.cookie_valid) {
    badge.textContent = 'Cookie Valid';
    badge.className = 'pill pill-ok';
  } else if (q.profile_initialized) {
    badge.textContent = 'Sign-In Required / Expired';
    badge.className = 'pill pill-warn';
  } else {
    badge.textContent = 'Not Signed In';
    badge.className = 'pill pill-bad';
  }

  const list = $('qq-meta-list');
  list.textContent = '';
  const items = [
    ['Bot Browser Capture Flag', q.capture_enabled ? 'Enabled (true)' : 'Disabled (false)'],
    ['Linux Profile Directory', q.profile_dir || 'Not resolved'],
    ['Profile Status', q.profile_initialized ? 'Initialized (cookies persisted)' : 'Not initialized (created on QR sign-in)'],
    ['Headless Browser Engine', q.browser_ready ? 'Ready (chromium / headless-shell)' : 'Not found'],
    ['Estimated Cookie Expiry', q.cookie_expiry ? `${q.cookie_expiry} (${q.cookie_remaining_hours}h left)` : 'No active session cookie'],
    [
      'Last Live Check',
      q.last_check && q.last_check.status ? `${q.last_check.status} (${q.last_check.checked_at || '-'})` : 'Never checked',
    ],
  ];
  for (const [k, v] of items) {
    list.appendChild(
      el('div', { className: 'kv-item' }, [
        el('span', { className: 'kv-key', text: k }),
        el('span', { className: 'kv-val mono', text: v }),
      ])
    );
  }

  // QR session UI
  const timerPill = $('qq-qr-timer');
  const stopBtn = $('btn-qq-stop');
  const switchRow = $('qq-qr-switch-row');
  const img = $('qq-qr-img');
  const ph = $('qq-qr-placeholder');
  const msg = $('qq-qr-status-msg');
  msg.textContent = qr.message || '';

  if (qr.active) {
    stopBtn.classList.remove('hidden');
    switchRow.classList.remove('hidden');
    timerPill.textContent = `Waiting for scan · ${qr.remaining_seconds}s left`;
    timerPill.className = 'pill pill-warn';
    if (qr.has_qr) {
      ph.classList.add('hidden');
      img.classList.remove('hidden');
      if (qr.qr_updated_at !== state.lastQrUpdatedAt) {
        state.lastQrUpdatedAt = qr.qr_updated_at;
        img.src = `/api/qqmusic/qr/image?t=${Date.now()}`;
      }
    } else {
      ph.classList.remove('hidden');
      img.classList.add('hidden');
    }
    startQrPolling();
  } else {
    stopBtn.classList.add('hidden');
    switchRow.classList.add('hidden');
    img.classList.add('hidden');
    ph.classList.remove('hidden');
    if (qr.state === 'signed_in') {
      timerPill.textContent = 'Signed In';
      timerPill.className = 'pill pill-ok';
    } else if (qr.state === 'error' || qr.state === 'timeout') {
      timerPill.textContent = qr.state === 'timeout' ? 'Timed Out' : 'Error';
      timerPill.className = 'pill pill-bad';
    } else {
      timerPill.textContent = 'Idle';
      timerPill.className = 'pill pill-muted';
    }
    stopQrPolling();
  }
}

function startQrPolling() {
  if (state.qrPollTimer) return;
  state.qrPollTimer = setInterval(async () => {
    try {
      const q = await apiFetch('/api/qqmusic/status');
      renderQQStatus(q);
    } catch (_) {
      stopQrPolling();
    }
  }, 1800);
}

function stopQrPolling() {
  if (state.qrPollTimer) {
    clearInterval(state.qrPollTimer);
    state.qrPollTimer = null;
  }
}

function renderAutonomyDiagnostics(diag) {
  const pill = $('diag-status-pill');
  const grid = $('diag-tables-grid');
  const hint = $('diag-summary-hint');
  const gatingBox = $('diag-gating-list');
  if (!pill || !grid || !hint || !gatingBox) return;

  const info = diag && typeof diag === 'object' ? diag : { status: 'unavailable', tables: {}, gating_counts: [] };
  const status = info.status || 'unavailable';
  pill.textContent = status === 'ok' ? 'Read-Only OK' : status === 'degraded' ? 'Partial Schema' : 'Unavailable';
  pill.className = `pill ${status === 'ok' ? 'pill-ok' : status === 'degraded' ? 'pill-warn' : 'pill-bad'}`;
  hint.textContent = info.summary_hint || 'Diagnostic summary unavailable.';

  const tableLabels = [
    ['social_reviews', 'Social Reviews'],
    ['social_memories_v3', 'v3 Long-Term Memories'],
    ['autonomy_desire_proposals', 'Desire Proposals'],
    ['autonomy_telemetry_daily', 'Daily Telemetry'],
  ];
  const tables = info.tables || {};
  const proposalStatuses = info.proposal_statuses || {};

  grid.textContent = '';
  for (const [key, label] of tableLabels) {
    const t = tables[key] || { available: false, count: 0, latest_at: null };
    let detail = t.latest_at ? `Latest: ${t.latest_at}` : (t.available ? 'No rows recorded yet' : 'Table unavailable');
    if (key === 'autonomy_desire_proposals' && Object.keys(proposalStatuses).length) {
      const parts = Object.entries(proposalStatuses).map(([st, cnt]) => `${st}: ${cnt}`);
      detail = `${parts.join(' · ')}${t.latest_at ? ` · ${t.latest_at}` : ''}`;
    }
    grid.appendChild(
      el('div', { className: 'diag-card' }, [
        el('div', { className: 'diag-card-top' }, [
          el('span', { className: 'diag-card-title', text: label }),
          el('span', {
            className: `pill ${t.available ? 'pill-ok' : 'pill-muted'}`,
            text: t.available ? 'Ready' : 'Unavailable',
          }),
        ]),
        el('div', { className: 'diag-card-val mono', text: t.available ? String(t.count ?? 0) : '-' }),
        el('div', { className: 'diag-card-sub mono', text: detail }),
      ])
    );
  }

  gatingBox.textContent = '';
  const gating = Array.isArray(info.gating_counts) ? info.gating_counts : [];
  if (!gating.length) {
    gatingBox.appendChild(
      el('span', {
        className: 'muted',
        text: info.db_available
          ? 'No gating or silence telemetry rows recorded yet.'
          : 'Telemetry unavailable (autonomy database not reachable).',
      })
    );
  } else {
    const fallbackDetails = new Map();
    if (Array.isArray(info.detail_counts)) {
      for (const item of info.detail_counts) {
        if (!item || !item.metric || !item.detail) continue;
        const metricKey = String(item.metric);
        if (!fallbackDetails.has(metricKey)) fallbackDetails.set(metricKey, []);
        fallbackDetails.get(metricKey).push(item);
      }
    }
    for (const row of gating) {
      const metricKey = String(row.metric);
      const details = Array.isArray(row.details) && row.details.length
        ? row.details
        : (fallbackDetails.get(metricKey) || []);
      const chipChildren = [
        el('div', { className: 'diag-chip-main' }, [
          el('span', { className: 'mono', text: metricKey }),
          el('strong', { className: 'mono', text: String(row.total) }),
          row.latest_day ? el('span', { className: 'muted mono', text: String(row.latest_day) }) : null,
        ]),
      ];
      if (details.length) {
        chipChildren.push(
          el('div', { className: 'diag-detail-list' }, details.map((d) =>
            el('span', { className: 'diag-detail-tag mono', text: `${String(d.detail)}: ${String(d.total)}` })
          ))
        );
      }
      gatingBox.appendChild(
        el('div', { className: details.length ? 'diag-chip diag-chip-stack' : 'diag-chip' }, chipChildren)
      );
    }
  }
}

function beijingDayAndHour(nowMs = Date.now()) {
  const shifted = new Date(nowMs + 8 * 3600 * 1000);
  const iso = shifted.toISOString();
  return { day: iso.slice(0, 10), hour: iso.slice(0, 13).replace('T', ' ') };
}

function renderUsageAlertBar(usage) {
  const bar = $('usage-alert-bar');
  const txt = $('usage-alert-text');
  const pill = $('usage-alert-pill');
  if (!bar || !txt || !pill) return;

  const info = usage && typeof usage === 'object' ? usage : {};
  const budget = Number(info.daily_budget_points ?? 100);
  const dailyRows = Array.isArray(info.daily) ? info.daily : [];
  const hourlyRows = Array.isArray(info.hourly) ? info.hourly : [];
  const { day: todayKey, hour: hourKey } = beijingDayAndHour();

  const todayRow = dailyRows.find((d) => d && !String(d.day || '').includes('/') && String(d.day) === todayKey);
  const todayUsed = todayRow ? Number(todayRow.points || 0) : 0;
  const remaining = Math.max(0, Math.round((budget - todayUsed) * 100) / 100);
  let hourUsed = 0;
  for (const row of hourlyRows) {
    if (!row) continue;
    const hNorm = String(row.hour || '').replace('T', ' ').slice(0, 13);
    if (hNorm === hourKey) {
      hourUsed += Number(row.points || 0);
    }
  }
  hourUsed = Math.round(hourUsed * 100) / 100;

  const exhausted = budget > 0 && remaining <= 0;
  const lowRemaining = budget > 0 && remaining < budget * 0.2;
  const highBurn = budget > 0 && hourUsed > budget * 0.4;

  bar.classList.remove('hidden', 'usage-alert-warn', 'usage-alert-danger');
  if (exhausted) {
    bar.classList.add('usage-alert-danger');
    pill.textContent = 'Daily cap reached';
    pill.className = 'pill pill-bad';
  } else if (highBurn || lowRemaining) {
    bar.classList.add('usage-alert-warn');
    pill.textContent = highBurn && lowRemaining
      ? 'High burn & low quota'
      : highBurn ? 'High hourly burn' : 'Low remaining';
    pill.className = 'pill pill-warn';
  } else {
    pill.textContent = 'Within budget';
    pill.className = 'pill pill-ok';
  }

  txt.textContent = `Today (${todayKey} UTC+8): ${todayUsed} / ${budget} pts used · Remaining: ${remaining} pts · Current hour: ${hourUsed} pts`;
}

/* ---------- Render Autonomy & Usage ---------- */
function renderAutonomy(data) {
  const { autonomy, usage, media } = data;
  const c = autonomy.counts || {};
  $('autonomy-version-pill').textContent = `gmn-autonomy v${autonomy.version}`;
  $('usage-budget-pill').textContent = `Daily budget: ${usage.daily_budget_points} pts`;
  renderAutonomyDiagnostics(autonomy.diagnostics);
  renderUsageAlertBar(usage);

  const kpis = [
    ['Long-term Memories', c.memories ?? 0, `v3 memories: ${c.social_memories_v3 ?? 0}`],
    ['Social Reviews', c.social_reviews ?? 0, `Profiles: ${c.social_profiles ?? 0}`],
    ['Autonomy Desires', c.autonomy_desires ?? 0, `Proposals: ${c.autonomy_desire_proposals ?? 0} · Outcomes: ${c.social_outreach_outcomes ?? 0}`],
    ['Vision Cache / Stickers', `${media.vision_cache_rows ?? 0}`, `Stickers: ${(media.stickers && media.stickers.stickers) ?? 0}`],
  ];
  const wrap = $('autonomy-kpis');
  wrap.textContent = '';
  for (const [label, val, sub] of kpis) {
    wrap.appendChild(
      el('div', { className: 'kpi-card' }, [
        el('div', { className: 'kpi-label', text: label }),
        el('div', { className: 'kpi-val mono', text: String(val) }),
        el('div', { className: 'kpi-sub', text: sub }),
      ])
    );
  }

  // Daily usage SVG bar chart (only top-level day rows without /vision suffix)
  const chartBox = $('usage-chart');
  chartBox.textContent = '';
  const days = (usage.daily || []).filter((d) => !d.day.includes('/')).slice(0, 12).reverse();
  if (!days.length) {
    chartBox.appendChild(el('span', { className: 'muted', text: 'No usage telemetry recorded yet' }));
  } else {
    const maxVal = Math.max(usage.daily_budget_points || 10, ...days.map((d) => d.points), 1);
    const w = 540;
    const h = 190;
    const padL = 28;
    const padB = 28;
    const padT = 18;
    const bw = Math.floor((w - padL - 10) / days.length);
    const svgNS = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(svgNS, 'svg');
    svg.setAttribute('viewBox', `0 0 ${w} ${h}`);
    svg.setAttribute('width', '100%');
    svg.setAttribute('height', '190');

    days.forEach((d, idx) => {
      const barH = Math.max(3, Math.round(((h - padB - padT) * d.points) / maxVal));
      const x = padL + idx * bw + 6;
      const y = h - padB - barH;
      const rect = document.createElementNS(svgNS, 'rect');
      rect.setAttribute('x', String(x));
      rect.setAttribute('y', String(y));
      rect.setAttribute('width', String(Math.max(12, bw - 12)));
      rect.setAttribute('height', String(barH));
      rect.setAttribute('rx', '4');
      rect.setAttribute('fill', '#4f8cff');
      svg.appendChild(rect);

      const valTxt = document.createElementNS(svgNS, 'text');
      valTxt.setAttribute('x', String(x + Math.max(12, bw - 12) / 2));
      valTxt.setAttribute('y', String(y - 4));
      valTxt.setAttribute('text-anchor', 'middle');
      valTxt.setAttribute('fill', '#cbd5e1');
      valTxt.setAttribute('font-size', '10');
      valTxt.textContent = String(d.points);
      svg.appendChild(valTxt);

      const dayTxt = document.createElementNS(svgNS, 'text');
      dayTxt.setAttribute('x', String(x + Math.max(12, bw - 12) / 2));
      dayTxt.setAttribute('y', String(h - 8));
      dayTxt.setAttribute('text-anchor', 'middle');
      dayTxt.setAttribute('fill', '#8ea0be');
      dayTxt.setAttribute('font-size', '10');
      dayTxt.textContent = d.day.slice(5);
      svg.appendChild(dayTxt);
    });
    chartBox.appendChild(svg);
  }

  // Desires
  const dt = $('desires-tbody');
  dt.textContent = '';
  for (const item of autonomy.desires || []) {
    dt.appendChild(
      el('tr', {}, [
        el('td', { className: 'mono', text: item.topic }),
        el('td', { text: `${item.source}/${item.kind}` }),
        el('td', { text: item.tier }),
        el('td', { className: 'mono', text: item.at || '-' }),
      ])
    );
  }
  if (!dt.childElementCount) {
    dt.appendChild(el('tr', {}, [el('td', { colspan: '4', className: 'muted', text: 'No desire records' })]));
  }

  // Hourly usage
  const ht = $('hourly-tbody');
  ht.textContent = '';
  for (const row of usage.hourly || []) {
    ht.appendChild(
      el('tr', {}, [
        el('td', { className: 'mono', text: row.hour }),
        el('td', { text: row.purpose }),
        el('td', { className: 'mono', text: row.model }),
        el('td', { className: 'mono', text: String(row.points) }),
        el('td', { className: 'mono', text: `${row.input_tokens}/${row.output_tokens}` }),
      ])
    );
  }

  // Reviews
  const rt = $('reviews-tbody');
  rt.textContent = '';
  for (const row of autonomy.recent_reviews || []) {
    rt.appendChild(
      el('tr', {}, [
        el('td', { text: row.kind }),
        el('td', { className: 'mono', text: String(row.owner) }),
        el('td', { className: 'mono', text: String(row.turns) }),
        el('td', { text: row.engagement }),
        el('td', { className: 'mono', text: row.at || '-' }),
      ])
    );
  }
}

/* ---------- Render Config ---------- */
function renderConfig(data) {
  $('config-meta-pill').textContent = `Provider: ${(data.model_mode && data.model_mode.provider) || '-'} · Language: ${(data.language && data.language.language) || '-'}`;
  const st = $('settings-tbody');
  st.textContent = '';
  for (const item of data.settings || []) {
    const valStr = typeof item.value === 'object' ? JSON.stringify(item.value) : String(item.value);
    st.appendChild(
      el('tr', {}, [
        el('td', { className: 'mono', text: item.key }),
        el('td', { className: item.redacted ? 'muted' : 'mono', text: valStr }),
      ])
    );
  }

  const box = $('lists-summary');
  box.textContent = '';
  const sections = [
    ['Superadmins', Object.entries(data.admins || {}).map(([k, v]) => `${v.name || k} (${k})`)],
    [`Whitelist (${(data.whitelist || []).length})`, (data.whitelist || []).map(String)],
    [`Blacklist (${(data.blacklist || []).length})`, (data.blacklist || []).map(String)],
    [`Triggers (${(data.triggers || []).length})`, data.triggers || []],
    [`Schedules (${(data.schedule || []).length})`, (data.schedule || []).map((s) => `${s.date} · ${s.user}: ${s.event}`)],
    [`Reminders (${(data.reminders || []).length})`, (data.reminders || []).map((r) => `${r.due || '-'} [${r.status}] ${r.content}`)],
  ];
  for (const [title, tags] of sections) {
    box.appendChild(el('h3', { text: title }));
    const tl = el('div', { className: 'tag-list' });
    if (!tags.length) tl.appendChild(el('span', { className: 'muted', text: 'None' }));
    for (const t of tags) tl.appendChild(el('span', { className: 'tag', text: t }));
    box.appendChild(tl);
  }
  box.appendChild(
    el('p', { className: 'muted', style: 'margin-top:14px', text: `Region bindings: ${data.regions_count} · People memory profiles: ${data.people_count}` })
  );
}

/* ---------- Data loaders ---------- */
function beginTabRequest() {
  if (state.tabAbortController) {
    state.tabAbortController.abort();
  }
  if (state.routesAbortController) {
    state.routesAbortController.abort();
    state.routesAbortController = null;
  }
  const controller = new AbortController();
  state.tabAbortController = controller;
  const seq = ++state.tabRequestSeq;
  return { signal: controller.signal, seq };
}

function isCurrentTabRequest(seq, tabName) {
  return seq === state.tabRequestSeq && (!tabName || state.activeTab === tabName);
}

async function loadOverview(signal, seq = state.tabRequestSeq) {
  const data = await apiFetch('/api/overview', { signal });
  if (!isCurrentTabRequest(seq, 'overview')) return;
  renderOverview(data);
  if (data.qqmusic) renderQQStatus(data.qqmusic);
}

async function loadQQMusic(signal, seq = state.tabRequestSeq) {
  const data = await apiFetch('/api/qqmusic/status', { signal });
  if (!isCurrentTabRequest(seq, 'qqmusic')) return;
  renderQQStatus(data);
}

let activityRequest = 0;
async function loadActivity(signal) {
  const request = ++activityRequest;
  const list = $('activity-counts');
  const note = $('activity-sample');
  list.textContent = '';
  note.textContent = 'Reading recent events…';
  try {
    const { sample, counts } = await apiFetch('/api/activity', { signal });
    if (request !== activityRequest) return;
    const rows = [
      ['Vision replies', counts.vision, 'Failed attempts', counts.vision_failed, 'Local OCR', counts.ocr],
      ['Voice receipts', counts.sent, 'Unconfirmed', counts.unconfirmed, 'Unavailable', counts.unavailable],
      ['Chime decisions', counts.allow + counts.skip, 'Allowed', counts.allow, 'Skipped', counts.skip],
    ];
    for (const [title, value, a, av, b, bv] of rows) {
      const row = document.createElement('div');
      const number = document.createElement('strong');
      const details = document.createElement('span');
      details.className = 'muted';
      number.textContent = value;
      details.textContent = a + ' ' + av + ' · ' + b + ' ' + bv;
      row.append(title, number, details);
      list.append(row);
    }
    const summary = Object.values(counts).some(Boolean)
      ? 'Counts are events, not unique messages.'
      : 'No matching events in this sample.';
    note.textContent = 'Recent log lines: ' + sample + ' · ' + summary + ' · ' + new Date().toLocaleTimeString();
  } catch (err) {
    if (isAbortError(err)) return;
    if (request === activityRequest) note.textContent = 'Journal unavailable. Refresh to retry.';
  }
}

function fmtLatency(ms) {
  if (ms === null || ms === undefined || Number.isNaN(Number(ms))) return '-';
  return `${ms} ms`;
}

function renderModelRoutes(data) {
  const pill = $('routes-status-pill');
  const summary = $('routes-summary');
  const tbody = $('routes-tbody');
  const fbBox = $('routes-fallbacks-list');
  const circBox = $('routes-circuits-list');
  if (!pill || !summary || !tbody || !fbBox || !circBox) return;

  tbody.textContent = '';
  fbBox.textContent = '';
  circBox.textContent = '';

  const info = data && typeof data === 'object' ? data : { available: false, status: 'unavailable' };
  const models = Array.isArray(info.models) ? info.models : [];
  const fallbacks = Array.isArray(info.fallbacks) ? info.fallbacks : [];
  const circuits = Array.isArray(info.circuits) ? info.circuits : [];
  const totals = info.totals && typeof info.totals === 'object' ? info.totals : {};

  if (!info.available || info.status === 'unavailable') {
    pill.textContent = 'Unavailable';
    pill.className = 'pill pill-bad';
    summary.textContent = 'Journal unavailable (gmn-bot.service). Refresh to retry.';
    tbody.appendChild(el('tr', {}, [el('td', { colspan: '11', className: 'muted', text: 'Journal unavailable' })]));
    fbBox.appendChild(el('span', { className: 'muted', text: 'Unavailable' }));
    circBox.appendChild(el('span', { className: 'muted', text: 'Unavailable' }));
    return;
  }

  const totalRoutes = Number(totals.routes || 0);
  const totalFallbacks = Number(totals.fallbacks || 0);
  const totalCircuits = Number(totals.circuits || 0);
  const totalTransport = Number(totals.transport_error || 0);
  const sampleLines = Number(info.sample_lines || 0);

  if (!totalRoutes && !totalFallbacks && !totalCircuits) {
    pill.textContent = 'No events';
    pill.className = 'pill pill-muted';
    summary.textContent = `Sampled ${sampleLines} journal lines from gmn-bot.service · no model route events yet.`;
    tbody.appendChild(el('tr', {}, [el('td', { colspan: '11', className: 'muted', text: 'No route events in current sample' })]));
    fbBox.appendChild(el('span', { className: 'muted', text: 'None' }));
    circBox.appendChild(el('span', { className: 'muted', text: 'None' }));
    return;
  }

  const degraded = info.status === 'degraded';
  pill.textContent = degraded ? 'Degraded' : 'Healthy';
  pill.className = `pill ${degraded ? 'pill-warn' : 'pill-ok'}`;
  summary.textContent = `Sampled ${sampleLines} lines · ${totalRoutes} routes (${Number(totals.ok || 0)} ok) · ${totalTransport} transport · ${totalFallbacks} fallbacks · ${totalCircuits} circuit events`;

  if (!models.length) {
    tbody.appendChild(el('tr', {}, [el('td', { colspan: '11', className: 'muted', text: 'No per-model route rows in current sample' })]));
  } else {
    for (const row of models) {
      const transportCount = Number(row.transport_error ?? 0);
      tbody.appendChild(
        el('tr', {}, [
          el('td', { className: 'mono', text: String(row.model || '-') }),
          el('td', { className: 'mono', text: String(row.total ?? 0) }),
          el('td', { className: 'mono', text: String(row.ok ?? 0) }),
          el('td', { className: 'mono', text: String(row.timeout ?? 0) }),
          el('td', { className: 'mono', text: String(row.rate_limited ?? 0) }),
          el('td', { className: 'mono', text: String(row.server_error ?? 0) }),
          el('td', { className: 'mono', text: String(row.budget_exhausted ?? 0) }),
          el('td', {}, [
            transportCount > 0
              ? el('span', { className: 'pill pill-warn mono', text: String(transportCount) })
              : el('span', { className: 'mono', text: '0' }),
          ]),
          el('td', { className: 'mono', text: String(row.other_error ?? 0) }),
          el('td', { className: 'mono', text: fmtLatency(row.p50_ms) }),
          el('td', { className: 'mono', text: fmtLatency(row.max_ms) }),
        ])
      );
    }
  }

  if (!fallbacks.length) {
    fbBox.appendChild(el('span', { className: 'muted', text: 'No fallbacks recorded' }));
  } else {
    for (const fb of fallbacks) {
      fbBox.appendChild(
        el('div', { className: 'diag-chip' }, [
          el('span', { className: 'mono', text: String(fb.provider || '-') }),
          el('strong', { className: 'mono', text: String(fb.count ?? 0) }),
        ])
      );
    }
  }

  if (!circuits.length) {
    circBox.appendChild(el('span', { className: 'muted', text: 'No circuit events recorded' }));
  } else {
    for (const circ of circuits) {
      circBox.appendChild(
        el('div', { className: 'diag-chip' }, [
          el('span', { className: 'mono', text: `${String(circ.model || '-')} · ${String(circ.state || '-')}` }),
          el('strong', { className: 'mono', text: String(circ.count ?? 0) }),
        ])
      );
    }
  }
}

function selectedRouteLines() {
  const sel = $('routes-lines');
  const val = sel ? Number(sel.value) : 600;
  return val === 300 || val === 1000 ? val : 600;
}

async function loadModelRoutes(parentSignal, seq = state.tabRequestSeq) {
  if (state.routesAbortController) {
    state.routesAbortController.abort();
  }
  const controller = new AbortController();
  state.routesAbortController = controller;
  const routeSeq = ++state.routesRequestSeq;
  const onParentAbort = () => controller.abort();
  if (parentSignal) {
    if (parentSignal.aborted) controller.abort();
    else parentSignal.addEventListener('abort', onParentAbort, { once: true });
  }
  const lines = selectedRouteLines();
  try {
    const data = await apiFetch(`/api/model-routes?lines=${encodeURIComponent(String(lines))}`, { signal: controller.signal });
    if (routeSeq !== state.routesRequestSeq || !isCurrentTabRequest(seq, 'autonomy')) return;
    renderModelRoutes(data);
  } catch (err) {
    if (isAbortError(err)) return;
    if (routeSeq === state.routesRequestSeq && isCurrentTabRequest(seq, 'autonomy')) {
      renderModelRoutes({ available: false, status: 'unavailable' });
    }
  } finally {
    if (parentSignal) parentSignal.removeEventListener('abort', onParentAbort);
    if (state.routesAbortController === controller) {
      state.routesAbortController = null;
    }
  }
}

function renderVoiceBridge(data) {
  const pill = $('voice-status-pill');
  const summary = $('voice-summary');
  const list = $('voice-reasons-list');
  if (!pill || !summary || !list) return;

  list.textContent = '';
  const info = data && typeof data === 'object' ? data : { available: false, status: 'unavailable' };
  if (!info.available || info.status === 'unavailable') {
    pill.textContent = 'Unavailable';
    pill.className = 'pill pill-bad';
    summary.textContent = 'Journal unavailable (xiaoai-gemini.service). Refresh to retry.';
    list.appendChild(el('span', { className: 'muted', text: 'Unavailable' }));
    return;
  }

  const totalEvents = Number(info.total_events || 0);
  const sampleLines = Number(info.sample_lines || 0);
  const maxCooldown = Number(info.max_cooldown_s || 0);
  const reasons = Array.isArray(info.by_reason) ? info.by_reason : [];
  const last = info.last_event && typeof info.last_event === 'object' ? info.last_event : null;

  if (!totalEvents) {
    pill.textContent = 'Healthy';
    pill.className = 'pill pill-ok';
    summary.textContent = `Sampled ${sampleLines} lines from xiaoai-gemini.service · 0 voice bridge events recorded.`;
    list.appendChild(el('span', { className: 'muted', text: 'No voice bridge issues in current sample' }));
    return;
  }

  const degraded = info.status === 'degraded';
  pill.textContent = degraded ? 'Degraded' : 'Healthy';
  pill.className = `pill ${degraded ? 'pill-warn' : 'pill-ok'}`;
  const lastPart = last ? ` · Last: ${String(last.stage || '-')}:${String(last.reason || '-')}` : '';
  summary.textContent = `Sampled ${sampleLines} lines · ${totalEvents} events · Max cooldown: ${maxCooldown}s${lastPart}`;

  for (const item of reasons) {
    const label = `${String(item.stage || '-')}:${String(item.reason || '-')}`;
    const cd = Number(item.max_cooldown_s || 0);
    list.appendChild(
      el('div', { className: 'diag-chip' }, [
        el('span', { className: 'mono', text: label }),
        el('strong', { className: 'mono', text: String(item.count ?? 0) }),
        cd > 0 ? el('span', { className: 'muted mono', text: `max ${cd}s` }) : null,
      ])
    );
  }
}

async function loadVoiceBridge(signal, seq = state.tabRequestSeq) {
  try {
    const data = await apiFetch('/api/voice-bridge', { signal });
    if (!isCurrentTabRequest(seq, 'autonomy')) return;
    renderVoiceBridge(data);
  } catch (err) {
    if (isAbortError(err)) return;
    if (isCurrentTabRequest(seq, 'autonomy')) {
      renderVoiceBridge({ available: false, status: 'unavailable' });
    }
  }
}

async function loadAutonomy(signal, seq = state.tabRequestSeq) {
  void loadActivity(signal);
  void loadModelRoutes(signal, seq);
  void loadVoiceBridge(signal, seq);
  const data = await apiFetch('/api/autonomy', { signal });
  if (!isCurrentTabRequest(seq, 'autonomy')) return;
  renderAutonomy(data);
}

async function loadLogs(signal, seq = state.tabRequestSeq) {
  const unit = $('log-unit').value;
  const lines = $('log-lines').value;
  const q = $('log-query').value.trim();
  const out = $('log-output');
  out.textContent = 'Loading logs...';
  const qs = new URLSearchParams({ unit, lines, q });
  const data = await apiFetch(`/api/logs?${qs.toString()}`, { signal });
  if (!isCurrentTabRequest(seq, 'logs')) return;
  out.textContent = data.lines.length ? data.lines.join('\n') : '(No matching log lines)';
  out.scrollTop = out.scrollHeight;
}

async function loadConfig(signal, seq = state.tabRequestSeq) {
  const data = await apiFetch('/api/config', { signal });
  if (!isCurrentTabRequest(seq, 'config')) return;
  renderConfig(data);
}

async function manage(path, data) {
  try {
    const options = data instanceof FormData ? { body: data } :
      { headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(data) };
    await apiFetch('/api/' + path, { method: 'POST', ...options });
    showToast('Done');
    await refreshActiveTab();
    return true;
  } catch (error) {
    if (!isAbortError(error)) showToast(error.message);
    return false;
  }
}

async function loadControls(signal, seq = state.tabRequestSeq) {
  await Promise.all(['ha', 'music'].map(async key => {
    const home = key === 'ha';
    const items = $(key + '-items');
    const status = $(key + '-status');
    items.replaceChildren();
    try {
      const data = await apiFetch(home ? '/api/ha/overview' : '/api/music-library', { signal });
      if (!isCurrentTabRequest(seq, 'controls')) return;
      status.textContent = home ? (data.configured ? 'Connected' : 'No credential saved') : data.count + ' tracks';
      for (const item of home ? data.entities : data.tracks) {
        const title = home ? item.entity_id + ' · ' + item.state : item.title + ' · ' + item.creator;
        const row = el('div', { className: 'control-row' }, el('span', { text: title }));
        for (const action of home ? item.services : ['Delete']) {
          row.append(el('button', { className: 'btn btn-ghost', text: action.replaceAll('_', ' '),
            onclick: () => openConfirm(action, title, () => home ?
              manage('ha/call', { entity_id: item.entity_id, service: action }) :
              manage('music-library/delete', { filename: item.filename })) }));
        }
        items.append(row);
      }
    } catch (error) {
      if (isAbortError(error)) return;
      if (isCurrentTabRequest(seq, 'controls')) {
        status.textContent = 'Unavailable. Check Access and server configuration.';
      }
    }
  }));
}

async function refreshActiveTab() {
  const { signal, seq } = beginTabRequest();
  const tab = state.activeTab;
  try {
    if (tab === 'controls') await loadControls(signal, seq);
    else if (tab === 'overview') await loadOverview(signal, seq);
    else if (tab === 'qqmusic') await loadQQMusic(signal, seq);
    else if (tab === 'autonomy') await loadAutonomy(signal, seq);
    else if (tab === 'logs') await loadLogs(signal, seq);
    else if (tab === 'config') await loadConfig(signal, seq);
  } catch (err) {
    if (isAbortError(err)) return;
    if (err.message !== 'unauthorized' && err.message !== 'access_expired') {
      showToast(`Load failed: ${err.message}`);
    }
  }
}

async function activateTab(tabName) {
  const targetBtn = document.querySelector(`.tab[data-tab="${tabName}"]`);
  const targetPanel = $(`tab-${tabName}`);
  if (!targetBtn || !targetPanel) return;
  document.querySelectorAll('.tab[data-tab]').forEach((b) => b.classList.remove('active'));
  document.querySelectorAll('.tab-panel').forEach((p) => p.classList.remove('active'));
  targetBtn.classList.add('active');
  state.activeTab = tabName;
  if (tabName !== 'overview') stopNapCatQrPolling();
  targetPanel.classList.add('active');
  await refreshActiveTab();
}

async function reconnectPanel() {
  if (state.needsPageReloadOnReconnect) {
    window.location.reload();
    return;
  }
  try {
    const status = await apiFetch('/api/auth/status');
    if (status.authenticated) {
      state.csrfToken = status.csrf_token || '';
      setSshLink(status.ssh_url || '');
      hideConnectionBanner();
      showApp();
      await refreshActiveTab();
      showToast('Reconnected');
    } else {
      showLogin();
    }
  } catch (err) {
    if (!isAbortError(err)) showToast(`Reconnect failed: ${err.message}`);
  }
}

/* ---------- Events ---------- */
function setSshLink(url) {
  const link = $('nav-ssh-link');
  if (!link) return;
  let safeHref = '';
  if (typeof url === 'string' && url.startsWith('https://')) {
    try {
      const parsed = new URL(url);
      if (parsed.protocol === 'https:' && !parsed.username && !parsed.password) {
        safeHref = parsed.href;
      }
    } catch (_) {
      safeHref = '';
    }
  }
  if (safeHref) {
    link.href = safeHref;
    link.classList.remove('hidden');
  } else {
    link.removeAttribute('href');
    link.classList.add('hidden');
  }
}

function bindEvents() {
  $('ha-save').onsubmit = event => {
    event.preventDefault();
    const token = event.target.elements.token.value;
    event.target.reset();
    manage('ha/token', { token });
  };
  $('ha-clear').onclick = () => openConfirm('Remove credential', 'Disconnect Home Assistant?',
    () => manage('ha/token', { clear: true }));
  $('music-save').onsubmit = async event => {
    event.preventDefault();
    const form = event.target;
    if (await manage('music-library/upload', new FormData(form))) form.reset();
  };
  $('login-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const errBox = $('login-error');
    errBox.classList.add('hidden');
    const pwd = $('login-password').value;
    $('login-submit').disabled = true;
    try {
      const res = await apiFetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password: pwd }),
      });
      state.csrfToken = res.csrf_token || '';
      setSshLink(res.ssh_url || '');
      hideConnectionBanner();
      $('login-password').value = '';
      showApp();
      await refreshActiveTab();
    } catch (err) {
      errBox.textContent = err.message;
      errBox.classList.remove('hidden');
    } finally {
      $('login-submit').disabled = false;
    }
  });

  $('btn-logout').addEventListener('click', async () => {
    await apiFetch('/api/auth/logout', { method: 'POST' }).catch(() => {});
    state.csrfToken = '';
    setSshLink('');
    showLogin();
  });

  $('btn-refresh').addEventListener('click', () => refreshActiveTab());
  $('btn-conn-retry').addEventListener('click', () => reconnectPanel());
  $('btn-conn-dismiss').addEventListener('click', () => hideConnectionBanner());

  window.addEventListener('offline', () => {
    showConnectionBanner(
      'Browser Offline',
      'Network connection was lost. Click Reconnect once connectivity returns.',
      { danger: true }
    );
  });
  window.addEventListener('online', () => {
    if (!$('app-view').classList.contains('hidden')) {
      reconnectPanel();
    }
  });

  document.querySelectorAll('.tab[data-tab]').forEach((btn) => {
    btn.addEventListener('click', () => activateTab(btn.dataset.tab));
  });

  // Keyboard shortcuts: 1-6 switch tabs, R refreshes active tab, Escape closes modal.
  const tabOrder = Array.from(document.querySelectorAll('.tab[data-tab]')).map((b) => b.dataset.tab);
  document.addEventListener('keydown', (ev) => {
    if (!$('confirm-modal').classList.contains('hidden')) {
      if (ev.key === 'Escape') {
        ev.preventDefault();
        closeConfirm();
      }
      return;
    }
    if ($('app-view').classList.contains('hidden')) return;
    if (ev.ctrlKey || ev.metaKey || ev.altKey) return;
    const tag = ev.target && ev.target.tagName ? ev.target.tagName.toUpperCase() : '';
    if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || (ev.target && ev.target.isContentEditable)) {
      return;
    }
    if (ev.key >= '1' && ev.key <= '6') {
      const idx = Number(ev.key) - 1;
      if (tabOrder[idx]) {
        ev.preventDefault();
        activateTab(tabOrder[idx]);
      }
    } else if (ev.key === 'r' || ev.key === 'R') {
      ev.preventDefault();
      refreshActiveTab();
    }
  });

  // NapCat QQ Login & QR controls
  const btnNapCatRefresh = $('btn-napcat-refresh');
  if (btnNapCatRefresh) {
    btnNapCatRefresh.addEventListener('click', async () => {
      try {
        await loadNapCatLogin();
        showToast('QQ status updated');
      } catch (err) {
        showToast(`Status refresh failed: ${err.message}`);
      }
    });
  }

  async function doNapCatReconnect(force) {
    const btn = $('btn-napcat-reconnect');
    if (btn) btn.disabled = true;
    try {
      const res = await apiFetch('/api/qq/reconnect', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ force: Boolean(force) }),
      });
      showToast(res.message || 'NapCat reconnect triggered');
      if (res.status) renderNapCatLogin(res.status);
      if (res.recovered) await loadOverview();
    } catch (err) {
      showToast(`Reconnect failed: ${err.message}`);
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  const btnNapCatReconnect = $('btn-napcat-reconnect');
  if (btnNapCatReconnect) {
    btnNapCatReconnect.addEventListener('click', () => {
      if (state.napcatOnline) {
        openConfirm(
          'Reconnect NapCat while online?',
          'QQ is currently online. Restarting NapCat will briefly disconnect the bot for 10-20 seconds.',
          () => doNapCatReconnect(true)
        );
      } else {
        doNapCatReconnect(false);
      }
    });
  }

  async function doNapCatQr(forceRelogin) {
    const btn = $('btn-napcat-qr');
    if (btn) btn.disabled = true;
    try {
      state.lastNapcatQrUpdatedAt = 0;
      const res = await apiFetch('/api/qq/qr/refresh', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ force_relogin: Boolean(forceRelogin) }),
      });
      showToast(res.message || 'QR status updated');
      if (res.status) renderNapCatLogin(res.status);
    } catch (err) {
      showToast(`QR refresh failed: ${err.message}`);
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  const btnNapCatQr = $('btn-napcat-qr');
  if (btnNapCatQr) {
    btnNapCatQr.addEventListener('click', () => {
      if (state.napcatOnline) {
        openConfirm(
          'Force re-login QR while online?',
          'QQ is currently online. Restarting NapCat may interrupt active chats and require a QR scan if quick-login does not resume.',
          () => doNapCatQr(true)
        );
      } else {
        doNapCatQr(false);
      }
    });
  }

  const btnNapCatUnlock = $('btn-napcat-unlock');
  if (btnNapCatUnlock) {
    btnNapCatUnlock.addEventListener('click', () => {
      openConfirm(
        'Unlock NapCat watchdog?',
        'Clear the manual lockout and cooldown timer without restarting NapCat?',
        async () => {
          btnNapCatUnlock.disabled = true;
          try {
            const res = await apiFetch('/api/qq/watchdog/unlock', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({}),
            });
            showToast(res.message || 'Watchdog unlocked');
            if (res.status) renderNapCatLogin(res.status);
          } catch (err) {
            showToast(`Unlock failed: ${err.message}`);
          } finally {
            btnNapCatUnlock.disabled = false;
          }
        }
      );
    });
  }

  const routesLinesSel = $('routes-lines');
  if (routesLinesSel) {
    routesLinesSel.addEventListener('change', () => {
      if (state.activeTab === 'autonomy') {
        void loadModelRoutes(state.tabAbortController ? state.tabAbortController.signal : null, state.tabRequestSeq);
      }
    });
  }
  const btnRoutesRefresh = $('btn-routes-refresh');
  if (btnRoutesRefresh) {
    btnRoutesRefresh.addEventListener('click', () => {
      if (state.activeTab === 'autonomy') {
        void loadModelRoutes(state.tabAbortController ? state.tabAbortController.signal : null, state.tabRequestSeq);
      }
    });
  }

  // QQ Music controls
  $('btn-qq-check').addEventListener('click', async () => {
    const btn = $('btn-qq-check');
    const box = $('qq-check-result');
    btn.disabled = true;
    box.textContent = 'Checking QQ Music session in headless browser on host (5-12s)...';
    box.classList.remove('hidden');
    try {
      const res = await apiFetch('/api/qqmusic/check', { method: 'POST' });
      box.textContent = `Check result: ${res.check.message} (${res.check.status})`;
      if (res.status) renderQQStatus(res.status);
    } catch (err) {
      box.textContent = `Check failed: ${err.message}`;
    } finally {
      btn.disabled = false;
    }
  });

  async function startQr(mode) {
    try {
      state.lastQrUpdatedAt = 0;
      const res = await apiFetch('/api/qqmusic/qr/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode }),
      });
      showToast(res.message || 'Started QR sign-in session');
      await loadQQMusic();
    } catch (err) {
      showToast(`Failed to start QR session: ${err.message}`);
    }
  }

  $('btn-qq-start-qq').addEventListener('click', () => startQr('qq'));
  $('btn-qq-start-wx').addEventListener('click', () => startQr('wechat'));
  $('btn-qr-to-qq').addEventListener('click', async () => {
    await apiFetch('/api/qqmusic/qr/switch', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'qq' }),
    }).catch((err) => showToast(err.message));
  });
  $('btn-qr-to-wx').addEventListener('click', async () => {
    await apiFetch('/api/qqmusic/qr/switch', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'wechat' }),
    }).catch((err) => showToast(err.message));
  });
  $('btn-qq-stop').addEventListener('click', async () => {
    await apiFetch('/api/qqmusic/qr/stop', { method: 'POST' }).catch(() => {});
    await loadQQMusic();
  });

  // Logs
  $('btn-log-load').addEventListener('click', () => refreshActiveTab());
  $('log-unit').addEventListener('change', () => refreshActiveTab());
  $('log-lines').addEventListener('change', () => refreshActiveTab());
  $('log-query').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') refreshActiveTab();
  });

  // Confirm modal
  $('confirm-cancel').addEventListener('click', closeConfirm);
  $('confirm-ok').addEventListener('click', async () => {
    const fn = state.confirmAction;
    closeConfirm();
    if (fn) await fn();
  });
}

async function boot() {
  bindEvents();
  try {
    const status = await apiFetch('/api/auth/status');
    if (status.authenticated) {
      state.csrfToken = status.csrf_token || '';
      setSshLink(status.ssh_url || '');
      hideConnectionBanner();
      showApp();
      await refreshActiveTab();
    } else {
      showLogin();
    }
  } catch (_) {
    showLogin();
  }
}

boot();
