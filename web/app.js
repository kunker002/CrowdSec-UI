(() => {
  'use strict';

  const COUNTRY_NAMES = {
    CN: '中国', US: '美国', NL: '荷兰', DE: '德国', RU: '俄罗斯',
    FR: '法国', SG: '新加坡', GB: '英国', BG: '保加利亚', FI: '芬兰',
    BR: '巴西', VN: '越南', LT: '立陶宛', JP: '日本', KR: '韩国',
    IN: '印度', HK: '中国香港', TW: '中国台湾', CA: '加拿大', AU: '澳大利亚',
    UA: '乌克兰', RO: '罗马尼亚', PL: '波兰', SE: '瑞典', LOCAL: '本地规则', OP: '控制台手动'
  };

  const state = {
    authenticated: false,
    authEnabled: true,
    username: 'admin',
    lockoutUntilMs: 0,
    sseSource: null,
    activeView: 'decisions',
    decisions: {
      scopeTab: 'local',
      origin: '',
      type: '',
      search: '',
      sort: 'local_first',
      page: 1,
      pageSize: 25,
      items: [],
      totalPages: 1,
      flashIDs: new Set()
    },
    alerts: {
      search: '',
      country: '',
      page: 1,
      pageSize: 50,
      items: [],
      totalPages: 1
    },
    stats: null,
    status: null,
    streamEvents: []
  };

  const $ = (id) => document.getElementById(id);

  function escapeHTML(str) {
    if (str === null || str === undefined) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function formatNumber(n) {
    if (n === null || n === undefined || Number.isNaN(n)) return '--';
    return Number(n).toLocaleString('zh-CN');
  }

  function formatTime(iso) {
    if (!iso) return '--';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime()) || d.getFullYear() < 2000) return '--';
    return d.toLocaleString('zh-CN', { hour12: false });
  }

  function formatClock(iso) {
    if (!iso) return '--:--:--';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime()) || d.getFullYear() < 2000) return '--:--:--';
    return d.toLocaleTimeString('zh-CN', { hour12: false });
  }

  function formatRemainingSec(sec) {
    if (sec <= 0) return '即将过期';
    const h = Math.floor(sec / 3600);
    const m = Math.floor((sec % 3600) / 60);
    const s = Math.floor(sec % 60);
    if (h >= 24) {
      const days = Math.floor(h / 24);
      const remH = h % 24;
      return `${days}d ${remH}h (${h}h${String(m).padStart(2, '0')}m)`;
    }
    if (h > 0) {
      return `${h}h ${String(m).padStart(2, '0')}m ${String(s).padStart(2, '0')}s`;
    }
    if (m > 0) {
      return `${m}m ${String(s).padStart(2, '0')}s`;
    }
    return `${s}s`;
  }

  function countryLabel(code) {
    if (!code) return '未知区域';
    const up = code.toUpperCase();
    const cn = COUNTRY_NAMES[up];
    return cn ? `${up} · ${cn}` : up;
  }

  function originBadgeHTML(origin) {
    const o = origin || 'unknown';
    const low = o.toLowerCase();
    let cls = 'badge-origin-lists';
    let label = o;
    if (low === 'crowdsec') {
      cls = 'badge-origin-crowdsec';
      label = 'crowdsec · 本地识别';
    } else if (low === 'cscli') {
      cls = 'badge-origin-cscli';
      label = 'cscli · 手动封禁';
    } else if (low === 'capi') {
      cls = 'badge-origin-capi';
      label = 'CAPI · 云端黑名单';
    } else if (low === 'lists') {
      cls = 'badge-origin-lists';
      label = 'lists · 威胁订阅';
    }
    return `<span class="badge ${cls}">${escapeHTML(label)}</span>`;
  }

  function typeBadgeHTML(type) {
    const t = (type || 'ban').toLowerCase();
    const cls = t === 'captcha' ? 'badge-type-captcha' : 'badge-type-ban';
    return `<span class="badge ${cls}">${escapeHTML(t)}</span>`;
  }

  function toast(msg) {
    const stack = $('toast-stack');
    const el = document.createElement('div');
    el.className = 'toast';
    el.textContent = msg;
    stack.appendChild(el);
    setTimeout(() => {
      el.style.opacity = '0';
      el.style.transition = 'opacity 200ms ease';
      setTimeout(() => el.remove(), 220);
    }, 3400);
  }

  async function apiFetch(path, options = {}) {
    const resp = await fetch(path, {
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
      ...options
    });
    const data = await resp.json().catch(() => ({}));
    if (resp.status === 401 && data.auth_required) {
      showLoginGate();
      throw new Error('会话已过期，请重新登录');
    }
    if (!resp.ok) {
      const err = new Error(data.error || `HTTP ${resp.status}`);
      err.status = resp.status;
      err.payload = data;
      throw err;
    }
    return data;
  }

  // --- Authentication Gate & Anti-Brute-Force UI ---

  function showLoginGate(meta = {}) {
    state.authenticated = false;
    if (state.sseSource) {
      state.sseSource.close();
      state.sseSource = null;
    }
    $('app-shell').hidden = true;
    $('login-screen').hidden = false;

    if (meta.client_ip) {
      $('login-client-ip').textContent = `IP: ${meta.client_ip}`;
    }
    if (meta.max_retry && meta.ban_minutes) {
      $('login-policy-hint').textContent = `防爆破保护：连续失败 ${meta.max_retry} 次锁定 ${meta.ban_minutes} 分钟`;
    }
    if (meta.locked && meta.retry_after_sec > 0) {
      applyLockoutCountdown(meta.retry_after_sec);
    }
    setTimeout(() => $('login-password').focus(), 40);
  }

  function applyLockoutCountdown(seconds) {
    state.lockoutUntilMs = Date.now() + seconds * 1000;
    const box = $('login-alert-box');
    const btn = $('login-submit-btn');
    box.hidden = false;
    btn.disabled = true;
    updateLockoutUI();
  }

  function updateLockoutUI() {
    if (state.lockoutUntilMs <= 0) return;
    const remSec = Math.ceil((state.lockoutUntilMs - Date.now()) / 1000);
    const box = $('login-alert-box');
    const btn = $('login-submit-btn');
    if (remSec <= 0) {
      state.lockoutUntilMs = 0;
      btn.disabled = false;
      box.hidden = true;
      return;
    }
    box.hidden = false;
    box.textContent = `触发防爆破锁定：当前 IP 请求已被阻断，请在 ${formatRemainingSec(remSec)} 后重试`;
  }

  async function enterAuthenticatedApp(meData) {
    state.authenticated = true;
    state.authEnabled = Boolean(meData.auth_enabled);
    state.username = meData.username || 'admin';

    $('login-screen').hidden = true;
    $('app-shell').hidden = false;
    $('logout-btn').hidden = !state.authEnabled;
    $('open-security-btn').hidden = !state.authEnabled;
    $('security-btn-label').textContent = state.username;

    if (meData.using_temp_password) {
      toast('提示：当前使用的是启动随机初始密码，建议点击右上角账号按钮修改并保存永久密码');
    }

    await Promise.all([refreshStatusAndStats(), loadDecisions()]);
    connectSSE();
  }

  async function checkInitialAuth() {
    try {
      const me = await apiFetch('/api/auth/me');
      if (me.authenticated) {
        await enterAuthenticatedApp(me);
      } else {
        showLoginGate(me);
      }
    } catch (err) {
      showLoginGate();
    }
  }

  // --- Data Loaders ---

  async function refreshStatusAndStats() {
    if (!state.authenticated) return;
    try {
      const [status, stats] = await Promise.all([
        apiFetch('/api/status'),
        apiFetch('/api/stats')
      ]);
      state.status = status;
      state.stats = stats;
      renderStatus(status);
      renderStats(stats, status);
      if (state.activeView === 'analytics') {
        renderAnalytics(stats);
      }
    } catch (err) {
      console.error('Status refresh error:', err);
    }
  }

  function renderStatus(st) {
    const badge = $('conn-status-badge');
    const text = $('conn-status-text');
    const sqlText = $('sqlite-status-text');
    const banner = $('demo-banner');
    const bannerText = $('demo-banner-text');

    badge.classList.remove('live', 'demo', 'sqlite');
    if (st.mode === 'live') {
      badge.classList.add('live');
      text.textContent = `LAPI 已连接 (${st.lapi_latency_ms}ms)`;
      banner.hidden = true;
    } else if (st.mode === 'sqlite_only') {
      badge.classList.add('sqlite');
      text.textContent = 'SQLite 本地直读模式';
      banner.hidden = false;
      bannerText.textContent = `LAPI 暂不可达 (${st.lapi_error || '未连接'})，当前正直接从本地 SQLite 数据库读取实时数据。`;
    } else if (st.mode === 'demo') {
      badge.classList.add('demo');
      text.textContent = '模拟演练模式 (Demo)';
      banner.hidden = false;
      bannerText.textContent = st.demo_reason || '当前处于模拟演练模式，点击右侧按钮可填入您的 LAPI 地址与 X-Api-Key 切换至真实环境。';
    } else {
      text.textContent = '未连接数据源';
      banner.hidden = false;
      bannerText.textContent = st.lapi_error || '无法连接至 CrowdSec LAPI 或 SQLite，请检查配置。';
    }

    if (st.sqlite_connected) {
      sqlText.textContent = 'SQLite: 已就绪 (只读)';
    } else if (st.mode === 'demo') {
      sqlText.textContent = 'SQLite: 模拟告警库';
    } else {
      sqlText.textContent = 'SQLite: 未挂载';
    }
  }

  function renderStats(stats, status) {
    $('kpi-total-active').textContent = formatNumber(stats.total_active);
    $('kpi-local-active').textContent = formatNumber(stats.local_active);
    $('kpi-capi-active').textContent = formatNumber(stats.capi_active);
    $('kpi-alerts-24h').textContent = formatNumber(stats.alerts_24h);
    $('kpi-alerts-total').textContent = `累计告警: ${formatNumber(stats.alerts_total)}`;
    $('kpi-expiring-tag').textContent = `1h内到期: ${formatNumber(stats.expiring_soon_1h)}`;
    $('kpi-local-breakdown').textContent = `自动识别: ${formatNumber(stats.crowdsec_active)} · 手动 cscli: ${formatNumber(stats.manual_active)}`;
    $('kpi-stream-deltas').textContent = `+${stats.stream_added_total} / -${stats.stream_deleted_total}`;

    const total = Math.max(stats.total_active, 1);
    const localPct = Math.round((stats.local_active / total) * 1000) / 10;
    const capiPct = Math.max(0, Math.round((100 - localPct) * 10) / 10);
    $('ratio-local').style.width = `${Math.max(localPct, stats.local_active > 0 ? 4 : 0)}%`;
    $('ratio-capi').style.width = `${100 - Math.max(localPct, stats.local_active > 0 ? 4 : 0)}%`;
    $('kpi-ratio-label').textContent = `本地 ${localPct}% · 云端 ${capiPct}%`;

    if (status && status.last_sync_at) {
      $('kpi-last-sync').textContent = formatClock(status.last_sync_at);
    }

    $('nav-count-decisions').textContent = formatNumber(stats.total_active);
    $('nav-count-alerts').textContent = formatNumber(stats.alerts_total);
  }

  async function loadDecisions() {
    if (!state.authenticated) return;
    const d = state.decisions;
    const params = new URLSearchParams({
      scope_tab: d.scopeTab,
      origin: d.origin,
      type: d.type,
      q: d.search,
      sort: d.sort,
      page: String(d.page),
      page_size: String(d.pageSize)
    });

    try {
      const page = await apiFetch(`/api/decisions?${params.toString()}`);
      d.items = page.items || [];
      d.totalPages = page.total_pages || 1;
      d.page = page.page || 1;

      $('scope-count-local').textContent = formatNumber(page.tab_counts.local);
      $('scope-count-capi').textContent = formatNumber(page.tab_counts.capi);
      $('scope-count-all').textContent = formatNumber(page.tab_counts.all);

      $('decisions-page-info').textContent = `当前筛选共 ${formatNumber(page.total)} 条封禁决策`;
      $('decisions-page-num').textContent = `${d.page} / ${d.totalPages}`;
      $('decisions-prev-btn').disabled = d.page <= 1;
      $('decisions-next-btn').disabled = d.page >= d.totalPages;

      renderDecisionsTable();
    } catch (err) {
      $('decisions-tbody').innerHTML = `<tr><td colspan="8" class="empty-state">加载失败: ${escapeHTML(err.message)}</td></tr>`;
    }
  }

  function renderDecisionsTable() {
    const tbody = $('decisions-tbody');
    const items = state.decisions.items;
    if (!items || items.length === 0) {
      tbody.innerHTML = `
        <tr>
          <td colspan="8" class="empty-state">
            <h3>暂无匹配的封禁记录</h3>
            <div>可尝试切换上方「云端黑名单 (CAPI)」或清空筛选条件</div>
          </td>
        </tr>`;
      return;
    }

    tbody.innerHTML = items.map((item) => {
      const flashCls = state.decisions.flashIDs.has(item.id) ? 'row-flash-new' : '';
      const geoHTML = item.country || item.as_name
        ? `<div class="geo-meta">
             <span class="geo-country">${escapeHTML(countryLabel(item.country))}</span>
             <span class="geo-asn" title="${escapeHTML(item.as_name || '')}">${escapeHTML(item.as_name || '--')}</span>
           </div>`
        : `<span class="geo-asn">--</span>`;

      return `
        <tr class="${flashCls}" data-decision-id="${item.id}">
          <td class="mono" style="color:var(--text-muted);">#${item.id}</td>
          <td>
            <div class="ip-cell">
              <button type="button" class="ip-link" data-probe-ip="${escapeHTML(item.value)}" title="点击诊断该 IP 威胁详情">${escapeHTML(item.value)}</button>
              <button type="button" class="copy-mini" data-copy="${escapeHTML(item.value)}" title="复制 IP">复制</button>
            </div>
          </td>
          <td>${originBadgeHTML(item.origin)}</td>
          <td><span class="scenario-code">${escapeHTML(item.scenario || '--')}</span></td>
          <td>${geoHTML}</td>
          <td>${typeBadgeHTML(item.type)}</td>
          <td class="mono" data-rem-until="${escapeHTML(item.until)}">${escapeHTML(formatRemainingSec(item.remaining_sec))}</td>
          <td>
            <button type="button" class="btn btn-sm btn-danger-ghost" data-unban-ip="${escapeHTML(item.value)}" data-unban-id="${item.id}">解封</button>
          </td>
        </tr>
      `;
    }).join('');
  }

  async function loadAlerts() {
    if (!state.authenticated) return;
    const a = state.alerts;
    const params = new URLSearchParams({
      q: a.search,
      country: a.country,
      page: String(a.page),
      page_size: String(a.pageSize)
    });

    try {
      const page = await apiFetch(`/api/alerts?${params.toString()}`);
      a.items = page.items || [];
      a.totalPages = page.total_pages || 1;
      a.page = page.page || 1;

      $('alerts-source-tag').textContent = `source: ${page.data_source}`;
      $('alerts-page-info').textContent = `共 ${formatNumber(page.total)} 条历史攻击告警`;
      $('alerts-page-num').textContent = `${a.page} / ${a.totalPages}`;
      $('alerts-prev-btn').disabled = a.page <= 1;
      $('alerts-next-btn').disabled = a.page >= a.totalPages;

      renderAlertsTable(page.data_source);
    } catch (err) {
      $('alerts-tbody').innerHTML = `<tr><td colspan="8" class="empty-state">读取告警失败: ${escapeHTML(err.message)}</td></tr>`;
    }
  }

  function renderAlertsTable(source) {
    const tbody = $('alerts-tbody');
    const items = state.alerts.items;
    if (!items || items.length === 0) {
      const hint = source === 'unavailable'
        ? '当前未挂载本地 SQLite 数据库 (/var/lib/crowdsec/data/crowdsec.db)，可在右上角「数据源」中配置路径或开启演示模式体验。'
        : '没有符合筛选条件的历史攻击告警日志。';
      tbody.innerHTML = `<tr><td colspan="8" class="empty-state"><h3>暂无告警记录</h3><div>${escapeHTML(hint)}</div></td></tr>`;
      return;
    }

    tbody.innerHTML = items.map((al) => {
      const statusBadge = al.is_banned
        ? `<span class="badge badge-active">封禁中</span>`
        : `<span class="badge badge-cleared">未封禁</span>`;
      const actionBtn = al.is_banned
        ? `<button type="button" class="btn btn-sm btn-danger-ghost" data-unban-ip="${escapeHTML(al.source_ip)}">解封</button>`
        : `<button type="button" class="btn btn-sm" data-quick-ban="${escapeHTML(al.source_ip)}" data-quick-scenario="${escapeHTML(al.scenario)}">封禁</button>`;

      return `
        <tr>
          <td class="mono" style="color:var(--text-muted);">#${al.id}</td>
          <td class="mono" style="white-space:nowrap; font-size:12px;">${escapeHTML(formatTime(al.created_at))}</td>
          <td>
            <div class="ip-cell">
              <button type="button" class="ip-link" data-probe-ip="${escapeHTML(al.source_ip)}">${escapeHTML(al.source_ip || '--')}</button>
              <button type="button" class="copy-mini" data-copy="${escapeHTML(al.source_ip)}">复制</button>
            </div>
          </td>
          <td>
            <div class="geo-meta">
              <span class="geo-country">${escapeHTML(countryLabel(al.source_country))}</span>
              <span class="geo-asn" title="${escapeHTML(al.source_as_name || '')}">${escapeHTML(al.source_as_name || '--')}</span>
            </div>
          </td>
          <td><span class="scenario-code">${escapeHTML(al.scenario)}</span></td>
          <td class="mono">${al.events_count || 1}</td>
          <td><div class="payload-msg" title="${escapeHTML(al.message || '')}">${escapeHTML(al.message || '--')}</div></td>
          <td>
            <div style="display:flex; align-items:center; gap:6px;">
              ${statusBadge}
              ${al.source_ip ? actionBtn : ''}
            </div>
          </td>
        </tr>
      `;
    }).join('');
  }

  function renderBarList(containerId, items, fillClass = '', labelFormatter = null) {
    const el = $(containerId);
    if (!items || items.length === 0) {
      el.innerHTML = '<div style="color:var(--text-muted); font-size:12.5px;">暂无统计数据</div>';
      return;
    }
    const max = Math.max(...items.map((x) => x.count), 1);
    el.innerHTML = items.map((item) => {
      const pct = Math.max(4, Math.round((item.count / max) * 100));
      const label = labelFormatter ? labelFormatter(item.key) : item.key;
      return `
        <div class="bar-row">
          <div class="bar-label-line">
            <span class="mono" style="overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${escapeHTML(label)}</span>
            <span class="mono" style="color:var(--text-secondary);">${formatNumber(item.count)}</span>
          </div>
          <div class="bar-track">
            <div class="bar-fill ${fillClass}" style="width:${pct}%"></div>
          </div>
        </div>
      `;
    }).join('');
  }

  function renderAnalytics(stats) {
    if (!stats) return;
    const scList = (stats.local_scenarios && stats.local_scenarios.length > 0) ? stats.local_scenarios : stats.top_scenarios;
    renderBarList('chart-local-scenarios', scList, 'danger');
    renderBarList('chart-countries', stats.top_countries, '', countryLabel);
    renderBarList('chart-asns', stats.top_asns, 'info');
    renderStreamFeed();
  }

  function renderStreamFeed() {
    const container = $('stream-feed-list');
    if (!state.streamEvents.length) {
      container.innerHTML = '<div class="empty-state">等待 /v1/decisions/stream 增量事件...</div>';
      return;
    }
    container.innerHTML = state.streamEvents.map((ev) => {
      const addChips = (ev.added || []).slice(0, 6).map((d) =>
        `<span class="mini-ip-chip add">+${escapeHTML(d.value)} (${escapeHTML(d.origin)})</span>`
      ).join('');
      const delChips = (ev.deleted || []).slice(0, 6).map((d) =>
        `<span class="mini-ip-chip del">-${escapeHTML(d.value)}</span>`
      ).join('');

      return `
        <div class="stream-item">
          <div class="stream-item-top">
            <strong>${escapeHTML(ev.summary)}</strong>
            <span class="mono" style="color:var(--text-muted);">${escapeHTML(formatClock(ev.timestamp))}</span>
          </div>
          <div style="font-size:11.5px; color:var(--text-muted);">
            当前生效池: 总计 ${formatNumber(ev.total_now)} (本地 ${formatNumber(ev.local_now)} / CAPI ${formatNumber(ev.capi_now)})
          </div>
          ${(addChips || delChips) ? `<div class="stream-item-chips">${addChips}${delChips}</div>` : ''}
        </div>
      `;
    }).join('');
  }

  // --- Real-Time SSE Stream Connection ---

  function connectSSE() {
    if (state.sseSource) {
      state.sseSource.close();
    }
    const es = new EventSource('/api/events');
    state.sseSource = es;

    es.addEventListener('history', (e) => {
      try {
        const list = JSON.parse(e.data);
        if (Array.isArray(list)) {
          state.streamEvents = list;
          if (list[0]) {
            $('stream-ticker-summary').textContent = `最新同步 (${formatClock(list[0].timestamp)}): ${list[0].summary}`;
          }
          if (state.activeView === 'analytics') renderStreamFeed();
        }
      } catch (_) {}
    });

    es.addEventListener('stream', (e) => {
      try {
        const ev = JSON.parse(e.data);
        state.streamEvents.unshift(ev);
        if (state.streamEvents.length > 50) state.streamEvents.length = 50;

        $('stream-ticker-summary').textContent = `实时流 (${formatClock(ev.timestamp)}): ${ev.summary}`;
        (ev.added || []).forEach((d) => state.decisions.flashIDs.add(d.id));
        setTimeout(() => state.decisions.flashIDs.clear(), 2500);

        refreshStatusAndStats();
        if (state.activeView === 'decisions') loadDecisions();
        if (state.activeView === 'alerts') loadAlerts();
        if (state.activeView === 'analytics') renderStreamFeed();
      } catch (err) {
        console.error('SSE stream parse error:', err);
      }
    });

    es.addEventListener('heartbeat', (e) => {
      try {
        const st = JSON.parse(e.data);
        state.status = st;
        renderStatus(st);
      } catch (_) {}
    });

    es.onerror = () => {
      $('kpi-sse-tag').textContent = 'SSE 重连中...';
    };

    es.onopen = () => {
      $('kpi-sse-tag').textContent = 'SSE 实时流已连接';
    };
  }

  // --- Live Countdown Ticker for Remaining Ban Time & Login Lockout ---
  setInterval(() => {
    updateLockoutUI();
    if (!state.authenticated) return;
    const cells = document.querySelectorAll('[data-rem-until]');
    const now = Date.now();
    cells.forEach((cell) => {
      const untilStr = cell.getAttribute('data-rem-until');
      if (!untilStr) return;
      const untilMs = new Date(untilStr).getTime();
      if (Number.isNaN(untilMs)) return;
      const remSec = Math.max(0, Math.floor((untilMs - now) / 1000));
      cell.textContent = formatRemainingSec(remSec);
    });
  }, 1000);

  // --- Actions: Unban, Ban, IP Probe, Settings, Security ---

  async function handleUnban(ip, id = 0) {
    try {
      const q = new URLSearchParams();
      if (ip) q.set('ip', ip);
      if (id) q.set('id', String(id));
      const res = await apiFetch(`/api/decisions?${q.toString()}`, { method: 'DELETE' });
      toast(res.message || `已解封 ${ip}`);
      await Promise.all([refreshStatusAndStats(), loadDecisions()]);
      if (state.activeView === 'alerts') loadAlerts();
    } catch (err) {
      toast(`解封失败: ${err.message}`);
    }
  }

  async function openIPInspector(ip) {
    const cleanIP = (ip || '').trim();
    if (!cleanIP) return;
    const probeTarget = cleanIP.includes('/') ? cleanIP.split('/')[0] : cleanIP;

    $('ip-modal').hidden = false;
    $('ip-modal-title').textContent = `IP 威胁诊断 — ${probeTarget}`;
    $('ip-modal-body').innerHTML = '<div class="empty-state">正在联合检索实时决策池、LAPI 接口与 SQLite 历史库...</div>';
    $('ip-modal-foot').innerHTML = `<button type="button" class="btn" data-close-modal="ip-modal">关闭</button>`;

    try {
      const res = await apiFetch(`/api/decisions/check?ip=${encodeURIComponent(probeTarget)}`);
      const statusBanner = res.is_banned
        ? `<div class="switch-row" style="border-color:hsla(4,78%,58%,0.35); background:var(--danger-soft);">
             <div>
               <strong style="color:var(--danger); font-size:14px;">当前状态：已被封禁阻断 (${res.matched_bans.length} 条命中规则)</strong>
               <div class="form-hint">归属地: ${escapeHTML(countryLabel(res.country))} · ASN: ${escapeHTML(res.as_name || '未知')}</div>
             </div>
             <button type="button" class="btn btn-sm btn-danger" id="modal-unban-btn">立即解封该 IP</button>
           </div>`
        : `<div class="switch-row" style="background:var(--accent-primary-soft);">
             <div>
               <strong style="color:var(--accent-primary); font-size:14px;">当前状态：正常放行 (未命中任何生效封禁)</strong>
               <div class="form-hint">归属地: ${escapeHTML(countryLabel(res.country))} · ASN: ${escapeHTML(res.as_name || '未知')}</div>
             </div>
             <button type="button" class="btn btn-sm btn-primary" id="modal-ban-btn">手动封禁该 IP</button>
           </div>`;

      const bansHTML = (res.matched_bans && res.matched_bans.length)
        ? `<div>
             <div style="font-weight:600; margin-bottom:6px; font-size:13px;">命中的生效封禁决策</div>
             ${res.matched_bans.map((b) => `
               <div class="stream-item" style="margin-bottom:6px;">
                 <div class="stream-item-top">
                   <span class="mono">${escapeHTML(b.value)} ${originBadgeHTML(b.origin)} ${typeBadgeHTML(b.type)}</span>
                   <span class="mono">剩余 ${escapeHTML(b.duration)}</span>
                 </div>
                 <div class="scenario-code">触发场景: ${escapeHTML(b.scenario)}</div>
               </div>
             `).join('')}
           </div>`
        : '';

      const alertsHTML = (res.recent_alerts && res.recent_alerts.length)
        ? `<div>
             <div style="font-weight:600; margin-bottom:6px; font-size:13px;">近期 SQLite 攻击告警记录 (${res.recent_alerts.length})</div>
             ${res.recent_alerts.map((a) => `
               <div class="stream-item" style="margin-bottom:6px;">
                 <div class="stream-item-top">
                   <span class="scenario-code">${escapeHTML(a.scenario)} (${a.events_count} events)</span>
                   <span class="mono" style="color:var(--text-muted);">${escapeHTML(formatTime(a.created_at))}</span>
                 </div>
                 <div style="font-size:12px; color:var(--text-secondary);">${escapeHTML(a.message)}</div>
               </div>
             `).join('')}
           </div>`
        : '<div style="font-size:12.5px; color:var(--text-muted);">SQLite alerts 表中暂无该 IP 的历史告警记录。</div>';

      $('ip-modal-body').innerHTML = `${statusBanner}${bansHTML}${alertsHTML}`;

      const unbanBtn = $('modal-unban-btn');
      if (unbanBtn) {
        unbanBtn.addEventListener('click', async () => {
          await handleUnban(probeTarget);
          $('ip-modal').hidden = true;
        });
      }
      const banBtn = $('modal-ban-btn');
      if (banBtn) {
        banBtn.addEventListener('click', () => {
          $('ip-modal').hidden = true;
          openBanModal(probeTarget, 'manual/ip-inspector');
        });
      }
    } catch (err) {
      $('ip-modal-body').innerHTML = `<div class="empty-state">诊断失败: ${escapeHTML(err.message)}</div>`;
    }
  }

  function openBanModal(prefillIP = '', prefillReason = 'manual/console-ban') {
    $('ban-ip-input').value = prefillIP;
    $('ban-reason-input').value = prefillReason || 'manual/console-ban';
    $('ban-modal').hidden = false;
    setTimeout(() => $('ban-ip-input').focus(), 40);
  }

  async function openSettingsModal() {
    $('cfg-test-result').hidden = true;
    $('settings-modal').hidden = false;
    try {
      const cfg = await apiFetch('/api/config');
      $('cfg-demo-checkbox').checked = Boolean(cfg.demo_mode);
      $('cfg-lapi-url').value = cfg.lapi_url || 'http://127.0.0.1:9180/v1';
      $('cfg-api-key').value = '';
      $('cfg-api-key').placeholder = cfg.has_api_key
        ? `已配置 (${cfg.api_key_masked}) — 留空保持不变，或输入新密钥覆盖`
        : '粘贴 CrowdSec Bouncer X-Api-Key';
      $('cfg-sqlite-path').value = cfg.sqlite_path || '/var/lib/crowdsec/data/crowdsec.db';
      $('cfg-interval').value = cfg.stream_interval_sec || 5;
      $('cfg-cscli-checkbox').checked = Boolean(cfg.enable_cscli);
    } catch (err) {
      toast(`读取配置失败: ${err.message}`);
    }
  }

  function renderSecuritySummary(sum) {
    $('sec-stat-sessions').textContent = formatNumber(sum.active_sessions);
    $('sec-stat-fails').textContent = formatNumber(sum.total_failed_logins);
    $('sec-stat-lockouts').textContent = formatNumber(sum.total_lockouts);
    $('sec-new-user').value = sum.username || 'admin';
    $('sec-max-retry').value = sum.max_retry || 5;
    $('sec-ban-minutes').value = sum.ban_minutes || 15;

    const lockedSec = $('sec-locked-ips-section');
    const lockedList = $('sec-locked-ips-list');
    if (sum.locked_ips && sum.locked_ips.length > 0) {
      lockedSec.hidden = false;
      lockedList.innerHTML = sum.locked_ips.map((item) => `
        <div class="switch-row" style="padding:7px 12px;">
          <div>
            <span class="mono" style="color:var(--danger); font-weight:600;">${escapeHTML(item.ip)}</span>
            <span class="form-hint" style="margin-left:8px;">第 ${item.strikes} 级封锁 · 剩余 ${escapeHTML(formatRemainingSec(item.remaining_sec))}</span>
          </div>
          <button type="button" class="btn btn-sm" data-unlock-auth-ip="${escapeHTML(item.ip)}">解除锁定</button>
        </div>
      `).join('');
    } else {
      lockedSec.hidden = true;
      lockedList.innerHTML = '';
    }

    const auditList = $('sec-audit-list');
    if (!sum.recent_events || sum.recent_events.length === 0) {
      auditList.innerHTML = '<div style="font-size:12px; color:var(--text-muted); padding:8px;">暂无认证审计事件</div>';
    } else {
      auditList.innerHTML = sum.recent_events.slice(0, 20).map((ev) => {
        const color = ev.kind === 'lockout' ? 'var(--danger)' : (ev.kind === 'login_fail' ? 'var(--warning)' : 'var(--accent-primary)');
        return `
          <div class="stream-item" style="padding:7px 10px;">
            <div class="stream-item-top">
              <span style="color:${color}; font-weight:600;">[${escapeHTML(ev.kind)}] ${escapeHTML(ev.ip)}</span>
              <span class="mono" style="color:var(--text-muted);">${escapeHTML(formatClock(ev.timestamp))}</span>
            </div>
            <div style="font-size:12px; color:var(--text-secondary);">账号: ${escapeHTML(ev.username || '--')} · ${escapeHTML(ev.detail)}</div>
          </div>
        `;
      }).join('');
    }
  }

  async function openSecurityModal() {
    $('sec-current-pw').value = '';
    $('sec-new-pw').value = '';
    $('security-modal').hidden = false;
    try {
      const sum = await apiFetch('/api/auth/security');
      renderSecuritySummary(sum);
    } catch (err) {
      toast(`加载安全状态失败: ${err.message}`);
    }
  }

  // --- Event Listeners Binding ---

  function switchView(view) {
    state.activeView = view;
    document.querySelectorAll('.nav-tab').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.view === view);
    });
    $('view-decisions').hidden = view !== 'decisions';
    $('view-alerts').hidden = view !== 'alerts';
    $('view-analytics').hidden = view !== 'analytics';

    if (view === 'decisions') loadDecisions();
    if (view === 'alerts') loadAlerts();
    if (view === 'analytics') renderAnalytics(state.stats);
  }

  function debounce(fn, ms = 260) {
    let t;
    return (...args) => {
      clearTimeout(t);
      t = setTimeout(() => fn(...args), ms);
    };
  }

  function initEvents() {
    // Theme toggle
    const savedTheme = localStorage.getItem('crowdsec_ui_theme') || 'dark';
    document.documentElement.setAttribute('data-theme', savedTheme);
    $('theme-toggle-btn').addEventListener('click', () => {
      const cur = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
      document.documentElement.setAttribute('data-theme', cur);
      localStorage.setItem('crowdsec_ui_theme', cur);
    });

    // Login Form Submit
    $('login-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      if (state.lockoutUntilMs > Date.now()) return;
      const btn = $('login-submit-btn');
      const alertBox = $('login-alert-box');
      btn.disabled = true;
      alertBox.hidden = true;

      try {
        const res = await apiFetch('/api/auth/login', {
          method: 'POST',
          body: JSON.stringify({
            username: $('login-username').value.trim(),
            password: $('login-password').value
          })
        });
        $('login-password').value = '';
        await enterAuthenticatedApp({
          auth_enabled: true,
          authenticated: true,
          username: res.username,
          using_temp_password: res.using_temp_password
        });
      } catch (err) {
        if (err.status === 429 && err.payload && err.payload.retry_after_sec) {
          applyLockoutCountdown(err.payload.retry_after_sec);
        } else {
          alertBox.hidden = false;
          alertBox.textContent = err.message || '登录失败';
          btn.disabled = false;
          $('login-password').select();
        }
      } finally {
        if (state.lockoutUntilMs <= Date.now()) {
          btn.disabled = false;
        }
      }
    });

    // Logout
    $('logout-btn').addEventListener('click', async () => {
      try {
        await apiFetch('/api/auth/logout', { method: 'POST' });
      } catch (_) {}
      toast('已安全退出登录');
      showLoginGate();
    });

    // Security Modal
    $('open-security-btn').addEventListener('click', openSecurityModal);
    $('security-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const btn = $('sec-save-btn');
      btn.disabled = true;
      try {
        const res = await apiFetch('/api/auth/password', {
          method: 'POST',
          body: JSON.stringify({
            current_password: $('sec-current-pw').value,
            new_username: $('sec-new-user').value.trim(),
            new_password: $('sec-new-pw').value,
            max_retry: Number($('sec-max-retry').value) || 5,
            ban_minutes: Number($('sec-ban-minutes').value) || 15,
            persist: $('sec-persist-checkbox').checked
          })
        });
        toast(res.message || '安全设置已更新');
        $('sec-current-pw').value = '';
        $('sec-new-pw').value = '';
        if (res.summary) {
          state.username = res.summary.username;
          $('security-btn-label').textContent = state.username;
          renderSecuritySummary(res.summary);
        }
      } catch (err) {
        toast(`保存失败: ${err.message}`);
      } finally {
        btn.disabled = false;
      }
    });

    // Main view tabs
    document.querySelectorAll('.nav-tab').forEach((btn) => {
      btn.addEventListener('click', () => switchView(btn.dataset.view));
    });

    // Scope tabs (Local / CAPI / All)
    document.querySelectorAll('.seg-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.seg-btn').forEach((b) => b.classList.remove('active'));
        btn.classList.add('active');
        state.decisions.scopeTab = btn.dataset.scope;
        state.decisions.page = 1;
        loadDecisions();
      });
    });

    // Decision filters
    $('decision-search-input').addEventListener('input', debounce((e) => {
      state.decisions.search = e.target.value;
      state.decisions.page = 1;
      loadDecisions();
    }));
    $('decision-origin-select').addEventListener('change', (e) => {
      state.decisions.origin = e.target.value;
      if (e.target.value === 'CAPI' && state.decisions.scopeTab === 'local') {
        state.decisions.scopeTab = 'all';
        document.querySelectorAll('.seg-btn').forEach((b) => b.classList.toggle('active', b.dataset.scope === 'all'));
      }
      state.decisions.page = 1;
      loadDecisions();
    });
    $('decision-type-select').addEventListener('change', (e) => {
      state.decisions.type = e.target.value;
      state.decisions.page = 1;
      loadDecisions();
    });
    $('decision-sort-select').addEventListener('change', (e) => {
      state.decisions.sort = e.target.value;
      state.decisions.page = 1;
      loadDecisions();
    });
    $('decisions-pagesize-select').addEventListener('change', (e) => {
      state.decisions.pageSize = Number(e.target.value) || 25;
      state.decisions.page = 1;
      loadDecisions();
    });
    $('decisions-prev-btn').addEventListener('click', () => {
      if (state.decisions.page > 1) {
        state.decisions.page--;
        loadDecisions();
      }
    });
    $('decisions-next-btn').addEventListener('click', () => {
      if (state.decisions.page < state.decisions.totalPages) {
        state.decisions.page++;
        loadDecisions();
      }
    });

    // CSV Export
    $('export-csv-btn').addEventListener('click', () => {
      const d = state.decisions;
      const params = new URLSearchParams({
        scope_tab: d.scopeTab,
        origin: d.origin,
        type: d.type,
        q: d.search,
        sort: d.sort,
        format: 'csv'
      });
      window.location.href = `/api/decisions?${params.toString()}`;
    });

    // Alerts filters & pagination
    $('alerts-search-input').addEventListener('input', debounce((e) => {
      state.alerts.search = e.target.value;
      state.alerts.page = 1;
      loadAlerts();
    }));
    $('alerts-country-input').addEventListener('input', debounce((e) => {
      state.alerts.country = e.target.value;
      state.alerts.page = 1;
      loadAlerts();
    }));
    $('alerts-refresh-btn').addEventListener('click', () => loadAlerts());
    $('alerts-prev-btn').addEventListener('click', () => {
      if (state.alerts.page > 1) {
        state.alerts.page--;
        loadAlerts();
      }
    });
    $('alerts-next-btn').addEventListener('click', () => {
      if (state.alerts.page < state.alerts.totalPages) {
        state.alerts.page++;
        loadAlerts();
      }
    });

    // Delegated clicks (Modal close, Unban, Copy, Probe, Quick Ban, Unlock Auth IP)
    document.body.addEventListener('click', async (e) => {
      const closeTarget = e.target.closest('[data-close-modal]');
      if (closeTarget) {
        $(closeTarget.dataset.closeModal).hidden = true;
        return;
      }

      const unlockAuthBtn = e.target.closest('[data-unlock-auth-ip]');
      if (unlockAuthBtn) {
        const ip = unlockAuthBtn.dataset.unlockAuthIp;
        try {
          const res = await apiFetch(`/api/auth/locks?ip=${encodeURIComponent(ip)}`, { method: 'DELETE' });
          toast(res.message || `已解锁 ${ip}`);
          if (res.summary) renderSecuritySummary(res.summary);
        } catch (err) {
          toast(`解锁失败: ${err.message}`);
        }
        return;
      }

      const copyBtn = e.target.closest('[data-copy]');
      if (copyBtn) {
        const val = copyBtn.dataset.copy;
        navigator.clipboard?.writeText(val);
        toast(`已复制 ${val}`);
        return;
      }

      const probeBtn = e.target.closest('[data-probe-ip]');
      if (probeBtn) {
        openIPInspector(probeBtn.dataset.probeIp);
        return;
      }

      const quickBanBtn = e.target.closest('[data-quick-ban]');
      if (quickBanBtn) {
        openBanModal(quickBanBtn.dataset.quickBan, quickBanBtn.dataset.quickScenario);
        return;
      }

      const unbanBtn = e.target.closest('[data-unban-ip]');
      if (unbanBtn) {
        const ip = unbanBtn.dataset.unbanIp;
        const id = Number(unbanBtn.dataset.unbanId || 0);
        if (unbanBtn.dataset.confirming !== '1') {
          unbanBtn.dataset.confirming = '1';
          const orig = unbanBtn.textContent;
          unbanBtn.textContent = '确认解封?';
          unbanBtn.classList.remove('btn-danger-ghost');
          unbanBtn.classList.add('btn-danger');
          setTimeout(() => {
            if (unbanBtn.isConnected) {
              unbanBtn.dataset.confirming = '0';
              unbanBtn.textContent = orig;
              unbanBtn.classList.remove('btn-danger');
              unbanBtn.classList.add('btn-danger-ghost');
            }
          }, 3000);
          return;
        }
        unbanBtn.disabled = true;
        await handleUnban(ip, id);
      }
    });

    // Close modal on backdrop click or Escape
    document.querySelectorAll('.modal-backdrop').forEach((bd) => {
      bd.addEventListener('click', (e) => {
        if (e.target === bd) bd.hidden = true;
      });
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        document.querySelectorAll('.modal-backdrop').forEach((bd) => { bd.hidden = true; });
      }
    });

    // Quick IP probe form
    $('quick-probe-form').addEventListener('submit', (e) => {
      e.preventDefault();
      openIPInspector($('quick-probe-input').value);
    });

    // Force sync & Full resync
    $('force-sync-btn').addEventListener('click', async (e) => {
      const startup = Boolean(e.shiftKey);
      await apiFetch('/api/sync', { method: 'POST', body: JSON.stringify({ startup }) });
      toast(startup ? '已触发全量基线同步 (startup=true)' : '已触发增量同步');
      setTimeout(() => {
        refreshStatusAndStats();
        loadDecisions();
      }, 350);
    });
    $('full-resync-btn').addEventListener('click', async () => {
      await apiFetch('/api/sync', { method: 'POST', body: JSON.stringify({ startup: true }) });
      toast('已触发全量重同步 (startup=true)');
    });

    // Manual Ban Modal
    $('open-ban-modal-btn').addEventListener('click', () => openBanModal());
    $('ban-duration-presets').addEventListener('click', (e) => {
      const chip = e.target.closest('[data-dur]');
      if (!chip) return;
      document.querySelectorAll('#ban-duration-presets .preset-chip').forEach((c) => c.classList.remove('active'));
      chip.classList.add('active');
      $('ban-duration-input').value = chip.dataset.dur;
    });
    $('ban-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const btn = $('ban-submit-btn');
      btn.disabled = true;
      try {
        const res = await apiFetch('/api/decisions', {
          method: 'POST',
          body: JSON.stringify({
            ip: $('ban-ip-input').value.trim(),
            duration: $('ban-duration-input').value.trim(),
            type: $('ban-type-select').value,
            reason: $('ban-reason-input').value.trim()
          })
        });
        toast(res.message || '封禁已生效');
        $('ban-modal').hidden = true;
        await Promise.all([refreshStatusAndStats(), loadDecisions()]);
      } catch (err) {
        toast(`添加封禁失败: ${err.message}`);
      } finally {
        btn.disabled = false;
      }
    });

    // Settings Modal
    $('open-settings-btn').addEventListener('click', openSettingsModal);
    $('banner-open-settings-btn').addEventListener('click', openSettingsModal);

    $('cfg-test-btn').addEventListener('click', async () => {
      const box = $('cfg-test-result');
      box.hidden = false;
      box.innerHTML = '正在测试 LAPI 与 SQLite 连通性...';
      try {
        const res = await apiFetch('/api/config/test', {
          method: 'POST',
          body: JSON.stringify({
            lapi_url: $('cfg-lapi-url').value.trim(),
            api_key: $('cfg-api-key').value.trim(),
            sqlite_path: $('cfg-sqlite-path').value.trim()
          })
        });
        const lapiLine = res.lapi_ok
          ? `<div style="color:var(--accent-primary);">✓ LAPI 连通正常 (${res.lapi_latency_ms}ms，当前返回 ${res.lapi_sample_count} 条决策)</div>`
          : `<div style="color:var(--danger);">✕ LAPI 连接失败: ${escapeHTML(res.lapi_error)}</div>`;
        const sqlLine = res.sqlite_ok
          ? `<div style="color:var(--accent-primary);">✓ SQLite 数据库只读连接正常</div>`
          : `<div style="color:var(--warning);">! SQLite 不可用: ${escapeHTML(res.sqlite_error)}</div>`;
        const cscliLine = `<div style="color:var(--text-secondary);">• 本机 cscli 命令检测: ${res.cscli_ok ? '已安装可用' : '未找到'}</div>`;
        box.innerHTML = `${lapiLine}${sqlLine}${cscliLine}`;
      } catch (err) {
        box.innerHTML = `<div style="color:var(--danger);">测试请求异常: ${escapeHTML(err.message)}</div>`;
      }
    });

    $('settings-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const payload = {
        demo_mode: $('cfg-demo-checkbox').checked,
        lapi_url: $('cfg-lapi-url').value.trim(),
        sqlite_path: $('cfg-sqlite-path').value.trim(),
        stream_interval_sec: Number($('cfg-interval').value) || 5,
        enable_cscli: $('cfg-cscli-checkbox').checked,
        persist: $('cfg-persist-checkbox').checked
      };
      const rawKey = $('cfg-api-key').value.trim();
      if (rawKey !== '') {
        payload.api_key = rawKey;
      }
      try {
        await apiFetch('/api/config', { method: 'PUT', body: JSON.stringify(payload) });
        toast('数据源配置已更新并触发重新同步');
        $('settings-modal').hidden = true;
        setTimeout(() => {
          refreshStatusAndStats();
          loadDecisions();
          if (state.activeView === 'alerts') loadAlerts();
        }, 450);
      } catch (err) {
        toast(`保存失败: ${err.message}`);
      }
    });
  }

  // Boot
  initEvents();
  checkInitialAuth();
})();
