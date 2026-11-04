/**
 * Live connection lists (My connections and the admin All connections page)
 * over SSE, plus the shell's mobile nav.
 */
class NodeSSEManager {
  constructor() {
    this.eventSource = null;
    this.isAdmin = false;
    this.currentFilters = {};
    this.reconnectDelay = 5000;
    this.maxReconnectDelay = 30000;
  }

  connect(filters = {}) {
    this.disconnect();
    this.currentFilters = filters;

    const params = new URLSearchParams();
    if (filters.connectedOnly) params.append('filter-connected', 'on');
    if (this.isAdmin) params.append('all_users', 'true');

    const url = '/api/nodes-sse' + (params.toString() ? '?' + params.toString() : '');

    try {
      this.eventSource = new EventSource(url);
      this.reconnectDelay = 5000; // Reset delay on successful connection attempt

      this.eventSource.addEventListener('connections-update', (e) => {
        const target = document.getElementById('connection-list');
        if (!target) return;
        const openIds = [...target.querySelectorAll('details.conn[open]')].map(d => d.dataset.connId);
        target.innerHTML = e.data;
        openIds.forEach(id => {
          const row = target.querySelector('details.conn[data-conn-id="' + CSS.escape(id) + '"]');
          if (row) row.open = true;
        });
        applyConnectionFilter();
        document.dispatchEvent(new CustomEvent('connections-updated'));
      });

      this.eventSource.onerror = () => {
        console.warn('SSE connection error, will reconnect...');
        this.eventSource.close();
        // Exponential backoff for reconnection
        setTimeout(() => this.connect(this.currentFilters), this.reconnectDelay);
        this.reconnectDelay = Math.min(this.reconnectDelay * 1.5, this.maxReconnectDelay);
      };

      this.eventSource.onopen = () => {
        this.reconnectDelay = 5000; // Reset on successful connection
      };
    } catch (error) {
      console.error('Failed to create EventSource:', error);
    }
  }

  disconnect() {
    if (this.eventSource) {
      this.eventSource.close();
      this.eventSource = null;
    }
  }
}

let sseManager = null;

function currentSSEFilters() {
  const connected = document.getElementById('filter-connected');
  return { connectedOnly: connected ? connected.checked : false };
}

function initSSE() {
  if (!document.getElementById('connection-list')) return;
  sseManager = new NodeSSEManager();
  sseManager.isAdmin = typeof window.isAdmin !== 'undefined' && window.isAdmin;
  sseManager.connect(currentSSEFilters());
}

function reconnectSSEWithCurrentFilters() {
  if (sseManager) sseManager.connect(currentSSEFilters());
}

/**
 * Connection list filters: pills, search (admin), counts and summary
 */
let connectionFilter = 'all';

function rowMatchesKind(row, kind) {
  if (kind === 'all') return true;
  if (kind === 'attention') return row.dataset.tone === 'warn';
  return row.dataset.kind === kind;
}

function applyConnectionFilter() {
  const list = document.getElementById('connection-list');
  if (!list) return;
  const all = [...list.querySelectorAll('details.conn')];

  const search = document.getElementById('conn-search');
  const q = search ? search.value.trim().toLowerCase() : '';
  const rows = q ? all.filter(r => r.querySelector('summary').textContent.toLowerCase().includes(q)) : all;

  all.forEach(row => {
    row.hidden = !rows.includes(row) || !rowMatchesKind(row, connectionFilter);
  });

  // Pill counts follow the search, so they always add up to what's listed.
  document.querySelectorAll('[data-conn-filter]').forEach(pill => {
    const n = rows.filter(r => rowMatchesKind(r, pill.dataset.connFilter)).length;
    if (!pill.dataset.label) pill.dataset.label = pill.textContent.trim();
    pill.textContent = pill.dataset.label + ' · ' + n;
  });

  const summary = document.getElementById('conn-summary');
  if (summary) {
    const ok = all.filter(r => r.dataset.tone === 'ok').length;
    const warn = all.filter(r => r.dataset.tone === 'warn').length;
    const parts = [all.length + (all.length === 1 ? ' connection' : ' connections')];
    if (ok) parts.push('<span class="tone-ok">' + ok + ' working</span>');
    if (warn) parts.push('<span class="tone-warn">' + warn + (warn === 1 ? ' needs' : ' need') + ' attention</span>');
    summary.innerHTML = parts.join(' · ');
  }
}

function initConnectionFilters() {
  const pills = document.querySelectorAll('[data-conn-filter]');
  if (pills.length === 0) return;
  pills.forEach(pill => {
    pill.addEventListener('click', () => {
      connectionFilter = pill.dataset.connFilter;
      pills.forEach(p => p.setAttribute('aria-pressed', p === pill ? 'true' : 'false'));
      applyConnectionFilter();
    });
  });
  document.getElementById('conn-search')?.addEventListener('input', applyConnectionFilter);
  document.getElementById('filter-connected')?.addEventListener('change', reconnectSSEWithCurrentFilters);
  applyConnectionFilter();
}

// Called after changes the server doesn't announce over SSE (bridges, claims).
// Reconnecting makes the server send a fresh list straight away.
window.refreshConnections = function () {
  reconnectSSEWithCurrentFilters();
};

function toggleMobileNav() {
  const nav = document.getElementById('site-nav');
  const toggle = document.querySelector('.nav-toggle');
  if (!nav) return;
  const open = nav.classList.toggle('is-open');
  if (toggle) toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
}

function copyToClipboard(text) {
  navigator.clipboard.writeText(text).catch(function (err) {
    console.error('Failed to copy:', err);
  });
}

document.addEventListener('DOMContentLoaded', function () {
  initSSE();
  initConnectionFilters();
});
