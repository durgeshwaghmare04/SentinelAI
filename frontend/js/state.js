const AppState = {
  user: null,

  init() {
    const raw = localStorage.getItem('sentinelai_user');
    this.user = raw ? JSON.parse(raw) : null;
  },

  setSession(token, user) {
    localStorage.setItem('sentinelai_token', token);
    localStorage.setItem('sentinelai_user', JSON.stringify(user));
    this.user = user;
  },

  clearSession() {
    localStorage.removeItem('sentinelai_token');
    localStorage.removeItem('sentinelai_user');
    this.user = null;
  },

  isAuthenticated() {
    return !!localStorage.getItem('sentinelai_token');
  },
};

function showToast(message, level = 'info') {
  const container = document.getElementById('toast-container');
  const el = document.createElement('div');
  el.className = `toast${level === 'critical' ? ' critical' : ''}`;
  el.textContent = message;
  container.appendChild(el);
  setTimeout(() => el.remove(), 5000);
}

/** Runs fn at most once per `ms`, with a trailing call so the last event is never lost. */
function throttle(fn, ms) {
  let last = 0, timer = null;
  return function (...args) {
    const now = Date.now();
    const remaining = ms - (now - last);
    if (remaining <= 0) {
      last = now;
      fn.apply(this, args);
    } else if (!timer) {
      timer = setTimeout(() => { timer = null; last = Date.now(); fn.apply(this, args); }, remaining);
    }
  };
}

function fmtNum(n) {
  if (n === null || n === undefined) return '—';
  return Number(n).toLocaleString();
}

function fmtPct(n) {
  if (n === null || n === undefined) return '—';
  return `${(Number(n) * 100).toFixed(1)}%`;
}

function fmtDate(iso) {
  if (!iso) return '—';
  const d = new Date(iso.includes('Z') || iso.includes('+') ? iso : iso.replace(' ', 'T') + 'Z');
  return d.toLocaleString();
}

function severityBadge(sev) {
  const cls = { Critical: 'badge-critical', High: 'badge-high', Medium: 'badge-medium', Low: 'badge-low' }[sev] || 'badge-neutral';
  return `<span class="badge ${cls}">${sev || 'Unknown'}</span>`;
}

function statusBadge(status) {
  const cls = { open: 'badge-open', investigating: 'badge-investigating', resolved: 'badge-resolved' }[status] || 'badge-neutral';
  return `<span class="badge ${cls}">${status || 'open'}</span>`;
}

function escapeHtml(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#039;');
}
