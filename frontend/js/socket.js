const SocketClient = {
  socket: null,
  listeners: {},

  connect() {
    if (this.socket) return this.socket;
    this.socket = io({ transports: ['websocket', 'polling'] });

    this.socket.on('connect', () => this._setIndicator(true));
    this.socket.on('disconnect', () => this._setIndicator(false));
    this.socket.on('connect_error', () => this._setIndicator(false));

    this.socket.on('alert:new', (alert) => {
      const nowMs = Date.now();
      if ((alert.severity === 'Critical' || alert.severity === 'High') && nowMs - (this._lastToast || 0) > 4000) {
        this._lastToast = nowMs;
        showToast(`New ${alert.severity} alert: ${alert.attack_type} from ${alert.source_ip}`, alert.severity === 'Critical' ? 'critical' : 'info');
      }
      this._emit('alert:new', alert);
    });
    this.socket.on('dashboard:stats_update', () => this._emit('dashboard:stats_update'));
    this.socket.on('ingestion:progress', (d) => this._emit('ingestion:progress', d));
    this.socket.on('ingestion:complete', (d) => {
      showToast(`Dataset ingestion complete: ${d.recordCount} records, ${d.totalAlerts} alerts generated.`);
      this._emit('ingestion:complete', d);
    });
    this.socket.on('ingestion:error', (d) => {
      showToast(`Dataset ingestion failed: ${d.error}`, 'critical');
      this._emit('ingestion:error', d);
    });
    this.socket.on('dtcl:updated', (d) => this._emit('dtcl:updated', d));
    this.socket.on('feedback:submitted', (d) => this._emit('feedback:submitted', d));
    this.socket.on('traffic:ingested', (d) => this._emit('traffic:ingested', d));
    this.socket.on('ml:trained', (d) => this._emit('ml:trained', d));

    return this.socket;
  },

  on(event, cb) {
    if (!this.listeners[event]) this.listeners[event] = [];
    this.listeners[event].push(cb);
  },

  off(event, cb) {
    if (!this.listeners[event]) return;
    this.listeners[event] = this.listeners[event].filter((fn) => fn !== cb);
  },

  _emit(event, data) {
    (this.listeners[event] || []).forEach((fn) => fn(data));
  },

  _setIndicator(online) {
    const el = document.getElementById('ws-indicator');
    const label = document.getElementById('ws-label');
    if (!el) return;
    el.classList.toggle('online', online);
    el.classList.toggle('offline', !online);
    label.textContent = online ? 'Live feed connected' : 'Disconnected';
  },
};
