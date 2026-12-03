const ThreatsPage = {
  filters: { severity: '', status: '', attack_type: '' },

  async render(root) {
    root.innerHTML = `<div class="loading-row pulse">Loading alerts…</div>`;
    await this.load(root);
    this._onNew = throttle(() => this.load(root, true), 1500);
    SocketClient.on('alert:new', this._onNew);
    SocketClient.on('feedback:submitted', this._onNew);
  },

  async load(root, silent = false) {
    const params = new URLSearchParams();
    if (this.filters.severity) params.set('severity', this.filters.severity);
    if (this.filters.status) params.set('status', this.filters.status);
    if (this.filters.attack_type) params.set('attack_type', this.filters.attack_type);
    params.set('limit', '100');

    let data;
    try {
      data = await API.get(`/alerts?${params.toString()}`);
    } catch (err) {
      if (!silent) root.innerHTML = `<div class="notice warn">Failed to load alerts: ${escapeHtml(err.message)}</div>`;
      return;
    }
    this.paint(root, data.alerts, data.total);
  },

  paint(root, alerts, total) {
    root.innerHTML = `
      <h2 class="section-title">Threat Management</h2>
      <p class="section-sub">${fmtNum(total)} alert(s) match the current filters.</p>

      <div class="filters-bar">
        <select id="f-severity">
          <option value="">All severities</option>
          ${['Critical', 'High', 'Medium', 'Low'].map((s) => `<option value="${s}" ${this.filters.severity === s ? 'selected' : ''}>${s}</option>`).join('')}
        </select>
        <select id="f-status">
          <option value="">All statuses</option>
          ${['open', 'investigating', 'resolved'].map((s) => `<option value="${s}" ${this.filters.status === s ? 'selected' : ''}>${s}</option>`).join('')}
        </select>
        <select id="f-attack-type">
          <option value="">All attack types</option>
          ${['BENIGN', 'DoS', 'DDoS', 'Port Scan', 'Brute Force', 'Botnet', 'Web Attack', 'Infiltration', 'UNKNOWN ANOMALY']
            .map((s) => `<option value="${s}" ${this.filters.attack_type === s ? 'selected' : ''}>${s}</option>`).join('')}
        </select>
      </div>

      <div class="card">
        ${alerts.length === 0 ? `
          <div class="empty-state">
            <div class="empty-icon">✓</div>
            <h3>No alerts match these filters</h3>
            <p>Once traffic is ingested and models are trained, detections will appear here.</p>
          </div>
        ` : `
          <div class="table-wrap">
            <table>
              <thead><tr>
                <th>Time</th><th>Attack Type</th><th>Source IP</th><th>Destination IP</th>
                <th>Confidence</th><th>Threat Score</th><th>Severity</th><th>Status</th>
              </tr></thead>
              <tbody>
                ${alerts.map((a) => `
                  <tr class="clickable" data-alert-id="${a.id}">
                    <td class="mono-cell">${fmtDate(a.created_at)}</td>
                    <td>${escapeHtml(a.attack_type)}</td>
                    <td class="mono-cell">${escapeHtml(a.source_ip)}</td>
                    <td class="mono-cell">${escapeHtml(a.destination_ip)}</td>
                    <td class="mono-cell">${a.confidence !== null ? fmtPct(a.confidence) : '—'}</td>
                    <td class="mono-cell">${a.threat_score?.toFixed(1)}</td>
                    <td>${severityBadge(a.severity)}</td>
                    <td>${statusBadge(a.status)}</td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          </div>
        `}
      </div>
    `;

    root.querySelector('#f-severity').onchange = (e) => { this.filters.severity = e.target.value; this.load(root); };
    root.querySelector('#f-status').onchange = (e) => { this.filters.status = e.target.value; this.load(root); };
    root.querySelector('#f-attack-type').onchange = (e) => { this.filters.attack_type = e.target.value; this.load(root); };

    root.querySelectorAll('tr[data-alert-id]').forEach((tr) => {
      tr.addEventListener('click', () => {
        window.location.hash = `#/alerts/${tr.dataset.alertId}`;
      });
    });
  },

  destroy() {
    if (this._onNew) {
      SocketClient.off('alert:new', this._onNew);
      SocketClient.off('feedback:submitted', this._onNew);
    }
  },
};
