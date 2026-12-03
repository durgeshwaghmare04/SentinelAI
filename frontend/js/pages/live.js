const LivePage = {
  async render(root) {
    root.innerHTML = `<div class="loading-row pulse">Loading recent traffic…</div>`;
    await this.load(root);

    this._onTraffic = throttle(() => this.load(root, true), 1500);
    SocketClient.on('traffic:ingested', this._onTraffic);
    SocketClient.on('alert:new', this._onTraffic);
  },

  async load(root, silent = false) {
    let rows;
    try {
      rows = await API.get('/traffic/live?limit=80');
    } catch (err) {
      if (!silent) root.innerHTML = `<div class="notice warn">Failed to load traffic: ${escapeHtml(err.message)}</div>`;
      return;
    }

    const liveCount = rows.filter((r) => r.data_source === 'live').length;
    const badge = document.getElementById('data-source-badge');
    if (badge) {
      if (rows.length === 0) { badge.textContent = 'DATA SOURCE: —'; badge.className = 'data-source-badge'; }
      else if (liveCount > 0) { badge.textContent = 'DATA SOURCE: LIVE CAPTURE'; badge.className = 'data-source-badge live'; }
      else { badge.textContent = 'DATA SOURCE: DATASET / SIMULATION'; badge.className = 'data-source-badge dataset'; }
    }

    if (rows.length === 0) {
      root.innerHTML = `
        <h2 class="section-title">Live Monitoring</h2>
        <p class="section-sub">Real-time packet/flow ingestion feed.</p>
        <div class="card">
          <div class="empty-state">
            <div class="empty-icon">◌</div>
            <h3>Waiting for packet capture agent…</h3>
            <p>No live agent connected and no dataset ingested yet. Start <code>agent/capture_agent.py</code> for live capture, or upload a CSV in Dataset / Demo Mode.</p>
          </div>
        </div>`;
      return;
    }

    root.innerHTML = `
      <h2 class="section-title">Live Monitoring</h2>
      <p class="section-sub">Most recent ${rows.length} ingested flows/packets, newest first.</p>
      <div class="card">
        <div class="table-wrap">
          <table>
            <thead><tr>
              <th>Timestamp</th><th>Source IP</th><th>Destination IP</th><th>Protocol</th>
              <th>Dest Port</th><th>Size</th><th>Source</th><th>Status</th>
            </tr></thead>
            <tbody>
              ${rows.map((r) => `
                <tr>
                  <td class="mono-cell">${fmtDate(r.timestamp)}</td>
                  <td class="mono-cell">${escapeHtml(r.source_ip)}</td>
                  <td class="mono-cell">${escapeHtml(r.destination_ip)}</td>
                  <td class="mono-cell">${escapeHtml(r.protocol || '—')}</td>
                  <td class="mono-cell">${r.destination_port ?? '—'}</td>
                  <td class="mono-cell">${fmtNum(r.packet_length)}</td>
                  <td><span class="badge ${r.data_source === 'live' ? 'badge-low' : 'badge-neutral'}">${r.data_source}</span></td>
                  <td>${r.processed ? '<span class="badge badge-resolved">processed</span>' : '<span class="badge badge-neutral">queued</span>'}</td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
      </div>
    `;
  },

  destroy() {
    if (this._onTraffic) {
      SocketClient.off('traffic:ingested', this._onTraffic);
      SocketClient.off('alert:new', this._onTraffic);
    }
  },
};
