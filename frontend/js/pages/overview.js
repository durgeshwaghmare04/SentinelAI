const OverviewPage = {
  async render(root) {
    root.innerHTML = `<div class="loading-row pulse">Loading dashboard…</div>`;
    let stats;
    try {
      stats = await API.get('/dashboard/stats');
    } catch (err) {
      root.innerHTML = `<div class="notice warn">Failed to load dashboard stats: ${escapeHtml(err.message)}</div>`;
      return;
    }
    this.stats = stats;
    this.paint(root, stats);

    this._onUpdate = throttle(async () => {
      try {
        const fresh = await API.get('/dashboard/stats');
        this.stats = fresh;
        this.paint(root, fresh);
      } catch { /* ignore transient errors on live refresh */ }
    }, 1500);
    SocketClient.on('dashboard:stats_update', this._onUpdate);
    SocketClient.on('alert:new', this._onUpdate);
  },

  paint(root, s) {
    const alertsSeries = (s.alerts_over_time || []).map((r) => ({ label: r.day.slice(5), value: r.count }));
    const dataSourceLines = (s.data_source_breakdown || []).map((r) => `${r.data_source}: ${fmtNum(r.c)}`).join(' · ') || '—';

    root.innerHTML = `
      <h2 class="section-title">Security Operations Overview</h2>
      <p class="section-sub">Live counts from the database — updates automatically as traffic is ingested and alerts are generated.</p>

      ${!s.models_trained ? `
        <div class="notice warn" style="margin-bottom:18px;">
          ML models are not trained yet. Alerts cannot be generated until you train them.
          Go to <a href="#/dataset" style="color:var(--medium);text-decoration:underline;">Dataset / Demo Mode</a> to train on the bundled synthetic dataset.
        </div>` : ''}

      <div class="grid grid-4" style="margin-bottom:16px;">
        <div class="card stat-card">
          <div class="card-title">Total Packets / Flows</div>
          <div class="stat-value">${fmtNum(s.total_packets)}</div>
          <div class="stat-sub">${dataSourceLines}</div>
        </div>
        <div class="card stat-card">
          <div class="card-title">Total Alerts</div>
          <div class="stat-value">${fmtNum(s.total_alerts)}</div>
          <div class="stat-sub">${fmtNum(s.active_threats)} currently open</div>
        </div>
        <div class="card stat-card">
          <div class="card-title">Critical Threats</div>
          <div class="stat-value" style="color:var(--critical)">${fmtNum(s.critical_threats)}</div>
          <div class="stat-sub">severity = Critical</div>
        </div>
        <div class="card stat-card">
          <div class="card-title">Avg DTCL Threshold</div>
          <div class="stat-value">${s.current_dtcl_avg_threshold !== null ? s.current_dtcl_avg_threshold.toFixed(3) : '—'}</div>
          <div class="stat-sub">across all attack categories</div>
        </div>
      </div>

      <div class="grid grid-2" style="margin-bottom:16px;">
        <div class="card stat-card">
          <div class="card-title">Detection Rate (from analyst feedback)</div>
          <div class="stat-value">${s.detection_rate !== null ? fmtPct(s.detection_rate) : 'No feedback yet'}</div>
          <div class="stat-sub">true positives ÷ (true positives + false positives)</div>
        </div>
        <div class="card stat-card">
          <div class="card-title">False Positive Rate (from analyst feedback)</div>
          <div class="stat-value">${s.false_positive_rate !== null ? fmtPct(s.false_positive_rate) : 'No feedback yet'}</div>
          <div class="stat-sub">${fmtNum(s.total_analyst_feedback)} feedback events recorded</div>
        </div>
      </div>

      <div class="card">
        <div class="card-header"><h3>Alerts Over Time (last 14 days)</h3></div>
        ${Charts.lineChart(alertsSeries, { color: 'var(--accent)' })}
      </div>
    `;
  },

  destroy() {
    if (this._onUpdate) {
      SocketClient.off('dashboard:stats_update', this._onUpdate);
      SocketClient.off('alert:new', this._onUpdate);
    }
  },
};
