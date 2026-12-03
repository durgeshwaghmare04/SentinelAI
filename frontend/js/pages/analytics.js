const AnalyticsPage = {
  async render(root) {
    root.innerHTML = `<div class="loading-row pulse">Loading analytics…</div>`;
    let data;
    try {
      data = await API.get('/analytics');
    } catch (err) {
      root.innerHTML = `<div class="notice warn">Failed to load analytics: ${escapeHtml(err.message)}</div>`;
      return;
    }
    this.paint(root, data);
  },

  paint(root, d) {
    const byType = (d.attacks_by_type || []).map((r) => ({ label: r.attack_type, value: r.count }));
    const bySeverity = (d.attacks_by_severity || []).map((r) => ({ label: r.severity, value: r.count }));
    const overTime = (d.alerts_over_time || []).map((r) => ({ label: r.day.slice(5), value: r.count }));
    const protocolDist = (d.protocol_distribution || []).map((r) => ({ label: r.protocol, value: r.count }));
    const feedback = (d.true_positive_vs_false_positive || []);
    const tp = feedback.find((f) => f.decision === 'true_positive')?.count || 0;
    const fp = feedback.find((f) => f.decision === 'false_positive')?.count || 0;

    root.innerHTML = `
      <h2 class="section-title">Analytics</h2>
      <p class="section-sub">Aggregated from stored alerts and traffic — no synthetic chart values.</p>

      <div class="grid grid-2" style="margin-bottom:16px;">
        <div class="card">
          <div class="card-header"><h3>Attacks by Type</h3></div>
          ${Charts.barChart(byType, { color: 'var(--accent)' })}
        </div>
        <div class="card">
          <div class="card-header"><h3>Attacks by Severity</h3></div>
          ${Charts.barChart(bySeverity, { color: 'var(--high)' })}
        </div>
      </div>

      <div class="card" style="margin-bottom:16px;">
        <div class="card-header"><h3>Alerts Over Time (30 days)</h3></div>
        ${Charts.lineChart(overTime)}
      </div>

      <div class="grid grid-2" style="margin-bottom:16px;">
        <div class="card">
          <div class="card-header"><h3>Top Source IPs (by alert count)</h3></div>
          ${d.top_source_ips.length === 0 ? '<div class="notice">No alerts yet.</div>' : `
            <table>
              <thead><tr><th>Source IP</th><th>Alerts</th></tr></thead>
              <tbody>${d.top_source_ips.map((r) => `<tr><td class="mono-cell">${escapeHtml(r.source_ip)}</td><td class="mono-cell">${r.count}</td></tr>`).join('')}</tbody>
            </table>
          `}
        </div>
        <div class="card">
          <div class="card-header"><h3>Protocol Distribution</h3></div>
          ${Charts.barChart(protocolDist, { color: 'var(--low)' })}
        </div>
      </div>

      <div class="grid grid-2" style="margin-bottom:16px;">
        <div class="card">
          <div class="card-header"><h3>True Positive vs False Positive</h3></div>
          ${(tp + fp) === 0 ? '<div class="notice">No analyst feedback recorded yet.</div>' : `
            ${Charts.barChart([{ label: 'True Positive', value: tp }, { label: 'False Positive', value: fp }], { color: 'var(--accent)' })}
          `}
        </div>
        <div class="card">
          <div class="card-header"><h3>Model Evaluations</h3></div>
          ${d.model_evaluations.length === 0 ? '<div class="notice">Not evaluated — train models from Dataset / Demo Mode.</div>' : `
            <table>
              <thead><tr><th>Model</th><th>Accuracy</th><th>Precision</th><th>Recall</th><th>F1</th><th>Trained</th></tr></thead>
              <tbody>
                ${d.model_evaluations.map((e) => `
                  <tr>
                    <td>${escapeHtml(e.model_name)}</td>
                    <td class="mono-cell">${e.accuracy !== null ? e.accuracy.toFixed(3) : '—'}</td>
                    <td class="mono-cell">${e.precision_score !== null ? e.precision_score.toFixed(3) : '—'}</td>
                    <td class="mono-cell">${e.recall !== null ? e.recall.toFixed(3) : '—'}</td>
                    <td class="mono-cell">${e.f1_score !== null ? e.f1_score.toFixed(3) : '—'}</td>
                    <td class="mono-cell">${fmtDate(e.trained_at)}</td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          `}
        </div>
      </div>
    `;
  },

  destroy() {},
};
