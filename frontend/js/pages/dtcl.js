const DtclPage = {
  async render(root) {
    root.innerHTML = `<div class="loading-row pulse">Loading DTCL state…</div>`;
    await this.load(root);
    this._onUpdate = () => this.load(root, true);
    SocketClient.on('dtcl:updated', this._onUpdate);
  },

  async load(root, silent = false) {
    let status, history;
    try {
      [status, history] = await Promise.all([
        API.get('/dtcl/status'),
        API.get('/dtcl/history?limit=40'),
      ]);
    } catch (err) {
      if (!silent) root.innerHTML = `<div class="notice warn">Failed to load DTCL state: ${escapeHtml(err.message)}</div>`;
      return;
    }
    this.paint(root, status, history);
  },

  paint(root, status, history) {
    root.innerHTML = `
      <h2 class="section-title">Dynamic Threat Confidence Learning (DTCL)</h2>
      <p class="section-sub">
        Step size ±${status.step_size} per feedback event, bounded to [${status.min_threshold}, ${status.max_threshold}].
        True Positive feedback lowers a category's threshold (more sensitive); False Positive raises it (less sensitive).
        The underlying ML models are never retrained by this mechanism — only the confidence bar used for alerting.
      </p>

      <div class="grid grid-4" style="margin-bottom:20px;">
        ${status.categories.map((c) => `
          <div class="card" style="text-align:center;">
            <div class="card-title">${escapeHtml(c.attack_category)}</div>
            <div class="gauge-wrap">
              ${Charts.gauge(c.current_threshold, { color: this.gaugeColor(c.current_threshold) })}
              <div class="gauge-value">${c.current_threshold.toFixed(3)}</div>
            </div>
            <div class="stat-sub">initial: ${c.initial_threshold.toFixed(3)} · TP ${c.true_positives} / FP ${c.false_positives}</div>
          </div>
        `).join('')}
      </div>

      <div class="card">
        <div class="card-header"><h3>Threshold Adjustment History</h3></div>
        ${history.length === 0 ? `
          <div class="empty-state">
            <div class="empty-icon">⟳</div>
            <h3>No DTCL updates yet</h3>
            <p>Mark an alert as True Positive or False Positive on the Threats page to see the threshold adapt here.</p>
          </div>
        ` : `
          <div class="table-wrap">
            <table>
              <thead><tr><th>Time</th><th>Category</th><th>Previous</th><th>New</th><th>Adjustment</th><th>Feedback</th></tr></thead>
              <tbody>
                ${history.map((h) => `
                  <tr>
                    <td class="mono-cell">${fmtDate(h.created_at)}</td>
                    <td>${escapeHtml(h.attack_category)}</td>
                    <td class="mono-cell">${h.previous_threshold.toFixed(4)}</td>
                    <td class="mono-cell">${h.new_threshold.toFixed(4)}</td>
                    <td class="mono-cell" style="color:${h.adjustment < 0 ? 'var(--accent)' : 'var(--high)'}">${h.adjustment > 0 ? '+' : ''}${h.adjustment.toFixed(4)}</td>
                    <td><span class="badge ${h.feedback_type === 'true_positive' ? 'badge-resolved' : 'badge-high'}">${escapeHtml(h.feedback_type)}</span></td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          </div>
        `}
      </div>
    `;
  },

  gaugeColor(t) {
    if (t <= 0.55) return 'var(--accent)';
    if (t <= 0.75) return 'var(--medium)';
    return 'var(--high)';
  },

  destroy() {
    if (this._onUpdate) SocketClient.off('dtcl:updated', this._onUpdate);
  },
};
