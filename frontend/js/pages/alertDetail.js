const AlertDetailPage = {
  async render(root, params) {
    const id = params[0];
    root.innerHTML = `<div class="loading-row pulse">Loading alert…</div>`;
    let alert;
    try {
      alert = await API.get(`/alerts/${id}`);
    } catch (err) {
      root.innerHTML = `<div class="notice warn">Failed to load alert: ${escapeHtml(err.message)}</div>`;
      return;
    }
    this.alert = alert;
    this.paint(root, alert);
  },

  paint(root, a) {
    const intel = a.threat_intelligence;
    const explanation = a.explanation || {};
    const topFeatures = explanation.top_features || [];
    const maxContribution = Math.max(...topFeatures.map((f) => Math.abs(f.contribution)), 0.001);

    root.innerHTML = `
      <a href="#/threats" class="back-link">← Back to Threats</a>
      <div style="display:flex;align-items:center;gap:12px;margin-bottom:4px;flex-wrap:wrap;">
        <h2 class="section-title" style="margin-bottom:0;">${escapeHtml(a.attack_type)}</h2>
        ${severityBadge(a.severity)}
        ${statusBadge(a.status)}
        <span class="badge ${a.data_source === 'live' ? 'badge-low' : 'badge-neutral'}">${a.data_source}</span>
      </div>
      <p class="section-sub">Alert #${a.id} · ${fmtDate(a.created_at)}</p>

      <div class="detail-grid">
        <div style="display:flex;flex-direction:column;gap:16px;">

          <div class="card">
            <div class="card-header"><h3>Detection</h3></div>
            <div class="grid grid-4">
              <div><div class="card-title">Attack Type</div><div class="mono-cell" style="font-size:14px;">${escapeHtml(a.attack_type)}</div></div>
              <div><div class="card-title">Confidence</div><div class="mono-cell" style="font-size:14px;">${a.confidence !== null ? fmtPct(a.confidence) : '—'}</div></div>
              <div><div class="card-title">Threat Score</div><div class="mono-cell" style="font-size:14px;">${a.threat_score?.toFixed(1)} / 100</div></div>
              <div><div class="card-title">Model</div><div class="mono-cell" style="font-size:14px;">${escapeHtml(a.model_prediction || '—')}</div></div>
            </div>
          </div>

          <div class="card">
            <div class="card-header"><h3>Network Context</h3></div>
            <div class="kv-list">
              <div class="kv-row"><span class="k">Source IP</span><span class="v">${escapeHtml(a.source_ip)}</span></div>
              <div class="kv-row"><span class="k">Destination IP</span><span class="v">${escapeHtml(a.destination_ip)}</span></div>
              <div class="kv-row"><span class="k">Protocol</span><span class="v">${escapeHtml(a.traffic_event?.protocol || '—')}</span></div>
              <div class="kv-row"><span class="k">Ports</span><span class="v">${a.traffic_event?.source_port ?? '—'} → ${a.traffic_event?.destination_port ?? '—'}</span></div>
              <div class="kv-row"><span class="k">Packet length</span><span class="v">${fmtNum(a.traffic_event?.packet_length)}</span></div>
              <div class="kv-row"><span class="k">Flow duration</span><span class="v">${a.traffic_event?.flow_duration ?? '—'}s</span></div>
              <div class="kv-row"><span class="k">Packet rate</span><span class="v">${a.traffic_event?.packet_rate ?? '—'}/s</span></div>
            </div>
          </div>

          <div class="card">
            <div class="card-header"><h3>Explainable AI — Top Contributing Features</h3></div>
            ${topFeatures.length === 0 ? '<div class="notice">No feature-level explanation available for this alert.</div>' : `
              ${topFeatures.map((f) => `
                <div class="feature-bar-row">
                  <div class="feature-bar-label">
                    <span class="name">${escapeHtml(f.feature)} <span style="color:var(--text-faint)">(${f.direction})</span></span>
                    <span class="mono-cell">${f.contribution.toFixed(3)}</span>
                  </div>
                  <div class="feature-bar-track">
                    <div class="feature-bar-fill" style="width:${(Math.abs(f.contribution) / maxContribution * 100).toFixed(0)}%"></div>
                  </div>
                </div>
              `).join('')}
            `}
            <div class="notice" style="margin-top:8px;">${escapeHtml(explanation.summary || 'No summary available.')}</div>
          </div>

          <div class="card">
            <div class="card-header"><h3>AI Security Assistant</h3></div>
            <div id="ai-explain-output" class="notice">Click below to request a natural-language explanation from the AI assistant.</div>
            <div class="action-row"><button id="ai-explain-btn" class="btn btn-sm">Explain this alert</button></div>
          </div>

        </div>

        <div style="display:flex;flex-direction:column;gap:16px;">

          <div class="card">
            <div class="card-header"><h3>Threat Intelligence</h3></div>
            ${intel && intel.source !== null && !String(intel.source || '').startsWith('unavailable') ? `
              <div class="kv-list">
                <div class="kv-row"><span class="k">Country</span><span class="v">${escapeHtml(intel.country || '—')}</span></div>
                <div class="kv-row"><span class="k">City</span><span class="v">${escapeHtml(intel.city || '—')}</span></div>
                <div class="kv-row"><span class="k">ISP</span><span class="v">${escapeHtml(intel.isp || '—')}</span></div>
                <div class="kv-row"><span class="k">ASN</span><span class="v">${escapeHtml(intel.asn || '—')}</span></div>
                <div class="kv-row"><span class="k">Reputation</span><span class="v">${escapeHtml(intel.reputation || 'unknown')}</span></div>
                <div class="kv-row"><span class="k">Source</span><span class="v">${escapeHtml(intel.source || '—')}</span></div>
              </div>
            ` : `<div class="notice warn">No intelligence available${intel?.source ? ` (${escapeHtml(intel.source)})` : ''}.</div>`}
          </div>

          <div class="card">
            <div class="card-header"><h3>Recommended Action</h3></div>
            <div class="notice info" style="font-size:13px;">${escapeHtml(a.recommended_action)}</div>
            <p style="font-size:11px;color:var(--text-faint);margin-top:8px;">This is a recommendation only — no action is executed automatically.</p>
          </div>

          <div class="card">
            <div class="card-header"><h3>Analyst Feedback</h3></div>
            <p style="font-size:12px;color:var(--text-dim);margin:0 0 10px;">Submitting True/False Positive triggers a DTCL threshold update for <strong>${escapeHtml(a.attack_type)}</strong>.</p>
            <div class="action-row">
              <button class="btn btn-sm" data-decision="true_positive">True Positive</button>
              <button class="btn btn-sm" data-decision="false_positive">False Positive</button>
              <button class="btn btn-sm" data-decision="benign">Benign</button>
              <button class="btn btn-sm" data-decision="needs_investigation">Needs Investigation</button>
            </div>
            <div id="feedback-result" style="margin-top:10px;"></div>
            ${a.feedback.length > 0 ? `
              <div style="margin-top:14px;border-top:1px solid var(--border-soft);padding-top:10px;">
                <div class="card-title">History</div>
                ${a.feedback.map((f) => `<div class="kv-row"><span class="k">${escapeHtml(f.analyst_email)}</span><span class="v">${escapeHtml(f.decision)}</span></div>`).join('')}
              </div>
            ` : ''}
          </div>

        </div>
      </div>
    `;

    root.querySelector('#ai-explain-btn').addEventListener('click', () => this.explainWithAI(root, a.id));
    root.querySelectorAll('[data-decision]').forEach((btn) => {
      btn.addEventListener('click', () => this.submitFeedback(root, a.id, btn.dataset.decision));
    });
  },

  async explainWithAI(root, alertId) {
    const out = root.querySelector('#ai-explain-output');
    const btn = root.querySelector('#ai-explain-btn');
    btn.disabled = true;
    out.textContent = 'Requesting explanation…';
    try {
      const res = await API.post('/ai/explain', { alertId });
      if (res.configured === false) {
        out.innerHTML = `<strong>AI assistant not configured.</strong> ${escapeHtml(res.message)}`;
      } else if (res.error) {
        out.textContent = `Error: ${res.error}`;
      } else {
        out.textContent = res.explanation;
      }
    } catch (err) {
      out.textContent = `Error: ${err.message}`;
    } finally {
      btn.disabled = false;
    }
  },

  async submitFeedback(root, alertId, decision) {
    const out = root.querySelector('#feedback-result');
    out.innerHTML = '<span class="mono-cell" style="color:var(--text-faint)">Submitting…</span>';
    try {
      const res = await API.post(`/alerts/${alertId}/feedback`, { decision });
      if (res.dtcl) {
        out.innerHTML = `<div class="notice info">DTCL updated for <strong>${escapeHtml(res.dtcl.attack_category)}</strong>: ${res.dtcl.previous_threshold.toFixed(4)} → ${res.dtcl.new_threshold.toFixed(4)} (${res.dtcl.adjustment > 0 ? '+' : ''}${res.dtcl.adjustment.toFixed(4)})</div>`;
      } else {
        out.innerHTML = `<div class="notice">Feedback recorded.</div>`;
      }
      showToast('Feedback submitted.');
      const refreshed = await API.get(`/alerts/${alertId}`);
      this.alert = refreshed;
      setTimeout(() => this.paint(root, refreshed), 1200);
    } catch (err) {
      out.innerHTML = `<div class="notice warn">${escapeHtml(err.message)}</div>`;
    }
  },

  destroy() {},
};
