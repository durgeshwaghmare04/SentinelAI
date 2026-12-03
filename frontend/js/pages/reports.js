const ReportsPage = {
  async render(root) {
    root.innerHTML = `
      <h2 class="section-title">Reports</h2>
      <p class="section-sub">Export stored alert data. Contains real database records only.</p>

      <div class="card">
        <div class="card-header"><h3>Alert Report (CSV)</h3></div>
        <p style="font-size:13px;color:var(--text-dim);">
          Includes: id, timestamp, source/destination IP, attack type, confidence, threat score, severity, status, data source.
        </p>
        <div class="action-row">
          <button id="download-csv-btn" class="btn btn-primary btn-sm">Download CSV</button>
        </div>
      </div>
    `;

    root.querySelector('#download-csv-btn').addEventListener('click', async () => {
      const token = localStorage.getItem('sentinelai_token');
      try {
        const res = await fetch('/api/reports/alerts.csv', { headers: { Authorization: `Bearer ${token}` } });
        if (!res.ok) throw new Error(`Export failed (${res.status})`);
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url; a.download = 'sentinelai_alerts_report.csv';
        document.body.appendChild(a); a.click(); a.remove();
        URL.revokeObjectURL(url);
      } catch (err) {
        showToast(`Export failed: ${err.message}`, 'critical');
      }
    });
  },
  destroy() {},
};
