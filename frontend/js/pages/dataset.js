const DatasetPage = {
  async render(root) {
    root.innerHTML = `<div class="loading-row pulse">Loading…</div>`;
    let mlStatus, batches;
    try {
      [mlStatus, batches] = await Promise.all([
        API.get('/ml/status'),
        API.get('/traffic/batches'),
      ]);
    } catch (err) {
      root.innerHTML = `<div class="notice warn">Failed to load: ${escapeHtml(err.message)}</div>`;
      return;
    }
    this.paint(root, mlStatus, batches);

    this._onProgress = (d) => this.updateProgress(root, d);
    this._onComplete = () => this.render(root);
    this._onTrained = () => this.render(root);
    SocketClient.on('ingestion:progress', this._onProgress);
    SocketClient.on('ingestion:complete', this._onComplete);
    SocketClient.on('ml:trained', this._onTrained);
  },

  paint(root, mlStatus, batches) {
    root.innerHTML = `
      <h2 class="section-title">Dataset / Demo Mode</h2>
      <p class="section-sub">
        Demonstrate the full detection pipeline without live network capture. This mode is clearly
        labelled — traffic ingested here is tagged <code>data_source: dataset</code> throughout the system, never presented as live.
      </p>

      <div class="grid grid-2" style="margin-bottom:16px;">
        <div class="card">
          <div class="card-header"><h3>1. ML Models</h3></div>
          ${mlStatus.models_trained ? `
            <div class="notice info">Models are trained and ready.</div>
            <div class="kv-list" style="margin-top:12px;">
              <div class="kv-row"><span class="k">Random Forest accuracy</span><span class="v">${mlStatus.random_forest.accuracy?.toFixed(4) ?? '—'}</span></div>
              <div class="kv-row"><span class="k">Random Forest F1</span><span class="v">${mlStatus.random_forest.f1_score?.toFixed(4) ?? '—'}</span></div>
              <div class="kv-row"><span class="k">Isolation Forest precision</span><span class="v">${mlStatus.isolation_forest.precision?.toFixed(4) ?? '—'}</span></div>
              <div class="kv-row"><span class="k">Isolation Forest recall</span><span class="v">${mlStatus.isolation_forest.recall?.toFixed(4) ?? '—'}</span></div>
            </div>
          ` : `<div class="notice warn">Not evaluated — models haven't been trained yet.</div>`}
          <div class="action-row">
            <button id="train-btn" class="btn btn-primary btn-sm">${mlStatus.models_trained ? 'Retrain on demo dataset' : 'Train on bundled demo dataset'}</button>
          </div>
          <p style="font-size:11px;color:var(--text-faint);margin-top:10px;">
            Trains a real Random Forest + Isolation Forest on <code>demo/sample_traffic.csv</code> — a synthetic,
            clearly-labelled academic dataset (see docs/methodology.md). Swap in a real CICIDS2017/UNSW-NB15 CSV
            with matching columns for a non-synthetic run.
          </p>
          <div id="train-result" style="margin-top:10px;"></div>
        </div>

        <div class="card">
          <div class="card-header"><h3>2. Ingest a Dataset</h3></div>
          <div id="upload-drop" class="upload-drop">
            <p><strong>Click to choose a CSV</strong> or drag one here.</p>
            <p style="font-size:11px;">Must include at least <code>source_ip</code> and <code>destination_ip</code> columns. Matching the full feature schema (protocol, ports, packet_length, flow_duration, packet_count, byte_count, packet_rate, bytes_per_second, tcp_flags) gives the richest detections.</p>
          </div>
          <input type="file" id="csv-input" accept=".csv" hidden />
          <div id="ingest-progress" style="display:none;">
            <p style="font-size:12px;color:var(--text-dim);margin:12px 0 0;" id="ingest-progress-label">Processing…</p>
            <div class="progress-track"><div class="progress-fill" id="ingest-progress-fill" style="width:0%"></div></div>
          </div>
          <div class="action-row">
            <button id="use-demo-btn" class="btn btn-sm">Use bundled demo dataset instead</button>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-header"><h3>Ingestion History</h3></div>
        ${batches.length === 0 ? '<div class="notice">No ingestion batches yet.</div>' : `
          <table>
            <thead><tr><th>Batch</th><th>File</th><th>Source</th><th>Records</th><th>Status</th><th>Started</th></tr></thead>
            <tbody>
              ${batches.map((b) => `
                <tr>
                  <td class="mono-cell">${escapeHtml(b.id.slice(0, 20))}…</td>
                  <td>${escapeHtml(b.filename || '—')}</td>
                  <td><span class="badge ${b.data_source === 'live' ? 'badge-low' : 'badge-neutral'}">${b.data_source}</span></td>
                  <td class="mono-cell">${fmtNum(b.record_count)}</td>
                  <td><span class="badge ${b.status === 'complete' ? 'badge-resolved' : b.status === 'failed' ? 'badge-critical' : 'badge-investigating'}">${b.status}</span></td>
                  <td class="mono-cell">${fmtDate(b.started_at)}</td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        `}
      </div>
    `;

    root.querySelector('#train-btn').addEventListener('click', () => this.train(root));
    const dropzone = root.querySelector('#upload-drop');
    const fileInput = root.querySelector('#csv-input');
    dropzone.addEventListener('click', () => fileInput.click());
    dropzone.addEventListener('dragover', (e) => { e.preventDefault(); dropzone.classList.add('dragover'); });
    dropzone.addEventListener('dragleave', () => dropzone.classList.remove('dragover'));
    dropzone.addEventListener('drop', (e) => {
      e.preventDefault(); dropzone.classList.remove('dragover');
      if (e.dataTransfer.files[0]) this.upload(root, e.dataTransfer.files[0]);
    });
    fileInput.addEventListener('change', () => {
      if (fileInput.files[0]) this.upload(root, fileInput.files[0]);
    });
    root.querySelector('#use-demo-btn').addEventListener('click', () => this.useDemoDataset(root));
  },

  async train(root) {
    const btn = root.querySelector('#train-btn');
    const out = root.querySelector('#train-result');
    btn.disabled = true;
    out.innerHTML = '<span class="mono-cell pulse" style="color:var(--text-faint)">Training Random Forest + Isolation Forest…</span>';
    try {
      const res = await API.post('/ml/train', {});
      out.innerHTML = `<div class="notice info">Training complete. RF accuracy ${res.random_forest.accuracy?.toFixed(4)}, IF precision ${res.isolation_forest.precision?.toFixed(4) ?? '—'}.</div>`;
      showToast('Models trained successfully.');
      setTimeout(() => this.render(root), 1500);
    } catch (err) {
      out.innerHTML = `<div class="notice warn">${escapeHtml(err.message)}</div>`;
    } finally {
      btn.disabled = false;
    }
  },

  async upload(root, file) {
    const progressBox = root.querySelector('#ingest-progress');
    progressBox.style.display = 'block';
    const label = root.querySelector('#ingest-progress-label');
    label.textContent = `Uploading ${file.name}…`;

    const formData = new FormData();
    formData.append('dataset', file);
    try {
      const res = await API.postForm('/traffic', formData);
      label.textContent = `Processing ${res.recordCount} records…`;
      this._currentBatchTotal = res.recordCount;
    } catch (err) {
      showToast(`Upload failed: ${err.message}`, 'critical');
      progressBox.style.display = 'none';
    }
  },

  async useDemoDataset(root) {
    showToast('Fetching bundled demo dataset…');
    try {
      const res = await fetch('/demo/sample_traffic.csv');
      const blob = await res.blob();
      const file = new File([blob], 'sample_traffic.csv', { type: 'text/csv' });
      this.upload(root, file);
    } catch (err) {
      showToast(`Could not load bundled dataset: ${err.message}`, 'critical');
    }
  },

  updateProgress(root, d) {
    const progressBox = root.querySelector('#ingest-progress');
    const fill = root.querySelector('#ingest-progress-fill');
    const label = root.querySelector('#ingest-progress-label');
    if (!progressBox) return;
    progressBox.style.display = 'block';
    const pct = d.total ? Math.round((d.processed / d.total) * 100) : 0;
    fill.style.width = `${pct}%`;
    label.textContent = `Processed ${d.processed}/${d.total} — ${d.alertsSoFar} alerts generated so far`;
  },

  destroy() {
    if (this._onProgress) {
      SocketClient.off('ingestion:progress', this._onProgress);
      SocketClient.off('ingestion:complete', this._onComplete);
      SocketClient.off('ml:trained', this._onTrained);
    }
  },
};
