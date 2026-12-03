/**
 * Minimal dependency-free SVG chart helpers.
 */
const Charts = {
  barChart(data, { width = 560, height = 200, color = 'var(--accent)', labelKey = 'label', valueKey = 'value' } = {}) {
    if (!data || data.length === 0) return '<div class="empty-state"><p>No data yet.</p></div>';
    const max = Math.max(...data.map((d) => d[valueKey]), 1);
    const padding = 28;
    const chartW = width - padding * 2;
    const chartH = height - padding * 1.6;
    const barW = chartW / data.length * 0.62;
    const gap = chartW / data.length;

    let bars = '';
    let labels = '';
    data.forEach((d, i) => {
      const h = (d[valueKey] / max) * chartH;
      const x = padding + i * gap + (gap - barW) / 2;
      const y = padding + (chartH - h);
      bars += `<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${barW.toFixed(1)}" height="${h.toFixed(1)}" rx="3" fill="${color}" opacity="0.9"><title>${escapeHtml(String(d[labelKey]))}: ${d[valueKey]}</title></rect>`;
      labels += `<text x="${(x + barW / 2).toFixed(1)}" y="${height - 6}" font-size="10" fill="var(--text-faint)" text-anchor="middle" font-family="var(--font-mono)">${escapeHtml(String(d[labelKey])).slice(0, 10)}</text>`;
      bars += `<text x="${(x + barW / 2).toFixed(1)}" y="${(y - 5).toFixed(1)}" font-size="10" fill="var(--text-dim)" text-anchor="middle" font-family="var(--font-mono)">${d[valueKey]}</text>`;
    });

    return `<svg viewBox="0 0 ${width} ${height}" style="width:100%;height:${height}px;" preserveAspectRatio="xMidYMid meet">${bars}${labels}</svg>`;
  },

  lineChart(points, { width = 560, height = 180, color = 'var(--accent)' } = {}) {
    if (!points || points.length === 0) return '<div class="empty-state"><p>No data yet.</p></div>';
    const padding = 24;
    const chartW = width - padding * 2;
    const chartH = height - padding * 1.6;
    const max = Math.max(...points.map((p) => p.value), 1);
    const stepX = points.length > 1 ? chartW / (points.length - 1) : 0;

    const coords = points.map((p, i) => {
      const x = points.length > 1 ? padding + i * stepX : width / 2;
      const y = padding + (chartH - (p.value / max) * chartH);
      return [x, y];
    });

    const path = coords.map(([x, y], i) => `${i === 0 ? 'M' : 'L'}${x.toFixed(1)},${y.toFixed(1)}`).join(' ');
    const area = `${path} L${coords[coords.length - 1][0].toFixed(1)},${padding + chartH} L${coords[0][0].toFixed(1)},${padding + chartH} Z`;

    const dots = coords.map(([x, y], i) =>
      `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="3" fill="${color}"><title>${escapeHtml(points[i].label)}: ${points[i].value}</title></circle>`
    ).join('');

    return `<svg viewBox="0 0 ${width} ${height}" style="width:100%;height:${height}px;" preserveAspectRatio="xMidYMid meet">
      <path d="${area}" fill="${color}" opacity="0.08"/>
      <path d="${path}" fill="none" stroke="${color}" stroke-width="2"/>
      ${dots}
    </svg>`;
  },

  /** Semicircular gauge for a 0..1 threshold/confidence value. */
  gauge(value, { size = 140, color = 'var(--accent)' } = {}) {
    const v = Math.max(0, Math.min(1, value ?? 0));
    const r = size / 2 - 12;
    const cx = size / 2, cy = size / 2;
    const endAngle = Math.PI - v * Math.PI;
    const ex = cx + r * Math.cos(endAngle);
    const ey = cy - r * Math.sin(endAngle);

    return `<svg viewBox="0 0 ${size} ${size / 2 + 10}" style="width:${size}px;height:${size / 2 + 10}px;">
      <path d="M 12 ${cy} A ${r} ${r} 0 0 1 ${size - 12} ${cy}" fill="none" stroke="var(--border)" stroke-width="10" stroke-linecap="round"/>
      <path d="M 12 ${cy} A ${r} ${r} 0 0 1 ${ex.toFixed(1)} ${ey.toFixed(1)}" fill="none" stroke="${color}" stroke-width="10" stroke-linecap="round"/>
    </svg>`;
  },
};
