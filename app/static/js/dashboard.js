document.addEventListener('DOMContentLoaded', () => {
  const loginCanvas = document.getElementById('loginChart');
  const failureCanvas = document.getElementById('failureChart');
  const initial = window.initialDashboard || { labels: [], success_series: [], failed_series: [] };
  let chartData = initial;

  function draw(canvas, series, labels, kind) {
    if (!canvas) return;
    const empty = document.getElementById(kind === 'login' ? 'loginChartEmpty' : 'failureChartEmpty');
    const hasData = kind === 'login'
      ? [...(series.success_series || []), ...(series.failed_series || [])].some(value => value > 0)
      : (series.failed_series || []).some(value => value > 0);
    canvas.hidden = !hasData;
    if (empty) empty.hidden = hasData;
    if (!hasData) return;

    const rect = canvas.getBoundingClientRect();
    const width = Math.max(rect.width, 260);
    const height = Math.max(rect.height, 180);
    const ratio = window.devicePixelRatio || 1;
    canvas.width = Math.round(width * ratio);
    canvas.height = Math.round(height * ratio);
    const ctx = canvas.getContext('2d');
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    ctx.clearRect(0, 0, width, height);
    const pad = { left: 34, right: 8, top: 10, bottom: 28 };
    const plotWidth = width - pad.left - pad.right;
    const plotHeight = height - pad.top - pad.bottom;
    const values = kind === 'login' ? [...series.success_series, ...series.failed_series] : series.failed_series;
    const maxValue = Math.max(1, ...values);
    const maxTick = Math.max(1, Math.ceil(maxValue / 4));
    ctx.font = '10px Segoe UI, sans-serif';
    ctx.textAlign = 'right';
    ctx.textBaseline = 'middle';
    ctx.strokeStyle = 'rgba(145,164,191,.15)';
    ctx.fillStyle = '#91A4BF';
    for (let tick = 0; tick <= 4; tick += 1) {
      const y = pad.top + plotHeight * tick / 4;
      ctx.beginPath(); ctx.moveTo(pad.left, y); ctx.lineTo(width - pad.right, y); ctx.stroke();
      ctx.fillText(String(Math.ceil(maxTick * (4 - tick) / 4)), pad.left - 6, y);
    }
    const count = Math.max(labels.length, 1);
    ctx.textAlign = 'center';
    [0, 6, 12, 18, 23].forEach(index => {
      if (index >= count) return;
      const x = pad.left + plotWidth * index / Math.max(count - 1, 1);
      ctx.fillText(String(labels[index] || '').slice(0, 5), x, height - 11);
    });

    if (kind === 'failure') {
      const barWidth = plotWidth / count * .62;
      series.failed_series.forEach((value, index) => {
        const x = pad.left + plotWidth * index / count + (plotWidth / count - barWidth) / 2;
        const barHeight = plotHeight * value / (maxTick * 4);
        ctx.fillStyle = 'rgba(255,64,85,.78)';
        ctx.fillRect(x, pad.top + plotHeight - barHeight, barWidth, barHeight);
      });
      return;
    }
    const drawLine = (data, color) => {
      ctx.beginPath();
      data.forEach((value, index) => {
        const x = pad.left + plotWidth * index / Math.max(count - 1, 1);
        const y = pad.top + plotHeight - plotHeight * value / (maxTick * 4);
        if (index === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
      });
      ctx.strokeStyle = color; ctx.lineWidth = 2; ctx.stroke();
    };
    drawLine(series.success_series || [], '#00D98B');
    drawLine(series.failed_series || [], '#FF4055');
  }

  const renderCharts = () => {
    draw(loginCanvas, chartData, chartData.labels || [], 'login');
    draw(failureCanvas, chartData, chartData.labels || [], 'failure');
  };
  renderCharts();
  window.addEventListener('resize', renderCharts);

  const setText = (id, value) => { const element = document.getElementById(id); if (element) element.textContent = value; };
  const showStatus = (database, ingestion) => {
    setText('databaseStatus', database);
    setText('ingestionStatus', ingestion);
    document.getElementById('databaseStatus')?.classList.toggle('status-unavailable', database !== 'Çevrimiçi');
    document.getElementById('ingestionStatus')?.classList.toggle('status-unavailable', ingestion !== 'Olay alındı');
  };

  function renderRecent(events) {
    const body = document.getElementById('recentEvents');
    if (!body) return;
    body.replaceChildren();
    if (!events.length) {
      const cell = body.insertRow().insertCell(); cell.colSpan = 5;
      const empty = document.createElement('div'); empty.className = 'empty-state';
      empty.textContent = 'Henüz giriş olayı bulunmuyor.'; cell.append(empty); return;
    }
    for (const event of events) {
      const row = body.insertRow();
      for (const value of ['#' + event.id, event.timestamp, event.ip_address, event.username]) row.insertCell().textContent = value ?? '';
      const badge = document.createElement('span'); badge.className = event.success ? 'badge success' : 'badge danger';
      badge.textContent = event.success ? 'Başarılı' : 'Başarısız'; row.insertCell().append(badge);
    }
  }

  async function refresh() {
    try {
      const response = await fetch('/api/dashboard-stats', { cache: 'no-store' });
      if (response.status === 401 || response.status === 403) { showStatus('Durum bilinmiyor', 'Durum bilinmiyor'); return; }
      if (!response.ok && response.status !== 503) throw new Error('Dashboard unavailable');
      const stats = await response.json(); showStatus(stats.database_status, stats.ingestion_status);
      if (!response.ok) return;
      setText('metricTotal', stats.total); setText('metricSuccess', stats.successful);
      setText('metricFailed', stats.failed); setText('metricRate', stats.failure_rate + '%');
      setText('metricIps', stats.unique_ips); setText('metricApps', stats.connected_apps);
      renderRecent(stats.recent); chartData = stats; renderCharts();
    } catch (_) { showStatus('Durum bilinmiyor', 'Durum bilinmiyor'); }
    finally { setTimeout(refresh, 5000); }
  }
  setTimeout(refresh, 5000);
});
