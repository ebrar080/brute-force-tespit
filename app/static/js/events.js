document.addEventListener('DOMContentLoaded', () => {
  let page = 1;
  let timer;
  let requestInFlight = false;
  const body = document.getElementById('eventsBody');
  const search = document.getElementById('eventSearch');
  const filter = document.getElementById('eventFilter');
  const error = document.getElementById('eventsError');
  const empty = document.getElementById('emptyEvents');
  const previous = document.getElementById('prevPage');
  const next = document.getElementById('nextPage');

  function addCell(row, value) {
    const cell = row.insertCell();
    cell.textContent = value ?? '';
    return cell;
  }

  function render(data) {
    body.replaceChildren();
    for (const item of data.events) {
      const row = body.insertRow();
      const date = new Date(item.timestamp);
      addCell(row, Number.isNaN(date.getTime()) ? item.timestamp : date.toLocaleString('tr-TR', {
        timeZone: 'Europe/Istanbul', day: '2-digit', month: '2-digit', year: 'numeric',
        hour: '2-digit', minute: '2-digit', second: '2-digit',
      }));
      addCell(row, item.application);
      addCell(row, item.username);
      addCell(row, item.ip_address);
      const result = addCell(row, '');
      const badge = document.createElement('span');
      badge.className = item.success ? 'badge success' : 'badge danger';
      badge.textContent = item.success ? 'Başarılı' : 'Başarısız';
      result.append(badge);
    }
    empty.hidden = data.events.length > 0;
    document.getElementById('pageInfo').textContent = `Sayfa ${data.page} / ${Math.max(data.pages, 1)} (${data.total} olay)`;
    previous.disabled = data.page <= 1;
    next.disabled = data.pages === 0 || data.page >= data.pages;
    error.hidden = true;
  }

  async function loadEvents() {
    if (requestInFlight) return;
    requestInFlight = true;
    const params = new URLSearchParams({ page, per_page: 20, search: search.value, success: filter.value });
    try {
      const response = await fetch('/api/events?' + params, { cache: 'no-store' });
      if (!response.ok) throw new Error('Olay isteği başarısız.');
      render(await response.json());
    } catch (_) {
      error.hidden = false;
    } finally {
      requestInFlight = false;
      clearTimeout(timer);
      timer = setTimeout(loadEvents, 5000);
    }
  }

  function filterChanged() {
    page = 1;
    clearTimeout(timer);
    timer = setTimeout(loadEvents, 200);
  }
  search.addEventListener('input', filterChanged);
  filter.addEventListener('change', filterChanged);
  previous.addEventListener('click', () => { if (page > 1) { page -= 1; loadEvents(); } });
  next.addEventListener('click', () => { page += 1; loadEvents(); });
  loadEvents();
});
