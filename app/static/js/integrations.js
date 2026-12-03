document.querySelectorAll('[data-copy]').forEach(button => {
  button.addEventListener('click', async () => {
    const endpoint = document.getElementById(button.dataset.copy);
    const feedback = document.getElementById('copy-feedback');
    try {
      await navigator.clipboard.writeText(endpoint.textContent.trim());
      feedback.textContent = 'API adresi kopyalandı.';
    } catch (_) {
      const selection = window.getSelection();
      const range = document.createRange();
      range.selectNodeContents(endpoint);
      selection.removeAllRanges();
      selection.addRange(range);
      feedback.textContent = 'Adres seçildi. Ctrl+C veya ⌘C ile kopyalayın.';
    }
  });
});

const guide = document.getElementById('setup-guide');
document.querySelectorAll('[data-guide]').forEach(link => {
  link.addEventListener('click', () => { guide.open = true; });
});
if (window.location.hash === '#setup-guide') guide.open = true;

document.querySelectorAll('[data-check-url]').forEach(button => {
  button.addEventListener('click', async () => {
    const card = button.closest('[data-integration]');
    const feedback = card.querySelector('[data-check-feedback]');
    button.disabled = true;
    feedback.textContent = 'Olay kayıtları kontrol ediliyor…';
    try {
      const response = await fetch(button.dataset.checkUrl, { cache: 'no-store' });
      if (!response.ok) throw new Error('Connection status unavailable');
      const status = await response.json();
      const badge = card.querySelector('[data-connection-badge]');
      badge.className = 'badge ' + status.badge;
      badge.textContent = status.label;
      card.querySelector('[data-last-received]').textContent = status.last_received;
      card.querySelector('[data-event-count]').textContent = status.event_count;
      feedback.textContent = 'Olay kayıtları kontrol edildi. ' + status.label;
    } catch (_) {
      feedback.textContent = 'Bağlantı durumu kontrol edilemedi. Tekrar deneyin.';
    } finally {
      button.disabled = false;
    }
  });
});
