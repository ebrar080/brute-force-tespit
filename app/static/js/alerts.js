document.addEventListener('DOMContentLoaded', () => {
  const csrfToken = document.querySelector('meta[name="csrf-token"]')?.content;
  const statusLabels = { open: 'Açık', investigating: 'İncelendi', resolved: 'Çözüldü' };
  const statusClasses = { open: 'danger', investigating: 'badge-warning', resolved: 'success' };

  document.querySelectorAll('.alert-status-save').forEach(button => {
    button.addEventListener('click', async () => {
      const cell = button.closest('.alert-status-cell');
      const select = cell.querySelector('.alert-status-select');
      const feedback = cell.querySelector('.alert-feedback');
      const badge = cell.querySelector('[data-status-badge]');
      const previousStatus = select.dataset.currentStatus;
      button.disabled = true;
      feedback.textContent = '';

      try {
        const response = await fetch(button.dataset.url, {
          method: 'PATCH',
          headers: {
            'Content-Type': 'application/json',
            'X-CSRFToken': csrfToken
          },
          body: JSON.stringify({ status: select.value })
        });
        const result = await response.json();
        if (!response.ok) throw new Error(result.error || 'Durum kaydedilemedi.');

        select.dataset.currentStatus = result.status;
        badge.textContent = statusLabels[result.status];
        badge.className = `badge ${statusClasses[result.status]}`;
        feedback.textContent = 'Durum güncellendi.';
      } catch (error) {
        select.value = previousStatus;
        feedback.textContent = error.message || 'İstek tamamlanamadı.';
      } finally {
        button.disabled = false;
      }
    });
  });
});
