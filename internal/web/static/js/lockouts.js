(() => {
  document.querySelector('[data-print-lockout]')?.addEventListener('click', () => window.print());
  const button = document.querySelector('[data-unlock-login]');
  if (!button) return;
  const status = document.querySelector('[data-unlock-status]');
  button.addEventListener('click', async () => {
    const login = button.dataset.unlockLogin;
    if (!confirm('Снять блокировку учётной записи ' + login + '?')) return;
    button.disabled = true;
    status.textContent = 'Проверяем состояние учётной записи…';
    try {
      const response = await fetch('/api/v1/users/' + encodeURIComponent(login) + '/unlock', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-CSRF-Token': document.querySelector('meta[name=csrf-token]').content
        },
        body: JSON.stringify({revision: button.dataset.revision, confirm: true, comment: document.querySelector('[data-unlock-comment]').value.trim()})
      });
      const result = await response.json();
      if (!response.ok) throw Error(result.error || 'Ошибка разблокировки');
      location.reload();
    } catch (error) {
      status.textContent = error.message + ' Обновите диагностику перед повтором.';
    }
  });
})();
