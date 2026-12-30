(() => {
  const mirror = document.querySelector('[data-mirror-upload]');
  mirror?.addEventListener('submit', async (event) => {
    event.preventDefault();
    const [file] = mirror.querySelector('input').files;
    const message = mirror.querySelector('[role=status]'),
      submit = mirror.querySelector('button');
    if (!file || submit.disabled) return;
    submit.disabled = true;
    message.textContent = 'Проверяем подпись и состав выпуска…';
    try {
      const r = await fetch(mirror.action, {
        method: 'POST',
        body: file,
        headers: {
          'X-CSRF-Token': document.querySelector('meta[name=csrf-token]').content,
          'Content-Type': 'application/octet-stream',
        },
      });
      const data = await r.json();
      if (!r.ok) throw Error(data.error);
      location.reload();
    } catch (e) {
      message.textContent = e.message;
      submit.disabled = false;
    }
  });
  const form = document.querySelector('[data-update-nodes]');
  const count = form?.querySelector('[data-selection-count]');
  if (!count) return;
  const submit = form.querySelector('button[type=submit]');
  function updateSelection() {
    const selected = form.querySelectorAll('input[name=node]:checked').length;
    submit.disabled = selected === 0 || selected > 16;
    count.textContent = selected > 16 ? 'Выберите не более 16 узлов' : 'Выбрано узлов: ' + selected;
  }
  form.querySelectorAll('[data-wave]').forEach(button => button.addEventListener('click', () => {
    form.querySelectorAll('input[name=node]:enabled').forEach((input,i) => { input.checked = i < Number(button.dataset.wave); });
    updateSelection();
  }));
  form.addEventListener('change', updateSelection);
  window.addEventListener('pageshow', updateSelection);
  updateSelection();
})();
