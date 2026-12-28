(() => {
  const form = document.querySelector('[data-update-nodes]');
  const count = form?.querySelector('[data-selection-count]');
  if (!count) return;
  const submit = form.querySelector('button[type=submit]');
  function updateSelection() {
    const selected = form.querySelectorAll('input[name=node]:checked').length;
    submit.disabled = selected === 0 || selected > 16;
    count.textContent = selected > 16 ? 'Выберите не более 16 узлов' : 'Выбрано узлов: ' + selected;
  }
  form.addEventListener('change', updateSelection);
  window.addEventListener('pageshow', updateSelection);
  updateSelection();
})();
