// Load the counter only on the project site and after a positive choice.
(() => {
  const script = document.currentScript;
  const id = Number(script.dataset.counter);
  if (!Number.isSafeInteger(id) || id <= 0 ||
      location.origin !== 'https://rkislov.github.io' ||
      !location.pathname.startsWith('/sambaadm/')) return;

  const key = 'sambaadm:analytics:v1';
  const en = document.documentElement.lang === 'en';
  const settings = document.createElement('button');
  settings.type = 'button';
  settings.className = 'stat-options';
  settings.textContent = en ? 'Analytics settings' : 'Настройки статистики';
  document.querySelector('.footer').append(settings);

  const box = document.createElement('section');
  box.className = 'stat-prompt';
  box.setAttribute('aria-label', settings.textContent);
  const p = document.createElement('p');
  p.textContent = en
    ? 'Allow Yandex Metrica to use cookies to count visits to project pages? Session replay is off. You can change your choice in the footer. '
    : 'Разрешить Яндекс Метрике использовать cookie для подсчёта посещений страниц проекта? Вебвизор отключён. Выбор можно изменить внизу страницы. ';
  const info = document.createElement('a');
  info.href = en ? 'https://yandex.com/legal/confidential/' : 'https://yandex.ru/legal/confidential/';
  info.textContent = en ? 'Yandex privacy policy' : 'Политика Яндекса';
  p.append(info);
  box.append(p);
  let choice;
  try { choice = localStorage.getItem(key); } catch { /* No persistent storage. */ }
  let active = false;
  function enable() {
    if (active) return;
    active = true;
    const queue = function() { (queue.a = queue.a || []).push(arguments); };
    queue.l = Date.now();
    window.ym = queue;
    const lib = document.createElement('script');
    lib.async = true;
    lib.referrerPolicy = 'no-referrer';
    lib.src = 'https://mc.yandex.ru/metrika/tag.js?id=' + id;
    document.head.append(lib);
    const url = location.origin + location.pathname;
    queue(id, 'init', {url, referrer: '', clickmap: false, webvisor: false,
      trackLinks: false, trackHash: false, accurateTrackBounce: false, sendTitle: false});
  }
  for (const [value, text] of [['no', en ? 'Decline' : 'Отказаться'], ['yes', en ? 'Allow' : 'Разрешить']]) {
    const button = document.createElement('button');
    button.type = 'button';
    button.textContent = text;
    button.addEventListener('click', () => {
      try { localStorage.setItem(key, value); } catch { /* Current document only. */ }
      box.hidden = true;
      if (value === 'yes') enable();
      else if (active) { try { window.ym(id, 'destruct'); } finally { location.reload(); } }
    });
    box.append(button);
  }
  box.hidden = choice === 'yes' || choice === 'no';
  document.body.append(box);
  settings.addEventListener('click', () => {
    box.hidden = false;
    box.querySelector('button').focus();
  });
  const sync = () => {
    if (active) {
      try { if (localStorage.getItem(key) !== 'yes') location.reload(); } catch { /* storage disabled */ }
    }
  };
  window.addEventListener('storage', e => { if (!e.key || e.key === key) sync(); });
  window.addEventListener('pageshow', e => { if (e.persisted) sync(); });
  if (choice === 'yes') enable();
})();
