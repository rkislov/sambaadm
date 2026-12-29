(() => {
  'use strict';
  const meta = document.querySelector('meta[name=preferences]'),
    main = document.querySelector('main');
  if (!meta?.content || !main) return;
  const ru = document.documentElement.lang !== 'en',
    t = (a, b) => (ru ? a : b);
  const key = 'sambaadm.ui.' + meta.content;
  let prefs = {};
  try {
    prefs = JSON.parse(localStorage.getItem(key)) || {};
  } catch {}
  const save = () => {
    try {
      localStorage.setItem(key, JSON.stringify(prefs));
    } catch {}
  };
  const el = (tag, text = '') => {
    const x = document.createElement(tag);
    x.textContent = text;
    return x;
  };
  const toggle = (label, enabled, onchange) => {
    const l = el('label', label),
      input = el('input');
    input.type = 'checkbox';
    input.checked = enabled;
    input.onchange = () => {
      onchange(input.checked);
      save();
    };
    l.prepend(input);
    return l;
  };
  const dark = (v) => {
    document.documentElement.classList.toggle('night', !!v);
    prefs.dark = !!v;
  };
  dark(prefs.dark);
  const box = el('details'),
    panel = el('div'),
    links = el('div');
  box.className = 'my-settings';
  box.append(el('summary', t('Мой вид', 'My view')), panel);
  panel.append(toggle(t('Тёмная тема', 'Dark theme'), prefs.dark, dark));
  const home = main.classList.contains('dashboard-home');
  if (home) {
    prefs.hidden = prefs.hidden || {};
    const choices = [
      ['dashboard-services', t('Службы', 'Services')],
      ['domain-dashboard', t('Сводка', 'Summary')],
      ['dashboard-security', t('Безопасность', 'Security')],
      ['dashboard-domain-details', t('Диагностика', 'Diagnostics')],
    ].filter(([id]) => document.getElementById(id)?.parentNode === main);
    const order = Array.isArray(prefs.order) ? prefs.order : [];
    const rank = id => order.includes(id) ? order.indexOf(id) : order.length;
    choices.sort(([a],[b]) => rank(a)-rank(b));
    const list = el('div');
    list.className = 'arrange-widgets';
    panel.append(list);
    function arrange() {
      const rows = [...list.children];
      prefs.order = rows.map(row => row.dataset.widget);
      rows.forEach((row,i) => {
        main.append(document.getElementById(row.dataset.widget));
        row.children[1].disabled = !i;
        row.children[2].disabled = i === rows.length-1;
      });
      save();
    }
    let dragged;
    for (const [id, title] of choices) {
      const n = document.getElementById(id);
      n.classList.toggle('widget-hidden', !!prefs.hidden[id]);
      const row = el('div');
      row.dataset.widget = id;
      row.draggable = true;
      row.ondragstart = e => {
        dragged = row;
        e.dataTransfer.setData('text/plain',id);
      };
      row.ondragend = () => { dragged = null; };
      row.ondragover = e => { if (dragged) e.preventDefault(); };
      row.ondrop = e => {
        if (!dragged || dragged === row) return;
        e.preventDefault();
        if (dragged.compareDocumentPosition(row) & Node.DOCUMENT_POSITION_FOLLOWING) row.after(dragged);
        else row.before(dragged);
        arrange();
      };
      const move = up => {
        const b = el('button',up ? '↑' : '↓');
        b.type = 'button';
        b.title = title + ' · ' + (up ? t('Выше','Move up') : t('Ниже','Move down'));
        b.setAttribute('aria-label',b.title);
        b.onclick = () => {
          if (up) row.previousElementSibling?.before(row);
          else row.nextElementSibling?.after(row);
          arrange();
          (b.disabled ? row.children[up ? 2 : 1] : b).focus();
        };
        return b;
      };
      list.append(row);
      row.append(
        toggle(title, !prefs.hidden[id], (v) => {
          prefs.hidden[id] = !v;
          n.classList.toggle('widget-hidden', !v);
        }), move(true), move(false),
      );
    }
    arrange();
  }
  const safeURL = (s) => {
    try {
      const u = new URL(s, location.origin);
      return (
        u.origin === location.origin &&
        u.protocol === location.protocol &&
        /^\/(?!\/)/.test(s) &&
        !/^\/(api|logout|auth|login)\b/.test(u.pathname)
      );
    } catch {
      return false;
    }
  };
  const path = () => {
    const p = new URLSearchParams();
    for (const k of ['object', 'node', 'login']) {
      const v = new URL(location.href).searchParams.get(k);
      if (v) p.set(k, v);
    }
    return location.pathname + (p.size ? '?' + p : '');
  };
  const current = path();
  if (!safeURL(current)) return;
  const title =
    new URL(location.href).searchParams.get('object') ||
    new URL(location.href).searchParams.get('login') ||
    document.title.split(' · ')[0];
  for (const k of ['favorites', 'recent'])
    prefs[k] = Array.isArray(prefs[k])
      ? prefs[k].filter((i) => typeof i?.url === 'string' && safeURL(i.url)).slice(0, 30)
      : [];
  prefs.recent = [{ title, url: current }, ...prefs.recent.filter((i) => i.url !== current)].slice(0, 8);
  save();
  function render() {
    links.replaceChildren();
    for (const [label, items] of [
      [t('Избранное', 'Favourites'), prefs.favorites],
      [t('Недавно открыты', 'Recently viewed'), prefs.recent],
    ]) {
      if (!items.length) continue;
      links.append(el('strong', label));
      for (const item of items) {
        const a = el('a', item.title);
        a.href = item.url;
        links.append(a);
      }
    }
  }
  const pin = toggle(
    t('В избранном', 'Favourite'),
    prefs.favorites.some((i) => i.url === current),
    (v) => {
      prefs.favorites = prefs.favorites.filter((i) => i.url !== current);
      if (v) prefs.favorites.unshift({ url: current, title });
      render();
    },
  );
  const clear = el('button', t('Очистить историю', 'Clear history'));
  clear.type = 'button';
  clear.onclick = () => {
    prefs.recent = [];
    save();
    render();
  };
  panel.append(pin, links, clear);
  render();
  main.prepend(box);
})();
