#!/usr/bin/env python3
"""Build the static site with python3 scripts/build_site.py, or verify it with --check.

Edit site_guides.py for articles, and website/index.html outside the marked
blocks for the home page. Commit the generated HTML and sitemap together.
GitHub Pages serves the contents of website/ at /sambaadm/ without a build.
"""
import argparse
from datetime import datetime, timezone
from email.utils import format_datetime
from itertools import groupby
import json
import re
import struct
from html import escape
from pathlib import Path
from urllib.parse import urljoin

from site_guides import GUIDES

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "website"
BASE = "https://rkislov.github.io/sambaadm/"
REPO = "https://github.com/rkislov/sambaadm"
ASSETS = BASE + "assets/"
DOC = REPO + "/blob/main/docs/"
DOWNLOAD = REPO + "/releases/latest"
# Public values only. Keep the optional analytics module out of pages until provisioned.
COUNTER_ID = 116458912
YANDEX_VERIFICATION = None
ALT = f"""  <link rel="alternate" hreflang="ru" href="{BASE}">
  <link rel="alternate" hreflang="en" href="{BASE}en/">
  <link rel="alternate" hreflang="x-default" href="{BASE}">"""


def dimensions(name):
    with (OUT / "assets" / name).open("rb") as f:
        return struct.unpack(">II", f.read(24)[16:])


def header(english=False):
    links = ([("#overview", "Features"), ("#setup", "Installation"), ("../news/", "News (RU)"),
              ("../", "Русский")] if english else
             [("../#guides", "Руководства"), ("../#screenshots", "Интерфейс"), ("../news/", "Новости"),
              ("../alt-linux/", "Установка"), ("../en/", "EN")])
    nav = "".join(f'<a href="{href}">{label}</a>' for href, label in links)
    return f"""  <header class="top">
    <div class="shell nav">
      <a href="{'./' if english else '../'}" class="brand"><span class="mark" aria-hidden="true"><i></i><i></i><i></i><i></i></span>sambaadm</a>
      <nav aria-label="{'Navigation' if english else 'Разделы сайта'}">{nav}</nav>
      <a class="button small" href="{DOWNLOAD}">{'Download' if english else 'Скачать'} ↗</a>
    </div>
  </header>"""


def document(slug, title, description, photo, alt, data, body):
    english = slug == "en"
    url = BASE + slug + "/"
    width, height = dimensions(photo)
    img = ASSETS + photo
    return f"""<!doctype html>
<html lang="{'en' if english else 'ru'}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{escape(title)}</title>
  <meta name="description" content="{escape(description)}">
  <meta name="robots" content="index, follow, max-image-preview:large">
  <link rel="canonical" href="{url}">
{ALT if english else ''}
  <link rel="alternate" type="application/rss+xml" title="sambaadm RSS" href="../feed.xml">
  <link rel="icon" type="image/svg+xml" href="../favicon.svg">
  <link rel="stylesheet" href="../styles.css?v=site-2">
  <meta property="og:type" content="{'website' if english or slug == 'news' else 'article'}">
  <meta property="og:locale" content="{'en_US' if english else 'ru_RU'}">
  <meta property="og:site_name" content="sambaadm">
  <meta property="og:url" content="{url}">
  <meta property="og:title" content="{escape(title)}">
  <meta property="og:description" content="{escape(description)}">
  <meta property="og:image" content="{img}">
  <meta property="og:image:width" content="{width}">
  <meta property="og:image:height" content="{height}">
  <meta property="og:image:alt" content="{escape(alt)}">
  <meta name="twitter:card" content="summary_large_image">
  <meta name="twitter:title" content="{escape(title)}">
  <meta name="twitter:description" content="{escape(description)}">
  <meta name="twitter:image" content="{img}">
  <meta name="twitter:image:alt" content="{escape(alt)}">
  <script type="application/ld+json">
{json.dumps(data, ensure_ascii=False, indent=2)}
  </script>
</head>
<body>
{header(english)}
{body}
  <footer class="shell footer"><a class="brand" href="../">sambaadm</a>
    <a href="{REPO}">GitHub ↗</a><a href="{DOC}README.md">{'Documentation (RU)' if english else 'Документация'}</a>
    <a href="../sitemap.xml">{'XML sitemap' if english else 'Карта сайта XML'}</a>
    <a href="{REPO}/blob/main/LICENSE">Apache 2.0</a></footer>
</body>
</html>
"""


def card(slug, prefix=""):
    guide = GUIDES[slug]
    return f"""<a class="guide-card" href="{prefix}{slug}/">
          <span class="category">{guide['category']}<span aria-hidden="true">↗</span></span>
          <strong>{guide['short']}</strong><span>{guide['description']}</span>
        </a>"""


def reference(label, target):
    if target.startswith("deploy/"):
        path = ROOT / target
        href = f"https://raw.githubusercontent.com/rkislov/sambaadm/main/{target}"
    else:
        stem, sep, fragment = target.partition("#")
        path = ROOT / "docs" / (stem + ".md")
        href = DOC + path.name + sep + fragment
    if not path.is_file():
        raise FileNotFoundError(path)
    return f'<a href="{href}">{label} <span aria-hidden="true">↗</span></a>'


def article(slug, guide):
    title, description = guide["title"], guide["description"]
    photo, caption = guide["figure"]
    photo += ".png"
    width, height = dimensions(photo)
    url = BASE + slug + "/"
    data = {"@context": "https://schema.org", "@graph": [
        {"@type": "TechArticle", "headline": title, "description": description,
         "url": url, "inLanguage": "ru", "image": ASSETS + photo,
         "author": {"@type": "Organization", "name": "sambaadm", "url": BASE}},
        {"@type": "BreadcrumbList", "itemListElement": [
            {"@type": "ListItem", "position": 1, "name": "sambaadm", "item": BASE},
            {"@type": "ListItem", "position": 2, "name": guide["short"], "item": url}]}]}
    toc, sections = [], []
    for i, (heading, text) in enumerate(guide["steps"], 1):
        toc.append(f'<li><a href="#step-{i}">{heading}</a></li>')
        sections.append(f'<section id="step-{i}"><h2>{heading}</h2><p>{text}</p></section>')
    resources = "\n".join(reference(*item) for item in guide["docs"])
    related = "\n".join(card(key, "../") for key in guide["related"])
    body = f"""  <main>
    <article>
      <div class="intro">
        <div class="shell lead">
          <div>
            <nav class="crumb" aria-label="Навигация по сайту"><a href="../">sambaadm</a> / <a href="../#guides">Руководства</a></nav>
            <h1>{title}</h1>
            <p>{description}</p>
            <a class="button" href="#step-1">К инструкции ↓</a>
          </div>
          <figure class="sample">
            <a href="../assets/{photo}"><img src="../assets/{photo}" alt="{caption}" width="{width}" height="{height}" fetchpriority="high"></a>
            <figcaption>{caption} <a href="../assets/{photo}">Увеличить ↗</a></figcaption>
          </figure>
        </div>
      </div>
      <div class="shell reading">
        <aside>
          <nav aria-label="Содержание"><strong>В этой инструкции</strong><ol>{''.join(toc)}</ol></nav>
          <div class="sources"><strong>Материалы</strong>{resources}</div>
        </aside>
        <div class="prose">
          {''.join(sections)}
          <section class="answer"><h2>{guide['question']}</h2><p>{guide['answer']}</p></section>
        </div>
      </div>
    </article>
    <section class="related"><div class="shell">
      <h2>Другие руководства</h2><div class="guide-grid">{related}</div>
      <a class="secondary" href="../#guides">Все руководства →</a>
    </div></section>
  </main>"""
    return document(slug, title + " | sambaadm", description, photo, caption, data, body)


def english_page():
    title = "sambaadm — Samba Active Directory management for Linux"
    description = "Manage Samba AD users, DNS, Group Policy and replication from a browser. Install the open-source console on ALT Linux and monitor your domain with Grafana or Zabbix."
    caption = "Domain controller health in the Russian-language sambaadm console"
    photo = "domain-dashboard.png"
    width, height = dimensions(photo)
    data = {"@context": "https://schema.org", "@type": "SoftwareApplication",
            "name": "sambaadm", "description": description, "url": BASE + "en/",
            "applicationCategory": "UtilitiesApplication", "operatingSystem": "ALT Linux",
            "license": "https://www.apache.org/licenses/LICENSE-2.0", "downloadUrl": DOWNLOAD,
            "offers": {"@type": "Offer", "price": "0", "priceCurrency": "RUB"}}
    body = f"""  <main>
    <div class="intro">
      <div class="shell lead">
        <div><span class="category">Open source · Apache 2.0</span>
          <h1>Manage Samba AD <em>from Linux</em></h1>
          <p>{description}</p>
          <a class="button" href="{DOWNLOAD}">Download sambaadm ↗</a>
        </div>
        <figure class="sample"><a href="../assets/{photo}"><img src="../assets/{photo}" alt="{caption}" width="{width}" height="{height}" fetchpriority="high"></a>
          <figcaption>{caption}</figcaption></figure>
      </div>
    </div>
    <section class="shell related" id="overview">
      <h2>Everyday directory administration</h2>
      <div class="features">
        <article><h3>Accounts and access</h3><p>Find locked accounts, check password expiry, review group membership and investigate failed logins across controllers.</p></article>
        <article><h3>Policy and replication</h3><p>Compare supported ADMX settings, inspect OU links, check SYSVOL consistency and review inbound DRS replication by partner.</p></article>
        <article><h3>Monitoring and alerts</h3><p>Export metrics to Prometheus or Zabbix. Use the Grafana dashboard to track DNS, Kerberos, LDAP and certificate expiry.</p></article>
      </div>
    </section>
    <section id="setup" class="install"><div class="shell install-inner">
      <div><h2>Install on ALT Linux p10 or p11</h2>
        <p>Choose the x86_64 or aarch64 installation bundle for your server. Verify its checksum against the signed release manifest. Extract it and run <code>sh setup-alt.sh server --check</code> to preview the server installation.</p>
        <p>The web console and detailed guides are in Russian. You can also automate tasks with the CLI and REST API.</p>
        <a class="button" href="{REPO}">View source on GitHub ↗</a>
      </div>
      <div class="docs">
        {reference("Installation guide (RU)", "alt-install")}
        {reference("Grafana dashboard (JSON)", "deploy/monitoring/grafana.json")}
        {reference("Zabbix template (JSON)", "deploy/monitoring/zabbix.json")}
        <a href="../#guides">All guides (RU) <span>→</span></a>
      </div>
    </div></section>
  </main>"""
    return document("en", title, description, photo, caption, data, body)


def replace_block(html, marker, content):
    start, end = f"<!-- {marker} -->", f"<!-- /{marker} -->"
    before, _, rest = html.partition(start)
    _, sep, after = rest.partition(end)
    if not sep:
        raise ValueError(f"Missing {marker} markers in website/index.html")
    return before + start + "\n" + content + "\n" + end + after


def load_releases():
    # Keep one row per public release: tag, GitHub published_at (UTC), short headline.
    rows = []
    tags = set()
    for line in Path(__file__).with_name("site_releases.tsv").read_text().splitlines():
        tag, date, title = line.split("\t")
        if tag in tags or not re.fullmatch(r"(?:caja-)?v\d+\.\d+\.\d+", tag) or not title:
            raise ValueError(f"Bad release entry: {line}")
        tags.add(tag)
        when = datetime.strptime(date, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        rows.append((tag, when, title))
    return sorted(rows, key=lambda row: row[1], reverse=True)


def release_link(tag):
    return REPO + "/releases/tag/" + tag


def feed(rows):
    items = []
    for tag, date, title in rows:
        href = release_link(tag)
        items.append(f"""    <item>
      <title>{tag} · {escape(title)}</title>
      <link>{href}</link>
      <guid>{href}</guid>
      <pubDate>{format_datetime(date, usegmt=True)}</pubDate>
    </item>""")
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">
  <channel>
    <title>sambaadm · Выпуски</title>
    <description>Публикации sambaadm и плагина Caja на GitHub</description>
    <link>{BASE}news/</link>
    <language>ru</language>
    <atom:link href="{BASE}feed.xml" rel="self" type="application/rss+xml"/>
{chr(10).join(items)}
  </channel>
</rss>
"""


def news_page(rows):
    title = "Новости и история выпусков sambaadm"
    description = "Новые возможности sambaadm для Альт Linux, история версий панели и плагина Caja, ссылки на пакеты и примечания к обновлениям."
    months = "Январь Февраль Март Апрель Май Июнь Июль Август Сентябрь Октябрь Ноябрь Декабрь".split()
    archive, links = [], []
    for (year, month), group in groupby(rows, key=lambda r: (r[1].year, r[1].month)):
        heading = f"{months[month-1]} {year}"
        anchor = f"releases-{year}-{month:02}"
        links.append(f'<a href="#{anchor}">{heading}</a>')
        archive.append(f'<section id="{anchor}"><h3>{heading}</h3><ul>')
        for tag, date, label in group:
            archive.append(f"""<li id="{tag}"><a href="{release_link(tag)}">
        <time datetime="{date.date()}">{date:%d.%m.%Y}</time><b>{tag}</b>
        <span>{escape(label)}</span><span aria-hidden="true">↗</span></a></li>""")
        archive.append("</ul></section>")
    latest, _, label = next(row for row in rows if row[0].startswith("v"))
    body = f"""  <main>
    <div class="intro">
      <div class="shell lead">
        <div>
          <a class="secondary" href="../">← На главную</a>
          <h1>Новости и выпуски <em>sambaadm</em></h1>
          <p>Последняя версия в архиве · {latest}<br>{escape(label)}</p>
          <div class="hero-actions"><a class="button" href="{release_link(latest)}">Скачать {latest} ↗</a>
            <a class="secondary" href="../feed.xml">Подписаться на RSS</a></div>
        </div>
        <figure class="sample"><a href="../assets/pulse.png"><img src="../assets/pulse.png" alt="Матрица репликации на двух контроллерах" width="1320" height="1855" fetchpriority="high"></a>
          <figcaption>Состояние репликации в демонстрационном домене <a href="../#screenshots">Галерея →</a></figcaption></figure>
      </div>
    </div>
    <section class="shell related">
      <h2>Новости проекта</h2>
      <div class="guide-grid">
        <a class="guide-card" href="../#guides"><span class="category">Сайт · 30.12.2026</span>
          <strong>Восемь руководств для администратора</strong>
          <span>На сайте появились инструкции по установке, аудиту, мониторингу, политикам и восстановлению. Для англоязычных коллег добавили обзор проекта.</span></a>
        <a class="guide-card" href="{release_link('v0.73.0')}"><span class="category">v0.73.0 · 30.12.2026</span>
          <strong>Где задерживается групповая политика?</strong>
          <span>В матрице DRS видны проблемные связи. Наблюдение за версией GPO показывает, когда одно и то же изменение стало видно на разных контроллерах.</span></a>
        <a class="guide-card" href="../grafana/"><span class="category">Мониторинг · 30.12.2026</span>
          <strong>Новые панели Grafana</strong>
          <span>Сравните доступность DNS, LDAP и Kerberos с давностью обмена DRS. В руководстве есть шаблон дашборда и задание для Prometheus.</span></a>
      </div>
    </section>
    <section id="history" class="shell history">
      <div class="section-head"><h2>История версий</h2>
        <p>В архиве {len(rows)} публикаций. Даты указаны по UTC. Выберите строку, чтобы открыть описание и файлы выпуска на GitHub.</p></div>
      <nav aria-label="Выпуски по месяцам">{''.join(links)}</nav>
      {chr(10).join(archive)}
    </section>
  </main>"""
    data = {"@context": "https://schema.org", "@type": "CollectionPage", "name": title,
            "description": description, "url": BASE + "news/", "inLanguage": "ru",
            "mainEntity": {"@type": "ItemList", "numberOfItems": len(rows),
                           "itemListElement": [{"@type": "ListItem", "position": i,
                                                "url": release_link(row[0]), "name": row[0]}
                                               for i, row in enumerate(rows, 1)]}}
    return document("news", title, description, "pulse.png", "Матрица репликации Samba AD", data, body)


def validate_links(pages, files):
    for route, html in pages.items():
        for href in re.findall(r'(?:href|src)="([^"]+)"', html):
            url = urljoin(BASE + route, href)
            if not url.startswith(BASE):
                continue
            path, _, anchor = url[len(BASE):].partition("#")
            path = path.split("?")[0]
            if path in pages:
                if anchor and f'id="{anchor}"' not in pages[path]:
                    raise ValueError(f"{route} links to missing section {href}")
            elif OUT / path not in files and not (OUT / path).is_file():
                raise ValueError(f"{route} links to missing file {href}")


def integrations(route, html):
    prefix = "../" if route else ""
    tags = []
    if not route and YANDEX_VERIFICATION is not None:
        if not re.fullmatch(r"[a-zA-Z0-9_-]+", YANDEX_VERIFICATION):
            raise ValueError("Invalid Yandex Webmaster verification code")
        tags.append(f'  <meta name="yandex-verification" content="{YANDEX_VERIFICATION}">')
    if COUNTER_ID is not None:
        if type(COUNTER_ID) is not int or COUNTER_ID <= 0:
            raise ValueError("Invalid Yandex Metrica counter number")
        tags.append(f'  <link rel="stylesheet" href="{prefix}analytics.css">')
        tags.append(f'  <script defer src="{prefix}analytics.js" data-counter="{COUNTER_ID}"></script>')
    if not route:
        return replace_block(html, "services", "\n".join(tags))
    return html.replace("</head>", "\n".join(tags) + "\n</head>") if tags else html


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    pages = {key + "/": article(key, guide) for key, guide in GUIDES.items()}
    pages["en/"] = english_page()
    rows = load_releases()
    pages["news/"] = news_page(rows)
    home = (OUT / "index.html").read_text()
    home = replace_block(home, "languages", ALT)
    home = replace_block(home, "guides", "\n".join(card(key) for key in GUIDES))
    pages = {"": home, **pages}
    pages = {route: integrations(route, html) for route, html in pages.items()}
    files = {OUT / "feed.xml": feed(rows),
             OUT / "sitemap.txt": "".join(BASE + path + "\n" for path in pages)}
    if COUNTER_ID is not None:
        for ext in ["js", "css"]:
            files[OUT / ("analytics." + ext)] = Path(__file__).with_name("site_analytics." + ext).read_text()
    validate_links(pages, files)
    xml = ['<?xml version="1.0" encoding="UTF-8"?>',
           '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"',
           '        xmlns:image="http://www.google.com/schemas/sitemap-image/1.1">']
    for route, html in pages.items():
        page_url = BASE + route
        if html.count("<h1>") != 1 or f'rel="canonical" href="{page_url}"' not in html:
            raise ValueError(page_url)
        files[OUT / route / "index.html"] = html
        xml.extend(["  <url>", f"    <loc>{page_url}</loc>"])
        for src in dict.fromkeys(re.findall(r'<img src="([^"]+)"', html)):
            img = urljoin(page_url, src)
            if not img.startswith(ASSETS) or not (OUT / img[len(BASE):]).is_file():
                raise FileNotFoundError(img)
            xml.append(f"    <image:image><image:loc>{img}</image:loc></image:image>")
        xml.append("  </url>")
    files[OUT / "sitemap.xml"] = "\n".join(xml + ["</urlset>", ""])
    stale = []
    for path, content in files.items():
        if path.exists() and path.read_text() == content:
            continue
        if args.check:
            stale.append(str(path.relative_to(ROOT)))
        else:
            path.parent.mkdir(exist_ok=True)
            path.write_text(content)
    if stale:
        raise SystemExit("Run python3 scripts/build_site.py to update " + ", ".join(stale))
    print(f"{len(pages)} pages and sitemap ready")


if __name__ == "__main__":
    main()
