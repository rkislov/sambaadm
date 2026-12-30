#!/usr/bin/env python3
"""Build the static site with python3 scripts/build_site.py, or verify it with --check.

Edit site_guides.py for articles, and website/index.html outside the marked
blocks for the home page. Commit the generated HTML and sitemap together.
GitHub Pages serves the contents of website/ at /sambaadm/ without a build.
"""
import argparse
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
ALT = f"""  <link rel="alternate" hreflang="ru" href="{BASE}">
  <link rel="alternate" hreflang="en" href="{BASE}en/">
  <link rel="alternate" hreflang="x-default" href="{BASE}">"""


def dimensions(name):
    with (OUT / "assets" / name).open("rb") as f:
        return struct.unpack(">II", f.read(24)[16:])


def header(english=False):
    links = ([("#overview", "Features"), ("#setup", "Installation"), ("../#screenshots", "Screenshots"),
              ("../", "Русский")] if english else
             [("../#guides", "Руководства"), ("../#screenshots", "Интерфейс"),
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
  <link rel="icon" type="image/svg+xml" href="../favicon.svg">
  <link rel="stylesheet" href="../styles.css?v=site-1">
  <meta property="og:type" content="{'website' if english else 'article'}">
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


def validate_links(pages):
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
            elif not (OUT / path).is_file():
                raise ValueError(f"{route} links to missing file {href}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    pages = {key + "/": article(key, guide) for key, guide in GUIDES.items()}
    pages["en/"] = english_page()
    home = (OUT / "index.html").read_text()
    home = replace_block(home, "languages", ALT)
    home = replace_block(home, "guides", "\n".join(card(key) for key in GUIDES))
    pages = {"": home, **pages}
    validate_links(pages)
    xml = ['<?xml version="1.0" encoding="UTF-8"?>',
           '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"',
           '        xmlns:image="http://www.google.com/schemas/sitemap-image/1.1">']
    files = {}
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
