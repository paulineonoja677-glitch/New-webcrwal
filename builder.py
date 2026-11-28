"""
Koma Site Builder - core engine (no AI key needed, fully rule based).

Input : a website URL + the business name exactly as registered in Koma
Output: website.zip  (restyled site, accepted by Koma's website upload)
        memory.json  (public_profile JSON, accepted by Koma's memory upload)
        report.txt   (what was found, what was filled with "Not specified")

Every rule enforced here was read from the live koma-backend worker:
  ZIP    : .zip, <=15 MB, <=150 entries, <=24 MB unpacked, index.html at top level,
           allowed types only (html htm css js json svg png jpg jpeg webp gif ico woff woff2 txt xml),
           safe paths, no duplicates (case-insensitive), no symlinks/encryption, valid CRCs.
  JSON   : {"public_profile": {...}} <=100,000 chars; business_name must match the registered name;
           about/contact/areas/services/properties/faqs required; every property needs
           id,title,location,price,bedrooms,description; property ids must equal the
           data-pid attributes in the ZIP's html files, in both directions.
  SERVING: Koma serves the site under /s/<slug>/ and injects <base href> and the call widget
           itself, so pages use relative links only and never include their own widget/<base>.
"""
import hashlib
import html as htmlmod
import io
import ipaddress
import json
import os
import re
import socket
import time
import zipfile
from urllib import robotparser
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36 KomaSiteBuilder/1.1"
ALLOW_PRIVATE = os.environ.get("ALLOW_PRIVATE") == "1"  # tests only
MAX_PAGES = 15
MAX_IMAGES = 80
MAX_IMG_BYTES = 3_000_000
MAX_TOTAL_IMG = 12_000_000
MAX_HTML_BYTES = 2_000_000
MAX_PROPS = 24
TIME_BUDGET = 80  # seconds for the whole build

ALLOWED_EXT = {"html", "htm", "css", "js", "json", "svg", "png", "jpg", "jpeg",
               "webp", "gif", "ico", "woff", "woff2", "txt", "xml"}


# ----------------------------------------------------------------- helpers
def norm(s):
    return re.sub(r"\s+", " ", s or "").strip()


def slugify(s, n=40):
    s = re.sub(r"[^a-z0-9]+", "-", (s or "").lower()).strip("-")
    return s[:n].strip("-") or "item"


def esc(s):
    return htmlmod.escape(str(s), quote=True)


def clip(s, n):
    s = norm(s)
    return s if len(s) <= n else s[: n - 1].rstrip() + "\u2026"


def host_ok(host):
    if ALLOW_PRIVATE:
        return True
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False
    for info in infos:
        try:
            if not ipaddress.ip_address(info[4][0]).is_global:
                return False
        except ValueError:
            return False
    return True


def nh(host):
    return (host or "").lower().removeprefix("www.")


def norm_url(u):
    p = urlparse(u)
    path = p.path or "/"
    if len(path) > 1:
        path = path.rstrip("/")
    return f"{p.scheme}://{p.netloc.lower()}{path}"


# ----------------------------------------------------------------- fetching
class Fetcher:
    """SSRF-safe fetcher: public hosts only, ports 80/443, manual redirects, size caps."""

    def __init__(self, deadline):
        self.s = requests.Session()
        self.s.headers.update({"User-Agent": UA, "Accept": "text/html,application/xhtml+xml,image/avif,image/webp,image/*;q=0.8,*/*;q=0.5",
                               "Accept-Language": "en-US,en;q=0.9"})
        self.deadline = deadline
        self.err = ""

    def get(self, url, max_bytes, accept=None):
        for _ in range(6):
            if time.time() > self.deadline:
                self.err = "ran out of time"
                return None
            p = urlparse(url)
            if p.scheme not in ("http", "https") or not p.hostname:
                self.err = "that is not a valid web address"
                return None
            if p.port not in (None, 80, 443) and not ALLOW_PRIVATE:
                self.err = "only ports 80 and 443 are allowed"
                return None
            if not host_ok(p.hostname):
                self.err = f"the address {p.hostname} could not be found, or points to a private network"
                return None
            try:
                r = self.s.get(url, timeout=10, stream=True, allow_redirects=False)
            except requests.RequestException as e:
                self.err = f"connection failed ({type(e).__name__})"
                return None
            if r.status_code in (301, 302, 303, 307, 308) and r.headers.get("location"):
                url = urljoin(url, r.headers["location"])
                r.close()
                continue
            if r.status_code != 200:
                self.err = f"the website answered HTTP {r.status_code}" + (" (it is blocking automated visitors)" if r.status_code in (401, 403, 429, 503) else "")
                r.close()
                return None
            ct = r.headers.get("content-type", "").split(";")[0].strip().lower()
            if accept and not ct.startswith(accept):
                self.err = f"the page is not HTML (it returned {ct or 'unknown type'})"
                r.close()
                return None
            buf = bytearray()
            try:
                for chunk in r.iter_content(65536):
                    buf += chunk
                    if len(buf) > max_bytes:
                        self.err = "the page is too large"
                        r.close()
                        return None
            except requests.RequestException:
                return None
            return url, ct, bytes(buf)
        self.err = "too many redirects"
        return None


# ----------------------------------------------------------------- images
MAGIC = [(b"\xff\xd8\xff", "jpg"), (b"\x89PNG\r\n\x1a\n", "png"), (b"GIF87a", "gif"), (b"GIF89a", "gif")]


def sniff_ext(data):
    for sig, ext in MAGIC:
        if data.startswith(sig):
            return ext
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    return None  # svg/avif/others are skipped on purpose (svg can carry scripts)


class ImageStore:
    def __init__(self, fetcher):
        self.f = fetcher
        self.files = {}   # relpath -> bytes
        self.map = {}     # source url -> relpath or None
        self.total = 0

    def get(self, url):
        if not url or url.startswith("data:"):
            return None
        if url in self.map:
            return self.map[url]
        self.map[url] = None
        if len(self.files) >= MAX_IMAGES or self.total >= MAX_TOTAL_IMG:
            return None
        res = self.f.get(url, MAX_IMG_BYTES, accept="image/")
        if not res:
            return None
        _, _, data = res
        ext = sniff_ext(data)
        if not ext or len(data) < 1500:   # skip tracking pixels / tiny icons
            return None
        rel = f"images/{hashlib.sha1(data).hexdigest()[:12]}.{ext}"
        if rel not in self.files:
            self.files[rel] = data
            self.total += len(data)
        self.map[url] = rel
        return rel


# ----------------------------------------------------------------- crawling
SKIP_EXT = re.compile(r"\.(pdf|jpe?g|png|gif|webp|svg|zip|docx?|xlsx?|mp4|mp3|css|js|xml|ico|avif|rar)$", re.I)


class Page:
    def __init__(self, url, soup):
        self.url = url
        self.soup = soup
        self.path = urlparse(url).path or "/"
        self.file = None
        self.props = []
        self.blocks = []
        t = soup.find("title")
        self.title = clip(t.get_text() if t else "", 120)
        d = soup.find("meta", attrs={"name": "description"}) or soup.find("meta", attrs={"property": "og:description"})
        self.desc = clip(d.get("content", "") if d else "", 300)


def crawl(start, fetcher, report):
    root = norm_url(start)
    host = nh(urlparse(root).hostname)
    rp = robotparser.RobotFileParser()
    rob = fetcher.get(f"{urlparse(root).scheme}://{urlparse(root).netloc}/robots.txt", 200_000, accept="text/")
    if rob:
        rp.parse(rob[2].decode("utf-8", "replace").splitlines())
    else:
        rp.parse([])
    queue, seen, pages = [root], {root}, []
    while queue and len(pages) < MAX_PAGES and time.time() < fetcher.deadline:
        url = queue.pop(0)
        if not rp.can_fetch(UA, url):
            report.append(f"robots.txt disallows {url} - skipped")
            fetcher.err = "the site's robots.txt asks automated tools not to read it"
            continue
        res = fetcher.get(url, MAX_HTML_BYTES, accept="text/html")
        if not res:
            continue
        final, _, data = res
        if nh(urlparse(final).hostname) != host:
            continue
        soup = BeautifulSoup(data, "lxml")
        page = Page(norm_url(final), soup)
        if any(p.url == page.url for p in pages):
            continue
        pages.append(page)
        for a in soup.find_all("a", href=True):
            href = a["href"].strip()
            if href.startswith(("mailto:", "tel:", "javascript:", "#", "sms:", "whatsapp:")):
                continue
            nu = norm_url(urljoin(final, href))
            pu = urlparse(nu)
            if pu.scheme not in ("http", "https") or nh(pu.hostname) != host:
                continue
            if SKIP_EXT.search(pu.path) or nu in seen:
                continue
            seen.add(nu)
            queue.append(nu)
    return pages


# ----------------------------------------------------------------- extraction
PRICE_RE = re.compile(
    r"(?:(?:\u20a6|NGN|USD|GBP|EUR|KSh|GH\u20b5|\$|\u00a3|\u20ac)\s?\d[\d,\.]*(?:\s?(?:million|billion|bn|[kmb])\b)?|\bN(?=\d[\d,]{3,})\d[\d,\.]*)",
    re.I)
BED_RE = re.compile(r"(\d{1,2})\s*[-\s]?(?:bed(?:room)?s?|br|bd)\b|(?:bed(?:room)?s?|beds)\s*[:\-]?\s*(\d{1,2})\b", re.I)
BATH_RE = re.compile(r"(\d{1,2})\s*[-\s]?(?:bath(?:room)?s?|ba)\b|(?:bath(?:room)?s?)\s*[:\-]?\s*(\d{1,2})\b", re.I)
PROP_HINT = re.compile(r"bed|bath|sqm|sq\s?ft|m\u00b2|duplex|apartment|bungalow|flat\b|\bland\b|plot|house|villa|terrace|detached|penthouse|listing|property|estate", re.I)
TITLE_CLS = re.compile(r"title|name|heading", re.I)
LOC_CLS = re.compile(r"location|address|area|city|neighbou?rhood|district", re.I)
PHONE_RE = re.compile(r"\+?\d[\d\s().-]{8,}\d")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
NOT_SPECIFIED = "Not specified"


def first_img_src(el):
    img = el.find("img")
    if not img:
        return ""
    for k in ("src", "data-src", "data-lazy-src", "data-original"):
        v = img.get(k)
        if v and not v.startswith("data:"):
            return v
    ss = img.get("srcset") or img.get("data-srcset")
    if ss:
        return ss.split(",")[0].strip().split(" ")[0]
    return ""


def find_cards(soup):
    cands = []
    for t in soup.find_all(["article", "li", "div", "section", "a"]):
        if t.find_parent(["nav", "footer"]):
            continue
        txt = norm(t.get_text(" "))
        if not txt or len(txt) > 900 or len(PRICE_RE.findall(txt)) != 1:
            continue
        if not (t.find("img") or t.find("a") or t.name == "a"):
            continue
        if not (t.find(re.compile(r"^h[1-6]$")) or t.find(attrs={"class": TITLE_CLS})):
            continue
        cls = " ".join(t.get("class", []) if isinstance(t.get("class"), list) else [str(t.get("class") or "")])
        if not (PROP_HINT.search(txt) or PROP_HINT.search(cls) or PROP_HINT.search(t.get("id", "") or "")):
            continue
        cands.append(t)
    ids = {id(c) for c in cands}
    return [c for c in cands if not any(id(p) in ids for p in c.parents)]


def card_to_prop(card, page_url):
    txt = norm(card.get_text(" "))
    h = card.find(re.compile(r"^h[1-6]$")) or card.find(attrs={"class": TITLE_CLS})
    title = clip(h.get_text(), 120) if h else ""
    if not title:
        a = card.find("a")
        title = clip(a.get_text(), 120) if a else ""
    if not title:
        return None
    price = PRICE_RE.search(txt).group(0).strip().rstrip(".,")
    m = BED_RE.search(txt)
    beds = (m.group(1) or m.group(2)) if m else None
    m = BATH_RE.search(txt)
    baths = (m.group(1) or m.group(2)) if m else None
    loc = ""
    le = card.find(attrs={"class": LOC_CLS})
    if le:
        loc = clip(le.get_text(), 100)
    if not loc:
        for seg in [norm(x) for x in card.get_text("|").split("|")]:
            if 4 < len(seg) < 80 and "," in seg and not PRICE_RE.search(seg) and seg != title:
                loc = seg
                break
    desc = ""
    for p in sorted(card.find_all("p"), key=lambda x: -len(x.get_text())):
        t = norm(p.get_text())
        if len(t) > 25:
            desc = clip(t, 500)
            break
    if not desc:
        desc = clip(txt.replace(title, "").replace(price, ""), 300) or title
    a = card.find("a", href=True) if card.name != "a" else card
    link = urljoin(page_url, a["href"]) if a and a.get("href") else ""
    return {
        "title": title, "price": price, "location": loc or NOT_SPECIFIED,
        "bedrooms": beds or NOT_SPECIFIED, "bathrooms": baths, "description": desc or title,
        "image_src": urljoin(page_url, first_img_src(card)) if first_img_src(card) else "", "link": link,
    }


def jsonld_props(soup, page_url):
    out = []

    def walk(node):
        if isinstance(node, list):
            for x in node:
                walk(x)
        elif isinstance(node, dict):
            walk(node.get("@graph", []))
            t = node.get("@type")
            t = " ".join(t) if isinstance(t, list) else str(t or "")
            if re.search(r"RealEstateListing|Residence|House|Apartment|Accommodation|Product|Offer", t):
                offers = node.get("offers") if isinstance(node.get("offers"), dict) else {}
                price = offers.get("price") or node.get("price")
                cur = offers.get("priceCurrency") or node.get("priceCurrency") or ""
                name = node.get("name")
                if price and name:
                    addr = node.get("address")
                    if isinstance(addr, dict):
                        addr = ", ".join(str(addr.get(k)) for k in ("streetAddress", "addressLocality", "addressRegion") if addr.get(k))
                    img = node.get("image")
                    img = img[0] if isinstance(img, list) and img else img
                    img = img.get("url") if isinstance(img, dict) else img
                    out.append({
                        "title": clip(name, 120), "price": f"{cur} {price}".strip(),
                        "location": clip(addr or "", 100) or NOT_SPECIFIED,
                        "bedrooms": str(node.get("numberOfBedrooms") or node.get("numberOfRooms") or NOT_SPECIFIED),
                        "bathrooms": str(node["numberOfBathroomsTotal"]) if node.get("numberOfBathroomsTotal") else None,
                        "description": clip(node.get("description") or name, 500),
                        "image_src": urljoin(page_url, img) if isinstance(img, str) and img else "",
                        "link": urljoin(page_url, node.get("url", "")) if node.get("url") else "",
                    })

    for s in soup.find_all("script", type="application/ld+json"):
        try:
            walk(json.loads(s.string or s.get_text() or ""))
        except (ValueError, TypeError):
            continue
    return out


def price_num(s):
    m = re.search(r"(\d[\d,]*\.?\d*)\s*(million|billion|bn|k|m|b)?", s or "", re.I)
    if not m:
        return 0
    try:
        n = float(m.group(1).replace(",", ""))
    except ValueError:
        return 0
    mult = {"k": 1e3, "m": 1e6, "million": 1e6, "b": 1e9, "bn": 1e9, "billion": 1e9}.get((m.group(2) or "").lower(), 1)
    return int(n * mult)


def extract_properties(pages):
    props, seen = [], set()
    for pg in pages:
        found = []
        for card in find_cards(pg.soup):
            p = card_to_prop(card, pg.url)
            if p:
                found.append((p, card))
        if not found:
            for p in jsonld_props(pg.soup, pg.url):
                found.append((p, None))
        for p, card in found:
            key = (p["title"].lower(), p["price"].lower())
            if key in seen or len(props) >= MAX_PROPS:
                continue
            seen.add(key)
            base = slugify(p["title"], 32)
            p["id"] = f"{base}-{hashlib.sha1('|'.join(key).encode()).hexdigest()[:4]}"
            props.append(p)
            pg.props.append(p)
        for _, card in found:
            if card is not None and card.parent is not None:
                card.decompose()
    return props


def extract_faqs(pages):
    faqs, seen = [], set()

    def add(q, a):
        q, a = norm(q), norm(a)
        if 8 < len(q) < 200 and len(a) > 10 and q.lower() not in seen and len(faqs) < 20:
            seen.add(q.lower())
            faqs.append({"question": q, "answer": clip(a, 600)})

    for pg in pages:
        for d in pg.soup.find_all("details"):
            s = d.find("summary")
            if s:
                add(s.get_text(), d.get_text(" ").replace(s.get_text(), "", 1))
        for dt in pg.soup.find_all("dt"):
            dd = dt.find_next_sibling("dd")
            if dd:
                add(dt.get_text(), dd.get_text(" "))
        for h in pg.soup.find_all(re.compile(r"^h[2-5]$")):
            if norm(h.get_text()).endswith("?"):
                sib = h.find_next_sibling(["p", "div", "ul"])
                if sib:
                    add(h.get_text(), sib.get_text(" "))
    return faqs


SERVICE_WORDS = [("buy", "Property sales"), ("sale", "Property sales"), ("rent", "Rentals"), ("lease", "Leasing"),
                 ("property management", "Property management"), ("valuation", "Property valuation"),
                 ("consult", "Consultation"), ("mortgage", "Mortgage guidance"), ("invest", "Real estate investment"),
                 ("land", "Land sales"), ("shortlet", "Short-let"), ("short-let", "Short-let"),
                 ("development", "Property development"), ("survey", "Land survey"), ("legal", "Legal documentation"),
                 ("interior", "Interior design"), ("relocation", "Relocation support")]


def extract_services(pages, nav):
    out = []

    def add(x):
        x = clip(x, 80)
        if x and x.lower() not in [o.lower() for o in out] and len(out) < 16:
            out.append(x)

    for pg in pages:
        if re.search(r"service|what-we-do|offer", pg.path, re.I):
            for h in pg.soup.find_all(["h2", "h3", "h4"]):
                t = norm(h.get_text())
                if 3 < len(t) < 60 and not t.endswith("?"):
                    add(t)
    if not out:
        for pg in pages:
            for h in pg.soup.find_all(re.compile(r"^h[2-5]$")):
                if re.search(r"\bservices?\b|what we (do|offer)|how we help", h.get_text(), re.I):
                    ul = h.find_next(["ul", "ol"])
                    if ul:
                        for li in ul.find_all("li")[:12]:
                            t = norm(li.get_text())
                            if 3 < len(t) < 70:
                                add(t)
    if not out:
        blob = " ".join([l.lower() for l, _ in nav] + [norm(h.get_text()).lower() for pg in pages for h in pg.soup.find_all(["h2", "h3"])])
        for kw, label in SERVICE_WORDS:
            if kw in blob:
                add(label)
    return out


def extract_areas(pages, props):
    out = []

    def add(x):
        x = clip(x, 60)
        if x and x != NOT_SPECIFIED and x.lower() not in [o.lower() for o in out] and len(out) < 20:
            out.append(x)

    for pg in pages:
        for h in pg.soup.find_all(re.compile(r"^h[2-5]$")):
            if re.search(r"areas?|locations?|neighbou?rhoods?|where we|we serve|we cover", h.get_text(), re.I):
                ul = h.find_next(["ul", "ol"])
                if ul and ul.find_parent() is not None:
                    for li in ul.find_all("li")[:15]:
                        t = norm(li.get_text())
                        if 2 < len(t) < 40:
                            add(t)
    for p in props:
        parts = [x.strip() for x in p["location"].split(",") if x.strip()]
        if parts and p["location"] != NOT_SPECIFIED:
            add(parts[-2] if len(parts) > 1 else parts[0])
    return out


def extract_contact(pages, url):
    c = {}
    for pg in pages:
        for a in pg.soup.find_all("a", href=True):
            h = a["href"].strip()
            if h.startswith("tel:") and "phone" not in c:
                c["phone"] = norm(h[4:])
            elif h.startswith("mailto:") and "email" not in c:
                c["email"] = h[7:].split("?")[0].strip()
            elif re.search(r"(facebook|instagram|twitter|x|linkedin|tiktok|youtube)\.com", h) and h.startswith("http"):
                c.setdefault("social", {})
                net = re.search(r"(facebook|instagram|twitter|linkedin|tiktok|youtube)", h)
                if net and net.group(1) not in c["social"]:
                    c["social"][net.group(1)] = h
            elif re.search(r"wa\.me/|api\.whatsapp\.com", h) and "whatsapp" not in c:
                c["whatsapp"] = h
        addr = pg.soup.find("address")
        if addr and "address" not in c:
            c["address"] = clip(addr.get_text(" "), 200)
        for s in pg.soup.find_all("script", type="application/ld+json"):
            try:
                d = json.loads(s.string or "")
            except (ValueError, TypeError):
                continue
            for n in (d if isinstance(d, list) else [d]):
                if isinstance(n, dict):
                    a = n.get("address")
                    if isinstance(a, dict) and "address" not in c:
                        c["address"] = ", ".join(str(a[k]) for k in ("streetAddress", "addressLocality", "addressRegion", "addressCountry") if a.get(k))
                    if n.get("telephone") and "phone" not in c:
                        c["phone"] = str(n["telephone"])
                    if n.get("email") and "email" not in c:
                        c["email"] = str(n["email"])
    if "email" not in c or "phone" not in c:
        blob = " ".join(norm(pg.soup.get_text(" ")) for pg in pages[:4])
        if "email" not in c and EMAIL_RE.search(blob):
            c["email"] = EMAIL_RE.search(blob).group(0)
        if "phone" not in c and PHONE_RE.search(blob):
            c["phone"] = norm(PHONE_RE.search(blob).group(0))
    c["website"] = url
    return c


def extract_nav(home, pages):
    by_url = {p.url: p for p in pages}
    out = []
    nav = home.soup.find("nav") or home.soup.find("header")
    if nav:
        for a in nav.find_all("a", href=True):
            u = norm_url(urljoin(home.url, a["href"]))
            label = clip(a.get_text(), 30)
            if u in by_url and label and u not in [x[1] for x in out]:
                out.append((label, u))
    return out[:8]


CLEAN_TAGS = ["script", "style", "noscript", "nav", "footer", "aside", "form", "iframe", "svg", "button",
              "select", "input", "textarea", "template", "dialog"]
JUNK_CLS = re.compile(r"cookie|consent|popup|modal|newsletter|breadcrumb|share|social|sidebar|menu|skip", re.I)


def page_blocks(pg, store):
    soup = pg.soup
    for h in soup.find_all("header"):
        if h.find("h1") is None:
            h.decompose()
        else:
            for n in h.find_all("nav"):
                n.decompose()
    for t in soup.find_all(CLEAN_TAGS):
        t.decompose()
    for t in soup.find_all(attrs={"class": JUNK_CLS}):
        if t.parent is not None:
            t.decompose()
    root = soup.find("main") or soup.find(attrs={"role": "main"}) or soup.find("article") or soup.body or soup
    blocks, taken, seen = [], set(), set()
    for el in root.find_all(["h1", "h2", "h3", "h4", "p", "ul", "ol", "img", "blockquote"]):
        if any(id(p) in taken for p in el.parents) or len(blocks) >= 80:
            continue
        n = el.name
        if n in ("h1", "h2", "h3", "h4"):
            t = clip(el.get_text(" "), 160)
            if t and t.lower() not in seen:
                seen.add(t.lower())
                blocks.append(("h" + n[1], t))
        elif n == "p":
            t = norm(el.get_text(" "))
            if len(t) >= 20 and t.lower() not in seen and not re.search(r"all rights reserved|cookie", t, re.I):
                seen.add(t.lower())
                blocks.append(("p", clip(t, 1200)))
        elif n in ("ul", "ol"):
            lis = [norm(li.get_text(" ")) for li in el.find_all("li", recursive=False)]
            lis = [x for x in lis if 2 < len(x) < 300][:14]
            only_links = all(li.find("a") and len(norm(li.get_text())) < 30 for li in el.find_all("li", recursive=False)) if lis else True
            if lis and not only_links:
                taken.add(id(el))
                blocks.append((n, lis))
        elif n == "blockquote":
            t = clip(el.get_text(" "), 400)
            if t:
                taken.add(id(el))
                blocks.append(("q", t))
        elif n == "img":
            w = el.get("width", "")
            if w.isdigit() and int(w) < 80:
                continue
            src = el.get("src") or el.get("data-src") or el.get("data-lazy-src") or ""
            if not src:
                continue
            rel = store.get(urljoin(pg.url, src))
            if rel:
                blocks.append(("img", (rel, clip(el.get("alt", ""), 120))))
    pg.blocks = blocks


# ----------------------------------------------------------------- site rendering
THEMES = {
    "estate": {"bg": "#f7f5f0", "ink": "#1b2a24", "mute": "#566158", "line": "#d9d4c7", "card": "#ffffff",
               "accent": "#1f5a43", "accent_ink": "#ffffff", "soft": "#e8efe9",
               "disp": '"Iowan Old Style","Palatino Linotype",Palatino,"Book Antiqua",Georgia,serif',
               "body": 'system-ui,-apple-system,"Segoe UI",Roboto,sans-serif', "radius": "4px"},
    "atelier": {"bg": "#ffffff", "ink": "#16181d", "mute": "#5b6270", "line": "#e3e6ec", "card": "#f6f7fa",
                "accent": "#c2410c", "accent_ink": "#ffffff", "soft": "#fdeee6",
                "disp": '"Avenir Next","Segoe UI",system-ui,sans-serif',
                "body": '"Avenir Next","Segoe UI",system-ui,sans-serif', "radius": "14px"},
    "midnight": {"bg": "#0d1117", "ink": "#e8ecf3", "mute": "#9aa6b8", "line": "#232b38", "card": "#151b25",
                 "accent": "#d4a24c", "accent_ink": "#1a1405", "soft": "#1c2230",
                 "disp": 'Georgia,"Times New Roman",serif',
                 "body": 'system-ui,-apple-system,"Segoe UI",Roboto,sans-serif', "radius": "8px"},
}

CSS = """
:root{--bg:%(bg)s;--ink:%(ink)s;--mute:%(mute)s;--line:%(line)s;--card:%(card)s;--accent:%(accent)s;--accent-ink:%(accent_ink)s;--soft:%(soft)s;--r:%(radius)s;
--disp:%(disp)s;--body:%(body)s}
*{box-sizing:border-box}html{-webkit-text-size-adjust:100%%;scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--ink);font:17px/1.65 var(--body)}
img{max-width:100%%;display:block}a{color:var(--accent)}
:focus-visible{outline:3px solid var(--accent);outline-offset:2px}
.wrap{max-width:1080px;margin:0 auto;padding:0 20px}
.skip{position:absolute;left:-999px}.skip:focus{left:12px;top:12px;background:var(--card);padding:8px 12px;z-index:50}
.top{position:sticky;top:0;z-index:20;background:var(--bg);border-bottom:1px solid var(--line)}
.top .wrap{display:flex;align-items:center;justify-content:space-between;min-height:64px;gap:16px}
.brand{font:700 21px/1.1 var(--disp);color:var(--ink);text-decoration:none;letter-spacing:.01em}
.nav{display:flex;gap:4px;flex-wrap:wrap}
.nav a{color:var(--ink);text-decoration:none;padding:8px 12px;border-radius:var(--r);font-size:15px}
.nav a:hover,.nav a[aria-current=page]{background:var(--soft)}
.nav-toggle{display:none;background:none;border:1px solid var(--line);color:var(--ink);padding:8px 12px;border-radius:var(--r);font:inherit}
@media(max-width:760px){.nav-toggle{display:block}.nav{display:none;position:absolute;left:0;right:0;top:100%%;background:var(--bg);flex-direction:column;padding:10px 20px 16px;border-bottom:1px solid var(--line)}.nav.open{display:flex}}
.hero{padding:72px 0 56px;border-bottom:1px solid var(--line)}
.hero .wrap{display:grid;grid-template-columns:1.1fr .9fr;gap:40px;align-items:center}
.hero h1{font:700 clamp(34px,5.4vw,60px)/1.06 var(--disp);margin:0 0 18px;letter-spacing:-.01em}
.hero p{color:var(--mute);font-size:19px;margin:0 0 26px;max-width:34em}
.hero img{width:100%%;aspect-ratio:4/3;object-fit:cover;border-radius:var(--r)}
@media(max-width:820px){.hero{padding:44px 0 36px}.hero .wrap{grid-template-columns:1fr}}
.btn{display:inline-block;background:var(--accent);color:var(--accent-ink);text-decoration:none;padding:12px 22px;border-radius:var(--r);font-weight:600;margin:0 10px 10px 0}
.btn.alt{background:transparent;color:var(--ink);border:1px solid var(--ink)}
section.sec{padding:56px 0;border-bottom:1px solid var(--line)}
section.sec h2,.page-head h1{font:700 clamp(26px,3.6vw,38px)/1.15 var(--disp);margin:0 0 22px}
.page-head{padding:48px 0 12px}.page-head p{color:var(--mute);margin:0;max-width:40em}
.prose{max-width:46em}.prose h2{font:700 26px/1.2 var(--disp);margin:34px 0 10px}.prose h3,.prose h4{font:700 20px/1.25 var(--disp);margin:26px 0 8px}
.prose p{margin:0 0 16px}.prose ul,.prose ol{margin:0 0 18px;padding-left:22px}.prose li{margin:4px 0}
.prose img{border-radius:var(--r);margin:22px 0;width:100%%;max-height:460px;object-fit:cover}
.prose blockquote{margin:22px 0;padding:4px 0 4px 18px;border-left:3px solid var(--accent);color:var(--mute);font-family:var(--disp);font-size:19px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(290px,1fr));gap:22px}
.prop{background:var(--card);border:1px solid var(--line);border-radius:var(--r);overflow:hidden;cursor:pointer;display:flex;flex-direction:column}
.prop img{width:100%%;aspect-ratio:3/2;object-fit:cover;background:var(--soft)}
.prop .ph{aspect-ratio:3/2;background:var(--soft)}
.prop-body{padding:16px 18px 20px}.prop h3{font:700 19px/1.25 var(--disp);margin:0 0 6px}
.price{font-weight:700;color:var(--accent);margin:0 0 8px}.meta{display:flex;flex-wrap:wrap;gap:6px 14px;color:var(--mute);font-size:14px;margin:0 0 10px}
.prop p.d{margin:0;color:var(--mute);font-size:15px}
.filter{display:flex;flex-wrap:wrap;gap:12px;margin:0 0 24px}
.filter input,.filter select{background:var(--card);color:var(--ink);border:1px solid var(--line);border-radius:var(--r);padding:10px 12px;font:inherit}
.empty{color:var(--mute);display:none;margin:12px 0}
.two{display:grid;grid-template-columns:1fr 1fr;gap:36px}@media(max-width:760px){.two{grid-template-columns:1fr}}
.chips{display:flex;flex-wrap:wrap;gap:10px;list-style:none;margin:0;padding:0}.chips li{border:1px solid var(--line);background:var(--card);padding:8px 14px;border-radius:999px;font-size:15px}
details{border-bottom:1px solid var(--line);padding:14px 0}summary{cursor:pointer;font-weight:600}details p{color:var(--mute);margin:10px 0 0}
.foot{padding:40px 0 48px;color:var(--mute);font-size:15px}.foot .wrap{display:grid;grid-template-columns:1.2fr 1fr;gap:28px}
.foot a{color:var(--mute)}.foot h2{font:700 17px var(--disp);color:var(--ink);margin:0 0 8px}.foot ul{list-style:none;padding:0;margin:0}
@media(max-width:760px){.foot .wrap{grid-template-columns:1fr}}
@media(prefers-reduced-motion:reduce){html{scroll-behavior:auto}}
"""

JS = """(function(){
var t=document.querySelector('.nav-toggle'),n=document.querySelector('.nav');
if(t&&n)t.addEventListener('click',function(){var o=n.classList.toggle('open');t.setAttribute('aria-expanded',o?'true':'false')});
var f=document.getElementById('filter');if(!f)return;
var cards=[].slice.call(document.querySelectorAll('.prop')),empty=document.querySelector('.empty'),timer=null;
function run(){
 var loc=f.elements.loc.value.trim().toLowerCase(),beds=f.elements.beds.value,max=Number(f.elements.max.value)||0,shown=0;
 cards.forEach(function(c){
  var ok=(!loc||(c.getAttribute('data-loc')||'').indexOf(loc)>-1)&&(!beds||Number(c.getAttribute('data-beds'))>=Number(beds))&&(!max||Number(c.getAttribute('data-price'))<=max);
  c.style.display=ok?'':'none';if(ok)shown++;
 });
 if(empty)empty.style.display=shown?'none':'block';
 clearTimeout(timer);
 timer=setTimeout(function(){
  var fl={};if(loc)fl.location=loc;if(beds)fl.bedrooms=beds;if(max)fl.max_price=String(max);
  if(Object.keys(fl).length&&window.KOMA&&window.KOMA.website&&window.KOMA.website.propertySearch)window.KOMA.website.propertySearch(fl);
 },1200);
}
f.addEventListener('input',run);f.addEventListener('submit',function(e){e.preventDefault();run()});
})();
"""


def render_prop(p, store_rel):
    img = f'<img src="{esc(store_rel)}" alt="{esc(p["title"])}" loading="lazy">' if store_rel else '<div class="ph"></div>'
    beds = p["bedrooms"] if p["bedrooms"] != NOT_SPECIFIED else ""
    meta = []
    if p["location"] != NOT_SPECIFIED:
        meta.append(f'<span>{esc(p["location"])}</span>')
    if beds:
        meta.append(f"<span>{esc(beds)} bed</span>")
    if p.get("bathrooms"):
        meta.append(f'<span>{esc(p["bathrooms"])} bath</span>')
    bnum = beds if str(beds).isdigit() else "0"
    return (f'<article class="prop" data-pid="{esc(p["id"])}" data-beds="{esc(bnum)}" data-price="{price_num(p["price"])}" '
            f'data-loc="{esc(p["location"].lower())}">{img}<div class="prop-body"><h3>{esc(p["title"])}</h3>'
            f'<p class="price">{esc(p["price"])}</p><p class="meta">{"".join(meta)}</p>'
            f'<p class="d">{esc(clip(p["description"], 160))}</p></div></article>')


def render_blocks(blocks, skip_first_h1=True):
    out, first = [], True
    for kind, val in blocks:
        if kind == "h1" and skip_first_h1 and first:
            first = False
            continue
        if kind == "h1":
            out.append(f"<h2>{esc(val)}</h2>")
        elif kind in ("h2", "h3", "h4"):
            out.append(f"<{kind}>{esc(val)}</{kind}>")
        elif kind == "p":
            out.append(f"<p>{esc(val)}</p>")
        elif kind in ("ul", "ol"):
            out.append(f"<{kind}>" + "".join(f"<li>{esc(x)}</li>" for x in val) + f"</{kind}>")
        elif kind == "q":
            out.append(f"<blockquote>{esc(val)}</blockquote>")
        elif kind == "img":
            out.append(f'<img src="{esc(val[0])}" alt="{esc(val[1])}" loading="lazy">')
    return "\n".join(out)


def shell(name, title, desc, nav, current, body, contact, favicon):
    navh = ""
    for l, f in nav:
        cur = ' aria-current="page"' if f == current else ""
        navh += '<a href="%s"%s>%s</a>' % (esc(f), cur, esc(l))
    foot_links = "".join(f'<li><a href="{esc(f)}">{esc(l)}</a></li>' for l, f in nav)
    ci = []
    if contact.get("phone"):
        digits = re.sub(r"[^+0-9]", "", contact["phone"])
        ci.append('<li><a href="tel:%s">%s</a></li>' % (esc(digits), esc(contact["phone"])))
    if contact.get("email"):
        ci.append(f'<li><a href="mailto:{esc(contact["email"])}">{esc(contact["email"])}</a></li>')
    if contact.get("address"):
        ci.append(f'<li>{esc(contact["address"])}</li>')
    fav = f'<link rel="icon" href="{esc(favicon)}">' if favicon else ""
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(title)} | {esc(name)}</title><meta name="description" content="{esc(clip(desc, 160))}">
{fav}<link rel="stylesheet" href="styles.css"></head><body>
<a class="skip" href="#main">Skip to content</a>
<header class="top"><div class="wrap"><a class="brand" href="index.html">{esc(name)}</a>
<button class="nav-toggle" type="button" aria-expanded="false">Menu</button><nav class="nav" aria-label="Main">{navh}</nav></div></header>
<main id="main">
{body}
</main>
<footer class="foot"><div class="wrap"><div><h2>{esc(name)}</h2><ul>{"".join(ci)}</ul></div><div><h2>Pages</h2><ul>{foot_links}</ul></div></div></footer>
<script src="site.js" defer></script></body></html>
"""


def build_site(name, url, pages, props, faqs, services, areas, contact, about, nav_src, store, theme, accent):
    th = dict(THEMES.get(theme, THEMES["estate"]))
    if accent and re.fullmatch(r"#[0-9a-fA-F]{6}", accent) and theme != "midnight":
        th["accent"] = accent
    files = {"styles.css": (CSS % th).encode(), "site.js": JS.encode()}
    home = pages[0]
    # file names
    used = {"index.html"}
    home.file = "index.html"
    for pg in pages[1:]:
        base = slugify(pg.path.strip("/").replace("/", "-"), 40)
        fn = f"{base}.html"
        i = 2
        while fn in used or fn in ("properties.html",):
            fn = f"{base}-{i}.html"
            i += 1
        used.add(fn)
        pg.file = fn
    prop_img = {p["id"]: store.get(p["image_src"]) if p["image_src"] else None for p in props}
    nav = []
    for label, u in nav_src:
        pg = next((x for x in pages if x.url == u), None)
        if pg and pg.file not in [f for _, f in nav]:
            nav.append((label, pg.file))
    if not nav:
        nav = [(clip(pg.title.split("|")[0].split("-")[0] or pg.file, 24), pg.file) for pg in pages[1:7]]
        nav.insert(0, ("Home", "index.html"))
    if "index.html" not in [f for _, f in nav]:
        nav.insert(0, ("Home", "index.html"))
    if props:
        nav.append(("Properties", "properties.html"))
    nav = nav[:9]
    favicon = None
    tagline = home.desc or about[:200]
    h1 = next((v for k, v in home.blocks if k == "h1" and len(v) < 90), name)
    hero_img = next((v[0] for k, v in home.blocks if k == "img"), None) or next((v for v in prop_img.values() if v), None)

    def grid(plist):
        return '<div class="grid">' + "".join(render_prop(p, prop_img.get(p["id"])) for p in plist) + "</div>"

    # home
    sec = []
    hero_html = f'<div><h1>{esc(h1)}</h1><p>{esc(clip(tagline, 220))}</p>'
    hero_html += ('<a class="btn" href="properties.html">View properties</a>' if props else "")
    hero_html += '<a class="btn alt" href="#contact">Contact us</a></div>'
    hero_html += f'<img src="{esc(hero_img)}" alt="">' if hero_img else ""
    sec.append(f'<section class="hero"><div class="wrap">{hero_html}</div></section>')
    if props:
        sec.append(f'<section class="sec"><div class="wrap"><h2>Featured properties</h2>{grid(props[:6])}</div></section>')
    intro = render_blocks(home.blocks)
    if intro.strip():
        sec.append(f'<section class="sec"><div class="wrap prose">{intro}</div></section>')
    if services or areas:
        left = f'<div><h2>Services</h2><ul class="chips">{"".join(f"<li>{esc(s)}</li>" for s in services)}</ul></div>' if services else ""
        right = f'<div><h2>Areas we cover</h2><ul class="chips">{"".join(f"<li>{esc(a)}</li>" for a in areas)}</ul></div>' if areas else ""
        sec.append(f'<section class="sec"><div class="wrap two">{left}{right}</div></section>')
    if faqs:
        items = "".join(f"<details><summary>{esc(f['question'])}</summary><p>{esc(f['answer'])}</p></details>" for f in faqs[:8])
        sec.append(f'<section class="sec"><div class="wrap prose"><h2>Questions we hear often</h2>{items}</div></section>')
    cl = [f"<li>{esc(k.title())}: {esc(v)}</li>" for k, v in contact.items() if k in ("phone", "email", "address") and v]
    sec.append(f'<section class="sec" id="contact"><div class="wrap prose"><h2>Contact</h2><ul>{"".join(cl) or "<li>Use the call button to speak with us.</li>"}</ul></div></section>')
    files["index.html"] = shell(name, "Home", tagline, nav, "index.html", "\n".join(sec), contact, favicon).encode()

    # inner pages
    for pg in pages[1:]:
        title = next((v for k, v in pg.blocks if k == "h1"), None) or pg.title.split("|")[0].strip() or pg.file[:-5].replace("-", " ").title()
        body = f'<div class="wrap page-head"><h1>{esc(clip(title, 90))}</h1></div><section class="sec"><div class="wrap prose">{render_blocks(pg.blocks)}</div>'
        if pg.props:
            body += f'<div class="wrap" style="margin-top:28px">{grid(pg.props)}</div>'
        body += "</section>"
        files[pg.file] = shell(name, title, pg.desc or title, nav, pg.file, body, contact, favicon).encode()

    if props:
        filt = ('<form id="filter" class="filter" aria-label="Filter properties"><input name="loc" type="search" placeholder="Location" aria-label="Location">'
                '<select name="beds" aria-label="Bedrooms"><option value="">Any bedrooms</option><option value="1">1+</option><option value="2">2+</option><option value="3">3+</option><option value="4">4+</option></select>'
                '<input name="max" type="number" min="0" placeholder="Max price" aria-label="Maximum price"></form><p class="empty">No properties match those filters.</p>')
        body = f'<div class="wrap page-head"><h1>Properties</h1><p>{len(props)} listings. Select any property to ask our agent about it.</p></div><section class="sec"><div class="wrap">{filt}{grid(props)}</div></section>'
        files["properties.html"] = shell(name, "Properties", f"Properties offered by {name}", nav, "properties.html", body, contact, favicon).encode()
    for rel, data in store.files.items():
        files[rel] = data
    return files


# ----------------------------------------------------------------- memory
def build_memory(name, url, pages, props, faqs, services, areas, contact, about):
    prof = {
        "business_name": name,
        "about": about,
        "contact": contact,
        "areas": areas,
        "services": services,
        "properties": [
            {k: v for k, v in {
                "id": p["id"], "title": p["title"], "location": p["location"], "price": p["price"],
                "bedrooms": p["bedrooms"], "description": p["description"], "bathrooms": p.get("bathrooms"),
            }.items() if v}
            for p in props
        ],
        "faqs": faqs,
        "source_website": url,
        "pages": [{"page": pg.file, "title": pg.title, "summary": clip(" ".join(v for k, v in pg.blocks if k == "p")[:600], 400)}
                  for pg in pages if pg.blocks],
    }
    mem = {"public_profile": prof}
    while len(json.dumps(mem, ensure_ascii=False)) > 90_000:     # Koma rejects >100,000 characters
        if prof["pages"]:
            prof["pages"].pop()
        elif len(prof["faqs"]) > 5:
            prof["faqs"].pop()
        else:
            for p in prof["properties"]:
                p["description"] = clip(p["description"], 120)
            break
    return mem


def make_about(name, pages):
    best = [pg for pg in pages if re.search(r"about|who-we-are|our-story|company", pg.path, re.I)]
    paras = []
    for pg in best + pages[:1]:
        paras += [v for k, v in pg.blocks if k == "p" and len(v) > 60][:4]
        if len(" ".join(paras)) > 600:
            break
    text = clip(" ".join(paras), 1500)
    if not text:
        text = pages[0].desc or f"{name} is a real estate business."
    return text


# ----------------------------------------------------------------- zip + validation
def zip_site(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for name in sorted(files, key=lambda n: (n != "index.html", n)):
            zi = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            z.writestr(zi, files[name])
    return buf.getvalue()


def normname(s):
    import unicodedata
    s = unicodedata.normalize("NFKD", str(s or ""))
    s = "".join(c for c in s if not unicodedata.combining(c)).lower()
    return re.sub(r"[^a-z0-9]+", " ", s).strip()


def validate(zip_bytes, memory, registered_name):
    """Mirror of Koma's own checks. Returns a list of problems (empty = will be accepted)."""
    errs = []
    if len(zip_bytes) > 15 * 1024 * 1024:
        errs.append("zip larger than 15 MB")
    try:
        z = zipfile.ZipFile(io.BytesIO(zip_bytes))
    except zipfile.BadZipFile:
        return ["not a valid zip"]
    infos = z.infolist()
    if len(infos) > 150:
        errs.append(f"{len(infos)} entries (limit 150)")
    seen, total, names, htmls = set(), 0, [], {}
    for i in infos:
        n = i.filename
        if n.endswith("/"):
            continue
        parts = n.split("/")
        if n.startswith("/") or any(not x or x in (".", "..") or ":" in x for x in parts):
            errs.append(f"unsafe path {n}")
        if n.lower() in seen:
            errs.append(f"duplicate path {n}")
        seen.add(n.lower())
        ext = n.rsplit(".", 1)[-1].lower() if "." in n else ""
        if ext not in ALLOWED_EXT:
            errs.append(f"file type will be skipped: {n}")
            continue
        if i.compress_type not in (0, 8):
            errs.append(f"bad compression {n}")
        total += i.file_size
        if i.file_size > max(i.compress_size, 1) * 1000:
            errs.append(f"compression ratio too high {n}")
        names.append(n)
        if ext in ("html", "htm"):
            htmls[n] = z.read(n).decode("utf-8", "replace")
    if total > 24_000_000:
        errs.append("unpacked size over 24 MB")
    if "index.html" not in names:
        errs.append("index.html missing at top level")
    p = (memory or {}).get("public_profile")
    if not isinstance(p, dict):
        return errs + ["JSON needs a public_profile object"]
    if len(json.dumps(memory, ensure_ascii=False)) > 100_000:
        errs.append("JSON over 100,000 characters")
    if normname(p.get("business_name")) != normname(registered_name):
        errs.append("business_name does not match the registered name")
    for k in ("business_name", "about", "contact", "areas", "services", "properties", "faqs"):
        if p.get(k) is None or (isinstance(p.get(k), str) and not p[k].strip()):
            errs.append(f"missing {k}")
    if not (isinstance(p.get("contact"), str) and p["contact"].strip()) and not (isinstance(p.get("contact"), dict) and p["contact"]):
        errs.append("contact must be a non-empty object or string")
    for k in ("areas", "services", "properties", "faqs"):
        if not isinstance(p.get(k), list):
            errs.append(f"{k} must be an array")
    ids = set()
    for i, x in enumerate(p.get("properties") or []):
        for k in ("id", "title", "location", "price", "bedrooms", "description"):
            if x.get(k) is None or str(x[k]).strip() == "":
                errs.append(f"property {i + 1} missing {k}")
        pid = str(x.get("id", "")).strip()
        if pid in ids:
            errs.append(f"duplicate property id {pid}")
        ids.add(pid)
    site_ids = set()
    for h in htmls.values():
        for m in re.finditer(r"""data-pid\s*=\s*(["'])(.*?)\1""", h, re.I):
            site_ids.add(m.group(2).strip())
    for pid in sorted(ids - site_ids):
        errs.append(f"property id {pid} has no data-pid card in the zip")
    for pid in sorted(site_ids - ids):
        errs.append(f"data-pid {pid} in zip is missing from the JSON")
    return errs


# ----------------------------------------------------------------- main entry
def build(url, business_name, theme="estate", accent=None):
    t0 = time.time()
    report = []
    if not re.match(r"^https?://", url or ""):
        url = "https://" + (url or "")
    fetcher = Fetcher(t0 + TIME_BUDGET)
    pages = crawl(url, fetcher, report)
    if not pages:
        raise ValueError("Could not read that website: " + (fetcher.err or "no readable page was returned") + ".")
    if not accent:
        tc = pages[0].soup.find("meta", attrs={"name": "theme-color"})
        accent = tc.get("content") if tc else None
    props = extract_properties(pages)
    faqs = extract_faqs(pages)
    nav_src = extract_nav(pages[0], pages)
    contact = extract_contact(pages, pages[0].url)
    services = extract_services(pages, nav_src)
    areas = extract_areas(pages, props)
    store = ImageStore(fetcher)
    for pg in pages:
        page_blocks(pg, store)
    about = make_about(business_name, pages)
    files = build_site(business_name, url, pages, props, faqs, services, areas, contact, about, nav_src, store, theme, accent)
    memory = build_memory(business_name, url, pages, props, faqs, services, areas, contact, about)
    zbytes = zip_site(files)
    problems = validate(zbytes, memory, business_name)
    gaps = [p["title"] for p in props if NOT_SPECIFIED in (p["location"], p["bedrooms"])]
    report += [
        f"Website: {url}", f"Pages rebuilt: {len(pages)}", f"Images downloaded: {len(store.files)}",
        f"Properties found: {len(props)}", f"FAQs found: {len(faqs)}", f"Services: {len(services)}  Areas: {len(areas)}",
        f"Files in zip: {len(files)}  Zip size: {len(zbytes) // 1024} KB",
        f"Theme: {theme}", f"Took: {time.time() - t0:.1f}s",
    ]
    if gaps:
        report.append("Properties with fields filled as 'Not specified' (edit memory.json if you know them): " + "; ".join(gaps))
    if not props:
        report.append("No property cards detected. The site was rebuilt without listings; add properties to memory.json and matching data-pid cards if the realtor has listings.")
    report.append("KOMA VALIDATION: " + ("PASSED - safe to upload" if not problems else "PROBLEMS: " + "; ".join(problems)))
    return zbytes, memory, "\n".join(report), problems
