"""Deterministiniai požymiai (FR2, FR10). Joks analizuojamas turinys nevykdomas ir URL neatidaromas."""
import ipaddress
import re
from urllib.parse import urlparse

from .models import Feature

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "cutt.ly", "rb.gy", "tiny.cc", "shorturl.at",
}

URGENCY_WORDS = [
    "skubiai", "nedelsiant", "patvirtinkite", "slaptažodį", "slaptažodis", "paskyra bus", "užblokuota",
    "užblokuotas", "paskutinis įspėjimas", "urgent", "verify your", "password", "account suspended",
    "immediately", "confirm your",
]

URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.IGNORECASE)
ANCHOR_RE = re.compile(r"<a\s[^>]*href=[\"']([^\"']+)[\"'][^>]*>(.*?)</a>", re.IGNORECASE | re.DOTALL)
DOMAIN_LIKE_RE = re.compile(r"(?:https?://)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)", re.IGNORECASE)

JS_PATTERNS = [
    ("js_eval", r"\beval\s*\(", "Skripte naudojama eval(), kuri vykdo dinamiškai sukurtą kodą"),
    ("js_function", r"new\s+Function\s*\(", "Skripte kodas kuriamas per new Function()"),
    ("js_write", r"document\.write\s*\(", "Skriptas įrašo turinį į puslapį per document.write()"),
    ("js_atob", r"\batob\s*\(", "Skriptas dekoduoja base64 eilutes (atob)"),
    ("js_unescape", r"\bunescape\s*\(", "Skriptas naudoja unescape() paslėptam turiniui atkurti"),
    ("js_charcode", r"String\.fromCharCode", "Tekstas sudaromas iš simbolių kodų (String.fromCharCode)"),
    ("js_blob", r"[A-Za-z0-9+/=]{80,}", "Skripte yra ilga užkoduota eilutė"),
    ("js_escapes", r"(?:\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}){10,}", "Skripte daug užkoduotų simbolių (\\x, \\u)"),
    ("js_redirect", r"(?:window\.|document\.)?location(?:\.href)?\s*=", "Skriptas nukreipia naršyklę į kitą adresą"),
]


def _registered_domain(host: str) -> str:
    """Supaprastintai: paskutinės dvi domeno dalys (be viešųjų priesagų sąrašo)."""
    parts = [p for p in host.lower().strip(".").split(".") if p]
    return ".".join(parts[-2:]) if len(parts) >= 2 else host.lower()


def extract_url_features(url: str) -> tuple[list[Feature], list[str]]:
    """Grąžina (rasti požymiai, požymiai, kurių nepavyko nustatyti)."""
    p = urlparse(url)
    host = (p.hostname or "").lower()
    feats: list[Feature] = []
    try:
        ipaddress.ip_address(host)
        feats.append(Feature(code="ip_host", weight=2,
                             description="Nuorodoje vietoj svetainės pavadinimo naudojamas IP adresas"))
    except ValueError:
        pass
    if host in SHORTENERS:
        feats.append(Feature(code="shortener", weight=1,
                             description="Nuoroda sutrumpinta, todėl galutinio adreso nesimato"))
    if p.username is not None:
        feats.append(Feature(code="at_sign", weight=1,
                             description="Nuorodoje yra @ simbolis, kuris gali paslėpti tikrąjį adresą"))
    if "xn--" in host:
        feats.append(Feature(code="punycode", weight=1,
                             description="Svetainės pavadinime yra neįprastų simbolių (punycode)"))
    if host.count(".") >= 4:
        feats.append(Feature(code="many_subdomains", weight=1,
                             description="Svetainės pavadinime neįprastai daug dalių"))
    if p.scheme == "http":
        feats.append(Feature(code="no_https", weight=1,
                             description="Svetainė nenaudoja šifruoto ryšio (https)"))
    # Domeno registracijos amžiaus be WHOIS/RDAP šaltinio nustatyti negalima (žr. ribotumus)
    unavailable = ["domeno_amžius"]
    return feats, unavailable


def extract_urls(text: str, limit: int = 5) -> list[str]:
    seen, out = set(), []
    for m in URL_RE.findall(text):
        m = m.rstrip(".,;")
        if m not in seen:
            seen.add(m)
            out.append(m)
        if len(out) >= limit:
            break
    return out


def link_text_mismatch(text: str) -> bool:
    """Ar matomas nuorodos tekstas rodo vieną domeną, o href – kitą."""
    for href, shown in ANCHOR_RE.findall(text):
        shown_plain = re.sub(r"<[^>]+>", "", shown).strip()
        m = DOMAIN_LIKE_RE.search(shown_plain)
        if not m:
            continue
        shown_host = _registered_domain(m.group(1))
        href_host = _registered_domain(urlparse(href).hostname or "")
        if href_host and shown_host != href_host:
            return True
    return False


def extract_email_features(text: str) -> tuple[list[Feature], list[str]]:
    feats: list[Feature] = []
    unavailable = ["domeno_amžius"]
    if link_text_mismatch(text):
        feats.append(Feature(code="link_mismatch", weight=2,
                             description="Matomas nuorodos tekstas rodo vieną svetainę, o paspaudus atsidarytų kita"))
    seen_codes = set()
    for url in extract_urls(text):
        url_feats, _ = extract_url_features(url)
        for f in url_feats:
            if f.code not in seen_codes:
                seen_codes.add(f.code)
                feats.append(f)
    low = text.lower()
    hits = [w for w in URGENCY_WORDS if w in low]
    if len(hits) >= 2:
        feats.append(Feature(code="urgency", weight=1,
                             description="Laiške spaudžiama skubėti ar prašoma slaptų duomenų"))
    return feats, unavailable


def extract_js_features(code: str) -> tuple[list[Feature], list[str]]:
    """Tik statinė paieška pagal šablonus; skriptas niekada nevykdomas (NFR3)."""
    feats = []
    for c, pattern, desc in JS_PATTERNS:
        if re.search(pattern, code):
            feats.append(Feature(code=c, weight=1, description=desc))
    return feats, []


def rule_level(features: list[Feature]) -> str:
    score = sum(f.weight for f in features)
    if score >= 3:
        return "aukšta"
    if score >= 1:
        return "vidutinė"
    return "maža"
