"""URL parsing and explainable lexical features shared by training and inference.

Nothing in this module contacts the network.
"""

import ipaddress
import math
import re
from collections import Counter
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

MAX_URL_LENGTH = 2048

# Common two-label public suffixes. This is a short list, not the full Public Suffix List.
TWO_LABEL_SUFFIXES = frozenset(
    """co.uk org.uk ac.uk gov.uk me.uk net.uk co.in org.in net.in gov.in ac.in edu.in nic.in
    com.au net.au org.au edu.au gov.au co.nz org.nz govt.nz ac.nz co.za org.za gov.za ac.za
    com.br net.br org.br gov.br edu.br com.ar com.mx org.mx gob.mx com.co com.pe com.ve com.ec
    com.cn net.cn org.cn gov.cn edu.cn com.hk org.hk com.tw org.tw edu.tw com.sg edu.sg gov.sg
    com.my edu.my gov.my co.id or.id ac.id go.id co.th in.th ac.th go.th com.ph com.vn edu.vn
    co.jp or.jp ne.jp ac.jp go.jp co.kr or.kr go.kr ac.kr com.tr org.tr edu.tr gov.tr com.pk
    com.bd com.np com.lk com.sa com.eg com.ng co.ke co.tz co.il org.il ac.il com.ua com.pl
    net.pl org.pl com.ru com.gr com.pt com.es com.cy com.mt""".split()
)

# Suffixes under which anyone can create a site, so the owner is one label deeper.
SHARED_HOSTING = frozenset(
    """github.io gitlab.io pages.dev workers.dev web.app firebaseapp.com netlify.app vercel.app
    herokuapp.com blogspot.com wordpress.com weebly.com wixsite.com 000webhostapp.com glitch.me
    webflow.io square.site azurewebsites.net appspot.com repl.co replit.app surge.sh onrender.com
    ngrok.io ngrok-free.app myshopify.com godaddysites.com framer.app""".split()
)

URL_SHORTENERS = frozenset(
    """bit.ly tinyurl.com t.co goo.gl ow.ly is.gd buff.ly cutt.ly rebrand.ly tiny.cc rb.gy
    shorturl.at s.id t.ly v.gd bl.ink qrco.de""".split()
)

HIGH_ABUSE_TLDS = frozenset(
    """tk ml ga cf gq xyz top click link buzz cfd sbs icu rest cyou monster quest shop live
    support zip mov work fit country stream download loan""".split()
)

# Brand keyword -> registrable domains the brand really uses.
BRANDS = {
    "paypal": {"paypal.com", "paypal.me", "paypalobjects.com"},
    "apple": {"apple.com", "icloud.com"},
    "icloud": {"icloud.com", "apple.com"},
    "microsoft": {"microsoft.com", "microsoftonline.com", "live.com", "office.com", "azure.com"},
    "office365": {"office.com", "office365.com", "microsoft.com"},
    "outlook": {"outlook.com", "live.com", "microsoft.com", "office.com"},
    "google": {"google.com", "google.co.in", "google.co.uk", "googleapis.com", "withgoogle.com",
               "googleblog.com", "android.com"},
    "gmail": {"gmail.com", "google.com"},
    "facebook": {"facebook.com", "fb.com", "facebook.net"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com", "whatsapp.net"},
    "amazon": {"amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amazon.co.jp",
               "amazonaws.com", "amazon.dev"},
    "netflix": {"netflix.com"},
    "linkedin": {"linkedin.com"},
    "dropbox": {"dropbox.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "adobe": {"adobe.com"},
    "chase": {"chase.com"},
    "wellsfargo": {"wellsfargo.com"},
    "bankofamerica": {"bankofamerica.com"},
    "hsbc": {"hsbc.com", "hsbc.co.uk", "hsbc.co.in"},
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "onlinesbi.com"},
    "hdfc": {"hdfcbank.com", "hdfc.com"},
    "icici": {"icicibank.com", "icicidirect.com"},
    "paytm": {"paytm.com"},
    "phonepe": {"phonepe.com"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com"},
    "metamask": {"metamask.io"},
    "dhl": {"dhl.com", "dhl.de"},
    "fedex": {"fedex.com"},
    "usps": {"usps.com"},
    "steam": {"steampowered.com", "steamcommunity.com"},
    "roblox": {"roblox.com"},
}
BRAND_LABELS = {
    "paypal": "PayPal", "icloud": "iCloud", "office365": "Office 365", "whatsapp": "WhatsApp",
    "linkedin": "LinkedIn", "docusign": "DocuSign", "wellsfargo": "Wells Fargo",
    "bankofamerica": "Bank of America", "hsbc": "HSBC", "sbi": "SBI", "hdfc": "HDFC",
    "icici": "ICICI", "phonepe": "PhonePe", "metamask": "MetaMask", "dhl": "DHL",
    "fedex": "FedEx", "usps": "USPS",
}
OFFICIAL_DOMAINS = frozenset(domain for domains in BRANDS.values() for domain in domains)

CREDENTIAL_WORDS = (
    "login", "logon", "signin", "sign-in", "verify", "verification", "secure", "account",
    "update", "confirm", "password", "banking", "wallet", "webscr", "authenticate", "unlock",
    "suspend", "invoice", "billing", "recover",
)

LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a"})


@dataclass(frozen=True)
class ParsedUrl:
    url: str
    scheme: str
    host: str
    port: int | None
    path: str
    query: str
    registered_domain: str
    subdomain: str
    is_ip: bool
    has_userinfo: bool


class InvalidUrl(ValueError):
    pass


def registered_domain(host):
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    last_two = ".".join(labels[-2:])
    if last_two in TWO_LABEL_SUFFIXES or last_two in SHARED_HOSTING:
        return ".".join(labels[-3:])
    return last_two


def parse_url(raw):
    if not isinstance(raw, str):
        raise InvalidUrl("Enter a URL.")
    text = raw.strip()
    if not text:
        raise InvalidUrl("Enter a URL.")
    if len(text) > MAX_URL_LENGTH:
        raise InvalidUrl(f"URLs are limited to {MAX_URL_LENGTH} characters.")
    if re.search(r"[\s\x00-\x1f\x7f]", text):
        raise InvalidUrl("A URL cannot contain spaces or control characters.")
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", text):
        if re.match(r"^(?:javascript|data|file|mailto|vbscript|tel):", text, re.I):
            raise InvalidUrl("Only http and https URLs can be analysed.")
        text = "http://" + text
    try:
        parts = urlsplit(text)
        host = (parts.hostname or "").rstrip(".").lower()
        port = parts.port
    except ValueError as error:
        raise InvalidUrl("This is not a valid URL.") from error
    if parts.scheme.lower() not in {"http", "https"}:
        raise InvalidUrl("Only http and https URLs can be analysed.")
    if not host:
        raise InvalidUrl("The URL has no host name.")
    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError as error:
            raise InvalidUrl("The host name is not valid.") from error
        labels = host.split(".")
        if len(labels) < 2 or len(host) > 253 or not all(
            re.fullmatch(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?", label) for label in labels
        ):
            raise InvalidUrl("The host name is not valid.") from None
    domain = host if is_ip else registered_domain(host)
    subdomain = "" if is_ip or host == domain else host[: -len(domain) - 1]
    return ParsedUrl(
        url=text, scheme=parts.scheme.lower(), host=host, port=port, path=parts.path or "",
        query=parts.query or "", registered_domain=domain, subdomain=subdomain, is_ip=is_ip,
        has_userinfo="@" in parts.netloc,
    )


def model_text(parsed):
    """Text seen by the model. Scheme and www are dropped: they leak dataset origin."""
    host = parsed.host.removeprefix("www.")
    rest = unquote(parsed.path + ("?" + parsed.query if parsed.query else ""))
    return f"^{host}$ {rest[:400]}".lower()


def entropy(text):
    if not text:
        return 0.0
    counts = Counter(text)
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


def brand_label(brand):
    return BRAND_LABELS.get(brand, brand.title())


def impersonated_brand(parsed):
    """Return a brand named in the host of a site that brand does not own, or None."""
    if parsed.is_ip or parsed.registered_domain in OFFICIAL_DOMAINS:
        return None
    tokens = [token for token in re.split(r"[.\-_]", parsed.host) if token]
    # The country/generic suffix is not a name the owner chose.
    tokens = tokens[:-1]
    for brand in BRANDS:
        for token in tokens:
            plain = token.translate(LEET)
            if token == brand or plain == brand:
                return brand
            if len(brand) >= 6 and (brand in token or brand in plain):
                return brand
    return None


FEATURE_NAMES = (
    "URL length", "Host length", "Dots in host", "Hyphens in host", "Digits in host",
    "Path depth", "Query length", "Digits in path", "Randomness of host", "Credential words",
    "IP address as host", "At sign or user info", "Unusual port", "Punycode host",
    "Frequently abused domain ending", "Brand name on a different domain",
    "Percent-encoded characters", "Host has no path",
)


def lexical_features(parsed):
    host = parsed.host.removeprefix("www.")
    tail = parsed.path + ("?" + parsed.query if parsed.query else "")
    lowered = (host + tail).lower()
    return [
        min(len(host + tail), 300) / 100,
        min(len(host), 100) / 25,
        min(host.count("."), 8) / 2,
        min(host.count("-"), 6) / 2,
        min(sum(c.isdigit() for c in host), 20) / 5 if not parsed.is_ip else 0.0,
        min(len([p for p in parsed.path.split("/") if p]), 10) / 4,
        min(len(parsed.query), 200) / 50,
        min(sum(c.isdigit() for c in tail), 60) / 15,
        entropy(host.replace(".", "")) / 4,
        min(sum(word in lowered for word in CREDENTIAL_WORDS), 4) / 1,
        float(parsed.is_ip),
        float(parsed.has_userinfo),
        float(parsed.port not in (None, 80, 443)),
        float("xn--" in host),
        float(host.rsplit(".", 1)[-1] in HIGH_ABUSE_TLDS),
        float(impersonated_brand(parsed) is not None),
        min(tail.count("%"), 20) / 5,
        float(parsed.path in ("", "/") and not parsed.query),
    ]
