"""Static inspection of a downloaded page. Nothing is executed or rendered."""

import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from security.url_features import BRANDS, brand_label, registered_domain

LIBRARY_PATTERNS = (
    ("jquery", re.compile(r"jquery[.-](\d+\.\d+\.\d+)(?:\.slim)?(?:\.min)?\.js", re.I)),
    ("jquery", re.compile(r"/jquery(?:@|/)(\d+\.\d+\.\d+)/", re.I)),
    ("bootstrap", re.compile(r"/(?:twitter-)?bootstrap(?:@|/)(\d+\.\d+\.\d+)/", re.I)),
    ("angular", re.compile(r"/angular(?:js|\.js)?(?:@|/)(\d+\.\d+\.\d+)/", re.I)),
    ("lodash", re.compile(r"/lodash(?:\.js)?(?:@|/)(\d+\.\d+\.\d+)/", re.I)),
    ("moment", re.compile(r"/moment(?:\.js)?(?:@|/)(\d+\.\d+\.\d+)/", re.I)),
)


class PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms, self.scripts, self.iframes, self.links = [], [], [], []
        self.resources = []
        self.title_parts, self.inline_script = [], []
        self.meta_refresh = None
        self.base = None
        self._form = None
        self._in = None
        self.loose_password = False

    def handle_starttag(self, tag, attributes):
        attrs = {name: value or "" for name, value in attributes}
        if tag == "form":
            self._form = {"action": attrs.get("action", ""), "method": attrs.get("method", "get").lower(),
                          "password": False, "fields": []}
            self.forms.append(self._form)
        elif tag == "input":
            kind = attrs.get("type", "text").lower()
            if self._form is not None:
                self._form["fields"].append(attrs.get("name") or kind)
                self._form["password"] |= kind == "password"
            elif kind == "password":
                self.loose_password = True
        elif tag == "script":
            self._in = "script"
            if attrs.get("src"):
                self.scripts.append(attrs["src"])
                self.resources.append(attrs["src"])
        elif tag == "title":
            self._in = "title"
        elif tag == "iframe":
            style = attrs.get("style", "").replace(" ", "").lower()
            hidden = ("display:none" in style or "visibility:hidden" in style or "hidden" in attrs
                      or attrs.get("width") in {"0", "1"} or attrs.get("height") in {"0", "1"})
            self.iframes.append({"src": attrs.get("src", ""), "hidden": hidden})
            if attrs.get("src"):
                self.resources.append(attrs["src"])
        elif tag == "link" and "stylesheet" in attrs.get("rel", "").lower():
            self.resources.append(attrs.get("href", ""))
        elif tag == "img" and attrs.get("src"):
            self.resources.append(attrs["src"])
        elif tag == "a" and attrs.get("href"):
            self.links.append(attrs["href"])
        elif tag == "base" and attrs.get("href") and self.base is None:
            self.base = attrs["href"]
        elif tag == "meta" and attrs.get("http-equiv", "").lower() == "refresh":
            self.meta_refresh = attrs.get("content", "")

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None
        if tag in {"script", "title"}:
            self._in = None

    def handle_data(self, data):
        if self._in == "title":
            self.title_parts.append(data)
        elif self._in == "script":
            self.inline_script.append(data)


def parse_page(html):
    parser = PageParser()
    try:
        parser.feed(html)
        parser.close()
    except (AssertionError, ValueError):
        pass  # Keep whatever was read from malformed markup.
    return parser


def _domain(url, base):
    try:
        return registered_domain((urlsplit(urljoin(base, url)).hostname or "").lower())
    except ValueError:
        return ""


def inspect_page(result, page_url, html):
    """Add phishing-related findings for a page to ``result``."""
    page = parse_page(html)
    base = urljoin(page_url, page.base) if page.base else page_url
    own = _domain(page_url, page_url)
    title = " ".join("".join(page.title_parts).split())[:160]
    has_password = page.loose_password or any(form["password"] for form in page.forms)
    result.facts["Page title"] = title or "None"
    result.facts["Forms on page"] = len(page.forms)
    result.facts["Asks for a password"] = "Yes" if has_password else "No"

    for form in page.forms:
        if not form["password"]:
            continue
        target = _domain(form["action"], base) if form["action"] else own
        if target and target != own:
            result.find("high", "Password form sends data to another site",
                        f"The form on {own} submits to {target}.", "Page content")
        if urljoin(base, form["action"]).startswith("http://"):
            result.find("high", "Password sent without encryption",
                        "The password form submits over plain HTTP.", "Page content")
    if has_password:
        words = set(re.findall(r"[a-z0-9]+", title.lower()))
        for brand, domains in BRANDS.items():
            if brand in words and own not in domains:
                result.find("high", f"Page presents itself as {brand_label(brand)}",
                            f"The title names {brand_label(brand)} and the page asks for a password, "
                            f"but {own} is not a domain that brand uses.", "Page content")
                break
    for frame in page.iframes:
        if frame["hidden"] and frame["src"] and _domain(frame["src"], base) not in {"", own}:
            result.find("medium", "Hidden frame from another site",
                        f"An invisible frame loads {_domain(frame['src'], base)}.", "Page content")
            break
    script = "\n".join(page.inline_script)
    if re.search(r"eval\s*\(\s*(?:atob|unescape|String\.fromCharCode)", script):
        result.find("medium", "Obfuscated script", "The page decodes hidden code and runs it.",
                    "Page content")
    if page.meta_refresh and re.search(r"url\s*=", page.meta_refresh, re.I):
        target = re.split(r"url\s*=", page.meta_refresh, flags=re.I)[1].strip("'\" ")
        if _domain(target, base) not in {"", own}:
            result.find("low", "Automatic redirect to another site",
                        f"The page forwards visitors to {_domain(target, base)}.", "Page content")
    return page


def library_versions(page):
    found = {}
    for source in page.scripts:
        for name, pattern in LIBRARY_PATTERNS:
            match = pattern.search(source)
            if match:
                found[name] = match.group(1)
                break
    return found
