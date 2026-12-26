"""Public threat-intelligence lists, cached on disk and refreshed at most every six hours."""

import ipaddress
import os
import time
from pathlib import Path
from threading import Lock

from security.net import FetchError, service_request
from security.url_features import InvalidUrl, parse_url

MAX_AGE = 6 * 3600
RETRY_AFTER = 600
FEEDS = {
    "openphish": {
        "name": "OpenPhish community feed",
        "url": "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt",
        "about": "Live phishing URLs reported in recent days",
    },
    "firehol": {
        "name": "FireHOL level 1",
        "url": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
        "about": "Attack networks merged from DShield, Feodo Tracker and Spamhaus DROP",
    },
}


def _url_key(parsed):
    return parsed.host.removeprefix("www."), parsed.path.rstrip("/"), parsed.query


class ThreatFeeds:
    def __init__(self, folder, enabled=True, fetcher=service_request):
        self.folder = Path(folder)
        self.enabled = enabled
        self._fetch = fetcher
        self._lock = Lock()
        self._data = {}
        self._failed_at = {}

    def _path(self, key):
        return self.folder / f"{key}.txt"

    def _age(self, key):
        try:
            return time.time() - self._path(key).stat().st_mtime
        except OSError:
            return None

    def _parse(self, key, text):
        lines = [line.strip() for line in text.splitlines()]
        lines = [line for line in lines if line and not line.startswith("#")]
        if key == "firehol":
            networks = [ipaddress.ip_network(line, strict=False) for line in lines]
            return {"networks": networks, "count": len(networks)}
        urls, hosts = set(), {}
        for line in lines:
            try:
                parsed = parse_url(line)
            except InvalidUrl:
                continue
            urls.add(_url_key(parsed))
            hosts[parsed.host.removeprefix("www.")] = hosts.get(parsed.host.removeprefix("www."), 0) + 1
        return {"urls": urls, "hosts": hosts, "count": len(urls)}

    def refresh(self, key, force=False):
        """Download one feed. Returns True when fresh data was stored."""
        if not self.enabled:
            return False
        if not force and time.time() - self._failed_at.get(key, 0) < RETRY_AFTER:
            return False
        try:
            status, body = self._fetch(FEEDS[key]["url"], timeout=10)
            if status != 200:
                raise FetchError(f"HTTP {status}")
            text = body.decode("utf-8", errors="replace")
            parsed = self._parse(key, text)
            if not parsed["count"]:
                raise ValueError("empty feed")
        except (FetchError, ValueError):
            self._failed_at[key] = time.time()
            return False
        self.folder.mkdir(parents=True, exist_ok=True)
        temporary = self._path(key).with_suffix(".tmp")
        temporary.write_text(text, encoding="utf-8")
        os.replace(temporary, self._path(key))
        self._data[key] = parsed
        self._failed_at.pop(key, None)
        return True

    def _load(self, key):
        with self._lock:
            age = self._age(key)
            if age is None or age > MAX_AGE:
                self.refresh(key)
            if key not in self._data:
                try:
                    self._data[key] = self._parse(key, self._path(key).read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    return None
            return self._data[key]

    def refresh_all(self):
        with self._lock:
            return {key: self.refresh(key, force=True) for key in FEEDS}

    def match_url(self, parsed):
        """Return 'url', 'host', None, or 'unavailable'."""
        data = self._load("openphish")
        if data is None:
            return "unavailable"
        if _url_key(parsed) in data["urls"]:
            return "url"
        return "host" if parsed.host.removeprefix("www.") in data["hosts"] else None

    def match_ip(self, address):
        """Return the listed network, None, or 'unavailable'."""
        data = self._load("firehol")
        if data is None:
            return "unavailable"
        ip = ipaddress.ip_address(address)
        for network in data["networks"]:
            if ip.version == network.version and ip in network:
                return str(network)
        return None

    def status(self):
        rows = []
        for key, feed in FEEDS.items():
            age = self._age(key)
            count = None
            if age is not None:
                if key not in self._data:
                    try:
                        self._data[key] = self._parse(key, self._path(key).read_text(encoding="utf-8"))
                    except (OSError, ValueError):
                        pass
                count = self._data.get(key, {}).get("count")
            rows.append({"key": key, "name": feed["name"], "about": feed["about"], "count": count,
                         "age_seconds": int(age) if age is not None else None,
                         "stale": age is None or age > MAX_AGE})
        return rows
