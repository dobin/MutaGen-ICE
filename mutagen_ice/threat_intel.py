from __future__ import annotations

import json
import logging
import re
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

log = logging.getLogger("mutagen_ice")

DEFAULT_THREAT_INTEL_URL = "https://defendersearch.r00ted.ch/api/threat"

# Defender threat names look like "Backdoor:Win64/AdaptixC2.MKA!MTB".
_THREAT_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]*:[A-Za-z0-9]+/")


def looks_like_threat_name(title: str) -> bool:
    """True for Defender-style threat names (``Type:Platform/Family...``)."""
    return bool(_THREAT_NAME_RE.match(title.strip()))


def _alert_threat_names(alert: dict) -> list[str]:
    """Candidate threat names from an alert's title, fields and raw payload."""
    names: list[str] = []

    def add(value) -> None:
        if isinstance(value, str):
            value = value.strip()
            if value and value not in names:
                names.append(value)

    add(alert.get("title"))
    for key in ("threat_name", "threatName", "threatDisplayName"):
        add(alert.get(key))

    raw = alert.get("raw")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except (TypeError, ValueError):
            raw = None
    if isinstance(raw, dict):
        # Graph alerts_v2 uses threatDisplayName; Defender local events use
        # "Threat Name" in their raw event JSON.
        for key in ("threatDisplayName", "Threat Name", "threatName", "threat_name"):
            add(raw.get(key))
    return names


class ThreatIntel:
    """Best-effort lookup of Defender threat names in the defendersearch API.

    Network failures, timeouts and 404s never fail an oracle run: the alert is
    simply left without extra threat information. Successful lookups and 404s
    are cached in memory and, when ``cache_path`` is given, persisted across
    runs; transient errors are retried on the next call.
    """

    def __init__(
        self,
        base_url: str = DEFAULT_THREAT_INTEL_URL,
        timeout_s: float = 10.0,
        cache_path: Path | None = None,
    ):
        self.base_url = base_url
        self.timeout_s = timeout_s
        self.cache_path = cache_path
        self._cache: dict[str, dict | None] = {}
        self._load_cache()

    def enrich_alerts(self, alerts: list[dict]) -> None:
        """Attach a ``threat`` object to alerts carrying a Defender threat name.

        Prefer the alert title, but also inspect structured metadata and the
        raw vendor payload. MDE cloud alerts use human titles such as
        "An active 'Bearfoos' malware was blocked" while the actual Defender
        threat name is in ``threatDisplayName``; promote that name to the title
        so reports and further processing see the Defender threat name.
        """
        for alert in alerts:
            threat_name = next(
                (name for name in _alert_threat_names(alert) if looks_like_threat_name(name)),
                None,
            )
            if threat_name is None:
                continue
            title = alert.get("title")
            if not isinstance(title, str) or not looks_like_threat_name(title):
                alert["title"] = threat_name
            info = self.lookup(threat_name)
            if info:
                alert["threat"] = info

    def lookup(self, threat_name: str) -> dict | None:
        key = threat_name.strip()
        if not key:
            return None
        if key in self._cache:
            return self._cache[key]
        info, cacheable = self._fetch(key)
        if cacheable:
            self._cache[key] = info
            self._save_cache()
        return info

    def _fetch(self, threat_name: str) -> tuple[dict | None, bool]:
        """Return ``(info, cacheable)``; only conclusive results are cacheable."""
        url = f"{self.base_url}?{urllib.parse.urlencode({'threat_name': threat_name})}"
        request = urllib.request.Request(
            url, headers={"User-Agent": "mutagen-ice/0.1", "Accept": "application/json"}
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_s) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            if e.code == 404:
                log.debug("threat intel: no entry for %r (404)", threat_name)
                return None, True
            log.warning("threat intel: lookup for %r failed: HTTP %s", threat_name, e.code)
            return None, False
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
            log.warning("threat intel: lookup for %r failed: %s", threat_name, e)
            return None, False
        return _summarize(payload, url), True

    def _load_cache(self) -> None:
        if not self.cache_path or not self.cache_path.is_file():
            return
        try:
            data = json.loads(self.cache_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        if isinstance(data, dict):
            self._cache = {k: v for k, v in data.items() if isinstance(k, str)}

    def _save_cache(self) -> None:
        if not self.cache_path:
            return
        try:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            self.cache_path.write_text(json.dumps(self._cache, indent=2), encoding="utf-8")
        except OSError as e:
            log.debug("threat intel: could not write cache %s: %s", self.cache_path, e)


def _summarize(payload: dict, url: str) -> dict | None:
    """Reduce the API response to the fields useful for evasion analysis."""
    if not isinstance(payload, dict) or not payload.get("name"):
        return None
    info = {
        "name": payload.get("name"),
        "family": payload.get("family"),
        "type": payload.get("type"),
        "platform": payload.get("platform"),
        "severity": payload.get("severity"),
        "variant": payload.get("variant"),
        "signature_count": payload.get("signature_count"),
        "url": url,
    }
    yara = _yara_rules(payload)
    if yara:
        info["yara"] = yara
    return {k: v for k, v in info.items() if v is not None}


def _yara_rules(payload: dict) -> list[str]:
    """Extract the generated YARA rules, which describe the exact detection."""
    generated = payload.get("generated")
    if not isinstance(generated, dict):
        return []
    yara = generated.get("yara")
    if not isinstance(yara, dict):
        return []
    items = yara.get("items")
    return [r for r in items if isinstance(r, str) and r.strip()] if isinstance(items, list) else []
