import ipaddress
import re

import iocextract

from .models import IOC

# iocextract covers URLs, IPs, emails, hashes - but not bare domains (e.g.
# "beaconing to evil-domain.com" with no scheme). This regex plus a small
# defanging pass fills that specific gap. It's a simple regex, not a
# public-suffix-list-aware extractor - good enough for alert text, not
# meant to be a general-purpose domain parser.
_DOMAIN_DEFANG_RE = re.compile(r"\[\.\]|\(\.\)|\[dot\]|\(dot\)", re.IGNORECASE)
_DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}\b")

_DEFANG_MARKERS = ("[.]", "(.)", "[dot]", "hxxp", "[:]")

# The domain regex alone can't tell "evil.example.com" from "powershell.exe"
# or a "j.suwan"-style username field. Two cheap, disclosed heuristics cut
# the obvious false positives without needing a real public-suffix list:
# reject common file extensions in the TLD position, and require the first
# label to be more than a single character (filters initial.surname style
# values without touching real short domains like "a1b2c3.example.com").
_FILE_EXTENSIONS = {
    "exe", "dll", "bat", "cmd", "ps1", "sh", "py", "js", "vbs", "jar", "msi",
    "bin", "sys", "log", "txt", "doc", "docx", "xls", "xlsx", "pdf", "zip",
    "rar", "7z", "tar", "gz", "json", "xml", "csv", "png", "jpg", "jpeg",
    "gif", "ini", "cfg", "conf", "dat", "tmp", "bak",
}


_SCHEME_URL_RE = re.compile(r"[a-zA-Z][a-zA-Z0-9+.\-]*://\S+")


def _looks_like_real_domain(candidate: str) -> bool:
    labels = candidate.split(".")
    if labels[-1].lower() in _FILE_EXTENSIONS:
        return False
    return not len(labels[0]) < 2


def _looks_defanged(text: str) -> bool:
    lowered = text.lower()
    return any(marker in lowered for marker in _DEFANG_MARKERS)


def is_private_or_reserved_ip(value: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(value)
    except ValueError:
        return False
    return ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved


def extract_iocs(text: str) -> list[IOC]:
    """Extract and dedupe IOCs from alert text. Keeps private/reserved IPs
    in the result (the spec is explicit: skip them for external enrichment,
    but still show them in the report) - filtering happens at enrichment
    time, not here.
    """
    defanged = _looks_defanged(text)
    seen: dict[tuple, IOC] = {}

    def add(value: str, ioc_type: str):
        key = (ioc_type, value.lower())
        if key not in seen:
            seen[key] = IOC(value=value, type=ioc_type, was_defanged=defanged)

    for ip in iocextract.extract_ips(text, refang=True):
        add(ip, "ip")

    # iocextract's URL extractor will turn a bare defanged domain like
    # "evil[.]example[.]com" into a scheme-less "http:evil.example.com" -
    # a real artifact of its own refanging, not an actual URL in the
    # source text. Only accept genuine "scheme://" matches as URLs;
    # anything else is left for the domain regex below to catch properly.
    urls = [u for u in iocextract.extract_urls(text, refang=True) if "://" in u]
    for url in urls:
        add(url, "url")

    for h in iocextract.extract_md5_hashes(text):
        add(h, "md5")
    for h in iocextract.extract_sha1_hashes(text):
        add(h, "sha1")
    for h in iocextract.extract_sha256_hashes(text):
        add(h, "sha256")

    # Self-contained check (doesn't depend on iocextract's URL list, which
    # showed non-deterministic behavior across environments for scheme-less
    # defanged input during development): a domain is "already part of a
    # URL" only if the text has a real "scheme://" immediately preceding it.
    domain_source = _DOMAIN_DEFANG_RE.sub(".", text)
    real_url_text = " ".join(_SCHEME_URL_RE.findall(domain_source))

    for match in _DOMAIN_RE.finditer(domain_source):
        candidate = match.group(0)
        if re.fullmatch(r"[0-9.]+", candidate):
            continue  # IPv4-shaped, already handled above
        if candidate in real_url_text:
            continue  # already represented as part of a captured URL
        if not _looks_like_real_domain(candidate):
            continue
        add(candidate, "domain")

    return list(seen.values())
