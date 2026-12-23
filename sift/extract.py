"""Pull indicators of compromise out of free text (alert bodies, tickets, emails) and classify them."""
import ipaddress
import re
import urllib.parse

# Order matters: URLs are pulled out first so their hosts are not reported twice as bare domains.
URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`]+", re.I)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b")
IPV4_RE = re.compile(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b")
# Candidate IPv6 text; ipaddress then decides. That rejects times (10:00:01) and MAC addresses (6 groups, no ::).
IPV6_RE = re.compile(r"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}|[0-9A-Fa-f]{0,4})(?![\w:])")
HASH_RE = re.compile(r"\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b")
DOMAIN_RE = re.compile(r"(?<![\\\w@.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}\b")

# Words that look like domains in alert text but are file names or code, not hosts.
NOT_TLDS = {"exe", "dll", "ps1", "bat", "cmd", "vbs", "js", "jar", "zip", "rar", "7z", "doc", "docx", "xls",
            "xlsx", "xlsm", "pdf", "txt", "log", "csv", "json", "xml", "html", "htm", "php", "py", "sh", "lnk",
            "iso", "img", "msi", "tmp", "dat", "bin", "png", "jpg", "jpeg", "gif", "eml", "hta", "scr", "sys"}

HASH_TYPES = {32: "md5", 40: "sha1", 64: "sha256"}
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",  # RFC 5737
                                               "2001:db8::/32")]  # RFC 3849


def refang(text: str) -> str:
    """Undo common defanging: hxxp, [.], (.), {.}, [dot], [:], [@], [at]."""
    text = re.sub(r"\bhxxp(s?)\b", r"http\1", text, flags=re.I)
    text = re.sub(r"\bfxp\b", "ftp", text, flags=re.I)
    text = re.sub(r"\s*[\[\(\{]\s*(?:\.|dot)\s*[\]\)\}]\s*", ".", text, flags=re.I)
    text = re.sub(r"\s*[\[\(\{]\s*(?:@|at)\s*[\]\)\}]\s*", "@", text, flags=re.I)
    text = re.sub(r"[\[\(\{]\s*:\s*[\]\)\}]", ":", text)
    text = re.sub(r"[\[\(\{]\s*/\s*[\]\)\}]", "/", text)
    return text


def defang(value: str) -> str:
    """Make an indicator safe to paste into a ticket: nothing in it can be clicked."""
    value = re.sub(r"^http", "hxxp", value, flags=re.I)
    value = re.sub(r"^ftp", "fxp", value, flags=re.I)
    return value.replace(".", "[.]").replace("@", "[@]")


def ip_scope(ip: str) -> str:
    """'public' for routable addresses, otherwise why it is not worth an intel lookup."""
    addr = ipaddress.ip_address(ip)
    if any(addr in n for n in DOC_NETS):
        return "public"  # documentation ranges: never real traffic, but the demo uses them as "internet" hosts
    if addr.is_loopback:
        return "loopback"
    if addr.is_private:
        return "private"
    if addr.is_multicast or addr.is_reserved or addr.is_unspecified or addr.is_link_local:
        return "reserved"
    return "public"


def ipv6(text: str):
    """The address in text, compressed (2001:DB8:0::1 -> 2001:db8::1), or None if text is not IPv6.
    An IPv4-mapped address (::ffff:203.0.113.7) gives the IPv4 address: that is what intel sources know."""
    if not any(c in "0123456789abcdefABCDEF" for c in text):
        return None  # a bare "::" in prose is not an indicator
    try:
        addr = ipaddress.IPv6Address(text)
    except ValueError:
        return None
    return str(addr.ipv4_mapped) if addr.ipv4_mapped else addr.compressed


def _clean_url(url: str) -> str:
    return url.rstrip(".,;:!?)]}>'\"")


def extract(text: str) -> list[dict]:
    """Return unique IOCs in first-seen order: [{'type', 'value', 'scope'}]."""
    text = refang(text)
    found: dict[tuple, dict] = {}

    def add(kind, value, scope="public"):
        key = (kind, value.lower())
        if key not in found:
            found[key] = {"type": kind, "value": value, "scope": scope}

    # Positions already consumed by URLs and emails, so their hosts are not also listed as bare domains.
    taken = []
    def add_host(host):
        # The host of a URL or email is checked on its own too: a domain can be known-bad before the exact URL is.
        host = host.lower().rstrip(".")
        if IPV4_RE.fullmatch(host):
            add("ip", host, ip_scope(host))
        elif v6 := ipv6(host):
            add("ip", v6, ip_scope(v6))
        elif DOMAIN_RE.fullmatch(host):
            add("domain", host)

    for m in URL_RE.finditer(text):
        url = _clean_url(m.group())
        add("url", url)
        add_host(urllib.parse.urlsplit(url).hostname or "")
        taken.append(m.span())
    for m in EMAIL_RE.finditer(text):
        if not any(a <= m.start() < b for a, b in taken):
            add("email", m.group())
            add_host(m.group().split("@", 1)[1])
            taken.append(m.span())

    def free(m):
        return not any(a <= m.start() < b for a, b in taken)

    for m in IPV6_RE.finditer(text):  # before IPv4, so ::ffff:203.0.113.5 is one indicator, not two
        if free(m) and (v6 := ipv6(m.group())):
            add("ip", v6, ip_scope(v6))
            taken.append(m.span())
    for m in IPV4_RE.finditer(text):
        if free(m):
            add("ip", m.group(), ip_scope(m.group()))
            taken.append(m.span())
    for m in HASH_RE.finditer(text):
        if free(m):
            add(HASH_TYPES[len(m.group())], m.group().lower())
            taken.append(m.span())
    for m in DOMAIN_RE.finditer(text):
        if free(m) and m.group().rsplit(".", 1)[1].lower() not in NOT_TLDS and not IPV4_RE.fullmatch(m.group()):
            add("domain", m.group().lower().rstrip("."))

    order = {"ip": 0, "domain": 1, "url": 2, "email": 3, "md5": 4, "sha1": 4, "sha256": 4}
    return sorted(found.values(), key=lambda i: order[i["type"]])  # stable: keeps first-seen order inside a type
