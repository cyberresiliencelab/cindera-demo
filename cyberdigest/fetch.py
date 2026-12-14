"""Fetch and normalise items from all configured RSS/Atom feeds."""
from __future__ import annotations

import hashlib
import os
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse, urlencode

import json as _json
from urllib.request import Request, urlopen

import feedparser

# A real browser UA — many feeds (Cloudflare/Feedburner-fronted) 403 a bot UA.
_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
       "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36")
_HDRS = {
    "User-Agent": _UA,
    "Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml, text/html, */*",
    "Accept-Language": "en-US,en;q=0.9",
}


def _http_get(url: str, timeout: int = 25, tries: int = 3) -> bytes:
    """Fetch bytes with a browser UA and simple backoff retries."""
    last: Exception | None = None
    for i in range(tries):
        try:
            with urlopen(Request(url, headers=_HDRS), timeout=timeout) as r:
                return r.read()
        except Exception as exc:  # noqa: BLE001
            last = exc
            time.sleep(1.2 * (i + 1))
    raise last if last else RuntimeError("unreachable")


# ---- Malicious-link screening (runs on every build) --------------------------
# Drops the common signals of an injected / malicious / spam link before the item
# is ever shown. This is heuristic, not a reputation service — real domain
# reputation needs an API (e.g. Google Safe Browsing); see _reputation_ok hook.
_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "buff.ly",
               "cutt.ly", "is.gd", "rb.gy", "rebrand.ly", "shorturl.at", "adf.ly"}
_BAD_EXT = re.compile(r"\.(exe|apk|scr|msi|bat|cmd|dll|jar|vbs|ps1|hta|iso)(\?|#|$)", re.I)
_IP_HOST = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def _safe_link(link: str) -> bool:
    """True if the link is safe to surface. Conservative: only rejects on strong
    malicious signals so legitimate off-domain links are not dropped."""
    if not link:
        return False
    try:
        p = urlparse(link)
    except Exception:  # noqa: BLE001
        return False
    if p.scheme not in ("http", "https"):
        return False
    netloc = p.netloc.lower()
    if "@" in netloc:                      # credentials embedded in URL
        return False
    host = netloc.split(":")[0]
    if not host or "." not in host:
        return False
    if _IP_HOST.match(host):               # raw IP address host
        return False
    if host.startswith("xn--") or ".xn--" in host:  # punycode / lookalike
        return False
    reg = ".".join(host.split(".")[-2:])
    if reg in _SHORTENERS:                  # masked destination
        return False
    if _BAD_EXT.search(p.path or ""):       # direct executable download
        return False
    return True


@dataclass
class Item:
    title: str
    link: str
    summary: str
    source: str
    tier: str
    weight: float
    published: datetime
    score: float = 0.0
    severity: str = "info"
    category: str = "news"  # display bucket: advisories | intel | health | news
    tags: list[str] = field(default_factory=list)

    @property
    def domain(self) -> str:
        return urlparse(self.link).netloc.replace("www.", "")

    def key(self) -> str:
        """Dedup key: normalised title is the strongest signal across sources."""
        norm = re.sub(r"[^a-z0-9 ]", "", self.title.lower()).strip()
        norm = re.sub(r"\s+", " ", norm)
        return hashlib.sha1(norm.encode()).hexdigest()


_HTML = re.compile(r"<[^>]+>")
_WS = re.compile(r"\s+")


def _clean(text: str, limit: int = 600) -> str:
    text = _HTML.sub(" ", text or "")
    text = _WS.sub(" ", text).strip()
    return text[:limit].rsplit(" ", 1)[0] + "…" if len(text) > limit else text


def _parse_date(entry) -> datetime:
    for attr in ("published_parsed", "updated_parsed"):
        val = getattr(entry, attr, None)
        if val:
            return datetime.fromtimestamp(time.mktime(val), tz=timezone.utc)
    return datetime.now(timezone.utc)  # undated → treat as now, ranking handles it


def fetch_source(src: dict, since: datetime) -> list[Item]:
    """Fetch one source. Never raises — a dead feed must not kill the run.
    Tries the primary URL then an optional fallback_url, with retries."""
    items: list[Item] = []
    raw_bytes: bytes | None = None
    for url in (src["url"], src.get("fallback_url")):
        if not url:
            continue
        try:
            raw_bytes = _http_get(url)
            break
        except Exception as exc:  # noqa: BLE001 - resilience over precision
            print(f"  ! {src['name']}: fetch failed on {url} ({exc})")
    if raw_bytes is None:
        return items

    parsed = feedparser.parse(raw_bytes)
    if getattr(parsed, "bozo", 0) and not parsed.entries:
        print(f"  ! {src['name']}: unreadable feed, skipping")
        return items

    dropped = 0
    for e in parsed.entries:
        pub = _parse_date(e)
        if pub < since:
            continue
        title = _WS.sub(" ", (e.get("title") or "").strip())
        link = e.get("link") or ""
        if not title or not link:
            continue
        if not _safe_link(link):            # daily malicious-link screen
            dropped += 1
            continue
        items.append(
            Item(
                title=title,
                link=link,
                summary=_clean(e.get("summary", "") or e.get("description", "")),
                source=src["name"],
                tier=src.get("tier", "news"),
                weight=float(src.get("weight", 1.0)),
                published=pub,
                category=src.get("category", src.get("tier", "news")),
            )
        )
    tail = f" ({dropped} unsafe dropped)" if dropped else ""
    print(f"  · {src['name']}: {len(items)} in window{tail}")
    return items


def fetch_cisa_kev(src: dict, since: datetime) -> list[Item]:
    """CISA Known Exploited Vulnerabilities — JSON only since RSS was retired.
    Every entry is, by definition, actively exploited → forced high priority."""
    items: list[Item] = []
    try:
        req = Request(src["url"], headers={"User-Agent": _UA})
        with urlopen(req, timeout=30) as r:
            data = _json.loads(r.read().decode())
    except Exception as exc:  # noqa: BLE001
        print(f"  ! {src['name']}: fetch failed ({exc})")
        return items

    for v in data.get("vulnerabilities", []):
        try:
            pub = datetime.fromisoformat(v["dateAdded"]).replace(tzinfo=timezone.utc)
        except Exception:  # noqa: BLE001
            pub = datetime.now(timezone.utc)
        if pub < since:
            continue
        cve = v.get("cveID", "")
        name = v.get("vulnerabilityName", "").strip()
        vendor = " ".join(x for x in (v.get("vendorProject", ""), v.get("product", "")) if x)
        title = f"{cve}: {name}" if name else f"{cve}: {vendor}".strip(": ")
        summary = _clean(f"{v.get('shortDescription', '')} "
                         f"Required action: {v.get('requiredAction', '')}")
        it = Item(
            title=title or cve,
            link=f"https://nvd.nist.gov/vuln/detail/{cve}" if cve else src["url"],
            summary=summary,
            source=src["name"],
            tier="advisory",
            weight=float(src.get("weight", 2.0)),
            published=pub,
            category=src.get("category", "advisories"),
        )
        it.tags = [cve] if cve else []
        if v.get("knownRansomwareCampaignUse", "").lower() == "known":
            it.tags.append("ransomware")
        it.tags.append("actively exploited")  # rank.py escalates this to critical
        items.append(it)
    print(f"  · {src['name']}: {len(items)} in window")
    return items


_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)


def _parse_threatfox(text: str, limit: int) -> list[dict]:
    """Parse abuse.ch ThreatFox 'recent' CSV into hash IOCs: value, type,
    malware family (threat), any CVE, and a link to the IOC page."""
    import csv
    import io
    rows = [ln for ln in text.splitlines() if ln and not ln.lstrip().startswith("#")]
    out: list[dict] = []
    for rec in csv.reader(io.StringIO("\n".join(rows))):
        # first_seen, ioc_id, ioc_value, ioc_type, threat_type, fk_malware,
        # malware_alias, malware_printable, confidence, reference, tags, ...
        if len(rec) < 8:
            continue
        ioc_type = rec[3].strip().lower()
        if not ioc_type.endswith("_hash"):
            continue
        ioc_id = rec[1].strip()
        value = rec[2].strip()
        malware = (rec[7] or rec[5] or "Unknown").strip()
        tags = rec[10] if len(rec) > 10 else ""
        m = _CVE_RE.search(f"{tags} {malware}")
        out.append({
            "hash": value,
            "htype": ioc_type.replace("_hash", "").upper(),
            "malware": malware,
            "cve": m.group(0).upper() if m else "",
            "link": f"https://threatfox.abuse.ch/ioc/{ioc_id}/" if ioc_id else "https://threatfox.abuse.ch/",
        })
        if len(out) >= limit:
            break
    return out


def _parse_threatfox_json(data: dict, limit: int) -> list[dict]:
    """Parse the ThreatFox get_iocs JSON response into hash IOCs."""
    out: list[dict] = []
    for d in (data.get("data") or []):
        t = (d.get("ioc_type") or "").lower()
        if not t.endswith("_hash"):
            continue
        val = (d.get("ioc") or "").strip()
        if not val:
            continue
        malware = d.get("malware_printable") or d.get("malware") or "Unknown"
        iid = str(d.get("id") or "")
        tags = d.get("tags") or []
        m = _CVE_RE.search(" ".join(tags) + " " + str(malware))
        out.append({
            "hash": val,
            "htype": t.replace("_hash", "").upper(),
            "malware": malware,
            "cve": m.group(0).upper() if m else "",
            "link": f"https://threatfox.abuse.ch/ioc/{iid}/" if iid else "https://threatfox.abuse.ch/",
        })
        if len(out) >= limit:
            break
    return out


def fetch_iocs(limit: int = 40) -> list[dict]:
    """Recent malware hash IOCs from abuse.ch ThreatFox via the authenticated API.
    As of 2026-10-22 abuse.ch retired the anonymous CSV export; a free Auth-Key is
    now required (get one at https://auth.abuse.ch/ and set THREATFOX_AUTH_KEY).
    Never raises — a missing key or unreachable API just yields an empty hash panel."""
    import json
    key = os.environ.get("THREATFOX_AUTH_KEY", "").strip()
    if not key:
        print("  ! ThreatFox IOCs: THREATFOX_AUTH_KEY not set — hash feed skipped "
              "(free key at https://auth.abuse.ch/)")
        return []
    url = "https://threatfox-api.abuse.ch/api/v1/"
    body = json.dumps({"query": "get_iocs", "days": 3}).encode()
    hdrs = dict(_HDRS)
    hdrs.update({"Auth-Key": key, "Content-Type": "application/json", "Accept": "application/json"})
    try:
        with urlopen(Request(url, data=body, headers=hdrs), timeout=30) as r:
            data = json.loads(r.read().decode("utf-8", "replace"))
    except Exception as exc:  # noqa: BLE001
        print(f"  ! ThreatFox IOCs: fetch failed ({exc})")
        return []
    if data.get("query_status") != "ok":
        print(f"  ! ThreatFox IOCs: API status '{data.get('query_status')}' (check Auth-Key)")
        return []
    iocs = _parse_threatfox_json(data, limit)
    print(f"  · ThreatFox IOCs: {len(iocs)} hashes")
    return iocs


_HASH_RE = re.compile(r"\b[a-fA-F0-9]{64}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{32}\b")


def rescan_hashes(items: list[Item], limit: int = 12) -> list[dict]:
    """For feeds that don't publish hashes in their RSS, fetch the article page
    (bounded) and extract file hashes. Prioritises intel/advisory items whose
    summary has no hash. Never raises; each fetch is best-effort."""
    out: list[dict] = []
    tried = 0
    for it in items:
        if tried >= limit:
            break
        if it.tier not in ("intel", "advisory"):
            continue
        if _HASH_RE.search(it.summary or ""):
            continue  # RSS already had a hash
        tried += 1
        try:
            html = _http_get(it.link, timeout=20).decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            continue
        text = _HTML.sub(" ", html)
        cve = _CVE_RE.search(it.title + " " + text)
        for h in dict.fromkeys(_HASH_RE.findall(text)):   # unique, ordered
            kind = {32: "MD5", 40: "SHA1", 64: "SHA256"}.get(len(h), "")
            out.append({"hash": h, "htype": kind, "malware": it.source,
                        "cve": cve.group(0).upper() if cve else "", "link": it.link})
    if out:
        print(f"  · Article rescan: {len(out)} hashes from {tried} pages")
    return out


def dedupe(items: list[Item]) -> list[Item]:
    """Collapse the same story reported by multiple outlets, keeping the
    highest-weight source and remembering the others for cross-referencing."""
    best: dict[str, Item] = {}
    for it in items:
        k = it.key()
        if k not in best or it.weight > best[k].weight:
            # preserve any already-collected corroborating sources
            if k in best:
                it.tags = list(set(it.tags) | set(best[k].tags))
            best[k] = it
    return list(best.values())


def window_start(period: str, now: datetime | None = None) -> datetime:
    now = now or datetime.now(timezone.utc)
    return {
        "daily": now - timedelta(days=1),
        "weekly": now - timedelta(days=7),
        "monthly": now - timedelta(days=31),
        "interim": now - timedelta(hours=6),  # rapid check for breaking items
    }.get(period, now - timedelta(days=1))


def collect(sources: list[dict], period: str) -> list[Item]:
    since = window_start(period)
    print(f"Fetching {len(sources)} sources since {since:%Y-%m-%d %H:%M UTC} ({period})")
    raw: list[Item] = []
    for src in sources:
        if src.get("format") in ("json_kev", "cisa_kev"):
            raw.extend(fetch_cisa_kev(src, since))
        else:
            raw.extend(fetch_source(src, since))
    deduped = dedupe(raw)
    print(f"Collected {len(raw)} items → {len(deduped)} after dedupe")
    return deduped


# =========================================================================
# Threat Heat Map data: geo-tagged malicious infrastructure (country-level).
# Sources: abuse.ch Feodo Tracker (C2 IPs incl. country) + ThreatFox (IP IOCs,
# geolocated via a free CC0 IP->country dataset) + CISA KEV flags (joined in
# build.py). Everything here is best-effort and NEVER raises: any failure just
# yields fewer/no map rows so the daily build is never broken.
# =========================================================================

ISO2_TO_NUM = {"AD":"020", "AE":"784", "AF":"004", "AG":"028", "AI":"660", "AL":"008", "AM":"051", "AO":"024", "AQ":"010", "AR":"032", "AS":"016", "AT":"040", "AU":"036", "AW":"533", "AX":"248", "AZ":"031", "BA":"070", "BB":"052", "BD":"050", "BE":"056", "BF":"854", "BG":"100", "BH":"048", "BI":"108", "BJ":"204", "BL":"652", "BM":"060", "BN":"096", "BO":"068", "BQ":"535", "BR":"076", "BS":"044", "BT":"064", "BV":"074", "BW":"072", "BY":"112", "BZ":"084", "CA":"124", "CC":"166", "CD":"180", "CF":"140", "CG":"178", "CH":"756", "CI":"384", "CK":"184", "CL":"152", "CM":"120", "CN":"156", "CO":"170", "CR":"188", "CU":"192", "CV":"132", "CW":"531", "CX":"162", "CY":"196", "CZ":"203", "DE":"276", "DJ":"262", "DK":"208", "DM":"212", "DO":"214", "DZ":"012", "EC":"218", "EE":"233", "EG":"818", "EH":"732", "ER":"232", "ES":"724", "ET":"231", "FI":"246", "FJ":"242", "FK":"238", "FM":"583", "FO":"234", "FR":"250", "GA":"266", "GB":"826", "GD":"308", "GE":"268", "GF":"254", "GG":"831", "GH":"288", "GI":"292", "GL":"304", "GM":"270", "GN":"324", "GP":"312", "GQ":"226", "GR":"300", "GS":"239", "GT":"320", "GU":"316", "GW":"624", "GY":"328", "HK":"344", "HM":"334", "HN":"340", "HR":"191", "HT":"332", "HU":"348", "ID":"360", "IE":"372", "IL":"376", "IM":"833", "IN":"356", "IO":"086", "IQ":"368", "IR":"364", "IS":"352", "IT":"380", "JE":"832", "JM":"388", "JO":"400", "JP":"392", "KE":"404", "KG":"417", "KH":"116", "KI":"296", "KM":"174", "KN":"659", "KP":"408", "KR":"410", "KW":"414", "KY":"136", "KZ":"398", "LA":"418", "LB":"422", "LC":"662", "LI":"438", "LK":"144", "LR":"430", "LS":"426", "LT":"440", "LU":"442", "LV":"428", "LY":"434", "MA":"504", "MC":"492", "MD":"498", "ME":"499", "MF":"663", "MG":"450", "MH":"584", "MK":"807", "ML":"466", "MM":"104", "MN":"496", "MO":"446", "MP":"580", "MQ":"474", "MR":"478", "MS":"500", "MT":"470", "MU":"480", "MV":"462", "MW":"454", "MX":"484", "MY":"458", "MZ":"508", "NA":"516", "NC":"540", "NE":"562", "NF":"574", "NG":"566", "NI":"558", "NL":"528", "NO":"578", "NP":"524", "NR":"520", "NU":"570", "NZ":"554", "OM":"512", "PA":"591", "PE":"604", "PF":"258", "PG":"598", "PH":"608", "PK":"586", "PL":"616", "PM":"666", "PN":"612", "PR":"630", "PS":"275", "PT":"620", "PW":"585", "PY":"600", "QA":"634", "RE":"638", "RO":"642", "RS":"688", "RU":"643", "RW":"646", "SA":"682", "SB":"090", "SC":"690", "SD":"729", "SE":"752", "SG":"702", "SH":"654", "SI":"705", "SJ":"744", "SK":"703", "SL":"694", "SM":"674", "SN":"686", "SO":"706", "SR":"740", "SS":"728", "ST":"678", "SV":"222", "SX":"534", "SY":"760", "SZ":"748", "TC":"796", "TD":"148", "TF":"260", "TG":"768", "TH":"764", "TJ":"762", "TK":"772", "TL":"626", "TM":"795", "TN":"788", "TO":"776", "TR":"792", "TT":"780", "TV":"798", "TW":"158", "TZ":"834", "UA":"804", "UG":"800", "UM":"581", "US":"840", "UY":"858", "UZ":"860", "VA":"336", "VC":"670", "VE":"862", "VG":"092", "VI":"850", "VN":"704", "VU":"548", "WF":"876", "WS":"882", "XK":"983", "YE":"887", "YT":"175", "ZA":"710", "ZM":"894", "ZW":"716"}

_GEOIP_URL = ("https://raw.githubusercontent.com/sapics/ip-location-db/main/"
              "geo-whois-asn-country/geo-whois-asn-country-ipv4.csv")
_geoip_cache = None  # sorted list of (start_int, end_int, cc)


def _ip_to_int(ip):
    try:
        a, b, c, d = (int(x) for x in ip.strip().split("."))
        return (a << 24) | (b << 16) | (c << 8) | d
    except Exception:  # noqa: BLE001
        return None


def _load_geoip():
    """Load a free CC0 IPv4->country range table once per build. Returns [] on failure."""
    global _geoip_cache
    if _geoip_cache is not None:
        return _geoip_cache
    _geoip_cache = []
    try:
        import csv, io
        raw = _http_get(_GEOIP_URL, timeout=40).decode("utf-8", "replace")
        rows = []
        for rec in csv.reader(io.StringIO(raw)):
            if len(rec) < 3:
                continue
            s, e = _ip_to_int(rec[0]), _ip_to_int(rec[1])
            cc = (rec[2] or "").strip().upper()
            if s is None or e is None or len(cc) != 2:
                continue
            rows.append((s, e, cc))
        rows.sort()
        _geoip_cache = rows
        print(f"  \u00b7 GeoIP: {len(rows)} IPv4 ranges loaded")
    except Exception as exc:  # noqa: BLE001
        print(f"  ! GeoIP: load failed ({exc}) \u2014 ThreatFox IPs will be skipped on the map")
    return _geoip_cache


def _ip_to_cc(ip):
    rows = _load_geoip()
    n = _ip_to_int(ip)
    if n is None or not rows:
        return None
    import bisect
    i = bisect.bisect_right(rows, (n, 1 << 33, "ZZ")) - 1
    if 0 <= i < len(rows) and rows[i][0] <= n <= rows[i][1]:
        return rows[i][2]
    return None


_ACT = {"botnet_cc": "C2", "payload_delivery": "Payload delivery",
        "payload": "Payload", "c2": "C2"}


def _rec(cc, ip, threat, act, cve, src, link, hsh="", htype=""):
    num = ISO2_TO_NUM.get((cc or "").upper())
    if not num:
        return None
    return {"num": num, "cc": cc.upper(), "ip": ip, "threat": threat or "Unknown",
            "act": act or "", "cve": (cve or "").upper(), "hash": hsh, "htype": htype,
            "src": src, "link": link, "kev": False, "ran": False, "h": False}


def fetch_feodo(limit: int = 300) -> list:
    """abuse.ch Feodo Tracker C2 blocklist: IP + country + malware family."""
    out = []
    try:
        data = _json.loads(_http_get(
            "https://feodotracker.abuse.ch/downloads/ipblocklist.json", timeout=30
        ).decode("utf-8", "replace"))
    except Exception as exc:  # noqa: BLE001
        print(f"  ! Feodo Tracker: fetch failed ({exc})")
        return out
    for d in (data or []):
        ip = (d.get("ip_address") or "").strip()
        cc = (d.get("country") or "").strip()
        if not ip or not cc:
            continue
        r = _rec(cc, ip, d.get("malware") or "Unknown", "C2 (botnet)", "",
                 "Feodo Tracker", f"https://feodotracker.abuse.ch/browse/host/{ip}/")
        if r:
            out.append(r)
        if len(out) >= limit:
            break
    print(f"  \u00b7 Feodo Tracker: {len(out)} geolocated C2 hosts")
    return out


def fetch_threatfox_ips(limit: int = 300) -> list:
    """ThreatFox IP indicators, geolocated via GeoIP; carries malware + any CVE tag."""
    out = []
    key = os.environ.get("THREATFOX_AUTH_KEY", "").strip()
    if not key:
        return out
    try:
        body = _json.dumps({"query": "get_iocs", "days": 3}).encode()
        hdrs = dict(_HDRS); hdrs.update({"Auth-Key": key, "Content-Type": "application/json",
                                         "Accept": "application/json"})
        data = _json.loads(urlopen(Request("https://threatfox-api.abuse.ch/api/v1/",
                                            data=body, headers=hdrs), timeout=30
                                   ).read().decode("utf-8", "replace"))
    except Exception as exc:  # noqa: BLE001
        print(f"  ! ThreatFox IPs: fetch failed ({exc})")
        return out
    if data.get("query_status") != "ok":
        return out
    for d in (data.get("data") or []):
        t = (d.get("ioc_type") or "").lower()
        if t not in ("ip:port", "ip"):
            continue
        ioc = (d.get("ioc") or "").split(":")[0].strip()
        cc = _ip_to_cc(ioc)
        if not cc:
            continue
        tags = d.get("tags") or []
        m = _CVE_RE.search(" ".join(tags) + " " + str(d.get("malware_printable") or ""))
        act = _ACT.get((d.get("threat_type") or "").lower(), (d.get("threat_type") or "").replace("_", " ").title())
        r = _rec(cc, ioc, d.get("malware_printable") or d.get("malware") or "Unknown",
                 act or "C2", m.group(0) if m else "", "ThreatFox",
                 f"https://threatfox.abuse.ch/ioc/{d.get('id','')}/")
        if r:
            out.append(r)
        if len(out) >= limit:
            break
    print(f"  \u00b7 ThreatFox IPs: {len(out)} geolocated indicators")
    return out


def fetch_geo_threats() -> list:
    """Unified geo-tagged records for the Threat Heat Map. Never raises."""
    try:
        recs = fetch_feodo() + fetch_threatfox_ips()
        print(f"Geo heat map: {len(recs)} geolocated records")
        return recs
    except Exception as exc:  # noqa: BLE001
        print(f"  ! Geo heat map: {exc}")
        return []


# =========================================================================
# ADDITIONAL INTELLIGENCE (phase 1)
# EPSS scoring · MalwareBazaar hashes · FDA device recalls ·
# ransomware.live healthcare victims · MITRE ATT&CK tagging.
# Every fetcher is best-effort and NEVER raises — a dead source yields
# empty results, never a broken build.
# =========================================================================

def fetch_epss(cves: list[str]) -> dict:
    """CVE -> (epss_probability, percentile) from the free FIRST.org EPSS API.
    No auth. Batches 100 CVEs per request. Never raises.
    EPSS = modelled probability a CVE is exploited in the next 30 days."""
    out: dict = {}
    uniq = sorted({c.upper() for c in cves if c and c.upper().startswith("CVE-")})
    if not uniq:
        return out
    for i in range(0, len(uniq), 100):
        batch = uniq[i:i + 100]
        url = "https://api.first.org/data/v1/epss?cve=" + ",".join(batch)
        try:
            with urlopen(Request(url, headers=_HDRS), timeout=30) as r:
                data = _json.loads(r.read().decode("utf-8", "replace"))
        except Exception as exc:  # noqa: BLE001
            print(f"  ! EPSS: fetch failed ({exc})")
            continue
        for d in (data.get("data") or []):
            cve = (d.get("cve") or "").upper()
            try:
                out[cve] = (float(d.get("epss") or 0.0), float(d.get("percentile") or 0.0))
            except Exception:  # noqa: BLE001
                continue
    if out:
        print(f"  · EPSS: scored {len(out)} CVEs")
    return out


def fetch_malwarebazaar(limit: int = 30) -> list[dict]:
    """Recent malware-sample SHA256 hashes from abuse.ch MalwareBazaar.
    Reuses the same abuse.ch Auth-Key as ThreatFox (mandatory since 2025-06-30).
    Returns the SAME IOC dict shape as fetch_iocs. Never raises."""
    key = (os.environ.get("THREATFOX_AUTH_KEY", "").strip()
           or os.environ.get("ABUSECH_AUTH_KEY", "").strip())
    if not key:
        return []
    url = "https://mb-api.abuse.ch/api/v1/"
    body = urlencode({"query": "get_recent", "selector": "100"}).encode()
    hdrs = dict(_HDRS)
    hdrs.update({"Auth-Key": key,
                 "Content-Type": "application/x-www-form-urlencoded",
                 "Accept": "application/json"})
    try:
        with urlopen(Request(url, data=body, headers=hdrs), timeout=30) as r:
            data = _json.loads(r.read().decode("utf-8", "replace"))
    except Exception as exc:  # noqa: BLE001
        print(f"  ! MalwareBazaar: fetch failed ({exc})")
        return []
    if data.get("query_status") != "ok":
        print(f"  ! MalwareBazaar: status '{data.get('query_status')}' (check Auth-Key)")
        return []
    out: list[dict] = []
    for d in (data.get("data") or [])[:limit]:
        sha = (d.get("sha256_hash") or "").strip()
        if not sha:
            continue
        fam = d.get("signature") or d.get("file_type") or "Unknown"
        tags = d.get("tags") or []
        m = _CVE_RE.search(" ".join(tags)) if tags else None
        out.append({
            "hash": sha, "htype": "SHA256", "malware": fam,
            "cve": m.group(0).upper() if m else "",
            "link": f"https://bazaar.abuse.ch/sample/{sha}/",
        })
    print(f"  · MalwareBazaar: {len(out)} sample hashes")
    return out


def fetch_fda_recalls(since: datetime, limit: int = 25) -> list[Item]:
    """Recent medical-device recalls from the free openFDA device enforcement API
    (no key for low volume). Returns Item objects (category 'health'). Never raises.
    rank.py assigns final severity/score; we tag Class I/II to guide it."""
    now = datetime.now(timezone.utc)
    url = ("https://api.fda.gov/device/enforcement.json?search=report_date:["
           + since.strftime("%Y%m%d") + "+TO+" + now.strftime("%Y%m%d")
           + "]&sort=report_date:desc&limit=" + str(limit))
    try:
        with urlopen(Request(url, headers=_HDRS), timeout=30) as r:
            data = _json.loads(r.read().decode("utf-8", "replace"))
    except Exception as exc:  # noqa: BLE001
        print(f"  ! FDA recalls: fetch failed ({exc})")
        return []
    items: list[Item] = []
    for d in (data.get("results") or []):
        try:
            pub = datetime.strptime((d.get("report_date") or ""), "%Y%m%d").replace(tzinfo=timezone.utc)
        except Exception:  # noqa: BLE001
            pub = now
        if pub < since:
            continue
        firm = (d.get("recalling_firm") or "").strip()
        product = (d.get("product_description") or "").strip()
        reason = (d.get("reason_for_recall") or "").strip()
        cls = (d.get("classification") or "").strip()  # Class I / II / III
        title = f"FDA device recall: {firm} — {product}".strip(" —")
        it = Item(
            title=title[:180],
            link="https://www.fda.gov/medical-devices/medical-device-recalls",
            summary=_clean(f"{cls}. {reason}" if cls else reason),
            source="FDA openFDA", tier="advisory", weight=1.5,
            published=pub, category="health",
        )
        it.tags = ["FDA", "device recall"] + ([cls] if cls else [])
        items.append(it)
    print(f"  · FDA recalls: {len(items)}")
    return items


_HEALTH_RE = re.compile(
    r"health|hospital|medical|clinic|\bcare\b|pharma|dental|biotech|life scien|patient|"
    r"therapeut|diagnost|physician|nursing|surgery|surgical|oncolog|pediatr|"
    r"healthcare|wellness|laborator", re.I)


def _parse_rl_date(s: str) -> datetime:
    """Parse ransomware.live timestamps leniently."""
    s = (s or "").strip()
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S",
                "%Y-%m-%d", "%Y/%m/%d"):
        try:
            return datetime.strptime(s[:26], fmt).replace(tzinfo=timezone.utc)
        except Exception:  # noqa: BLE001
            continue
    return datetime.now(timezone.utc)


def fetch_ransomware_health(since: datetime, limit: int = 25) -> list[Item]:
    """Recent ransomware-victim disclosures from ransomware.live (free API, no auth,
    personal use), FILTERED to the health sector. Returns Item objects. Never raises."""
    url = "https://api.ransomware.live/v2/recentvictims"
    try:
        with urlopen(Request(url, headers=_HDRS), timeout=30) as r:
            data = _json.loads(r.read().decode("utf-8", "replace"))
    except Exception as exc:  # noqa: BLE001
        print(f"  ! ransomware.live: fetch failed ({exc})")
        return []
    rows = data if isinstance(data, list) else (data.get("data") or data.get("victims") or [])
    items: list[Item] = []
    for d in rows:
        sector = str(d.get("activity") or d.get("sector") or "")
        victim = str(d.get("victim") or d.get("post_title") or d.get("name") or "").strip()
        group = str(d.get("group") or d.get("group_name") or "").strip()
        if not victim:
            continue
        if not _HEALTH_RE.search(f"{sector} {victim}"):   # healthcare only
            continue
        pub = _parse_rl_date(d.get("discovered") or d.get("published") or d.get("date") or "")
        if pub < since:
            continue
        country = str(d.get("country") or "")
        link = str(d.get("url") or d.get("website") or "").strip()
        if not _safe_link(link):
            link = (f"https://www.ransomware.live/group/{group.lower()}"
                    if group else "https://www.ransomware.live/recent")
        it = Item(
            title=f"Ransomware: {victim} claimed by {group or 'unknown group'}"[:180],
            link=link,
            summary=_clean(f"Health-sector victim listed on a ransomware leak site. "
                           f"Sector: {sector or 'healthcare'}. Country: {country or 'n/a'}. "
                           f"Group: {group or 'unknown'}."),
            source="ransomware.live", tier="intel", weight=1.5,
            published=pub, category="health",
        )
        it.tags = ["ransomware", "victim"] + ([group] if group else [])
        items.append(it)
        if len(items) >= limit:
            break
    print(f"  · ransomware.live (health): {len(items)}")
    return items


# MITRE ATT&CK technique tagging — keyword -> technique. Heuristic enrichment that
# adds the technique CODE as a tag (the site renders CVE/technique codes as chips).
_MITRE = [
    (re.compile(r"phishing|spear[- ]?phish|malspam", re.I), "T1566"),
    (re.compile(r"ransomware|data encrypted for impact", re.I), "T1486"),
    (re.compile(r"\bRDP\b|remote desktop", re.I), "T1021.001"),
    (re.compile(r"valid account|stolen credential|credential stuffing", re.I), "T1078"),
    (re.compile(r"public[- ]facing|web application attack|sql injection|exploit.*applicat", re.I), "T1190"),
    (re.compile(r"powershell", re.I), "T1059.001"),
    (re.compile(r"living off the land|lolbas|lolbin", re.I), "T1218"),
    (re.compile(r"exfiltrat|data theft|stole.*data", re.I), "T1041"),
    (re.compile(r"lateral movement", re.I), "T1021"),
    (re.compile(r"command[- ]and[- ]control|\bC2\b|command & control", re.I), "T1071"),
    (re.compile(r"privilege escalation", re.I), "T1068"),
    (re.compile(r"supply chain", re.I), "T1195"),
    (re.compile(r"\bVPN\b|remote access|external remote service", re.I), "T1133"),
]


def tag_mitre(it: Item) -> None:
    """Append up to 3 MITRE ATT&CK technique codes (as tags) inferred from the item."""
    blob = f"{getattr(it,'title','')} {getattr(it,'summary','')} {' '.join(str(t) for t in getattr(it,'tags',[]))}"
    added = 0
    for rx, tech in _MITRE:
        if added >= 3:
            break
        if rx.search(blob) and tech not in it.tags:
            it.tags.append(tech)
            added += 1
