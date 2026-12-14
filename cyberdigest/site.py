"""Render the digest as a soft-dark newsroom page (hero lead + notable list),
with the members-only encryption gate. Only ciphertext is published when locked."""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone

from .fetch import Item

_TABS = [("daily", "Daily"), ("weekly", "Weekly"), ("monthly", "Monthly")]

# Items are bucketed by .category into ordered sections, each with its own limit,
# so news / healthcare never get crowded out by advisories. Overridable from
# feeds.yaml -> display: {sections: [...], section_limits: {...}}.
_DEFAULT_SECTIONS = [
    ("advisories", "CVE &amp; ADVISORIES"),
    ("intel",      "THREAT ACTOR / INTEL"),
    ("health",     "HEALTHCARE BREACHES"),
    ("news",       "OTHER NEWS"),
]
_DEFAULT_SECTION_LIMITS = {"advisories": 40, "intel": 40, "health": 25, "news": 90}
_DEFAULT_SOURCE_CAP = 10  # max items from one source within a section (diversity guard)


def _resolve_display(display):
    display = display or {}
    secs = display.get("sections")
    if secs:
        sections = [(s["category"], s.get("label", s["category"].upper())) for s in secs]
    else:
        sections = list(_DEFAULT_SECTIONS)
    limits = dict(_DEFAULT_SECTION_LIMITS)
    limits.update(display.get("section_limits", {}) or {})
    cap = display.get("per_source_cap", _DEFAULT_SOURCE_CAP)
    return sections, limits, cap


def _diversify(items: list[Item], limit: int, cap) -> list[Item]:
    """Interleave sources round-robin: the best item from each source first, then the
    second from each, and so on — up to `cap` per source and `limit` overall. Keeps a
    single busy source from filling the whole section while preserving score order.
    Exception: CRITICAL items are pinned first and bypass the per-source cap so an
    actively-exploited / zero-day item can never be capped out or buried."""
    from collections import OrderedDict
    out: list[Item] = []
    pinned_ids: set[int] = set()
    for it in items:  # score-sorted; take all critical first
        if getattr(it, "severity", "") == "critical":
            out.append(it)
            pinned_ids.add(id(it))
            if len(out) >= limit:
                return out
    by_src: "OrderedDict[str, list[Item]]" = OrderedDict()
    for it in items:
        if id(it) in pinned_ids:
            continue
        by_src.setdefault(it.source, []).append(it)
    r = 0
    while len(out) < limit:
        added = False
        for lst in by_src.values():
            if r < len(lst) and (cap is None or r < cap):
                out.append(lst[r])
                added = True
                if len(out) >= limit:
                    break
        if not added:
            break
        r += 1
    return out
_DOT = {"critical": "#ff8080", "high": "#ffb020", "medium": "#ffd84d", "info": "#7c8699"}
_LABEL = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "info": "INFO"}
_CODE = re.compile(r"^(CVE-\d{4}-\d+|CVSS.*|T\d{4}(?:\.\d{3})?)$", re.I)  # CVE/CVSS + MITRE ATT&CK technique codes


def _esc(s: str) -> str:
    # Escapes for BOTH element-text and attribute contexts (quotes included), so
    # feed-derived values placed in attributes (href, data-q) cannot break out and
    # inject event-handler attributes. Browsers render the entities back to glyphs
    # in text, so this is safe everywhere.
    return ((s or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;").replace("'", "&#39;"))




def _ago(dt: datetime) -> str:
    secs = (datetime.now(timezone.utc) - dt).total_seconds()
    if secs < 3600:
        return f"{max(1, int(secs // 60))}m ago"
    if secs < 86400:
        return f"{int(secs // 3600)}h ago"
    return f"{int(secs // 86400)}d ago"


def _date(dt: datetime) -> str:
    """Absolute release date, e.g. '24 Sep 2026'."""
    return f"{dt.day} {dt:%b %Y}"


def _code_chip(it: Item) -> str:
    codes = [t for t in it.tags if _CODE.match(t)]
    return f'<span class="code">{_esc(" · ".join(codes[:2]))}</span>' if codes else ""


def _q(it: Item) -> str:
    """Lowercased searchable blob for an item: title, summary, source, and every
    tag (so CVE IDs that aren't shown in the row are still findable)."""
    parts = [getattr(it, "title", ""), getattr(it, "summary", ""), getattr(it, "source", "")]
    parts += [str(t) for t in (getattr(it, "tags", []) or [])]
    return _esc(" ".join(p for p in parts if p).lower())


def _epss_pill(it: Item) -> str:
    """EPSS exploit-probability pill (reuses .wpill styling, colour by level)."""
    e = getattr(it, "epss", None)
    if e is None:
        return ""
    pct = round(float(e) * 100)
    col = "#ff8080" if e >= 0.8 else "#ffb020" if e >= 0.5 else "#7c8699"
    pctile = getattr(it, "epss_pct", None)
    tip = f"EPSS {pct}% probability of exploitation in next 30 days"
    if pctile is not None:
        tip += f" · {round(float(pctile)*100)}th percentile"
    return f'<span class="wpill" style="border-color:{col};color:{col}" title="{tip}">EPSS {pct}%</span>'


def _hero(it: Item) -> str:
    words = [t for t in it.tags if not _CODE.match(t)][:1]
    wpill = f'<span class="wpill">{_esc(words[0])}</span>' if words else ""
    return (
        f'<a class="hero" href="{_esc(it.link)}" target="_blank" rel="noopener" '
        f'data-cat="{getattr(it,"category","news")}" data-sev="{it.severity}" data-src="{_esc(it.source)}" '
        f'data-q="{_q(it)}">'
        f'<div class="hpills"><span class="sev sev-{it.severity}">{_LABEL.get(it.severity,"INFO")}</span>{_epss_pill(it)}{wpill}</div>'
        f'<div class="htitle">{_esc(it.title)}</div>'
        f'<div class="hsum">{_esc(it.summary[:180])}</div>'
        f'<div class="hmeta"><span>{_esc(it.source)}</span><i class="d"></i>'
        f'<span>{_date(it.published)}</span><i class="d"></i>'
        f'<span>{_ago(it.published)}</span>{_code_chip(it)}</div></a>'
    )


def _row(it: Item) -> str:
    return (
        f'<a class="row" href="{_esc(it.link)}" target="_blank" rel="noopener" '
        f'data-cat="{getattr(it,"category","news")}" data-sev="{it.severity}" data-src="{_esc(it.source)}" '
        f'data-q="{_q(it)}">'
        f'<span class="rdot" style="background:{_DOT.get(it.severity, "#7c8699")}"></span>'
        f'<div><div class="rtitle">{_esc(it.title)}</div>'
        f'<div class="rmeta">{_esc(it.source)} &middot; {_date(it.published)} &middot; {_ago(it.published)}</div></div></a>'
    )


def _pick_lead(items: list[Item]) -> Item:
    """Choose the LEAD THREAT (items are score-sorted):
    1) an actively-exploited critical always leads (safety first);
    2) otherwise a significant healthcare breach leads (health, critical/high);
    3) otherwise the top-scored item."""
    for it in items:
        if getattr(it, "severity", "") == "critical" and "exploited" in getattr(it, "tags", []):
            return it
    for it in items:
        if getattr(it, "category", "") == "health" and getattr(it, "severity", "") in ("critical", "high"):
            return it
    return items[0]


def _panel(period: str, items: list[Item], sections, section_limits, cap) -> str:
    active = " active" if period == "daily" else ""
    if not items:
        return (f'<section class="panel{active}" data-p="{period}">'
                f'<p class="empty">No notable items in this window. All quiet.</p></section>')

    lead = _pick_lead(items)  # healthcare breach leads, unless an exploited-critical exists
    body = f'<div class="lead-label">&#9679; LEAD THREAT</div>{_hero(lead)}'

    # bucket the rest by display category (items are already score-sorted)
    buckets: dict[str, list[Item]] = {}
    for it in items:
        if it is lead:
            continue
        buckets.setdefault(getattr(it, "category", "news"), []).append(it)

    configured = set()
    for cat, label in sections:
        configured.add(cat)
        seq = _diversify(buckets.get(cat, []), section_limits.get(cat, 12), cap)
        if seq:
            body += f'<div class="sec-label">{label}</div>' + "".join(_row(i) for i in seq)

    # never silently drop an item whose category isn't in the configured sections
    leftover = [i for c, lst in buckets.items() if c not in configured for i in lst]
    if leftover:
        body += '<div class="sec-label">OTHER</div>' + "".join(_row(i) for i in leftover[:8])

    return f'<section class="panel{active}" data-p="{period}">{body}</section>'


def _dash_window(period, window, src_names, sections) -> str:
    from collections import Counter
    by_cat = Counter(getattr(i, "category", "news") for i in window)
    by_src = Counter(i.source for i in window)
    crit = sum(1 for i in window if i.severity == "critical")
    high = sum(1 for i in window if i.severity == "high")
    short = {"advisories": "advisories", "intel": "intel", "health": "healthcare", "news": "news"}
    ccls = {"advisories": "c-adv", "intel": "c-intel", "health": "c-health", "news": "c-news"}
    chips = [f'<span class="chip cl" data-clear="1"><b>{len(window)}</b> items</span>']
    for cat, _ in sections:
        chips.append(f'<span class="chip cl {ccls.get(cat,"")}" data-fc="{cat}"><b>{by_cat.get(cat,0)}</b> '
                     f'{short.get(cat, cat)}</span>')
    if crit:
        chips.append(f'<span class="chip cl c-crit" data-fs="critical"><b>{crit}</b> critical</span>')
    if high:
        chips.append(f'<span class="chip cl c-high" data-fs="high"><b>{high}</b> high</span>')

    counts = [(n, by_src.get(n, 0)) for n in src_names]
    counts.sort(key=lambda x: (-x[1], x[0].lower()))
    maxc = max((c for _, c in counts), default=0) or 1
    rows = ""
    for name, c in counts:
        pct = int(c / maxc * 100)
        q = " q" if c == 0 else ""
        rows += (f'<div class="srow{q}"><span class="sn">{_esc(name)}</span>'
                 f'<span class="sbar"><i style="width:{pct}%"></i></span>'
                 f'<span class="sc">{c}</span></div>')
    live = sum(1 for _, c in counts if c > 0)
    lbl = {"daily": "TODAY", "weekly": "LAST 7 DAYS", "monthly": "LAST 31 DAYS"}.get(period, period.upper())
    active = " active" if period == "daily" else ""
    return (
        f'<div class="dashwin{active}" data-w="{period}">'
        f'<div class="dash-h">COVERAGE &middot; {lbl} &middot; <span class="hint">tap to filter</span></div>'
        f'<div class="chips">{"".join(chips)}</div>'
        f'<details class="acts-d" open><summary class="acts-l">Per-source activity &middot; {live}/{len(counts)} active</summary>'
        f'<div class="srcs">{rows}</div></details></div>'
    )


def _dashboard(digests, sources, sections) -> str:
    """Timeline-aware coverage panel: category/severity chips + a per-source
    activity graph, rendered for each window and toggled to match the active tab."""
    allsrc = digests.get("monthly") or digests.get("weekly") or digests.get("daily") or []
    src_names = [s["name"] for s in sources] if sources else sorted({i.source for i in allsrc})
    wins = "".join(_dash_window(p, digests.get(p, []), src_names, sections)
                   for p in ("daily", "weekly", "monthly"))
    return f'<div class="dash">{wins}</div>'


def _rail(digests, sources, iocs=None) -> str:
    """Desktop right rail, two stacked panels:
    TOP  — full CVE numbers published across the source feeds (click to open).
    BOTTOM — malware hash IOCs (source → threat → CVE) from ThreatFox + any
             hashes found in the feeds themselves."""
    import re as _re
    window = digests.get("weekly") or digests.get("monthly") or digests.get("daily") or []
    cve_re = _re.compile(r"CVE-\d{4}-\d{4,7}", _re.I)

    # ---- TOP: CVE Status — month -> (CVE number, one-line description, source) ----
    from collections import OrderedDict
    monthly = digests.get("monthly") or window
    seen: set = set()
    tree: "OrderedDict[str, tuple]" = OrderedDict()
    for it in monthly:  # score-ordered => sequence
        cves = [t.upper() for t in it.tags if cve_re.fullmatch(t or "")]
        if not cves:
            cves = [c.upper() for c in cve_re.findall(it.title + " " + it.summary)]
        for c in cves:
            if c in seen:
                continue
            seen.add(c)
            ml = f"{it.published:%B %Y}"
            mk = f"{it.published:%Y-%m}"
            tree.setdefault(mk, (ml, []))[1].append((c, it.title, it.source, it.link))
    cve_html = ""
    for mk in sorted(tree, reverse=True):
        ml, rows = tree[mk]
        cve_html += f'<div class="cve-month">{_esc(ml)}</div>'
        for c, desc, src, link in rows:
            cve_html += (
                f'<a class="cverow" href="{_esc(link)}" target="_blank" rel="noopener">'
                f'<div class="cvr-top"><span class="cid">{_esc(c)}</span>'
                f'<span class="csrc">{_esc(src)}</span></div>'
                f'<div class="cvr-desc">{_esc(desc)}</div></a>')
    cve_html = cve_html or '<div class="rl-empty">No CVE numbers in this window.</div>'
    cve_rows = list(seen)  # for duration scaling below

    # ---- BOTTOM: hash IOCs ----
    hseen: set = set()
    hash_rows = []
    for io in (iocs or []):
        h = io.get("hash", "")
        if not h or h in hseen:
            continue
        hseen.add(h)
        hash_rows.append((h, io.get("htype", ""), io.get("malware", ""),
                          io.get("cve", ""), io.get("link", "#")))
    # supplement with hashes that appear directly in the feeds
    hex_re = _re.compile(r"\b[a-fA-F0-9]{64}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{32}\b")
    for it in window:
        for h in hex_re.findall(f"{it.title} {it.summary}"):
            if h in hseen:
                continue
            hseen.add(h)
            kind = {32: "MD5", 40: "SHA1", 64: "SHA256"}.get(len(h), "")
            cve = (cve_re.search(it.title + " " + it.summary) or [None])
            cve = cve.group(0).upper() if hasattr(cve, "group") else ""
            hash_rows.append((h, kind, it.source, cve, it.link))

    def _hrow(h, kind, threat, cve, link):
        short = h if len(h) <= 22 else f"{h[:14]}\u2026{h[-6:]}"
        meta = " &middot; ".join(x for x in (threat, cve) if x)
        return (f'<a class="rl hrow" href="{_esc(link)}" target="_blank" rel="noopener" '
                f'title="{_esc(h)}"><span class="htag">{_esc(kind)}</span>'
                f'<span class="hval">{_esc(short)}</span>'
                + (f'<span class="hmeta2">{_esc(meta)}</span>' if meta else "")
                + '</a>')

    hash_html = "".join(_hrow(*r) for r in hash_rows[:80]) or (
        '<div class="rl-empty">No hash IOCs available. Enable network on the '
        'build runner so ThreatFox can be reached.</div>')

    body = (
        f'<div class="rail-sec"><div class="rail-h">CVE STATUS &middot; month / source</div>'
        f'<div class="rail-list cve-tree">{cve_html}</div></div>'
        f'<div class="rail-sec"><div class="rail-h">HASH IOCs &middot; source / threat / CVE</div>'
        f'<div class="rail-list">{hash_html}</div></div>'
    )
    # continuous scroll: duplicate the body so the loop is seamless; speed scales
    # with content length (slower when there's more to read).
    n = min(len(cve_rows), 80) + min(len(hash_rows), 80)
    dur = max(28, int(n * 1.6))
    return (
        '<aside class="rail"><div class="rail-scroll">'
        f'<div class="rail-track" style="animation-duration:{dur}s">{body}{body}</div>'
        '</div></aside>'
    )


_DISCLAIMER = (
    '<div class="disclaimer"><b>Disclaimer.</b> Cindera aggregates headlines from '
    'third-party public feeds. Items are not individually verified or endorsed, and every '
    'link opens an external site. Automated screening drops obviously malicious links '
    '(non-HTTPS, IP hosts, look-alike domains, direct downloads, shorteners) but is not a '
    'guarantee &mdash; always confirm an item&#39;s authenticity and legitimacy at the '
    'original source before acting.</div>'
)


def _mobile_ribbons(digests, iocs) -> str:
    """Mobile/tablet horizontal tickers: CVE numbers above the disclaimer, hash
    IOCs below it. Hidden on wide desktop where the right rail shows the same."""
    import re as _re
    monthly = digests.get("monthly") or digests.get("weekly") or digests.get("daily") or []
    cve_re = _re.compile(r"CVE-\d{4}-\d{4,7}", _re.I)

    seen: set = set()
    cve_cells = []
    for it in monthly:
        cves = [t.upper() for t in it.tags if cve_re.fullmatch(t or "")]
        if not cves:
            cves = [c.upper() for c in cve_re.findall(it.title + " " + it.summary)]
        for c in cves:
            if c in seen:
                continue
            seen.add(c)
            cve_cells.append(
                f'<a class="mrib-i" href="{_esc(it.link)}" target="_blank" rel="noopener">'
                f'<span class="cid2">{_esc(c)}</span>'
                f'<span class="src2">{_esc(it.source)}</span></a>')
    cve_cells = cve_cells[:50]

    hseen: set = set()
    h_cells = []
    for io in (iocs or []):
        h = io.get("hash", "")
        if not h or h in hseen:
            continue
        hseen.add(h)
        short = h if len(h) <= 18 else f"{h[:10]}\u2026{h[-6:]}"
        meta = " ".join(x for x in (io.get("malware", ""), io.get("cve", "")) if x)
        h_cells.append(
            f'<a class="mrib-i" href="{_esc(io.get("link","#"))}" target="_blank" rel="noopener" '
            f'title="{_esc(h)}"><span class="htag">{_esc(io.get("htype",""))}</span>'
            f'<span class="hval">{_esc(short)}</span>'
            + (f'<span class="src2">{_esc(meta)}</span>' if meta else "") + '</a>')
    h_cells = h_cells[:50]

    def _ribbon(cells, cls, direction):
        if not cells:
            return ""
        row = "".join(cells)
        dur = max(24, int(len(cells) * 2.4))
        return (f'<div class="mribbon {cls} {direction}"><div class="mrib-track" '
                f'style="animation-duration:{dur}s">{row}{row}</div></div>')

    cve_rib = _ribbon(cve_cells, "cve", "ltr") or '<div class="rl-empty">No CVE numbers.</div>'
    hash_rib = _ribbon(h_cells, "hash", "rtl") or '<div class="rl-empty">No hash IOCs available.</div>'
    cve_html = f'<div class="mrib mtop"><div class="mrib-l">CVE NUMBERS</div>{cve_rib}</div>'
    hash_html = f'<div class="mrib mhash"><div class="mrib-l">HASH IOCs</div>{hash_rib}</div>'
    disc_html = f'<div class="mfoot">{_DISCLAIMER}</div>'
    return cve_html, hash_html, disc_html


def _heat_panel(geo) -> str:
    """Threat Heat Map tab: choropleth of malicious infrastructure by country +
    a drill-down table. Data is grouped by ISO-numeric country id so it lines up
    with world.svg (served separately). Geometry is public; the data rides inside
    the encrypted payload like the rest of the brief."""
    recs = geo or []
    DATA: dict = {}
    for r in recs:
        num = r.get("num")
        if not num:
            continue
        DATA.setdefault(num, {"recs": []})["recs"].append({
            "ip": r.get("ip", ""), "threat": r.get("threat", ""), "act": r.get("act", ""),
            "cve": (r.get("cve") or "").upper(), "hash": r.get("hash", ""), "ht": r.get("htype", ""),
            "kev": bool(r.get("kev")), "ran": bool(r.get("ran")), "hi": bool(r.get("hi")), "h": bool(r.get("h")), "ca": bool(r.get("cve_assoc")),
            "src": r.get("src", ""), "lnk": r.get("link", ""), "notes": r.get("notes", ""),
        })
    counts = {k: len(v["recs"]) for k, v in DATA.items()}
    kevc = {k: any(x["kev"] or x["ran"] for x in v["recs"]) for k, v in DATA.items()}
    def _sev(x):
        return 4 if x["kev"] else 3 if x["ran"] else 2 if x["hi"] else 1 if x["cve"] else 0.5
    # a country's heat = the MOST SEVERE threat it hosts (one ransomware C2 => Major),
    # so hosting hubs don't dominate by sheer count. COUNTS still labels volume.
    scores = {k: max((_sev(x) for x in v["recs"]), default=0) for k, v in DATA.items()}
    payload = json.dumps({"DATA": DATA, "COUNTS": counts, "SCORES": scores, "KEVC": kevc},
                         separators=(",", ":")).replace("<", "\\u003c")
    empty = "" if recs else '<div class="heat-empty">No geolocated indicators in this window.</div>'
    return (
        '<section class="panel" data-p="heat">'
        '<p class="heat-sub">Malicious infrastructure by country &middot; CVE &middot; threat &middot; '
        'IOC hash &middot; impact &middot; source: abuse.ch (Feodo Tracker / ThreatFox) + CISA KEV '
        '&middot; CVEs marked &lsquo;assoc&rsquo; are the family&rsquo;s known-exploited vuln (association) &middot; hover or tap a country &middot; click a row to open the source</p>'
        f'<div class="heat-card"><div id="heatmap" class="heatmap">{empty}</div></div>'
        '<div class="heat-legend">'
        '<span><span class="hdot" style="background:#243266"></span>No data</span>'
        '<span><span class="hdot" style="background:#3f6fd1"></span>Low</span>'
        '<span><span class="hdot" style="background:#F5A623"></span>Elevated</span>'
        '<span><span class="hdot" style="background:#ef4444"></span>Major</span>'
        '<span><span class="hring"></span>Hosts actively-exploited / ransomware</span>'
        '<span class="heat-hint" style="flex-basis:100%">Shaded by the most severe threat each country hosts &mdash; ransomware &amp; actively-exploited rank highest</span></div>'
        '<div class="heat-sumrow"><h2 id="heathead">All geolocated indicators</h2>'
        '<span class="heat-hint" id="heathint">Showing all &middot; hover a country to filter</span></div>'
        '<div class="tscroll"><table class="heattbl"><thead><tr>'
        '<th>Country</th><th>CVE</th><th>Threat</th><th>Activity</th><th>Host IP</th>'
        '<th>IOC hash</th><th>Impact</th><th>Source</th><th>Notes</th></tr></thead>'
        '<tbody id="heattb"></tbody></table></div>'
        f'<script id="heatdata" type="application/json">{payload}</script>'
        '</section>'
    )


def render_inner(digests: dict[str, list[Item]], display=None, sources=None, iocs=None, geo=None) -> str:
    """The secret part: dashboard + tabs + panels. This is what gets encrypted."""
    sections, section_limits, cap = _resolve_display(display)
    dash = _dashboard(digests, sources, sections)
    tabs = "".join(
        f'<button class="tab{" active" if p == "daily" else ""}" data-t="{p}">{lbl}</button>'
        for p, lbl in _TABS
    )
    # Threat Heat Map tab removed from the app.
    # source strip: All + EVERY configured source (mandatory), busiest first.
    # JS hides the ones with no items in the current tab + active filter.
    from collections import Counter
    widest = digests.get("monthly") or digests.get("weekly") or digests.get("daily") or []
    cnt = Counter(i.source for i in widest)
    names = [s["name"] for s in sources] if sources else list(cnt)
    names.sort(key=lambda n: (-cnt.get(n, 0), n.lower()))
    stabs = '<span class="stab on" data-fsrc="">All sources</span>' + "".join(
        f'<span class="stab" data-fsrc="{_esc(s)}">{_esc(s)}</span>' for s in names
    )
    strip = f'<div class="srcstrip-l">BROWSE BY SOURCE</div><div class="srcstrip">{stabs}</div>'
    panels = "".join(
        _panel(p, digests.get(p, []), sections, section_limits, cap) for p, _ in _TABS
    )
    # Threat Heat Map panel removed from the app.
    mcve, mhash, mdisc = _mobile_ribbons(digests, iocs)
    search = (
        '<div class="cin-search">'
        '<svg class="cin-ic" viewBox="0 0 24 24" width="15" height="15" fill="none" '
        'stroke="currentColor" stroke-width="2" stroke-linecap="round">'
        '<circle cx="11" cy="11" r="7"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>'
        '<input id="cinq" type="search" autocomplete="off" spellcheck="false" '
        'placeholder="Search IOCs &mdash; CVE, hash, keyword&hellip;">'
        '<span id="cinqn" class="cin-n"></span>'
        '<button id="cinqx" class="cin-x" type="button" aria-label="Clear search">&times;</button>'
        '</div>'
    )
    side = f'<aside class="side">{dash}</aside>'
    main = f'<div class="main"><div class="tabs">{tabs}</div>{strip}{mhash}{panels}</div>'
    rail = _rail(digests, sources, iocs)
    return f'{mcve}{search}<div class="layout">{side}{main}{rail}</div>{mdisc}'


_STYLE = """
/* =====================================================================
   CINDERA THEME TOKENS — edit these to restyle the whole app.
   Fonts, colors, and radii below drive every component. No need to
   touch the Python. (Dark theme.)
   ===================================================================== */
:root{
  /* fonts */
  --font:'Inter',-apple-system,Segoe UI,Roboto,sans-serif;
  --mono:'JetBrains Mono',ui-monospace,Menlo,Consolas,monospace;
  /* surfaces */
  --bg:#0a0e16; --surface-1:#0f1622; --surface-2:#131a27; --surface-3:#161d2b; --surface-4:#12202a;
  --border:#232c3d; --border-2:#3a475d; --border-3:#1a2230;
  /* text */
  --text:#f4f7fb; --text-1:#e6ecf5; --text-2:#c3ccdb; --text-3:#aab4c7;
  --muted:#9aa6bd; --muted-2:#8ea0b8; --muted-3:#7c8699; --faint:#5a6274;
  /* accent */
  --accent:#6ee7d6; --accent-2:#3a8f82; --accent-hi:#8af0e1;
  --accent-ink:#08201c; --accent-ink2:#08110f;
  /* status */
  --danger:#ff8080; --danger-2:#ff8a8a; --danger-3:#ff9b9b; --danger-bd:#3a1d20;
  --warn:#ffb020; --warn-2:#ffd84d; --news:#cbd5e6; --dot:#39445a; --dot-2:#4a5468;
  --sev-crit-bg:#2a1618; --sev-high-bg:#2a2110; --sev-med-bg:#2a2810; --sev-med-bd:#2a3345;
  --hover:#1b2333;
  /* geometry */
  --r-sm:8px; --r-md:12px; --r-lg:20px; --r-pill:999px;
}
/* ---- Light theme: same token names, light values ---- */
:root[data-theme="light"]{
  --bg:#f4f6fa; --surface-1:#ffffff; --surface-2:#ffffff; --surface-3:#eef2f8; --surface-4:#e3f4f0;
  --border:#dbe1ea; --border-2:#c3cbd8; --border-3:#e7ebf2;
  --text:#0f1622; --text-1:#1a2333; --text-2:#36414f; --text-3:#4a5568;
  --muted:#5a6675; --muted-2:#64708a; --muted-3:#6b7688; --faint:#8a93a3;
  --accent:#0d9488; --accent-2:#0b7d6e; --accent-hi:#14b8a1;
  --accent-ink:#ffffff; --accent-ink2:#ffffff;
  --danger:#dc2626; --danger-2:#e04747; --danger-3:#b91c1c; --danger-bd:#f3c4c4;
  --warn:#b45309; --warn-2:#d97706; --news:#475569; --dot:#cbd5e1; --dot-2:#94a3b8;
  --sev-crit-bg:#fdecec; --sev-high-bg:#fef3e2; --sev-med-bg:#fefae2; --sev-med-bd:#f0d38a;
  --hover:#eef2f8;
}

:root{color-scheme:dark}*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:16px/1.55 var(--font);-webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility}
.wrap{max-width:620px;margin:0 auto;padding:16px 14px 40px}
.layout{display:block}
.top{display:flex;align-items:center;justify-content:space-between;margin:4px 2px 20px}
.brand{display:flex;align-items:center;gap:10px}
.brand .mk{width:30px;height:30px;display:flex;align-items:center}
.brand .nm{font-size:26px;font-weight:800;letter-spacing:2px;background:linear-gradient(92deg,var(--text),var(--accent));-webkit-background-clip:text;background-clip:text;-webkit-text-fill-color:transparent}
.pill{font-size:11.5px;color:var(--muted);background:var(--surface-3);border:1px solid var(--border);padding:5px 10px;border-radius:999px;display:flex;align-items:center;gap:5px}
.pill .live{width:6px;height:6px;border-radius:50%;background:var(--accent)}
.top-r{display:flex;align-items:center;gap:10px}
.tbtn{width:34px;height:34px;border-radius:var(--r-pill);border:1px solid var(--border);background:var(--surface-3);color:var(--text-2);font-size:15px;cursor:pointer;display:flex;align-items:center;justify-content:center;line-height:1}
.tbtn:hover{border-color:var(--border-2);color:var(--text)}
.tag{font-size:13px;color:var(--muted-3);margin:-8px 2px 18px}
.tabs{display:flex;gap:5px;background:var(--surface-2);border:1px solid var(--border);padding:4px;border-radius:999px;margin-bottom:18px}
.tab{flex:1;padding:10px;font-size:14.5px;font-weight:500;color:var(--muted);background:none;border:none;border-radius:999px;cursor:pointer}
.tab.active{background:var(--text);color:var(--bg);font-weight:600}
.panel{display:none}.panel.active{display:block}
.lead-label,.sec-label{display:flex;align-items:center;gap:8px;font-size:12px;font-weight:600;letter-spacing:1.2px;margin:0 2px 11px}
.lead-label{color:var(--danger)}.sec-label{color:var(--muted-3);margin-top:20px}
.lead-label::after,.sec-label::after{content:"";flex:1;height:1px;background:var(--border)}
.hero{display:block;background:var(--surface-3);border:1px solid var(--sev-med-bd);border-radius:18px;padding:16px;text-decoration:none;color:inherit}
.hpills{display:flex;gap:6px;margin-bottom:10px}
.sev{font-size:10.5px;font-weight:500;padding:3px 9px;border-radius:999px}
.sev-critical{color:var(--danger);background:var(--sev-crit-bg)}.sev-high{color:var(--warn);background:var(--sev-high-bg)}
.sev-medium{color:var(--warn-2);background:var(--sev-med-bg)}.sev-info{color:var(--muted);background:var(--hover)}
.wpill{font-size:10.5px;color:var(--muted);background:var(--hover);padding:3px 9px;border-radius:999px}
.htitle{font-size:20px;font-weight:700;line-height:1.32;color:var(--text);margin-bottom:8px;letter-spacing:-.2px}
.hsum{font-size:14.5px;line-height:1.55;color:var(--text-3);margin-bottom:12px}
.hmeta{display:flex;align-items:center;gap:8px;font-size:11.5px;color:var(--muted-3)}
.hmeta .d{width:3px;height:3px;border-radius:50%;background:var(--dot-2)}
.code{margin-left:auto;font-size:10.5px;color:var(--muted-2);background:var(--surface-4);padding:3px 8px;border-radius:6px}
.row{display:flex;gap:11px;padding:12px 4px;border-bottom:1px solid var(--border-3);text-decoration:none;color:inherit}
.rdot{width:8px;height:8px;border-radius:50%;margin-top:5px;flex-shrink:0}
.rtitle{font-size:15.5px;font-weight:600;line-height:1.35;color:var(--text-1);margin-bottom:3px}
.rmeta{font-size:12.5px;color:var(--muted-3)}
.empty{color:var(--muted-3);text-align:center;padding:36px 0}
.share-wrap{text-align:center;margin-top:22px}
.share{display:inline-flex;width:auto;background:var(--accent);color:var(--accent-ink);border:none;border-radius:999px;padding:10px 20px;font-size:13px;font-weight:600;align-items:center;justify-content:center;gap:7px;text-decoration:none}
.share:hover{background:var(--accent-hi)}
.foot{text-align:center;font-size:11.5px;color:var(--faint);margin-top:14px}
.gate{max-width:380px;margin:9vh auto;text-align:center;background:var(--surface-2);border:1px solid var(--border);border-radius:20px;padding:36px 30px}
.gate .lk{font-size:42px;color:var(--accent);line-height:1}
.gate p{color:var(--text-3);font-size:14px;margin:14px 0 4px}
.rem{display:flex;align-items:center;gap:7px;justify-content:center;color:var(--muted-3);font-size:12.5px;margin:4px 0 10px}
.gate input{width:100%;padding:12px;font-size:16px;border-radius:12px;border:1px solid var(--border);background:var(--surface-3);color:var(--text);margin:12px 0}
.gate button{width:100%;padding:12px;font-size:15px;font-weight:500;border:none;border-radius:12px;background:var(--accent);color:var(--accent-ink);cursor:pointer}
.err{color:var(--danger);font-size:13px;min-height:18px;margin-top:8px}
.dash{background:var(--surface-2);border:1px solid var(--border);border-radius:14px;padding:13px 13px 11px;margin-bottom:18px}
.dash-h{font-size:11px;font-weight:500;letter-spacing:1px;color:var(--muted-3);margin-bottom:10px}
.dashwin{display:none}.dashwin.active{display:block}
.acts-l{font-size:11px;font-weight:500;letter-spacing:1px;color:var(--muted-3);margin:14px 0 8px}
.acts-d{margin-top:6px}
.acts-d>summary{cursor:pointer;list-style:none;user-select:none;font-size:11px;font-weight:500;letter-spacing:1px;color:var(--muted-2);margin:14px 0 8px;padding:2px 0}
.acts-d>summary::-webkit-details-marker{display:none}
.acts-d>summary::before{content:"\\25B8  ";color:var(--accent)}
.acts-d[open]>summary::before{content:"\\25BE  "}
.chips{display:flex;flex-wrap:wrap;gap:6px}
.chip{font-size:11.5px;color:var(--muted);background:var(--surface-1);border:1px solid var(--border);padding:4px 9px;border-radius:999px}
.chip b{color:var(--text);font-weight:600}
.chip.c-adv b{color:var(--danger-2)}.chip.c-intel b{color:var(--accent)}.chip.c-health b{color:var(--warn)}.chip.c-news b{color:var(--news)}
.chip.c-crit{border-color:var(--danger-bd)}.chip.c-crit b{color:var(--danger)}.chip.c-high b{color:var(--warn)}
.chip.cl{cursor:pointer;transition:background .15s,border-color .15s,color .15s}
.chip.cl:hover{border-color:var(--border-2)}
.chip.on{background:var(--text);border-color:var(--text);color:var(--bg)}
.chip.on b{color:var(--bg)}
.hint{color:var(--faint);font-weight:400;letter-spacing:0}
.srcstrip-l{font-size:11px;font-weight:500;letter-spacing:1px;color:var(--muted-3);margin:2px 0 7px}
.srcstrip{display:flex;flex-wrap:wrap;gap:6px;padding-bottom:11px;margin-bottom:6px}
.stab{flex:0 0 auto;cursor:pointer;font-size:10.5px;color:var(--muted);background:var(--surface-1);border:1px solid var(--border);padding:3px 8px;border-radius:999px;white-space:nowrap;transition:background .15s,color .15s,border-color .15s}
.stab:hover{border-color:var(--border-2)}
.stab.on{background:var(--accent);border-color:var(--accent);color:var(--accent-ink2);font-weight:600}
.disclaimer{margin-top:18px;padding:11px 13px;background:var(--surface-1);border:1px solid var(--border);border-radius:12px;font-size:11px;line-height:1.55;color:var(--muted-3)}
.disclaimer b{color:var(--muted)}
/* IOC / keyword search */
.cin-search{position:relative;display:flex;align-items:center;gap:9px;background:var(--surface-2);border:1px solid var(--border);border-radius:var(--r-pill);padding:9px 15px;margin:0 0 16px}
.cin-search:focus-within{border-color:var(--accent-2)}
.cin-ic{color:var(--muted-3);flex:0 0 auto}
.cin-search input{flex:1;min-width:0;border:none;background:none;color:var(--text);font:15px/1.4 var(--font);outline:none;padding:0}
.cin-search input::placeholder{color:var(--muted-3)}
.cin-search input::-webkit-search-cancel-button{-webkit-appearance:none}
.cin-n{flex:0 0 auto;font-size:11px;color:var(--muted-3);white-space:nowrap}
.cin-x{flex:0 0 auto;border:none;background:none;color:var(--muted-3);font-size:21px;line-height:1;cursor:pointer;padding:0 2px;display:none}
.cin-search.has .cin-x{display:block}
.mrib.searching .mrib-track{transform:none!important;flex-wrap:wrap;white-space:normal}
.mrib.searching .mribbon{overflow:visible}
.heat-sub{color:var(--muted);font-size:12.5px;margin:0 0 12px}
body.heaton .side,body.heaton .rail,body.heaton .mrib,body.heaton .srcstrip,body.heaton .srcstrip-l,body.heaton .cin-search{display:none!important}
body.heaton .layout{display:block}
body.heaton .main{width:100%;max-width:100%}
.heat-card{background:#0b1335;border:1px solid var(--border);border-radius:16px;padding:8px;overflow:hidden}
.heatmap{width:100%}.heatmap svg{width:100%;height:auto;display:block}
.cty{fill:#243266;stroke:none;cursor:pointer;transition:fill .12s,filter .12s}
.cty.low{fill:#3f6fd1}.cty.med{fill:#F5A623;filter:url(#glow)}.cty.hi{fill:#ef4444;filter:url(#glow)}
.cty.kev{stroke:#ff6a6a;stroke-width:.9}
#heatmap .cty.sel,#heatmap .cty:hover{stroke:var(--teal);stroke-width:1.6;filter:url(#glow)}
.heat-legend{display:flex;gap:15px;align-items:center;flex-wrap:wrap;margin:10px 2px 0;font-size:12px;color:var(--muted)}
.hdot{display:inline-block;width:11px;height:11px;border-radius:3px;margin-right:6px;vertical-align:-1px}
.hring{display:inline-block;width:11px;height:11px;border-radius:3px;margin-right:6px;vertical-align:-1px;border:1.5px solid #ff6a6a}
.heat-sumrow{display:flex;justify-content:space-between;align-items:baseline;margin:18px 2px 8px;gap:12px}
.heat-sumrow h2{font-size:14px;margin:0;letter-spacing:.3px}
.heat-hint{color:var(--muted);font-size:12px;white-space:nowrap}
.heat-empty{color:var(--muted);text-align:center;padding:40px 10px;font-size:13px}
.tscroll{overflow-x:auto;-webkit-overflow-scrolling:touch;border-radius:10px}
.heattbl{width:100%;border-collapse:collapse;font-size:13px;min-width:1040px}
.heattbl th{text-align:left;color:var(--muted);font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:.5px;padding:8px 10px;border-bottom:1px solid var(--border);white-space:nowrap}
.heattbl td{padding:9px 10px;border-bottom:1px solid #1d2850;vertical-align:top}
.heattbl tbody tr{cursor:pointer}.heattbl tbody tr:hover td{background:#17224d}
.hcve{color:var(--teal);font-family:ui-monospace,Menlo,monospace;font-size:12px;white-space:nowrap;text-decoration:none}
.hcve:hover{text-decoration:underline}
.hip,.hhash{font-family:ui-monospace,Menlo,monospace;font-size:12px;color:#cdd5ff;white-space:nowrap}
.hthreat{font-weight:600}
.hht{color:#10163a;background:var(--teal);border-radius:4px;font-size:10px;font-weight:700;padding:1px 5px;margin-right:5px}
.hb{border-radius:5px;font-size:10px;font-weight:700;padding:1px 6px;margin-right:4px;white-space:nowrap}
.kevb{color:#fff;background:#d32f2f}.ranb{color:#10163a;background:#F5A623}.hcb{color:#10163a;background:#4fd1c5}
.hib{color:#fff;background:#6b7fb3}
.hassoc{color:#8aa0cc;font-size:9px;font-weight:700;border:1px solid #3a4a74;border-radius:4px;padding:0 3px;margin-left:4px;cursor:help;vertical-align:middle}
.hmut{color:var(--muted)}.hnotes{color:var(--muted);font-size:12px;max-width:240px;white-space:normal}
.hsrc .hext{color:var(--teal);font-weight:700}
/* mobile CVE/hash ticker ribbons (hidden on wide desktop where the rail shows them) */
.mfoot{margin-top:20px}
.mrib{margin-bottom:8px}
.mrib.mtop{margin:0 0 16px}
.mrib-l{font-size:10.5px;font-weight:600;letter-spacing:1px;color:var(--muted-3);margin:0 2px 7px}
.mribbon{overflow:hidden;border:1px solid var(--border);border-radius:12px;background:var(--surface-1)}
.mrib-track{display:inline-flex;flex-wrap:nowrap;white-space:nowrap;will-change:transform}
.mrib-i{display:inline-flex;align-items:center;gap:7px;padding:9px 14px;text-decoration:none;font-size:12px;color:var(--text-2);border-right:1px solid var(--border-3)}
.mrib-i .cid2{font-family:var(--mono);font-weight:600;color:var(--accent)}
.mrib-i .src2{color:var(--muted-3);font-size:10.5px}
.mrib-i .hval{font-family:var(--mono);font-size:11px;color:var(--text-2)}
@media (min-width:1240px){.mrib{display:none}}
/* right rail (desktop only) */
.rail{display:none}
.rail-sec{margin-bottom:22px}
.rail-h{font-size:11px;font-weight:500;letter-spacing:1px;color:var(--muted-3);margin-bottom:9px}
.rail-list{display:flex;flex-direction:column;gap:1px}
.rl{display:block;padding:6px 9px;border-radius:9px;text-decoration:none;font-size:12px;line-height:1.35;color:var(--text-2);transition:background .12s}
.rl:hover{background:var(--surface-2)}
.cid{display:inline-block;font-weight:600;color:var(--accent);font-size:12px;font-family:var(--mono);margin-right:8px}
.rl-src{color:var(--muted-3);font-size:11px}
.cve-tree{gap:0}
.cve-month{font-size:11.5px;font-weight:700;letter-spacing:.5px;color:var(--text);background:var(--surface-4);padding:6px 10px;border-radius:7px;margin:12px 0 6px}
.cve-month:first-child{margin-top:0}
.cverow{display:block;padding:7px 9px;border-radius:9px;text-decoration:none;transition:background .12s}
.cverow:hover{background:var(--surface-2)}
.cvr-top{display:flex;align-items:baseline;justify-content:space-between;gap:8px}
.cvr-top .cid{font-family:'JetBrains Mono',ui-monospace,monospace;font-weight:700;color:var(--accent);font-size:12.5px;margin:0}
.csrc{color:var(--muted-3);font-size:11px;white-space:nowrap}
.cvr-desc{color:var(--text-2);font-size:12px;line-height:1.4;margin-top:2px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.hrow{display:flex;flex-wrap:wrap;align-items:baseline;gap:6px}
.htag{font-size:9.5px;font-weight:600;letter-spacing:.5px;color:var(--accent-ink2);background:var(--accent);border-radius:5px;padding:1px 5px}
.hval{font-family:var(--mono);font-size:11px;color:var(--text-2)}
.hmeta2{flex-basis:100%;color:var(--muted-3);font-size:10.5px}
.rl-empty{font-size:11.5px;color:var(--faint);padding:6px 9px;line-height:1.5}
.rail-scroll{overflow:hidden;position:relative}
.rail-track{display:flex;flex-direction:column}
@keyframes railscroll{from{transform:translateY(0)}to{transform:translateY(-50%)}}
/* ---- Desktop / wide-browser layout ---- */
@media (min-width:920px){
  .wrap{max-width:1140px;padding:26px 26px 56px}
  .layout{display:grid;grid-template-columns:340px 1fr;gap:32px;align-items:start}
  .side{position:sticky;top:22px;max-height:calc(100vh - 44px);overflow-y:auto;scrollbar-width:thin}
  .side::-webkit-scrollbar{width:6px}.side::-webkit-scrollbar-thumb{background:var(--border);border-radius:3px}
  .main{min-width:0}
  .dash{margin-bottom:14px}
  .tabs{position:sticky;top:0;z-index:2}
  .htitle{font-size:23px}.hsum{font-size:15px}
  .rtitle{font-size:16px}
  .hero{padding:20px}
  .top{margin-bottom:22px}
}
@media (min-width:1240px){
  .wrap{max-width:1460px}
  .layout{grid-template-columns:320px minmax(0,1fr) 300px}
  .rail{display:block;position:sticky;top:22px;height:calc(100vh - 44px)}
  .rail-scroll{height:100%;overflow:hidden}
}
.srcs-t{margin-top:11px}
.srcs-t>summary{cursor:pointer;font-size:11.5px;color:var(--muted-2);list-style:none;padding:5px 0 2px;user-select:none}
.srcs-t>summary::-webkit-details-marker{display:none}
.srcs-t>summary::before{content:"\\25B8  ";color:var(--accent)}
.srcs-t[open]>summary::before{content:"\\25BE  "}
.srcs{margin-top:8px}
.srow{display:flex;align-items:center;gap:9px;padding:3px 0}
.sn{flex:0 0 42%;font-size:11.5px;color:var(--text-2);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.sbar{flex:1;height:6px;background:var(--surface-1);border-radius:999px;overflow:hidden}
.sbar i{display:block;height:100%;background:linear-gradient(90deg,var(--accent-2),var(--accent));border-radius:999px}
.sc{flex:0 0 24px;text-align:right;font-size:11.5px;color:var(--muted)}
.srow.q{opacity:.45}.srow.q .sc{color:var(--danger-3)}
.dnote{font-size:10.5px;color:var(--faint);margin-top:9px}
"""


_QR_B64 = "iVBORw0KGgoAAAANSUhEUgAAAUoAAAFKAQAAAABTUiuoAAADk0lEQVR42u2bwY0rOQxEn74E+KgGJgCHws5gQ/qYkDYDNrCJOAP5aECN2gPVxuztX5czjYahAXQZmixWFeki/vA5fvHHz8/Vn6v/s6tHKaVstOfOs5wb8ee5HWcpjeMspZSSNwJILmn2eJ3ukuqwiUmaMLsklzxxBOLfnNh1QJLkE9PgCounL5jWvWG3x36Tzo2yGd3BsuNAe5/mB4JyH2cB9tn2fyZt+pk8Am8ccA3A6rDABKDK6cqOA7+AUkqD8+6zf77un3DAMbu/NiYHz1LKnjoHrmcsGIzvnS5A430hcy/QWKB3HQCqFFVQh6WPwIQ6kLwO6IqzBhpo2PrMHAEp0A80rMqrvAYXwqocLGKSOAfWZ/fZfRLJYPFOeBOkxBGog4lFOUTyA/QoClcUReoqqJLkVT67S5pYHabBhCqPMvkGOUB0wMliRFJA4rdgRK+7bvLbY9ejALdHgaNxnHcvpdzGwTM7IxrG1/yXVy1WHCAwk2vDo3XXY28cAP2zwavsksDKXUAdyZXRZHHC+YUOze5VXqM1ZPcH6jhWE3wW4Cx7GAXRE8+N+fydGwfAFh3qipKfEN6IBm+BnLkKumtQh12FYKsVDquSBtlZsYIERsnP0IZBj4d9DVRmRiTXelWHBS8CC7IU8jk7K/bZna4LDZZeXsnQvSZXRqsD1qsthnOuYf/xCtJGoAHnRgG2v6s4P2gUup/3AcerUUDpveLlAsXQxMIfexvF9PQ44GDzksmBAFWqgzoI23wm7wXBglQHVR58YEIdpmHhmaRHwi+c0GcPemDLP+eiCrlzAAsyEKZojFBDHUdRpFbHCwfoVy3IwyJbmHBx5uQTE3nQvxgaSnr7h1UC0zdwy6MQov2FQz4xIhrd0+sCXVOSdRgWfXB2LcmQnQ/EtFRLG65lkrconsn9gXVVj/3crGzGc7/JG4C97mpwe+y3R+5NqoA7gv9c0yJjMWTPvke0GFF4RGtiKMXILCYpGpZfF3SFCRBNgYAFebjE706RFwciAXiVfQLd6Zoc7blfislv2ecF7y/9XfXBB0IjZPeIfl3S4Dg3eP4ODATaSoOVHrn3Cc/GxE6gf/L8K+Ym82PA0aYX0NiyT80IdzQ64Lyc8/COLrGQfqvWbsPqoOozBDI9dms5758t+1ZtFSe8GhUK1OnnZm1yGxvd2zjSO6XBA2NyFAQp2mJdS1ZKrY7Lz++Mfq5++6v/AuJ07EBkCPQeAAAAAElFTkSuQmCC"

_DEMO_JS = """(function(){
var LIMIT=__LIMIT__,KEY="cindera-demo-opens",QR="data:image/png;base64,__QR__",
MAIL="cyberresiliencelab@gmail.com",TEL="+919059839341";
function cnt(){try{return parseInt(localStorage.getItem(KEY)||"0",10)||0}catch(e){return 0}}
function setc(n){try{localStorage.setItem(KEY,String(n))}catch(e){}}
function bar(){var left=Math.max(0,LIMIT-cnt());var b=document.getElementById("demobar");
if(!b){b=document.createElement("div");b.id="demobar";
b.style.cssText="position:sticky;top:0;z-index:9999;background:#E8421C;color:#fff;font:500 12.5px/1.4 Inter,system-ui,sans-serif;padding:7px 14px;text-align:center;cursor:pointer";
b.onclick=function(){show();};document.body.insertBefore(b,document.body.firstChild);}
b.innerHTML="Demo preview \\u2014 "+left+" of "+LIMIT+" source links left \\u00b7 <span style='text-decoration:underline'>Contact for full access</span>";}
function show(){var m=document.getElementById("demomodal");if(m){m.style.display="flex";return;}
m=document.createElement("div");m.id="demomodal";
m.style.cssText="position:fixed;inset:0;z-index:10000;background:rgba(0,0,0,.65);display:flex;align-items:center;justify-content:center;padding:22px";
m.innerHTML="<div style='background:#12151c;color:#e8edf5;max-width:340px;width:100%;border-radius:16px;padding:24px;text-align:center;font:400 14px/1.6 Inter,system-ui,sans-serif'>"
+"<div style='font-size:18px;font-weight:600;margin-bottom:6px'>Want the full brief?</div>"
+"<p style='margin:0 0 16px;color:#aeb6c4'>This is a limited demo. Contact us for full access to the live Cindera threat brief.</p>"
+"<img src='"+QR+"' alt='Scan to save our contact' width='168' height='168' style='background:#fff;padding:8px;border-radius:12px;image-rendering:pixelated'>"
+"<div style='margin:12px 0 2px;font-size:12px;color:#8a93a3'>Scan to save our contact</div>"
+"<div style='margin-top:12px;display:flex;flex-direction:column;gap:8px'>"
+"<a data-demoallow='1' href='mailto:"+MAIL+"' style='color:#FF7A2E;text-decoration:none;font-weight:500'>"+MAIL+"</a>"
+"<a data-demoallow='1' href='https://wa.me/919059839341' target='_blank' rel='noopener' style='color:#FF7A2E;text-decoration:none;font-weight:500'>"+TEL+"</a>"
+"</div>"
+"<button id='democlose' style='margin-top:16px;background:none;border:none;color:#8a93a3;font-size:13px;cursor:pointer'>Close</button>"
+"</div>";
document.body.appendChild(m);
m.addEventListener("click",function(ev){if(ev.target===m)m.style.display="none";});
document.getElementById("democlose").onclick=function(){m.style.display="none";};}
function ext(a){var h=a.getAttribute("href")||"";if(!/^https?:\\/\\//i.test(h))return false;try{return a.hostname!==location.hostname;}catch(e){return true;}}
document.addEventListener("click",function(e){var a=e.target.closest?e.target.closest("a"):null;if(!a)return;if(a.getAttribute("data-demoallow"))return;if(!ext(a))return;var c=cnt();if(c>=LIMIT){e.preventDefault();e.stopPropagation();show();return;}setc(c+1);setTimeout(bar,0);},true);
bar();})();"""


def build_plain(digests, share_url: str, brand: dict, display=None, sources=None, iocs=None, geo=None, demo=0) -> str:
    return _shell(datetime.now(timezone.utc), render_inner(digests, display, sources, iocs, geo), share_url, brand, None, demo)


def build_encrypted(salt_b64, iv_b64, ct_b64, iters, share_url: str, brand: dict) -> str:
    enc = {"salt": salt_b64, "iv": iv_b64, "ct": ct_b64, "it": iters}
    return _shell(datetime.now(timezone.utc), "", share_url, brand, enc)


def _shell(now, inner, share_url, brand, encrypted, demo=0) -> str:
    name = brand.get("name", "Cindera")
    tagline = brand.get("tagline", "Your group's threat brief")
    wa = ("https://api.whatsapp.com/send?text="
          + f"{name}%20%E2%80%94%20threat%20brief%3A%20{share_url}".replace(" ", "%20"))
    head = (f'<!doctype html><html lang="en"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<link rel="preconnect" href="https://fonts.googleapis.com">'
            f'<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>'
            f'<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&'
            f'family=JetBrains+Mono:wght@500;600;700&display=swap" rel="stylesheet">'
            f'<title>{_esc(name)}</title><style>{_STYLE}</style>'
            f'<script>try{{document.documentElement.dataset.theme=localStorage.getItem("cindera-theme")||"dark"}}catch(e){{}}</script>'
            f'</head><body><div class="wrap">'
            f'<div class="top"><div class="brand">'
            f'<span class="mk"><svg viewBox="0 0 1024 1024" width="30" height="30" aria-label="Cindera">'
            f'<defs><linearGradient id="mkE" x1="0" y1="1" x2="1" y2="0">'
            f'<stop offset="0" stop-color="#E8421C"/><stop offset=".55" stop-color="#FF7A2E"/>'
            f'<stop offset="1" stop-color="#FFC15A"/></linearGradient></defs>'
            f'<path d="M710 314 A280 280 0 1 0 710 710" fill="none" stroke="url(#mkE)" stroke-width="104" stroke-linecap="round"/>'
            f'<path d="M512 372 C560 438 598 476 598 546 A86 86 0 0 1 426 546 C426 476 464 438 512 372 Z" fill="url(#mkE)"/>'
            f'<path d="M512 486 C534 516 550 536 550 566 A38 38 0 0 1 474 566 C474 536 490 516 512 486 Z" fill="var(--bg)"/>'
            f'<circle cx="790" cy="512" r="30" fill="#FFC15A"/></svg></span>'
            f'<span class="nm">{_esc(name.upper())}</span></div>'
            f'<div class="top-r"><button class="tbtn" id="themeBtn" aria-label="Toggle light/dark theme">&#9728;</button>'
            f'<span class="pill"><span class="live"></span>Updated {now:%H:%M} UTC</span></div></div>'
            f'<div class="tag">{_esc(tagline)} &middot; {now:%a %d %b %Y} UTC</div>')
    foot = (f'<div class="share-wrap"><a class="share" href="{wa}">&#128172; Share to group</a></div>'
            f'<div class="foot">Members only &middot; every item links to its source. '
            f'Verify before acting.<br>Built by Nagaraj Vangapally</div></div>')

    tab_js = ("function bindTabs(){document.querySelectorAll('.tab').forEach(function(t){"
              "t.onclick=function(){var p=t.dataset.t;"
              "document.querySelectorAll('.tab').forEach(function(x){x.classList.toggle('active',x===t)});"
              "document.querySelectorAll('.panel').forEach(function(s){s.classList.toggle('active',s.dataset.p===p)});"
              "document.body.classList.toggle('heaton',p==='heat');"
              "document.querySelectorAll('.dashwin').forEach(function(w){w.classList.toggle('active',w.dataset.w===p)});"
              "if(window.cinUpdate)cinUpdate();"
              "};});}")

    filter_js = (
        "var CF={src:'',cat:'',sev:'',q:''};"
        "function cinMatch(t){return !CF.q||(t||'').toLowerCase().indexOf(CF.q)>=0;}"
        # sources that have >=1 item in the ACTIVE panel matching the current cat/sev
        "function cinPresent(){var p=document.querySelector('.panel.active'),m={};"
        "if(p)p.querySelectorAll('[data-cat]').forEach(function(el){"
        "if((!CF.cat||el.getAttribute('data-cat')===CF.cat)&&(!CF.sev||el.getAttribute('data-sev')===CF.sev))"
        "m[el.getAttribute('data-src')]=1;});return m;}"
        "function cinUpdate(){var m=cinPresent();"
        "if(CF.src&&!m[CF.src])CF.src='';"                       # selected source not in this view → reset to All
        "document.querySelectorAll('.panel').forEach(function(p){"
        "p.querySelectorAll('[data-cat]').forEach(function(el){"
        "var ok=(!CF.src||el.getAttribute('data-src')===CF.src)"
        "&&(!CF.cat||el.getAttribute('data-cat')===CF.cat)"
        "&&(!CF.sev||el.getAttribute('data-sev')===CF.sev)"
        "&&cinMatch(el.getAttribute('data-q')||el.textContent);"
        "el.style.display=ok?'':'none';});"
        "p.querySelectorAll('.lead-label').forEach(function(l){var h=l.nextElementSibling;"
        "l.style.display=(h&&h.style.display==='none')?'none':'';});"
        "p.querySelectorAll('.sec-label').forEach(function(lbl){var vis=false,n=lbl.nextElementSibling;"
        "while(n&&!n.classList.contains('sec-label')){"
        "if(n.hasAttribute('data-cat')&&n.style.display!=='none'){vis=true;break;}n=n.nextElementSibling;}"
        "lbl.style.display=vis?'':'none';});});"
        # hide source chips with no items in the current view
        "document.querySelectorAll('.stab').forEach(function(c){var s=c.getAttribute('data-fsrc');"
        "c.style.display=(s===''||m[s])?'':'none';});"
        # IOC ribbons: when searching, freeze+wrap and show only matching cells (hide the duplicated 2nd half)
        "document.querySelectorAll('.mrib').forEach(function(rb){rb.classList.toggle('searching',!!CF.q);"
        "rb.querySelectorAll('.mrib-track').forEach(function(tr){var ch=tr.children,hf=ch.length/2;"
        "for(var i=0;i<ch.length;i++){var dup=CF.q&&i>=hf;"
        "ch[i].style.display=((!dup)&&cinMatch(ch[i].textContent))?'':'none';}});});"
        # match count + clear-button visibility
        "var sb=document.querySelector('.cin-search');if(sb)sb.classList.toggle('has',!!CF.q);"
        "var nn=document.getElementById('cinqn');if(nn){if(CF.q){var pv=0,ap=document.querySelector('.panel.active');"
        "if(ap)ap.querySelectorAll('[data-cat]').forEach(function(e){if(e.style.display!=='none')pv++;});"
        "var hv=0;document.querySelectorAll('.mrib .mrib-i').forEach(function(e){if(e.style.display!=='none')hv++;});"
        "var tot=pv+hv;nn.textContent=tot?(tot+' match'+(tot===1?'':'es')):'No matches';}else nn.textContent='';}"
        "cinPaint();}"
        "function cinPaint(){"
        "document.querySelectorAll('.chip.cl[data-fc]').forEach(function(c){c.classList.toggle('on',CF.cat!==''&&c.getAttribute('data-fc')===CF.cat)});"
        "document.querySelectorAll('.chip.cl[data-fs]').forEach(function(c){c.classList.toggle('on',CF.sev!==''&&c.getAttribute('data-fs')===CF.sev)});"
        "document.querySelectorAll('.stab').forEach(function(c){c.classList.toggle('on',c.getAttribute('data-fsrc')===CF.src)});}"
        "function cinWeekly(){document.querySelectorAll('.tab').forEach(function(x){x.classList.toggle('active',x.dataset.t==='weekly')});"
        "document.querySelectorAll('.panel').forEach(function(s){s.classList.toggle('active',s.dataset.p==='weekly')});}"
        "function bindFilter(){"
        "document.querySelectorAll('.chip.cl').forEach(function(c){c.onclick=function(){"
        "if(c.hasAttribute('data-clear')){CF.cat='';CF.sev='';}"
        "else if(c.hasAttribute('data-fc')){var v=c.getAttribute('data-fc');CF.cat=(CF.cat===v?'':v);CF.sev='';}"
        "else if(c.hasAttribute('data-fs')){var v=c.getAttribute('data-fs');CF.sev=(CF.sev===v?'':v);CF.cat='';}"
        "cinUpdate();};});"
        "document.querySelectorAll('.stab').forEach(function(c){c.onclick=function(){"
        "if(c.style.display==='none')return;"
        "var v=c.getAttribute('data-fsrc');CF.src=(CF.src===v?'':v);cinUpdate();};});"
        "cinUpdate();}"                                          # initial pass: hide empty sources for Daily
        "function bindSearch(){var q=document.getElementById('cinq');if(!q)return;"
        "q.oninput=function(){CF.q=(q.value||'').trim().toLowerCase();cinUpdate();};"
        "var x=document.getElementById('cinqx');if(x)x.onclick=function(){q.value='';CF.q='';cinUpdate();q.focus();};}"
    )

    extra_js = (
        "function railAuto(){var sc=document.querySelector('.rail-scroll');if(!sc)return;"
        "var tr=sc.querySelector('.rail-track');if(!tr)return;"
        "var y=0,h=0,paused=false;"
        "sc.addEventListener('mouseenter',function(){paused=true});"
        "sc.addEventListener('mouseleave',function(){paused=false});"
        "sc.addEventListener('touchstart',function(){paused=true},{passive:true});"
        "function step(){if(!h){h=tr.scrollHeight/2;}"
        "if(h>40&&!paused){y-=0.45;if(-y>=h){y+=h;}tr.style.transform='translateY('+y+'px)';}"
        "requestAnimationFrame(step);}requestAnimationFrame(step);}"
        "function bindActs(){if(window.innerWidth<920){"
        "document.querySelectorAll('.acts-d').forEach(function(d){d.removeAttribute('open')});}}"
        "function hoistCve(){var r=document.querySelector('.mrib.mtop'),w=document.querySelector('.wrap');"
        "if(r&&w&&r.parentNode!==w)w.insertBefore(r,w.firstChild);}"
        "function tickers(){document.querySelectorAll('.mrib .mribbon').forEach(function(mb){"
        "var tr=mb.querySelector('.mrib-track');if(!tr)return;"
        "var ltr=mb.classList.contains('ltr');var sp=ltr?0.5:-0.5;var w=0,x=0,init=false,paused=false;"
        "mb.addEventListener('mouseenter',function(){paused=true});"
        "mb.addEventListener('mouseleave',function(){paused=false});"
        "mb.addEventListener('touchstart',function(){paused=true},{passive:true});"
        "mb.addEventListener('touchend',function(){setTimeout(function(){paused=false},1500)},{passive:true});"
        "function step(){"
        "if(!init){w=tr.scrollWidth/2;if(w){x=ltr?-w:0;init=true;}}"
        "if(init&&!paused){x+=sp;"
        "if(x<=-w){w=tr.scrollWidth/2||w;x+=w;}else if(x>=0){w=tr.scrollWidth/2||w;x-=w;}"
        "tr.style.transform='translateX('+x+'px)';}"
        "requestAnimationFrame(step);}requestAnimationFrame(step);});}"
        "function applyTheme(t){document.documentElement.dataset.theme=t;"
        "var b=document.getElementById('themeBtn');if(b)b.innerHTML=(t==='light'?'\\u263E':'\\u2600');}"
        "function bindTheme(){var s='dark';try{s=localStorage.getItem('cindera-theme')||'dark'}catch(e){}applyTheme(s);"
        "var b=document.getElementById('themeBtn');if(b)b.onclick=function(){"
        "var n=(document.documentElement.dataset.theme==='light')?'dark':'light';"
        "try{localStorage.setItem('cindera-theme',n)}catch(e){}applyTheme(n);};}"
        """function bindHeat(){var dz=document.getElementById('heatdata');if(!dz)return;var H;try{H=JSON.parse(dz.textContent)}catch(e){return}var DATA=H.DATA,COUNTS=H.COUNTS,SCORES=H.SCORES||H.COUNTS,KEVC=H.KEVC,host=document.getElementById('heatmap');if(!host)return;function esc(s){return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;')}function safeUrl(u){u=String(u==null?'':u);var p=u.slice(0,8).toLowerCase();return (p.indexOf('http://')===0||p.indexOf('https://')===0)?u:''}function cls(n){return n>=3?'hi':n>=2?'med':n>0?'low':''}function prio(x){return (x.kev?8:0)+(x.ran?4:0)+(x.hi?2:0)+(x.cve?1:0)}function nameOf(id){var p=document.getElementById('c'+id);return p?p.getAttribute('data-name'):id}function sh(h){return h&&h.length>22?h.slice(0,12)+'…'+h.slice(-6):(h||'')}function badges(x){var b='';if(x.kev)b+='<span class="hb kevb">Actively exploited</span>';if(x.ran)b+='<span class="hb ranb">Ransomware</span>';if(x.hi)b+='<span class="hb hib">High-severity</span>';if(x.h)b+='<span class="hb hcb">Healthcare</span>';return b||'<span class="hmut">—</span>'}function row(id,x){var nm=esc(nameOf(id));var cu=safeUrl('https://nvd.nist.gov/vuln/detail/'+encodeURIComponent(x.cve||''));var cm=x.ca?' <span class="hassoc" title="Known-exploited CVE associated with this threat family — patch guidance, not confirmed on this specific host">assoc</span>':'';var cve=x.cve?'<a class="hcve" href="'+esc(cu)+'" target="_blank" rel="noopener" onclick="event.stopPropagation()">'+esc(x.cve)+'</a>'+cm:'<span class="hmut">—</span>';var hs=x.hash?('<span class="hht">'+esc(x.ht||'')+'</span>'+esc(sh(x.hash))):'<span class="hmut">—</span>';var lk=safeUrl(x.lnk);return '<tr tabindex="0" data-lnk="'+esc(lk)+'" title="Open source ↗"><td>'+nm+'</td><td>'+cve+'</td><td class="hthreat">'+esc(x.threat)+'</td><td>'+esc(x.act||'')+'</td><td class="hip">'+esc(x.ip)+'</td><td class="hhash">'+hs+'</td><td>'+badges(x)+'</td><td class="hsrc">'+esc(x.src)+' <span class="hext">↗</span></td><td class="hnotes">'+(x.notes?esc(x.notes):'<span class="hmut">—</span>')+'</td></tr>'}function bindRows(){var tb=document.getElementById('heattb');if(!tb)return;tb.querySelectorAll('tr').forEach(function(tr){var u=tr.getAttribute('data-lnk');if(!u)return;tr.onclick=function(){window.open(u,'_blank','noopener')};tr.onkeydown=function(e){if(e.key==='Enter')window.open(u,'_blank','noopener')}})}function renderAll(){var all=[];Object.keys(DATA).forEach(function(id){DATA[id].recs.forEach(function(x){all.push([id,x])})});all.sort(function(A,B){var d=prio(B[1])-prio(A[1]);if(d)return d;return (SCORES[B[0]]||0)-(SCORES[A[0]]||0)});var h='';all.forEach(function(q){h+=row(q[0],q[1])});var tb=document.getElementById('heattb');if(tb)tb.innerHTML=h;var hd=document.getElementById('heathead');if(hd)hd.textContent='All geolocated indicators';var hn=document.getElementById('heathint');if(hn)hn.textContent='Showing all · hover a country to filter';bindRows()}function renderCountry(id){var d=DATA[id];if(!d)return;var h='';d.recs.slice().sort(function(a,b){return prio(b)-prio(a)}).forEach(function(x){h+=row(id,x)});var tb=document.getElementById('heattb');if(tb)tb.innerHTML=h;var hd=document.getElementById('heathead');if(hd)hd.textContent=nameOf(id)+' — '+d.recs.length+' indicator'+(d.recs.length>1?'s':'');var hn=document.getElementById('heathint');if(hn)hn.textContent='Tap elsewhere to reset';bindRows()}function colorMap(){Object.keys(SCORES).forEach(function(id){var el=document.getElementById('c'+id);if(!el)return;var c=cls(SCORES[id]||0);if(c)el.classList.add(c);if(KEVC[id])el.classList.add('kev')})}function bindCty(){document.querySelectorAll('#heatmap .cty').forEach(function(el){var id=el.getAttribute('data-id');el.addEventListener('mouseenter',function(){el.parentNode.parentNode.appendChild(el);if(DATA[id])renderCountry(id)});el.addEventListener('mouseleave',function(){if(!document.querySelector('#heatmap .cty.sel'))renderAll()});el.addEventListener('click',function(){document.querySelectorAll('#heatmap .cty.sel').forEach(function(y){y.classList.remove('sel')});if(DATA[id]){el.classList.add('sel');renderCountry(id)}else{renderAll()}})})}function draw(svg){host.innerHTML=svg;colorMap();bindCty();renderAll()}fetch('world.svg').then(function(r){return r.text()}).then(draw).catch(function(){host.innerHTML='<p class="heat-hint">Map unavailable — table only.</p>';renderAll()});}"""
    )

    if encrypted is None:
        demo_js = _DEMO_JS.replace('__LIMIT__', str(int(demo))).replace('__QR__', _QR_B64) if demo else ''
        return head + f'<div id="app">{inner}</div>' + foot + f'<script>{tab_js}{filter_js}{extra_js}bindTabs();bindFilter();bindSearch();railAuto();bindActs();bindTheme();tickers();{demo_js}</script></body></html>'

    gate = ('<div id="gate" class="gate"><div class="lk">&#128274;</div>'
            '<p>Members only. Enter the group passphrase.</p>'
            '<input id="pw" type="password" placeholder="Passphrase" autocomplete="off">'
            '<label class="rem"><input id="rem" type="checkbox"> Remember on this device</label>'
            '<button id="go">Unlock</button><div id="err" class="err"></div></div>'
            '<div id="app" style="display:none"></div>')
    dec_js = (
        "var ENC=" + json.dumps(encrypted) + ";"
        "var dec=new TextDecoder(),enc=new TextEncoder();"
        "function b64(s){return Uint8Array.from(atob(s),function(c){return c.charCodeAt(0)});}"
        "async function unlock(p){var s=b64(ENC.salt),iv=b64(ENC.iv),ct=b64(ENC.ct);"
        "var bk=await crypto.subtle.importKey('raw',enc.encode(p),{name:'PBKDF2'},false,['deriveKey']);"
        "var k=await crypto.subtle.deriveKey({name:'PBKDF2',salt:s,iterations:ENC.it,hash:'SHA-256'},"
        "bk,{name:'AES-GCM',length:256},false,['decrypt']);"
        "return dec.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:iv},k,ct));}"
        "async function attempt(p){try{document.getElementById('app').innerHTML=await unlock(p);"
        "document.getElementById('gate').style.display='none';"
        "document.getElementById('app').style.display='block';bindTabs();bindFilter();bindSearch();railAuto();bindActs();bindTheme();tickers();return true;}catch(e){return false;}}"
        "document.getElementById('go').onclick=async function(){var p=document.getElementById('pw').value;"
        "if(!p){document.getElementById('err').textContent='Enter the passphrase';return;}"
        "document.getElementById('err').textContent='Checking…';"
        "if(await attempt(p)){var r=document.getElementById('rem');"
        "if(r&&r.checked){try{localStorage.setItem('cindera-pw',p)}catch(e){}}}"
        "else document.getElementById('err').textContent='Wrong passphrase';};"
        "document.getElementById('pw').addEventListener('keydown',function(e){"
        "if(e.key==='Enter')document.getElementById('go').click();});"
        # auto-unlock: 1) shared #k= link, 2) remembered passphrase on this device (opt-in; app-gated)
        "(function(){var m=location.hash.match(/k=([^&]+)/);if(m){attempt(decodeURIComponent(m[1]));return;}"
        "try{var sp=localStorage.getItem('cindera-pw');if(sp)attempt(sp);}catch(e){}})();"
    )
    return head + gate + foot + f'<script>{tab_js}{filter_js}{extra_js}{dec_js}</script></body></html>'
