"""Score and prioritise items so the digest leads with what matters."""
from __future__ import annotations

import re
from datetime import datetime, timezone

from .fetch import Item

_CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
_CVSS = re.compile(r"cvss[:\s]*v?\d?\.?\d?[:\s]*([0-9]{1,2}(?:\.\d)?)", re.I)
# active-exploitation signals: these always surface as critical, near the top.
_EXPLOIT = re.compile(
    r"actively exploited|exploited in the wild|in the wild|under active exploitation|"
    r"mass exploitation|known exploited|added to (?:the )?kev|zero[-\s]?day",
    re.I,
)

_SEV_ORDER = {"critical": 3, "high": 2, "medium": 1, "info": 0}
_SEV_RANK = {v: k for k, v in _SEV_ORDER.items()}

_health_re_cache: dict[tuple, "re.Pattern | None"] = {}


def _health_pattern(cfg: dict):
    kws = tuple(cfg.get("health_keywords", []))
    if kws not in _health_re_cache:
        _health_re_cache[kws] = (
            re.compile(r"\b(?:" + "|".join(re.escape(k) for k in kws) + r")\b", re.I)
            if kws else None
        )
    return _health_re_cache[kws]


def _extract_cvss(text: str) -> float:
    best = 0.0
    for m in _CVSS.finditer(text):
        try:
            best = max(best, float(m.group(1)))
        except ValueError:
            continue
    return best


def score_item(it: Item, cfg: dict, epss: dict | None = None) -> Item:
    text = f"{it.title} {it.summary}".lower()
    keyword_cfg = cfg["keywords"]
    weights = cfg["priority_keywords"]

    sev = "info"
    score = it.weight  # start from source authority

    # keyword-driven severity (highest tier wins)
    for level in ("critical", "high", "medium"):
        hits = [kw for kw in keyword_cfg[level] if kw in text]
        if hits:
            score += weights[level] * len(hits)
            if _SEV_ORDER[level] > _SEV_ORDER[sev]:
                sev = level
            it.tags.extend(hits[:2])

    # CVSS override
    cvss = _extract_cvss(text)
    if cvss >= cfg.get("cvss_critical_threshold", 9.0):
        sev = "critical"
        score += 3.0
        it.tags.append(f"CVSS {cvss}")

    # CVE presence is a concreteness signal
    cves = _CVE.findall(it.title + " " + it.summary)
    if cves:
        score += 0.5
        it.tags.extend(sorted(set(c.upper() for c in cves))[:3])

    # EPSS exploit-probability — modelled likelihood a CVE is exploited in the next 30
    # days (FIRST.org). epss maps CVE -> (probability, percentile). High EPSS boosts the
    # score and floors severity, so a vuln attackers are likely to hit climbs the brief
    # even before it's confirmed in the wild. Thresholds are config-driven:
    #   epss_weight   (default 3.0) — score added = probability * weight
    #   epss_high     (default 0.7) — >= this floors severity to HIGH
    #   epss_critical (default 0.9) — >= this floors severity to CRITICAL
    if epss:
        item_cves = set(c.upper() for c in cves) | {
            str(t).upper() for t in it.tags if str(t).upper().startswith("CVE-")
        }
        best = (0.0, 0.0)
        for c in item_cves:
            s = epss.get(c)
            if s and s[0] > best[0]:
                best = s
        if best[0] > 0:
            it.epss, it.epss_pct = best[0], best[1]
            score += best[0] * float(cfg.get("epss_weight", 3.0))
            e_crit = float(cfg.get("epss_critical", 0.9))
            e_high = float(cfg.get("epss_high", 0.7))
            if best[0] >= e_crit and _SEV_ORDER[sev] < _SEV_ORDER["critical"]:
                sev = "critical"
            elif best[0] >= e_high and _SEV_ORDER[sev] < _SEV_ORDER["high"]:
                sev = "high"

    # advisories are inherently actionable
    if it.tier == "advisory":
        score += 1.0

    # ALWAYS-SURFACE: active exploitation / zero-day / KEV are forced critical and
    # boosted so they can never be capped out or buried below routine items.
    if _EXPLOIT.search(text):
        score += 4.0
        sev = "critical"
        it.tags.insert(0, "exploited")

    # healthcare routing: dedicated health sources keep their category; general
    # news/intel items about a healthcare breach get pulled into the health bucket
    # too. Formal advisories (incl. CISA medical-device) stay under advisories.
    # Word-boundary match so short tokens (phi, ehr) don't fire inside "phishing" etc.
    if it.category != "advisories":
        pat = _health_pattern(cfg)
        if pat and pat.search(text):
            it.category = "health"

    # PRIORITY: healthcare items are boosted so breaches surface near the top
    # (configurable via category_boost in feeds.yaml). A health breach that is also
    # actively exploited still outranks everything thanks to the exploit boost above.
    boost = cfg.get("category_boost", {}).get(it.category, 0.0)
    if boost:
        score += float(boost)
        if it.category == "health" and cfg.get("health_pin") and _SEV_ORDER[sev] < _SEV_ORDER["high"]:
            sev = "high"  # ensures healthcare breaches are pinned above routine items

    # recency: gentle decay so a 6-day-old item ranks below a fresh one
    age_h = (datetime.now(timezone.utc) - it.published).total_seconds() / 3600
    score *= max(0.5, 1.0 - age_h / 720)  # ~30-day half-ish decay floor

    it.score = round(score, 3)
    it.severity = sev
    it.tags = list(dict.fromkeys(it.tags))  # unique, order-preserving
    return it


def rank(items: list[Item], cfg: dict, top_n: int | None = None, epss: dict | None = None) -> list[Item]:
    scored = [score_item(it, cfg, epss) for it in items]
    scored.sort(key=lambda x: (x.score, x.published), reverse=True)
    return scored[:top_n] if top_n else scored


def severity_emoji(sev: str) -> str:
    return {"critical": "🔴", "high": "🟠", "medium": "🟡", "info": "⚪"}.get(sev, "⚪")
