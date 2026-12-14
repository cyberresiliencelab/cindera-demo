"""Build the shareable page.  python -m cyberdigest.build

If PAGE_PASSPHRASE is set, the digest is AES-256-GCM encrypted at build time and
the published index.html contains only ciphertext — readers must enter the
passphrase to decrypt in-browser. If unset, a plain (public) page is written."""
from __future__ import annotations

import argparse
import base64
import os
from datetime import datetime, timezone
from pathlib import Path

import yaml
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

from .fetch import (collect, fetch_iocs, rescan_hashes, fetch_geo_threats,
                    fetch_epss, fetch_malwarebazaar, fetch_fda_recalls,
                    fetch_ransomware_health, tag_mitre, window_start, dedupe)
from .rank import rank
from .site import build_encrypted, build_plain, render_inner

ROOT = Path(__file__).resolve().parent.parent
PBKDF2_ITERS = 600_000  # OWASP 2023 guidance for PBKDF2-HMAC-SHA256; iter count is embedded per-page, so older links keep decrypting

# Severity by malware family — the thing the live feeds ALWAYS carry (Feodo/ThreatFox
# give IP + country + family, rarely a CVE). This is factual classification of the
# named family, NOT attack attribution. "Actively exploited" (KEV) stays CVE-sourced.
_RANSOM = {
    "lockbit", "conti", "blackcat", "alphv", "royal", "akira", "play", "blackbasta",
    "black basta", "basta", "medusa", "rhysida", "clop", "cl0p", "qilin", "hive",
    "vice society", "bianlian", "8base", "noescape", "cactus", "inc ransom", "ransomhub",
    "dragonforce", "lynx", "embargo", "phobos", "dharma", "ragnar", "avoslocker",
    "snatch", "mallox", "trigona", "darkside", "revil", "sodinokibi", "ryuk", "maze",
    "egregor", "netwalker", "babuk", "blackbyte", "karakurt", "zeppelin", "nokoyawa",
    "monti", "knight", "cuba", "hellcat", "interlock", "sarcoma", "helldown", "qilin",
}
_HISEV = {
    "emotet", "qakbot", "qbot", "trickbot", "icedid", "bumblebee", "cobaltstrike",
    "cobalt strike", "brute ratel", "bruteratel", "sliver", "mythic", "havoc", "plugx",
    "asyncrat", "remcos", "agenttesla", "agent tesla", "formbook", "redline", "raccoon",
    "vidar", "systembc", "pikabot", "darkgate", "gootloader", "bazarloader", "bazar",
    "hancitor", "smokeloader", "smoke loader", "ursnif", "gozi", "dridex", "zloader",
    "latrodectus", "netsupport", "lumma", "stealc", "amadey", "matanbuchus",
    "socgholish", "nanocore", "njrat", "warzone", "xworm", "dcrat", "quasar", "guloader",
}


def _fam_sev(name: str):
    """Return ('ran'|'hi'|None) for a malware-family string."""
    f = (name or "").lower()
    if "ransom" in f or any(k in f for k in _RANSOM):
        return "ran"
    if any(k in f for k in _HISEV):
        return "hi"
    return None


# Family -> primary known-exploited CVE (initial-access vuln for that campaign).
# Sourced from CISA/FBI #StopRansomware advisories & major vendor reporting. This is a
# FAMILY association (what to patch when this crew is active), NOT proof the C2 host
# itself runs that CVE — the UI marks these as associations. Extend/override in
# feeds.yaml via `family_cves:` (family-substring -> CVE) without touching code.
_FAMILY_CVE = {
    "akira": "CVE-2024-40766",     # SonicWall SSLVPN (CISA AA24-109A, primary 2025 vector)
    "clop": "CVE-2025-61882",      # Oracle E-Business Suite (Oct 2025 campaign)
    "cl0p": "CVE-2025-61882",
    "lockbit": "CVE-2023-4966",    # Citrix Bleed (CISA AA23-325A)
    "medusa": "CVE-2025-10035",    # Fortra GoAnywhere MFT (CISA AA25-071A)
    "play": "CVE-2024-57727",      # SimpleHelp RMM (CISA AA23-352A)
}


def _fam_cve(name: str, extra: dict) -> str:
    """Primary known-exploited CVE associated with a malware family, '' if none."""
    f = (name or "").lower()
    for k, v in {**_FAMILY_CVE, **(extra or {})}.items():
        if k in f:
            return (v or "").upper()
    return ""



def _encrypt(plaintext: str, passphrase: str):
    salt = os.urandom(16)
    iv = os.urandom(12)
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=PBKDF2_ITERS)
    key = kdf.derive(passphrase.encode())
    ct = AESGCM(key).encrypt(iv, plaintext.encode(), None)  # ct includes 16-byte tag
    b = lambda x: base64.b64encode(x).decode()
    return b(salt), b(iv), b(ct)


def main() -> int:
    ap = argparse.ArgumentParser(description="Build the Cyber Digest page")
    ap.add_argument("--config", default=str(ROOT / "feeds.yaml"))
    ap.add_argument("--out", default=os.environ.get("OUT_DIR", "public"))
    ap.add_argument("--share-url", default=os.environ.get("SHARE_URL", "your-page-url"))
    args = ap.parse_args()

    with open(args.config) as f:
        cfg = yaml.safe_load(f)

    brand = cfg.get("brand", {"name": "Cyber Digest", "tagline": ""})

    # Extra intelligence items merged into the ranked stream (fetched once over the
    # widest window, then filtered per period). rank() scores/sorts them like any item.
    extra_all: list = []
    if cfg.get("fda", True):
        extra_all += fetch_fda_recalls(window_start("monthly"))
    if cfg.get("ransomware_live", True):
        extra_all += fetch_ransomware_health(window_start("monthly"))

    # Collect raw items per period FIRST, so EPSS can be fetched once across every CVE
    # and fed INTO ranking (so high exploit-probability raises score + severity).
    raw = {}
    for period in ("daily", "weekly", "monthly"):
        since = window_start(period)
        extra = [i for i in extra_all if i.published >= since]
        raw[period] = dedupe(collect(cfg["sources"], period) + extra)

    epss = {}
    if cfg.get("epss", True):
        import re as _re
        _cre = _re.compile(r"CVE-\d{4}-\d{4,7}", _re.I)
        cves = set()
        for lst in raw.values():
            for it in lst:
                cves |= {c.upper() for c in _cre.findall(f"{it.title} {it.summary}")}
                cves |= {str(t).upper() for t in it.tags if str(t).upper().startswith("CVE-")}
        epss = fetch_epss(sorted(cves))

    digests = {}
    for period in ("daily", "weekly", "monthly"):
        digests[period] = rank(raw[period], cfg, epss=epss)

    # MITRE ATT&CK technique tagging (heuristic, additive).
    if cfg.get("mitre", True):
        for lst in digests.values():
            for it in lst:
                tag_mitre(it)

    iocs = []
    if cfg.get("iocs", True):
        iocs = fetch_iocs()
        if cfg.get("malwarebazaar", True):
            iocs = iocs + fetch_malwarebazaar()
        # rescan a bounded set of feeds that didn't publish hashes in their RSS
        rescan_n = int(cfg.get("hash_rescan", 12))
        if rescan_n:
            iocs = iocs + rescan_hashes(digests.get("weekly", []), limit=rescan_n)

    # ---- Threat Heat Map: geo-tagged malicious infrastructure ----
    geo = []
    if cfg.get("heatmap", True):
        geo = fetch_geo_threats()
        fam_cve_cfg = cfg.get("family_cves", {})
        # (a) fill a CVE for host records that lack one, from the family association map.
        #     Each indicator's OWN tagged CVE (e.g. from ThreatFox) is kept as-is; only
        #     empty ones are filled, and filled ones are marked cve_assoc for the UI.
        for r in geo:
            if not (r.get("cve") or "").strip():
                fc = _fam_cve(r.get("threat"), fam_cve_cfg)
                if fc:
                    r["cve"], r["cve_assoc"] = fc, True
        # (b) join CISA KEV impact flags (actively-exploited / ransomware) by CVE — runs
        #     AFTER (a) so family-associated CVEs also pick up KEV flags when applicable.
        kev_flags = {}
        for it in digests.get("monthly", []):
            tags = [str(t).upper() for t in getattr(it, "tags", [])]
            cves = [t for t in tags if t.startswith("CVE-")]
            if not cves:
                continue
            ak = ("ACTIVELY EXPLOITED" in tags) or getattr(it, "source", "") == "CISA KEV"
            rn = "RANSOMWARE" in tags
            for c in cves:
                p = kev_flags.get(c, (False, False))
                kev_flags[c] = (p[0] or ak, p[1] or rn)
        for r in geo:
            f = kev_flags.get((r.get("cve") or "").upper())
            if f:
                r["kev"], r["ran"] = f[0], (r.get("ran") or f[1])
        # (c) family-based severity so LIVE host records still rank honestly
        for r in geo:
            if r.get("kev") or r.get("ran"):
                continue
            sev = _fam_sev(r.get("threat"))
            if sev == "ran":
                r["ran"] = True
            elif sev == "hi":
                r["hi"] = True

    passphrase = os.environ.get("PAGE_PASSPHRASE", "").strip()
    if passphrase:
        inner = render_inner(digests, cfg.get("display"), cfg.get("sources"), iocs, geo)
        salt_b64, iv_b64, ct_b64 = _encrypt(inner, passphrase)
        page = build_encrypted(salt_b64, iv_b64, ct_b64, PBKDF2_ITERS, args.share_url, brand)
        mode = f"ENCRYPTED (AES-256-GCM, PBKDF2 {PBKDF2_ITERS} iters)"
    else:
        page = build_plain(digests, args.share_url, brand, cfg.get("display"), cfg.get("sources"), iocs, geo,
                          demo=(int(cfg.get("demo_clicks", 4)) if cfg.get("demo") else 0))
        mode = "PLAIN (public) — set PAGE_PASSPHRASE to lock it"

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "index.html").write_text(page, encoding="utf-8")

    # ---- Threat Heat Map world geometry (public, non-sensitive) ----
    world_svg = ROOT / "world.svg"
    if world_svg.exists():
        (out / "world.svg").write_bytes(world_svg.read_bytes())
        print(f"Wrote {out/'world.svg'} (heat map geometry)")
    else:
        print("  ! world.svg not found at repo root — heat map will show table only")

    # ---- alert beacon for the mobile app (Option 1 local notifications) ----
    # Public, NON-SENSITIVE change-signal only: counts + a signature over the set of
    # critical / high-healthcare item links. No titles are exposed. The app polls this,
    # and when `sig` changes it raises a GENERIC local notification; details stay behind
    # the passphrase in the app.
    import hashlib
    import json as _json
    recent = digests.get("daily") or digests.get("weekly") or []
    crit = [i for i in recent if getattr(i, "severity", "") == "critical"]
    health_hi = [i for i in recent if getattr(i, "category", "") == "health"
                 and getattr(i, "severity", "") in ("critical", "high")]
    ids = sorted({i.link for i in crit} | {i.link for i in health_hi})
    sig = hashlib.sha256("|".join(ids).encode()).hexdigest()[:16]
    beacon = {
        "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sig": sig,
        "n_critical": len(crit),
        "n_health": len(health_hi),
    }
    (out / "alerts.json").write_text(_json.dumps(beacon), encoding="utf-8")
    print(f"Wrote {out/'alerts.json'} (sig {sig}, critical {len(crit)}, health {len(health_hi)})")
    print(f"Wrote {out/'index.html'} [{mode}] "
          f"(daily {len(digests['daily'])}, weekly {len(digests['weekly'])}, "
          f"monthly {len(digests['monthly'])})")
    if passphrase and args.share_url and args.share_url != "your-page-url":
        from urllib.parse import quote
        link = f"{args.share_url.rstrip('/')}/#k={quote(passphrase)}"
        print("\nReady-to-share link (tap opens + unlocks — this link IS the key):")
        print(f"  {link}")
        print("Roll it over anytime: change PAGE_PASSPHRASE and re-run; old links stop working.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
