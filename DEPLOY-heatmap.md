# Cindera — Heat Map + Search + Security fix: deploy notes

This bundle adds, to the brief renderer (content-side, **no App Store update**):
1. **Threat Heat Map tab** — choropleth of malicious infrastructure by country, with a
   drill-down table (Country · CVE · Threat · Activity · Host IP · IOC hash · Impact ·
   Source · Notes). Hover/tap a country to filter; click a row to open its source; CVE
   opens NVD. Impact badges (Actively exploited / Ransomware) come from CISA KEV.
   **Shading is severity-weighted**, not a raw count: each host scores by impact
   (actively-exploited = 3, ransomware = 2, CVE-linked = 1.5, else 1) and a country's
   total decides its tier (Low / Elevated / Major). So a country hosting a single
   actively-exploited C2 ranks above one with several low-signal hosts — the places where
   critical/exploited activity is percolating burn hottest. Critical rows sort to the top
   of the table.
2. **IOC/keyword search bar** (above the coverage banner).
3. **Security fix** — `_esc()` now escapes quotes too (closes an attribute-injection XSS;
   see cindera-security-review).

## Files to put in the repo
- `cyberdigest/site.py`   (replace)
- `cyberdigest/fetch.py`  (replace)
- `cyberdigest/build.py`  (replace)
- `world.svg`             (NEW — commit at the repo ROOT; build copies it to the site)

No new Python dependencies. No new secrets. (`THREATFOX_AUTH_KEY` you already have;
Feodo Tracker needs no key. A free CC0 IP→country list is fetched at build time to
geolocate ThreatFox IP indicators — if that fetch fails, the map simply uses Feodo only.)

## Deploy SAFELY (your site is live)
1. Put these on a **branch** (not main).
2. GitHub → Actions → the build workflow → **Run workflow** (workflow_dispatch) on that branch.
3. Open the built page → **Heat Map** tab. Confirm the map shades countries and the table
   fills. (If the map is blank but the table shows, `world.svg` isn't at the repo root.)
4. Merge to **main**. The heat tab is isolated and degrades to an empty map on any feed
   hiccup, so existing tabs are never affected.

## Optional config (feeds.yaml)
- `heatmap: false`  → disable the heat map entirely (defaults to on).

## Honest data notes
- Country "heat" = malicious-host count (Feodo C2 IPs + geolocated ThreatFox IP IOCs).
- **Hash + country rarely co-occur** in free feeds (hash IOCs have no IP), so the IOC-hash
  cell is often "—" on geolocated rows; rich hashes remain in the HASH IOC ticker.
- No country is ever invented for a hash or a bare CVE.

## After deploy: rotate the passphrase once
Because the XSS fix matters most where a remembered passphrase could have leaked, change
`PAGE_PASSPHRASE` and re-run — old links stop working, clean reset.
