"""OSV: betroffene Pakete -> cve_affected ('osv'), auf zwei Wegen:
1. CVEs, die in raw_items neu aufgetaucht sind (fetch_state.since = fetched_at, ab dem raw_items zaehlen).
2. Pakete aus den SBOMs von M3 (m3.sbom_components, nur lesend): OSV-querybatch je purl liefert die
   Schwachstellen dieser Paketversion, deren CVE-Aliase werden wie unter 1. geladen. Damit findet der
   SBOM-Abgleich von M3 (Weg 2) auch Luecken, die keine Meldung nennt. fetch_state.sbom_since = updated_at
   der zuletzt gepruefte Komponente; alle sbom_recheck_days werden alle purls erneut geprueft (neue Luecken).
source.config: batch (200 CVEs je Lauf), sbom_batch (500 purls je Lauf), sbom_recheck_days (7)."""
from datetime import datetime, timedelta, timezone

from .. import facts
from ..httpclient import FetchError
from ..models import FetchResult

DEFAULT_URL = "https://api.osv.dev/v1/vulns"
_QUERYBATCH_MAX = 1000      # Grenze der OSV-API je Anfrage
_RANGE_TYPES = {"ECOSYSTEM", "SEMVER"}
# Der Eintrag zur CVE-ID enthaelt meist nur Git-Bereiche; die Pakete stehen in diesen Alias-Eintraegen.
_PACKAGE_ALIASES = ("GHSA-", "PYSEC-", "RUSTSEC-", "GO-")
_MAX_ALIASES = 10


def parse_vuln(vuln: dict) -> list[dict]:
    rows = []
    for aff in vuln.get("affected", []):
        pkg = aff.get("package") or {}
        eco, name = pkg.get("ecosystem"), pkg.get("name")
        if not eco or not name:
            continue
        base = {"ecosystem": eco, "package_name": name}
        for rng in aff.get("ranges", []):
            if rng.get("type") not in _RANGE_TYPES:
                continue
            start = None
            open_range = False
            for ev in rng.get("events", []):
                if "introduced" in ev:
                    if open_range:
                        rows.append({**base, "version_start_including": start})
                    start = None if ev["introduced"] == "0" else ev["introduced"]
                    open_range = True
                elif "fixed" in ev or "last_affected" in ev:
                    row = {**base, "version_start_including": start}
                    if "fixed" in ev:
                        row["version_end_excluding"] = ev["fixed"]
                    else:
                        row["version_end_including"] = ev["last_affected"]
                    rows.append(row)
                    open_range = False
            if open_range:
                rows.append({**base, "version_start_including": start})
        for v in aff.get("versions", []):
            rows.append({**base, "version_exact": v})
    return rows


def _get_vuln(http, url: str) -> dict | None:
    try:
        return http.get(url).json()
    except FetchError as exc:
        if exc.status == 404:
            return None             # OSV kennt diese ID (noch) nicht
        raise


def load_rows(http, base: str, cve_id: str) -> list[dict] | None:
    """Paketzeilen zu einer CVE inklusive Alias-Eintraegen. None, wenn OSV die CVE nicht kennt."""
    vuln = _get_vuln(http, f"{base}/{cve_id}")
    if vuln is None:
        return None
    rows = parse_vuln(vuln)
    aliases = [a for a in vuln.get("aliases") or [] if a.startswith(_PACKAGE_ALIASES)]
    for alias in aliases[:_MAX_ALIASES]:
        other = _get_vuln(http, f"{base}/{alias}")
        if other and not other.get("withdrawn"):
            rows += parse_vuln(other)
    return rows


def querybatch_url(base: str) -> str:
    """https://api.osv.dev/v1/vulns -> https://api.osv.dev/v1/querybatch"""
    return base.rsplit("/", 1)[0] + "/querybatch"


def query_purls(http, url: str, purls: list[str]) -> set[str]:
    """IDs der Schwachstellen, die OSV fuer diese Paketversionen kennt (GHSA, PYSEC, CVE, ...)."""
    ids: set[str] = set()
    for i in range(0, len(purls), _QUERYBATCH_MAX):
        chunk = purls[i:i + _QUERYBATCH_MAX]
        body = http.post(url, json={"queries": [{"package": {"purl": p}} for p in chunk]}).json()
        for result in body.get("results") or []:
            ids.update(v["id"] for v in result.get("vulns") or [] if v.get("id"))
    return ids


def cve_ids_for(http, base: str, vuln_ids: set[str]) -> set[str]:
    """CVE-IDs zu OSV-Eintraegen: die ID selbst oder ihre CVE-Aliase. Eintraege ohne CVE fallen weg,
    weil cve_affected an cve_facts haengt."""
    cves = {v for v in vuln_ids if v.startswith("CVE-")}
    for vuln_id in sorted(vuln_ids - cves):
        vuln = _get_vuln(http, f"{base}/{vuln_id}")
        if vuln and not vuln.get("withdrawn"):
            cves.update(a for a in vuln.get("aliases") or [] if a.startswith("CVE-"))
    return cves


def _sbom_purls(conn, since: datetime, limit: int) -> list[dict]:
    if conn.execute("SELECT to_regclass('m3.sbom_components') AS t").fetchone()["t"] is None:
        return []
    # Nur Pakete, die M3 ueber OSV abgleicht (osv_package gesetzt) und mit Version
    return conn.execute(
        """
        SELECT purl, max(updated_at) AS changed
        FROM m3.sbom_components
        WHERE is_active AND purl IS NOT NULL AND osv_package IS NOT NULL AND version IS NOT NULL
          AND updated_at >= %s
        GROUP BY purl ORDER BY changed, purl LIMIT %s
        """,
        (since, limit),
    ).fetchall()


def fetch_sbom(cfg: dict, state: dict, http, conn, base: str, done: set[str]) -> tuple[dict, int, int]:
    """Weg 2: SBOM-Pakete. Rueckgabe: (neuer Teilzustand, gepruefte purls, geaenderte CVEs)."""
    batch = int(cfg.get("sbom_batch", 500))
    recheck = timedelta(days=float(cfg.get("sbom_recheck_days", 7)))
    started = datetime.now(timezone.utc)
    epoch = datetime.fromtimestamp(0, timezone.utc)
    full_at = facts.parse_ts(state.get("sbom_full_at"))
    since = facts.parse_ts(state.get("sbom_since")) or epoch
    full = bool(state.get("sbom_full"))      # volle Pruefung laeuft noch (mehr purls als sbom_batch)
    if not full and (full_at is None or started - full_at >= recheck):
        since, full_at, full = epoch, started, True
    rows = _sbom_purls(conn, since, batch)
    changed = 0
    if rows:
        vuln_ids = query_purls(http, querybatch_url(base), [r["purl"] for r in rows])
        cves = cve_ids_for(http, base, vuln_ids) - done
        if not full:
            # Neue Komponenten: CVEs mit OSV-Daten sind schon aktuell, die erneuert die volle Pruefung
            known = conn.execute(
                "SELECT DISTINCT cve_id FROM cve_affected WHERE data_source = 'osv' AND cve_id = ANY(%s)",
                (sorted(cves),)).fetchall()
            cves -= {r["cve_id"] for r in known}
        for cve in sorted(cves):
            affected = load_rows(http, base, cve)
            if affected is None:
                continue
            facts.ensure_stub(conn, [cve])
            if facts.replace_affected(conn, cve, "osv", affected):
                changed += 1
            done.add(cve)
    more = len(rows) >= batch
    next_since = rows[-1]["changed"] if more else started
    return ({"sbom_since": next_since.isoformat(), "sbom_full_at": full_at.isoformat(), "sbom_full": full and more},
            len(rows), changed)


def fetch(source: dict, state: dict | None, http, conn) -> FetchResult:
    cfg = source.get("config") or {}
    batch = int(cfg.get("batch", 200))
    started = datetime.now(timezone.utc)
    since = facts.parse_ts((state or {}).get("since")) or datetime.fromtimestamp(0, timezone.utc)
    todo = conn.execute(
        """
        SELECT cve, min(fetched_at) AS first_seen
        FROM (SELECT unnest(cve_ids) AS cve, fetched_at FROM raw_items WHERE fetched_at >= %s) t
        GROUP BY cve ORDER BY first_seen, cve LIMIT %s
        """,
        (since, batch),
    ).fetchall()
    base = (source["url"] or DEFAULT_URL).rstrip("/")
    changed = 0
    done: set[str] = set()
    for row in todo:
        rows = load_rows(http, base, row["cve"])
        done.add(row["cve"])
        if rows is None:
            continue
        facts.ensure_stub(conn, [row["cve"]])
        if facts.replace_affected(conn, row["cve"], "osv", rows):
            changed += 1
    next_since = todo[-1]["first_seen"] if len(todo) >= batch else started
    sbom_state, purls, sbom_changed = fetch_sbom(cfg, state or {}, http, conn, base, done)
    return FetchResult(state={"since": next_since.isoformat(), **sbom_state},
                       seen=len(todo) + purls, changed=changed + sbom_changed)
