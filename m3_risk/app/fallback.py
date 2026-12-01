"""Abgleich ohne CVE-Daten (README Abschnitt 4, Wege 4 und 5).

Weg 4 (name_only): Produktname aus den M2-Entitaeten -> Komponente mit gleichem Produktnamen.
  * Meldung ohne CVE (Kategorie VULNERABILITY/ATTACK), oder
  * Meldung mit CVE, zu der es weder NVD- noch OSV-Daten gibt (Ersatzweg, bis M1 die Daten liefert).
  Version immer "unknown" (M2 fuellt version_text bisher nicht) -> immer manuelle Pruefung.
  Nennt die Meldung einen Hersteller und die Komponente hat einen, muessen beide passen.

Weg 5 (vendor_exposure): Hersteller aus den M2-Entitaeten -> alle Komponenten dieses Herstellers.
  * Kategorie REGULATION/GEOPOLITICS.
  * Ein Treffer je Asset (wie eine Gruppe im Task-Manager); die einzelnen Komponenten stehen in
    match_details.components und koennen in der Oberflaeche aufgeklappt werden.

Nur exakte Namen nach Normalisierung, keine unscharfe Suche: "Server" soll nicht alles treffen.
"""
from __future__ import annotations

from typing import Any

from .matching import Candidate, MatchResult, dependency_path
from .normalize import normalize_product, normalize_vendor

NAME_CATEGORIES = {"VULNERABILITY", "ATTACK"}
VENDOR_CATEGORIES = {"REGULATION", "GEOPOLITICS"}

CONFIDENCE = {"name_with_vendor": 0.6, "name_only": 0.4, "vendor_exposure": 0.5}

# Zu allgemeine Produktnamen, die allein keinen Treffer ergeben duerfen
GENERIC_NAMES = {
    "server", "client", "app", "application", "software", "system", "service", "services", "web", "api",
    "database", "router", "firewall", "switch", "vpn", "update", "patch", "cloud", "portal", "gateway",
    "plugin", "browser", "agent", "os", "firmware", "network",
}

_COMPONENTS_SQL = """
    SELECT c.id, c.asset_id, c.name, c.version, c.vendor_norm, c.product_norm, c.parent_component_id
      FROM m3.sbom_components c
      JOIN m3.assets a ON a.id = c.asset_id AND a.is_active
     WHERE c.is_active
     ORDER BY c.asset_id, c.parent_component_id NULLS FIRST, c.id
"""


def entity_names(entities: list[list]) -> tuple[set[str], set[str]]:
    """M2-Entitaeten [Typ, Name, Version] -> (Produkte, Hersteller), gleich normalisiert wie das Inventar."""
    products, vendors = set(), set()
    for etype, name, _version in entities:
        if etype == "PRODUCT":
            p = normalize_product(name)
            if p and len(p) >= 3 and p not in GENERIC_NAMES:
                products.add(p)
        elif etype == "VENDOR":
            v = normalize_vendor(name)
            if v and len(v) >= 2:
                vendors.add(v)
    return products, vendors


def _product_keys(comp: dict[str, Any]) -> set[str]:
    return {k for k in (comp["product_norm"], normalize_product(comp["name"])) if k}


def match_by_name(conn, raw_item_id: int, entities: list[list], cve_ids: list[str] | None) -> MatchResult:
    """Weg 4. cve_ids: CVEs der Meldung ohne NVD/OSV-Daten; leer/None = Meldung ohne CVE."""
    result = MatchResult(candidates={}, not_affected=set())
    products, vendors = entity_names(entities)
    if not products:
        return result
    keys = list(cve_ids or [None])
    for comp in conn.execute(_COMPONENTS_SQL).fetchall():
        hits = _product_keys(comp) & products
        if not hits:
            continue
        if vendors and comp["vendor_norm"]:
            if comp["vendor_norm"] not in vendors:
                continue                                 # gleicher Produktname, anderer Hersteller
            confidence = CONFIDENCE["name_with_vendor"]
        else:
            confidence = CONFIDENCE["name_only"]
        path = dependency_path(conn, comp["id"])
        for cve_id in keys:
            cand = Candidate(
                component_id=comp["id"], asset_id=comp["asset_id"], cve_id=cve_id, match_method="name_only",
                confidence=confidence, version_status="unknown",
                match_details={"component_version": comp["version"], "matched_product": sorted(hits)[0],
                               "matched_vendor": comp["vendor_norm"] if vendors and comp["vendor_norm"] else None,
                               "reason": "cve_without_data" if cve_id else "no_cve"},
                dependency_path=path, key=None if cve_id else f"raw:{raw_item_id}")
            result.candidates[(comp["id"], cand.match_key)] = cand
    return result


def match_vendor(conn, raw_item_id: int, entities: list[list]) -> MatchResult:
    """Weg 5: ein Treffer je Asset mit allen Komponenten des Herstellers."""
    result = MatchResult(candidates={}, not_affected=set())
    _products, vendors = entity_names(entities)
    if not vendors:
        return result
    groups: dict[tuple[int, str], list[dict[str, Any]]] = {}
    for comp in conn.execute(_COMPONENTS_SQL).fetchall():
        if comp["vendor_norm"] in vendors:
            groups.setdefault((comp["asset_id"], comp["vendor_norm"]), []).append(comp)
    by_asset: dict[int, list[tuple[str, list]]] = {}
    for (asset_id, vendor), comps in sorted(groups.items()):
        by_asset.setdefault(asset_id, []).append((vendor, comps))
    for asset_id, vendor_groups in by_asset.items():
        comps = [c for _v, cs in vendor_groups for c in cs]
        top = comps[0]                                   # oberste Komponente (ohne Eltern), sonst kleinste ID
        cand = Candidate(
            component_id=top["id"], asset_id=asset_id, cve_id=None, match_method="vendor_exposure",
            confidence=CONFIDENCE["vendor_exposure"], version_status="not_applicable",
            match_details={"vendors": [v for v, _ in vendor_groups], "component_count": len(comps),
                           "components": [{"id": c["id"], "name": c["name"], "version": c["version"]}
                                          for c in comps[:50]]},
            dependency_path=dependency_path(conn, top["id"]), key=f"raw:{raw_item_id}")
        result.candidates[(top["id"], cand.match_key)] = cand
    return result
