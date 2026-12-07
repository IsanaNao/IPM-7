"""CPE-Woerterbuch fuer das Inventar: Hersteller und Produkte in der Schreibweise der NVD.

M3 gleicht Inventar und Schwachstellen ueber vendor/product der NVD-CPEs ab. Wer die Inventar-CSV schreibt, braucht
deshalb die genaue Schreibweise ("fortios" statt "FortiGate"). Die Suche liest m4.cpe_products, eine Sicht ueber
public.cve_affected, die M4 im Hintergrund neu aufbaut, wenn sie leer oder aelter als CPE_REFRESH_HOURS ist.
"""
from __future__ import annotations

import logging
import re
import threading

import psycopg
from fastapi import APIRouter, Depends, Query

from .. import config, db
from ..db import get_conn
from ..deps import current_user

log = logging.getLogger("m4")

router = APIRouter(prefix="/api/cpe", tags=["inventory"])

JOB_NAME = "cpe_products"
ADVISORY_LOCK_ID = 42004007
_refresh_lock = threading.Lock()


def refresh_cpe_products() -> None:
    """Baut m4.cpe_products neu auf. Laeuft im Hintergrund, hoechstens einmal gleichzeitig (auch ueber Prozesse)."""
    if not _refresh_lock.acquire(blocking=False):
        return
    try:
        with db.connect() as conn:
            if not conn.execute("SELECT pg_try_advisory_lock(%s) AS ok", (ADVISORY_LOCK_ID,)).fetchone()["ok"]:
                return
            error = None
            try:
                populated = conn.execute(
                    """SELECT ispopulated FROM pg_matviews
                        WHERE schemaname = 'm4' AND matviewname = 'cpe_products'""").fetchone()["ispopulated"]
                # CONCURRENTLY: die Suche funktioniert waehrend des Neuaufbaus weiter (geht erst ab dem zweiten Mal)
                conn.execute(f"REFRESH MATERIALIZED VIEW {'CONCURRENTLY ' if populated else ''}m4.cpe_products")
            except psycopg.Error as exc:
                log.error("CPE-Woerterbuch konnte nicht aufgebaut werden: %s", exc)
                error = type(exc).__name__
            finally:
                conn.execute(
                    """INSERT INTO m4.jobs (name, last_run_at, last_error) VALUES (%s, now(), %s)
                       ON CONFLICT (name) DO UPDATE SET last_run_at = EXCLUDED.last_run_at, last_error = EXCLUDED.last_error""",
                    (JOB_NAME, error))
                conn.execute("SELECT pg_advisory_unlock(%s)", (ADVISORY_LOCK_ID,))
    finally:
        _refresh_lock.release()


def _state(conn: psycopg.Connection) -> dict:
    return conn.execute(
        """SELECT (SELECT ispopulated FROM pg_matviews WHERE schemaname = 'm4' AND matviewname = 'cpe_products') AS ready,
                  j.last_run_at AS refreshed_at,
                  coalesce(j.last_run_at < now() - make_interval(hours => %s), true) AS stale
             FROM (SELECT 1) one LEFT JOIN m4.jobs j ON j.name = %s""",
        (config.CPE_REFRESH_HOURS, JOB_NAME)).fetchone()


def normalize(text: str) -> str:
    """Wie NVD-CPEs: klein, Leerzeichen als Unterstrich."""
    return re.sub(r"\s+", "_", text.strip().lower())


def _prefix(text: str) -> str:
    """LIKE-Muster 'text%'. _ und % sind in CPE-Namen normale Zeichen und werden maskiert."""
    return re.sub(r"([\\%_])", r"\\\1", text) + "%"


def cpe23(row: dict) -> str:
    return f"cpe:2.3:{row['part'] or 'a'}:{row['vendor']}:{row['product']}:*:*:*:*:*:*:*:*"


@router.get("/suggest")
def suggest(q: str = Query(min_length=2, max_length=100, description="Anfang von Hersteller oder Produkt, "
                                                                       "oder 'Hersteller Produkt'"),
            limit: int = Query(default=15, ge=1, le=50),
            _: dict = Depends(current_user), conn: psycopg.Connection = Depends(get_conn)) -> dict:
    state = _state(conn)
    if not state["ready"] or state["stale"]:
        threading.Thread(target=refresh_cpe_products, name="cpe-refresh", daemon=True).start()
    if not state["ready"]:
        return {"ready": False, "refreshed_at": None, "items": []}

    term = normalize(q)
    where = ["product LIKE %(p)s ESCAPE '\\'", "vendor LIKE %(p)s ESCAPE '\\'"]
    params: dict = {"term": term, "p": _prefix(term), "limit": limit}
    words = q.strip().lower().split(None, 1)
    if len(words) == 2:
        # "fortinet fortios" -> Hersteller fortinet, Produkt fortios
        where.append("(vendor LIKE %(v)s ESCAPE '\\' AND product LIKE %(p2)s ESCAPE '\\')")
        params["v"] = _prefix(words[0])
        params["p2"] = _prefix(normalize(words[1]))
    rows = conn.execute(
        f"""SELECT vendor, product, part, cve_count FROM m4.cpe_products
             WHERE {" OR ".join(where)}
             ORDER BY (product = %(term)s) DESC, (product LIKE %(p)s ESCAPE '\\') DESC, cve_count DESC, vendor, product
             LIMIT %(limit)s""", params).fetchall()
    return {"ready": True, "refreshed_at": state["refreshed_at"],
            "items": [{**r, "cpe23": cpe23(r)} for r in rows]}
