"""M4 Zentrale API und Benachrichtigung.

Routen fuer die Weboberflaeche liegen unter /api (nginx reicht /api/ unveraendert durch) und brauchen ein JWT.
Interne Routen (/health, spaeter /notify fuer n8n) liegen ohne Praefix. Details: m4_api/README.md.
"""
from __future__ import annotations

import logging
import os
import secrets
import threading
import time
from contextlib import asynccontextmanager

import psycopg
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from . import audit, config, db, security
from .routers import auth, findings, notifications, operations, reports, sources, status_rules, users

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
log = logging.getLogger("m4")


def ensure_admin(conn: psycopg.Connection) -> None:
    """Legt den ersten Admin aus der .env an, solange es keinen aktiven Admin gibt."""
    with conn.transaction():
        conn.execute("SELECT pg_advisory_xact_lock(42004004)")   # mehrere Starts gleichzeitig: nur einer legt an
        if conn.execute("SELECT 1 FROM m4.users WHERE role = 'admin' AND is_active").fetchone():
            return
        password = config.ADMIN_PASSWORD
        generated = not password
        if generated:
            password = secrets.token_urlsafe(16)
            log.warning("ADMIN_PASSWORD ist nicht gesetzt. Einmaliges Startpasswort fuer '%s': %s "
                        "(bei der ersten Anmeldung muessen Benutzername und Passwort geaendert werden)",
                        config.ADMIN_USERNAME, password)
        # Zufallspasswort: bei der ersten Anmeldung eigenen Benutzernamen und eigenes Passwort waehlen
        row = conn.execute(
            """INSERT INTO m4.users (username, password_hash, role, must_change_password, must_change_username)
               VALUES (%s, %s, 'admin', %s, %s)
               ON CONFLICT ((lower(username))) DO NOTHING RETURNING id""",
            (config.ADMIN_USERNAME, security.hash_password(password), generated, generated),
        ).fetchone()
        if row is None:
            log.warning("Kein aktiver Admin, aber Benutzer '%s' existiert schon (inaktiv oder andere Rolle). "
                        "Bitte manuell pruefen.", config.ADMIN_USERNAME)
            return
        audit.write(conn, None, None, "create", "user", row["id"],
                    {"username": config.ADMIN_USERNAME, "role": "admin", "bootstrap": True}, username="system")
        log.info("Start-Admin '%s' angelegt", config.ADMIN_USERNAME)


# ---------------------------------------------------------------- Bereitschaft
# Fehlt das Schema m4 (Datenbank-Volume aelter als m4_initial.sql) oder ist die Datenbank nicht erreichbar,
# startet M4 trotzdem: /health bleibt erreichbar (sonst warten n8n und web endlos und es laufen keine
# Zeitplaene), die /api-Routen antworten mit 503 und einem Hinweis. Ist das Problem behoben, prueft die
# naechste Anfrage erneut, ein Neustart ist nicht noetig.

SCHEMA_MISSING = ("Datenbankschema m4 fehlt: die Datenbank wurde vor m4_initial.sql angelegt. "
                  "Nachladen siehe m4_api/README.md, Abschnitt 'Bestehende Datenbank'.")
DB_UNREACHABLE = "Datenbank nicht erreichbar"

_state = {"problem": "noch nicht geprueft"}
_state_lock = threading.Lock()


# Spalten, die nach dem ersten Schema dazugekommen sind. db/init/ laeuft nur auf einem leeren Volume,
# deshalb ergaenzt M4 sie in bestehenden Datenbanken selbst (nur im eigenen Schema m4, idempotent).
SCHEMA_UPGRADES = (
    "ALTER TABLE m4.users ADD COLUMN IF NOT EXISTS must_change_password boolean NOT NULL DEFAULT false",
    "ALTER TABLE m4.users ADD COLUMN IF NOT EXISTS must_change_username boolean NOT NULL DEFAULT false",
    # Regeln je Empfaenger statt eigener Tabelle notification_rules. Alte Regeln werden uebernommen:
    # niedrigste aktive Stufe, deren Zeitpunkt und Entwarnung fuer Gruppe und Kanal des Empfaengers.
    """
    DO $$
    BEGIN
        IF NOT EXISTS (SELECT 1 FROM information_schema.columns
                        WHERE table_schema = 'm4' AND table_name = 'recipients' AND column_name = 'channel') THEN
            ALTER TABLE m4.recipients
                ADD COLUMN channel text,
                ADD COLUMN min_risk_level text NOT NULL DEFAULT 'high',
                ADD COLUMN timing text NOT NULL DEFAULT 'immediate',
                ADD COLUMN notify_resolved boolean NOT NULL DEFAULT false;
            -- Bisher durfte ein Empfaenger mehrere Kanaele haben: einer bleibt. Vorrang hat ein Kanal, fuer den es
            -- eine aktive Regel gab (sonst ginge sie verloren), danach Webhook vor Telegram vor E-Mail.
            IF to_regclass('m4.notification_rules') IS NOT NULL THEN
                UPDATE m4.recipients r SET channel = (
                    SELECT c.channel
                      FROM (VALUES ('webhook', r.webhook_url, 1), ('telegram', r.telegram_chat_id, 2),
                                   ('email', r.email, 3)) AS c(channel, address, prio)
                     WHERE c.address IS NOT NULL
                     ORDER BY EXISTS (SELECT 1 FROM m4.notification_rules nr
                                       WHERE nr.is_active AND nr.group_id = r.group_id AND nr.channel = c.channel) DESC,
                              c.prio
                     LIMIT 1);
            ELSE
                UPDATE m4.recipients SET channel = CASE WHEN webhook_url IS NOT NULL THEN 'webhook'
                                                        WHEN telegram_chat_id IS NOT NULL THEN 'telegram' ELSE 'email' END;
            END IF;
            UPDATE m4.recipients SET email = CASE WHEN channel = 'email' THEN email END,
                                     telegram_chat_id = CASE WHEN channel = 'telegram' THEN telegram_chat_id END,
                                     webhook_url = CASE WHEN channel = 'webhook' THEN webhook_url END;
            IF to_regclass('m4.notification_rules') IS NOT NULL THEN
                UPDATE m4.recipients r
                   SET min_risk_level = x.min_level, timing = x.timing, notify_resolved = x.resolved
                  FROM (SELECT group_id, channel,
                               (array_agg(risk_level ORDER BY m4.risk_rank(risk_level)))[1] AS min_level,
                               (array_agg(timing ORDER BY m4.risk_rank(risk_level)))[1]     AS timing,
                               bool_or(notify_resolved)                                      AS resolved
                          FROM m4.notification_rules WHERE is_active GROUP BY group_id, channel) x
                 WHERE x.group_id = r.group_id AND x.channel = r.channel;
            END IF;
            ALTER TABLE m4.recipients
                ALTER COLUMN channel SET NOT NULL,
                ADD CONSTRAINT recipients_channel_check CHECK (channel IN ('email', 'telegram', 'webhook')),
                ADD CONSTRAINT recipients_min_risk_level_check
                    CHECK (min_risk_level IN ('critical', 'high', 'medium', 'low', 'info')),
                ADD CONSTRAINT recipients_timing_check CHECK (timing IN ('immediate', 'daily', 'weekly')),
                ADD CONSTRAINT recipients_channel_address CHECK (
                    num_nonnulls(email, telegram_chat_id, webhook_url) = 1
                    AND (channel <> 'email' OR email IS NOT NULL)
                    AND (channel <> 'telegram' OR telegram_chat_id IS NOT NULL)
                    AND (channel <> 'webhook' OR webhook_url IS NOT NULL));
        END IF;
    END $$
    """,
    "ALTER TABLE m4.notification_log DROP COLUMN IF EXISTS rule_id",
    "DROP TABLE IF EXISTS m4.notification_rules",
    # Automatische Regeln fuer den Bearbeitungsstatus (gleiche Definition wie in db/init/m4_initial.sql)
    """
    CREATE TABLE IF NOT EXISTS m4.status_rules (
        id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        name           text        NOT NULL CHECK (btrim(name) <> ''),
        is_active      boolean     NOT NULL DEFAULT true,
        from_status    text        NOT NULL DEFAULT 'new'
            CHECK (from_status IN ('new', 'open')),           -- open = new oder in_progress
        target_status  text        NOT NULL
            CHECK (target_status IN ('in_progress', 'done', 'irrelevant')),
        min_age_days   integer     CHECK (min_age_days > 0),
        max_trust      numeric(3,2) CHECK (max_trust > 0 AND max_trust <= 1),   -- trust_score < max_trust
        trust_labels   text[]      CHECK (trust_labels <@ ARRAY['CONFIRMED', 'UNCONFIRMED', 'CONTRADICTORY']),
        categories     text[]      CHECK (categories <@ ARRAY['VULNERABILITY', 'ATTACK', 'OUTAGE', 'REGULATION', 'GEOPOLITICS', 'OTHER']),
        affected       boolean,                                -- true: nur mit offenen Treffern, false: nur ohne
        last_run_at    timestamptz,
        last_run_count integer,
        created_by     bigint      REFERENCES m4.users (id) ON DELETE RESTRICT,
        created_at     timestamptz NOT NULL DEFAULT now(),
        updated_at     timestamptz NOT NULL DEFAULT now(),
        -- Eine Regel ohne Bedingung wuerde alle Meldungen treffen
        CHECK (num_nonnulls(min_age_days, max_trust, trust_labels, categories, affected) >= 1)
    );
    """,
    """
    DO $$
    BEGIN
        IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'status_rules_touch_updated_at') THEN
            CREATE TRIGGER status_rules_touch_updated_at BEFORE UPDATE ON m4.status_rules
                FOR EACH ROW EXECUTE FUNCTION m4.touch_updated_at();
        END IF;
    END $$
    """,
)


def prepare() -> str | None:
    """Prueft Schema und legt den Start-Admin an. None = bereit, sonst der Grund."""
    try:
        with db.connect() as conn:
            if conn.execute("SELECT to_regclass('m4.users') AS t").fetchone()["t"] is None:
                return SCHEMA_MISSING
            with conn.transaction():
                for statement in SCHEMA_UPGRADES:
                    conn.execute(statement)
            ensure_admin(conn)
    except psycopg.OperationalError:
        return DB_UNREACHABLE
    return None


def require_ready() -> None:
    if _state["problem"] is None:
        return
    with _state_lock:
        if _state["problem"] is not None:
            _state["problem"] = prepare()
    if _state["problem"] is not None:
        raise HTTPException(status_code=503, detail=_state["problem"])


@asynccontextmanager
async def lifespan(_: FastAPI):
    # Unsichere, ausdruecklich gesetzte Werte -> ConfigError, M4 startet nicht.
    for warning in config.resolve_secrets():
        log.warning(warning)
    for _attempt in range(10):
        _state["problem"] = prepare()
        if _state["problem"] != DB_UNREACHABLE:
            break
        log.info("Datenbank noch nicht erreichbar, neuer Versuch in 2 s")
        time.sleep(2)
    if _state["problem"]:
        log.error("M4 laeuft eingeschraenkt, /api antwortet mit 503: %s", _state["problem"])
    yield


app = FastAPI(title="M4 Zentrale API und Benachrichtigung", lifespan=lifespan)
for router in (auth.router, users.router, sources.router, reports.router, findings.router,
               operations.router, notifications.router, status_rules.router):
    app.include_router(router, dependencies=[Depends(require_ready)])


@app.exception_handler(psycopg.errors.UndefinedTable)
async def schema_missing(request: Request, exc: psycopg.errors.UndefinedTable) -> JSONResponse:
    # Schema waehrend des Betriebs entfernt: wieder in den eingeschraenkten Zustand wechseln.
    _state["problem"] = SCHEMA_MISSING
    log.error("M4: Tabelle fehlt bei %s %s: %s", request.method, request.url.path, exc)
    return JSONResponse(status_code=503, content={"detail": SCHEMA_MISSING})


@app.exception_handler(Exception)
async def unexpected_error(request: Request, exc: Exception) -> JSONResponse:
    log.exception("M4: unerwarteter Fehler bei %s %s", request.method, request.url.path)
    return JSONResponse(status_code=500, content={"detail": "Interner Fehler in M4, Details im Log"})


@app.get("/health")
def health() -> dict:
    """Immer 200, damit n8n und web nicht auf M4 warten. Probleme stehen in status und detail."""
    problem = _state["problem"]
    return {"status": "degraded" if problem else "ok", "module": "m4_api", "detail": problem}
