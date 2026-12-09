-- M3: beobachtete Container-Images (automatische SBOM per Syft). Sicher fuer bestehende M3-Datenbanken.
-- Laeuft beim ersten Start nach m3_initial.sql; fuer bestehende Datenbanken einmal mit psql:
--   psql -f db/migrations/m3_image_sources.sql   (gleicher Inhalt)
--
-- Schreibt: M3 ueber /images (von M4 weitergeleitet) und den Scan-Lauf (n8n -> POST /images/scan-due).
-- Das Registry-Passwort liegt nur verschluesselt hier (Schluessel M3_CREDENTIALS_KEY, nie in der Datenbank).
BEGIN;

CREATE TABLE IF NOT EXISTS m3.image_sources (
    id                    bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    asset_id              bigint      NOT NULL REFERENCES m3.assets (id),
    image_ref             text        NOT NULL CHECK (btrim(image_ref) <> ''),   -- vollstaendig, z. B. "ghcr.io/team/app:1.4"
    registry_username     text,
    registry_password_enc text,                                                  -- Fernet-Token
    scan_interval_hours   integer     NOT NULL DEFAULT 24 CHECK (scan_interval_hours BETWEEN 1 AND 720),
    is_enabled            boolean     NOT NULL DEFAULT true,
    scan_requested        boolean     NOT NULL DEFAULT false,                    -- "Jetzt scannen" oder neu angelegt
    status                text        NOT NULL DEFAULT 'pending'
                             CHECK (status IN ('pending', 'scanning', 'ok', 'unchanged', 'error')),
    last_error            text,
    last_digest           text        CHECK (last_digest ~ '^sha(256|512):[0-9a-f]+$'),
    last_result           jsonb       CHECK (last_result IS NULL OR jsonb_typeof(last_result) = 'object'),
    last_checked_at       timestamptz,                                           -- letzter Versuch (auch ohne Aenderung)
    last_scanned_at       timestamptz,                                           -- letzter erfolgreicher Syft-Lauf
    created_by            text        NOT NULL,
    created_at            timestamptz NOT NULL DEFAULT now(),
    updated_at            timestamptz NOT NULL DEFAULT now(),
    UNIQUE (asset_id, image_ref),
    CHECK (registry_password_enc IS NULL OR registry_username IS NOT NULL)
);

DROP TRIGGER IF EXISTS image_sources_touch_updated_at ON m3.image_sources;
CREATE TRIGGER image_sources_touch_updated_at BEFORE UPDATE ON m3.image_sources
    FOR EACH ROW EXECUTE FUNCTION m3.touch_updated_at();

COMMIT;
