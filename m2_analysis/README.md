# ARGOS AI — M2 KI-Analyse und Quellenbewertung (v1.4)

**Status:** implementierter Prototyp mit Offline-Regressionstests. Ein vollständiger Live-Test mit PostgreSQL 16/pgvector und Ollama muss noch im Team-Docker-Stack ausgeführt werden. Nicht als produktionsreif oder als verifizierte Falschmeldungs-Erkennung bezeichnen.

## Aufgabe und Schnittstellen

M2 liest die von M1 normalisierten Daten aus `public.raw_items` und `public.sources`. M2 schreibt **nur** nach `m2.*`, damit M1-Daten unverändert bleiben. M3 kann anschließend strukturierte Angaben (CVE, Produkt, Version), Clustering und Trust-Scores nutzen.

Verarbeitung: **M1 → M2 (Qwen2.5 / BGE-M3 über Ollama) → PostgreSQL + pgvector → M3 / M4**.

1. LLM `qwen2.5:7b`: deutsche Kurzfassung, Kategorie und belegte Entitäten/Claims als JSON. Freitext wird als nicht vertrauenswürdige Eingabe behandelt; behauptete CVEs müssen auch im Meldungstext oder M1-CVE-Feld vorkommen.
2. Embedding-Modell `bge-m3`: 1024-dimensionale Vektoren für Original-/Übersetzungstext, Zusammenfassung, Chunks und Ereignisse.
3. Clustering: ähnliche Meldungen gruppieren; CVE-Überlappung wird beachtet. Ein Cluster ist ein Suchkontext, keine Gewissheit über identische Vorfälle.
4. Widerspruchsanalyse: Kernaussagen (`affected_versions`, `active_exploitation`, `patch_available`) werden mit Quellenbelegen verglichen; klare Übereinstimmungen regelbasiert. Für abweichende belegte Aussagen ist ein **optionaler, begrenzter LLM-Vergleich standardmäßig aktiviert**. Er unterscheidet `CONFIRMATION`, `ADDITION` und `CONTRADICTION`. Bei fehlerhafter Antwort greift die regelbasierte Bewertung; alle Widersprüche brauchen eine menschliche Prüfung. Frühere Vergleichsergebnisse werden wiederverwendet.
5. Trust-Score: nachvollziehbare **Heuristik** (0..1), keine kalibrierte Wahrscheinlichkeit. Quelle 25 %, unabhängige Bestätigung 30 %, Primärquelle 15 %, Aktualität 15 %, Widersprüche 15 %. Kategorien: `CONFIRMED`, `UNCONFIRMED`, `CONTRADICTORY`. Quellenunabhängigkeit wird näherungsweise über verschiedene M1-Quellen-IDs / Content-Hashes ermittelt.
6. Historische Ereignisse: strukturierte Zeitachse mit Verknüpfungen zu mehreren Meldungen. Related Events werden *global nach semantischer Ähnlichkeit* geordnet (ID nur Tie-Breaker), bei belegter Produkt-/Herstellerüberschneidung.

## Voraussetzungen / Integration

- M1: `db/init/m1_initial.sql` (im Team-Repository bereits vorhanden).
- M2 v1.2: `db/init/m2_initial.sql` (**nur eine** Datei dieses Inhalts: `m2.initial.sql` ggf. entfernen / umbenennen).
- M2 v1.4: `db/init/m2_z_processing_failures.sql` für **neue** PostgreSQL-Volumes.
- Für **bestehende** PostgreSQL-Volumes unbedingt einmalig die identische Tabelle mit `db/migrations/m2_processing_failures.sql` anlegen.
- M2 Docker: `m2_analysis/Dockerfile`, `m2_analysis/main.py` und `m2_analysis/requirements.txt`.
- Docker Compose aus dem Team: `m2` nutzt `build: ./m2_analysis` und extern lokal `8002:8000`.
- Ollama: `qwen2.5:7b` und `bge-m3`; Modelle werden im Teamstack über `ollama-pull` heruntergeladen.

**Wichtig:** `db/init/*.sql` wird beim ersten Erzeugen des Datenbank-Volumes ausgeführt, nicht bei jedem Neustart. **Niemals `docker compose down -v` verwenden, nur um eine Migration zu installieren.**

### Vorhandene Datenbank migrieren (bash / Git Bash)

```bash
docker compose exec -T postgres psql -U argos -d argos -v ON_ERROR_STOP=1 < db/migrations/m2_processing_failures.sql
```

Für PowerShell:

```powershell
Get-Content -Raw db/migrations/m2_processing_failures.sql | docker compose exec -T postgres psql -U argos -d argos -v ON_ERROR_STOP=1
```

Wenn `POSTGRES_USER` oder `POSTGRES_DB` in `.env` verändert wurde, den richtigen Nutzer bzw. die richtige Datenbank einsetzen. Das SQL ist wiederholt ausführbar (`IF NOT EXISTS`).

### Start

```bash
docker compose up --build -d
# Nach dem Download der Modelle:
curl http://localhost:8002/health
curl http://localhost:8002/ready
curl -X POST http://localhost:8002/run -H "X-API-Key: dev-internal-key"
```

Den Header-Wert bei eigenem `INTERNAL_API_KEY` entsprechend ändern. Für produktive Umgebungen einen nichttrivialen geheimen API-Key setzen und Docker Ports absichern.

## REST-Endpunkte

| Methode | Pfad | Auth | Zweck |
|---|---|---|---|
| GET | `/health` | nein | Prozess-Liveness; prüft **nicht** das Modell |
| GET | `/ready` | nein | DB-Verbindung und beide Ollama-Modelle verfügbar |
| POST | `/run` | `X-API-Key` | Unverarbeitete Meldungen als Batch analysieren |
| POST | `/history/search` | `X-API-Key` | Semantische historische Ereignissuche mit Belegen |
| GET | `/failures` | `X-API-Key` | Fehlerstatus, Retry-Zeit, Quarantäne abrufen |
| POST | `/failures/{raw_item_id}/retry` | `X-API-Key` | Eine gesperrte/fehlgeschlagene Meldung neu freigeben |

Suche:

```bash
curl -X POST http://localhost:8002/history/search \
  -H "X-API-Key: dev-internal-key" -H "Content-Type: application/json" \
  -d '{"query":"Microsoft Sicherheitslücke Patch", "limit":5}'
```

Queue-Abfrage und Entsperrung:

```bash
curl http://localhost:8002/failures -H "X-API-Key: dev-internal-key"
curl -X POST http://localhost:8002/failures/123/retry -H "X-API-Key: dev-internal-key"
```

`123` ist ein **Beispiel**, durch eine tatsächliche `raw_item_id` ersetzen. Die Meldung wird in M1 nicht gelöscht.

## Robuste Batch-Verarbeitung

Jede Meldung wird in **einer Transaktion** analysiert und erst bei vollständigem Erfolg committed; fehlgeschlagene Analysen werden zurückgerollt. Der Fehler wird **nach dem Rollback** separat gespeichert. Exponentielle Retry-Abstände und `M2_MAX_RETRIES` isolieren dauerhaft defekte Nachrichten. Ein Transportausfall von Ollama stoppt den Batch, ohne die einzelnen Nachrichten dafür zu sperren. Der advisory lock verhindert parallele `/run`-Batches auf derselben Datenbank.

Nach neuen Meldungen werden ältere bereits bewertete Nachrichten aus denselben Clustern mit neuen Belegen nochmals bewertet. LLM-Urteile werden beim Rescoring nicht erneut angefordert; vorhandene gespeicherte Beziehungen bleiben konsistent.

## Optionale Umgebungsvariablen

| Variable | Standard | Bedeutung |
|---|---|---|
| `DATABASE_URL` | `postgresql://argos:argos@postgres:5432/argos` | PostgreSQL-Verbindung |
| `OLLAMA_URL` | `http://ollama:11434` | Interne Ollama-Adresse |
| `LLM_MODEL` | `qwen2.5:7b` | Sprachmodell |
| `EMBED_MODEL` | `bge-m3` | Embedding-Modell (1024 Dimensionen) |
| `INTERNAL_API_KEY` | `dev-internal-key` | interner HTTP-Schlüssel; im Betrieb ändern |
| `M2_BATCH_SIZE` | `5` | Meldungen pro `/run` (max. 30) |
| `M2_MAX_RETRIES` | `5` | Fehler bis zur Quarantäne |
| `M2_RETRY_BASE_SECONDS` | `60` | anfänglicher Retry-Abstand |
| `M2_RETRY_MAX_SECONDS` | `3600` | maximaler Abstand |
| `M2_LLM_CLAIM_REVIEW` | `true` | LLM-Prüfung bei widersprechenden belegten Claims |
| `M2_MAX_CLAIM_REVIEWS` | `8` | maximale neue LLM-Vergleiche pro Bericht |
| `M2_CLUSTER_THRESHOLD` | `0.82` | Schwelle Cluster-Ähnlichkeit |
| `M2_EVENT_THRESHOLD` | `0.84` | Schwelle Event-Zuordnung |

## Tests

```bash
python -m pip install -r m2_analysis/requirements.txt pytest
python -m pytest tests/ -q
```

Die Offline-Tests prüfen die Verarbeitungslogik, Claim-Validierung, Quellvergleich, LLM-JSON-Validierung, Queue-SQL und die Abhängigkeiten. Sie ersetzen **keinen** PostgreSQL-/Ollama-Livetest.

Vor der Abgabe im Teamstack nachweisen: `/ready` meldet ready, eine echte M1-Nachricht wird analysiert, Score und Cluster sind in der DB sichtbar, eine defekte Meldung blockiert keine weitere Nachricht, eine spätere Bestätigung ändert den alten Trust-Score und verwandte Ereignisse sind nach Ähnlichkeit sortiert.

## Bekannte Grenzen

- Ein LLM-Urteil kann falsch sein. `CONTRADICTION` heißt **nicht** erwiesene Falschinformation.
- Das Clustering und die Event-Zuordnung sind heuristisch und benötigen repräsentative reale Testfälle.
- Aus M1-Quellen-IDs lässt sich echte redaktionelle Unabhängigkeit nicht sicher beweisen.
- Eine Meldung wird nur beim erstmaligen Einfügen einer M2-Zusammenfassung voll analysiert. Bei Änderungen von M1-Daten oder Source-Weights braucht es später einen zusätzlichen Reprocessing-/Reindex-Mechanismus.
- Batch-Rescoring aller alten Nachrichten eines sehr großen Clusters ist rechenintensiv und sollte später in eine separate Queue verlagert werden.
- Ein vollständiger Integrations-/Lasttest ist nur in einer Umgebung mit laufenden Diensten möglich.
