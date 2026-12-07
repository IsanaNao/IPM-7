# Demo: Argos AI auf einem frischen Rechner

Etwa **eine Stunde vor** der Vorstellung starten. Voraussetzung: Docker Desktop, Internet, mindestens 16 GB RAM.

## 1. Vorbereiten

```powershell
git pull
copy .env.example .env
```
In der `.env` setzen:
- `JWT_SECRET`: Zufallswert (`python -c "import secrets; print(secrets.token_urlsafe(48))"`), sonst sind alle nach einem Neustart abgemeldet
- `ADMIN_PASSWORD`: mindestens 10 Zeichen (Login `admin`)
- optional `NVD_API_KEY` (kostenlos, kommt per Mail): NVD-Import in Minuten statt in etwa einer Stunde
- **Ohne GPU** `M2_BATCH_SIZE=5`, weil das Sprachmodell auf der CPU langsam ist. Mit GPU siehe README (Abschnitt GPU)

## 2. Starten

```powershell
docker compose up -d --build
```
Beim ersten Start laedt der Stack selbst nach: Sprachmodelle (ca. 6 GB, `ollama-pull`), Uebersetzungsmodelle,
alle Quellen, zuerst die CISA-KEV-CVEs und danach den kompletten NVD-Bestand (neueste zuerst).
Die Zeitplaene laufen ueber n8n, man muss nichts anstossen.

Harmlose Meldungen im Log von n8n:
- `Failed to start Python task runner`: unsere Workflows nutzen nur JavaScript.
- `WARNUNG: Import der Ollama-Zugangsdaten fehlgeschlagen` (nur beim allerersten Start): betrifft nur Ollama-Bausteine
  in der n8n-Oberflaeche, nicht die Zeitplaene. Beheben mit `docker compose restart n8n`.

Erste Anmeldung ohne `ADMIN_PASSWORD`: Startpasswort mit `docker compose logs m4 | Select-String Startpasswort`
(nur das Wort nach dem Doppelpunkt), danach verlangt die Oberflaeche einen eigenen Benutzernamen und ein Passwort.

## 3. Beispielunternehmen einspielen (einmal)

http://localhost:8080 → Anmelden (`admin`) → **Inventar** → CSV hochladen: `m3_risk/demo/beispielinventar.csv`
(20 Systeme der fiktiven Muster GmbH). Nach dem naechsten M3-Lauf (spaetestens 5 Minuten) erscheinen die Funde.
Wer nicht warten will: oben **Jetzt ausfuehren**.

## 4. Kurz pruefen

```powershell
docker compose ps
docker compose logs m1 | Select-String "KEV-CVEs vorab|neueste zuerst" | Select-Object -Last 2
```
In der Oberflaeche: Uebersicht zeigt kritische Funde, Meldungen haben Zusammenfassungen (M2 braucht Zeit:
20 Meldungen je 5 Minuten mit GPU).

## Vorschlag fuer den Ablauf

1. **Quellen**: 12 Quellen (Behoerden, Fachpresse, Mastodon), letzter Abruf je Quelle
2. **Meldungen**: Uebersetzung, Zusammenfassung, Trust-Score mit Begruendung
3. **Betroffene Systeme**: kritischer Fund (z. B. Firewall oder VPN-Gateway) mit Massnahme, Frist,
   Empfehlung je Zielgruppe und Belegen. Auch Funde ohne Meldung (bekannte Schwachstelle im Inventar)
4. **Inventar**: Muster GmbH, Funde je System
5. **Lagebericht**: Memo fuer Management und Geschaeftsfuehrung, drucken oder an die Empfaenger senden
6. **Benachrichtigungen**: Empfaenger anlegen (z. B. Discord-Webhook), "Jetzt senden", Versandprotokoll

## Hinweise

- Die kritischen Beispielfunde sind aeltere KEV-CVEs: deren Fristen liegen in der Vergangenheit ("ueberfaellig")
- Das CPE-Woerterbuch (Inventar, "Schreibweise nachschlagen") baut sich bei der ersten Suche im Hintergrund auf und ist
  erst nach dem NVD-Import vollstaendig
