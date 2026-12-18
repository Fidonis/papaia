# Neustart und Dauerlauf

papAIa läuft auf einem Host ohne Hochverfügbarkeit. Ein Neustart des Hosts, von Docker oder
eines Containers braucht keinen Handgriff; dieses Kapitel beschreibt, was dabei geschieht und
worauf im Dauerbetrieb zu achten ist.

## Vorbereitung des Hosts

- Docker startet mit dem Betriebssystem: unter Linux `systemctl enable docker`, unter Docker
  Desktop die Einstellung „Start Docker Desktop when you sign in“ mit automatischer Anmeldung
  des Kontos, unter dem Docker Desktop läuft.
- Das Sicherungsziel wird beim Start eingehängt (Eintrag in `/etc/fstab` bzw. Automount),
  bevor Docker startet. Ohne Sicherungsziel bleibt die Plattform nach dem Start geschlossen
  (siehe [§S-10](stoerungen.md#s-10-datenstand-älter-als-das-löschjournal)).
- Die Uhr des Hosts wird über NTP gestellt (Matrixzeile K-13);
  `papaia-ctl doctor time_sync` prüft das.

## Was beim Neustart geschieht

Alle Dienste tragen die Neustartregel `unless-stopped`; einmalige Einrichtungscontainer
tragen `"no"` und laufen einmal, wenn der Stapel gestartet wird. Nach einem Neustart des Hosts oder
des Docker-Dienstes startet Docker daher jeden Dienst, der vorher lief, und keinen, den der
Betrieb mit `papaia-ctl stop` angehalten hat.

1. Der Rand zeigt eine Wartungsseite, bis `papaia-lifecycle` den Datenstand gegen das
   Löschjournal am Sicherungsziel geprüft hat (Startsperre, Kennung `CORE-STARTGATE-CHECK`).
   Ohne Rückstand öffnet die Sperre selbst.
2. Der Zustand jedes Dienstes liegt in benannten Volumes (siehe [Größe und Profile](groesse.md))
   und übersteht den Neustart.
3. Anmeldungen bleiben nicht erhalten, wo ein Dienst seine Sitzungen nur im Speicher hält: Mein
   Bereich hält keinen eigenen Zustand, seine Sitzungen überstehen keinen Neustart, und er
   läuft in genau einer Instanz. Die Personen melden sich neu an.

Prüfen, ob alles wieder läuft:

```sh
papaia-ctl status
papaia-ctl doctor
```

`status` zeigt je Modul und Container den Zustand; ein Dienst mit Zustand `missing` wurde
nicht gestartet. Ein Neustart einzelner Container (`docker restart <container>`) wirkt wie ein
kurzer Ausfall dieses Dienstes: Bis zu seiner Rückkehr fehlen die Funktionen, die ihn
brauchen. Bleibt ein Dienst danach ungesund, nennt `papaia-ctl doctor` den Abschnitt des
[Störungsleitfadens](stoerungen.md).

Geordnet anhalten und wieder starten:

```sh
papaia-ctl stop --addons
papaia-ctl start
```

## Dauerbetrieb

| Was wächst | Grenze | Prüfung |
|---|---|---|
| Protokolle der Container | je Container höchstens 5 Dateien zu 10 MiB (50 MiB), für alle Kern-Profile zusammen höchstens 2500 MiB (50 Container zu je 50 MiB); je Modul-Container 50 MiB dazu | `papaia-ctl logs <dienst>` |
| Audit-Log | Aufbewahrung nach `PAPAIA_AUDIT_RETENTION_MONTHS` (siehe [Protokollierung](../datenschutz/protokollierung.md)) | `papaia-ctl audit retention` |
| Sicherungen am Ziel | Aufbewahrung nach `backup --keep` bzw. `--retention-period-days` | `papaia-ctl backup target check`, `backup.log` am Ziel |
| Docker-Speicher (Images, Volumes, Build-Reste) | freie Platte laut Größenprofil | `papaia-ctl doctor docker_usage`, `papaia-ctl doctor disk_space` |
| Zertifikate | Erneuerung vor Ablauf | `papaia-ctl certs status`, `papaia-ctl doctor certs` |

- Eine tägliche Sicherung gehört zum Dauerbetrieb: im Manager auf der Seite „Sicherung“ oder
  mit einem systemd-Timer (README, Abschnitt `backup`).
- `papaia-ctl metrics --out=<datei>` schreibt die Messwerte im Textformat für gängige Sammler;
  `papaia-ctl support-bundle` bündelt `doctor`, `status` und Protokolle ohne Geheimnisse für
  eine Rückfrage.

## Alarmierung

Ein Container kann gesund melden, obwohl sein Dienst seine Aufgabe nicht mehr erfüllt. Der
Kern prüft deshalb zusätzlich, was ein Add-on in seiner `papaia-app.yaml` unter `checks:`
deklariert (Vertragsgeneration 25), und seine eigenen Punkte: ungesunde oder ständig neu
startende Container, belegten Platz gegen `ALERT_DISK_PERCENT` (Standard 90), Zertifikate
und eine Sicherung, die als `partial` oder `failed` endete. Bei einem Fehler geht **eine**
Sammelmail über das interne Mail-Relais (Profil `smtp`) an `ALERT_MAIL_TO` – für ein neues
Problem, nach `ALERT_REPEAT_HOURS` (Standard 24) erneut, solange es besteht, und einmal für
die Entwarnung. Ist alles in Ordnung, geht keine Mail.

```sh
# in der Datei .env des Konfigurationsordners: ALERT_MAIL_TO=betrieb@example.org
sudo papaia-ctl checks timer enable   # Timer: alle 5 Minuten, als Besitzer des Konfigurationsordners
papaia-ctl checks list                # jede Prüfung mit letztem Ergebnis
papaia-ctl checks run --no-mail       # sofort laufen lassen, ohne Mail
papaia-ctl doctor alerting            # warnt, wenn Adresse, Relais oder Timer fehlen
```

- Einzelne Prüfungen schaltet `ALERT_CHECKS_DISABLED` ab, z. B.
  `ALERT_CHECKS_DISABLED=paperless/inbox-age,core/certificates`; sie zeigen sich als `off`.
- Ein Host ohne systemd ruft `papaia-ctl checks run` alle fünf Minuten aus dem eigenen
  Zeitplaner auf.
- Vor einem Zurücksetzen auf einen Stand unter 1.15 wird der Timer mit
  `sudo papaia-ctl checks timer disable` entfernt, weil ältere Stände `checks` nicht kennen.
  `papaia-ctl uninstall` entfernt ihn mit Root-Rechten selbst und nennt sonst die Befehle.
- Der Betreff nennt nur feste Wörter und die Namen der Prüfungen; was eine Prüfung ausgibt,
  steht nur im Text der Mail (gekürzt, ohne Steuerzeichen).
- Die letzten Ergebnisse stehen in `platform/checks.json` im Konfigurationsordner. Eine
  Anzeige im Manager und ein Webhook fehlen noch. Ausführlich: [Betreiber-Alarmierung](../../alerting.md).
