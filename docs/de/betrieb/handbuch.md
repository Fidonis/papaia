# Betriebshandbuch

Dieses Handbuch richtet sich an die Personen, die papAIa auf einem eigenen Server betreiben:
installieren, Module wählen, das Netz freigeben, Störungen beheben, sichern und Anfragen
betroffener Personen bearbeiten. Es fasst die Betriebsteile auf Deutsch zusammen; die
vollständige Befehlsreferenz steht englisch in der [README](../../../README.md).

Alle Befehle laufen auf dem Host im Verzeichnis des Kern-Repos als `tools/papaia-ctl …`. Im
Handbuch steht kurz `papaia-ctl …`.

## Kapitel

| Kapitel | Inhalt |
|---|---|
| [Größe und Profile](groesse.md) | Größenprofile, Vorgabemodell, Anteil je Kern-Profil und Modul, Messen der Belegung |
| [Netz](netz.md) | Kommunikationsmatrix (eingehend, zwischen den Docker-Netzen, ausgehend), Ausgangsliste, Freigaben für die Firewall |
| [Module](module.md) | Abhängigkeitsmatrix Modul × Modul, Module nachrüsten und entfernen |
| [Neustart und Dauerlauf](neustart-und-dauerlauf.md) | Verhalten bei Neustart des Hosts, von Docker und einzelner Container; was im Dauerbetrieb wächst |
| [Störungsleitfaden](stoerungen.md) | Abschnitte S-1 bis S-11 und Diagnose, auf die `papaia-ctl doctor` verweist |
| [Sicherung](sicherung.md) | Sicherung durch den Hypervisor, Kopien außer Haus |
| [Wiederherstellung](../wiederherstellung.md) | Wiederherstellung aus einer Sicherung, nach Verlust des Hosts, zurückgesetzter Server, Rückweg nach einem Upgrade |
| [Auskunft und Löschung](auskunft-und-loeschung.md) | Betroffenenanfrage in sechs Schritten, auch ohne aktives Konto |
| [Anmeldung und Einstieg](anmeldung-und-einstieg.md) | Einstiegsseite, gemeinsame Anmeldeseite, Abmeldung |
| [Nachweis mit dem ausgelieferten Modell](modellnachweis.md) | Prüfung der Module mit dem kleinsten ausgelieferten Modell |
| [Lizenz und Bezug](lizenz-und-bezug.md) | Lizenz, Kosten und Bezug je Bestandteil |
| [Datenschutzunterlagen](../datenschutz/index.md) | Verzeichnis der Verarbeitungstätigkeiten, Protokollierung, TOM, Eckpunkte einer Betriebsvereinbarung |

## Installation

Die Installation eines Servers braucht sieben Befehle für den Kern und je Modul einen
weiteren (Einzelheiten: README, Abschnitt „Fresh installation“):

1. Kern-Repo in der freigegebenen Version holen (`git clone --branch v<Version> …`), in ein
   Verzeichnis namens `papaia`: Nur unter diesem Namen leitet `setup` `PAPAIA_WORKSPACE_DIR`
   und daraus das Standard-Sicherungsziel ab. Unter einem anderen Namen bleibt der Platzhalter
   `/srv/papaia/workspace` stehen, `setup` warnt, und papaia-manager findet den Checkout nicht
   (README, Abschnitt „Host requirements“).
2. `papaia-ctl hostnames` nennt die DNS-Namen, die vor der Installation angelegt werden.
3. `papaia-ctl doctor` prüft den Host gegen das kleinste Größenprofil (Prüfpunkt
   `profile_size`, siehe [Größe und Profile](groesse.md)). Liegt der Host darunter, bricht
   `setup` vor jeder Änderung ab und nennt die fehlende Größe.
4. `papaia-ctl setup` fragt höchstens fünfzehn Eingaben ab (Domain, Zertifikat, Anmeldedienst,
   erste Verwaltungsperson, Module, Größenprofil, Modellquelle, Mail, Sicherungsziel,
   Sicherungsschlüssel, Registry, Kopplungen). Statt am Terminal zu antworten, liest
   `setup --answers=<Datei>` eine Antwortdatei.
5. `papaia-ctl addon install <modul> --path=<verzeichnis>` je gewähltem Modul.
6. `papaia-ctl start` startet Kern und alle installierten Module.
7. `papaia-ctl doctor` endet mit Ausgang 0.
8. `papaia-ctl backup` legt den ersten Wiederherstellungspunkt an.

Vorher: Docker installieren, die DNS-Einträge anlegen, das Sicherungsziel einhängen und die
Freigaben aus der [Kommunikationsmatrix](netz.md) in der Firewall eintragen.

**Download prüfen**, nach Schritt 1 und vor dem ersten `papaia-ctl`-Befehl: Die Release-Tags
sind nicht signiert. Geprüft werden die Signatur der Stückliste des Releases
(`compat/suite-<Version>.yaml`), der Fingerabdruck des Schlüssels und der Stand der Dateien
gegen den Commit, den die Stückliste nennt. Befehle und Grenzen dieser Prüfung: README,
Abschnitt „Check the download“. Die Images, die `start` ausführen will, prüft er selbst gegen
die Stückliste. Nicht darunter fallen der Hilfscontainer von `backup` und `restore` (Image per
Digest festgelegt) und was ausdrücklich per Schalter zugelassen wird (`--insecure-images`,
`--accept-unlisted-images`).

**Adressbereich der Netze** vor dem ersten `setup` entscheiden: Ohne eigenen Pool nimmt jedes
Netz einen Bereich aus den Standard-Pools von Docker, die bei mehreren Modulen nicht
ausreichen (`all predefined address pools have been fully subnetted`). In Schritt 4 dann
`papaia-ctl setup --subnet-pool=10.240.0.0/16` mit einem privaten Bereich, den sonst nichts im
Netz nutzt; der Schalter zählt als eine Eingabe mehr (Regeln: [Netz](netz.md)).

### Ersteinrichtung: Stammzertifikat verteilen

Mit der Antwort `internal` auf Frage 3 (Zertifikat) und dem mitgelieferten Nginx Proxy
Manager stellt die Installation die Zertifikate ihrer Hostnamen selbst aus; in der
Oberfläche des Proxys ist nichts einzurichten. Zu verteilen ist nur das Stammzertifikat der
Rand-CA, `$PAPAIA_CONFIG_DIR/certs/edge-ca.crt`, an die Browser und Hosts, die die
Installation aufrufen (Unternehmensverteilung, Vertrauensspeicher des Betriebssystems).
`setup` nennt den Pfad; auf macOS bietet es an, die CA im Schlüsselbund nur für
TLS-Serverzertifikate zu vertrauen, oder gibt den Befehl aus.

## TLS am Rand

- **Eigene Rand-CA.** Die Rand-CA (`certs/edge-ca.crt`, Schlüssel `pki/edge/ca.key` mit
  Modus 0600) ist weder die Plattform-CA für TLS zwischen den Diensten
  noch die CA des Anmeldedienstes. Kritische Namensbeschränkungen lassen nur die Basis- und
  die App-Domain der Installation zu (lokal `<env>.papaia.localhost` und
  `<env>.papaia-apps.localhost`). Für jeden anderen Namen lehnt jeder Client, der ihr
  vertraut, ein Zertifikat ab, auch wenn es von Hand mit ihrem Schlüssel signiert wurde.
- **Schlüssel bleiben auf dem Host.** `certs/` ist in viele Dienste eingebunden und enthält
  nur das öffentliche Stammzertifikat. Der Schlüssel der Rand-CA und die Zertifikate mit
  ihren Schlüsseln liegen in `pki/edge/` (Verzeichnis 0700), das kein Dienst einbindet;
  nur der Manager, der `papaia-ctl` mit dem Docker-Socket ausführt, sieht wie bei der
  Plattform-CA das ganze Konfigurationsverzeichnis. Ein Zertifikatsschlüssel gelangt nur
  über die Schnittstelle des Proxys in den Proxy.
- **Schlüssel des Anmeldedienstes.** Auch die lokale CA des mitgelieferten Keycloak und
  dessen TLS-Zertifikat liegen in `certs/`, ihre Schlüssel aber in `keys/` (Verzeichnis
  0700): `keys/local-ca.key` (0600) bindet kein Dienst ein, `keys/keycloak.key` nur
  Keycloak selbst, als einzelne Datei unter `/opt/keycloak/conf/tls/keycloak.key`. Bis
  1.13 lagen beide Schlüssel in `certs/`; jedes Rendern (`setup`, `upgrade`, `start`, auch
  nach der Wiederherstellung eines älteren Wiederherstellungspunkts) verschiebt sie nach
  `keys/`, CA und Zertifikate bleiben dieselben. `papaia-ctl doctor` meldet `fail` in der
  Prüfung `certs`, solange ein privater Schlüssel in `certs/` liegt. Eine eigene
  Override- oder Overlay-Datei, die `certs/local-ca.key`, `certs/keycloak.key` oder
  `/opt/keycloak/conf/certs/keycloak.key` nennt, ist auf den neuen Ort umzustellen.
- **Zertifikate je Hostname.** Je Proxy-Host, den `papaia-ctl` anlegt (Kern, Module,
  Paperless, Hauptadresse), ein Zertifikat nur für `serverAuth` mit genau dessen Namen,
  90 Tage gültig. `setup`, `start`, `addon start` und `certs renew` stellen fehlende aus,
  erneuern bei 30 Tagen Restlaufzeit oder geänderten Namen und entfernen nicht mehr
  genutzte; `start` lädt sie in den Proxy und setzt sie an den Hosts. Jeder dieser Schritte
  ist eine Zeile `papaia.audit/1`; ein Lauf ohne Änderung schreibt nichts.
- **Eigene Zertifikate bleiben.** Ein Zertifikat, das der Betrieb in Nginx Proxy Manager an
  einen Host gesetzt hat, bleibt; „SSL erzwingen“ und HSTS bleiben, wie sie sind.
- **Prüfen.** `papaia-ctl doctor` (Prüfpunkt `certs`) und `papaia-ctl certs status` nennen
  die Rand-CA und ihre Zertifikate mit Ablaufdatum. Ein Hostname lässt sich mit
  `openssl s_client -connect 127.0.0.1:<Randport> -servername <Hostname> -CAfile
  "$PAPAIA_CONFIG_DIR/certs/edge-ca.crt" -verify_return_error` prüfen.
- **Dienste, die den Anmeldedienst über seine öffentliche Adresse lesen.** Chat, LocalAI,
  der RAG-Werkzeugserver mit seinem Ingest-Dienst, die Verbindungsregistry, die Wissenskarte und der Server des
  Arbeitsbereichs holen die Konfiguration des Anmeldedienstes in ihrem Container unter dessen
  Adresse am Rand. `setup` und `render` schreiben dafür für die aktiven Dienste das Override
  `$PAPAIA_CONFIG_DIR/overrides/docker-compose.edge-reach.override.yml`: Ein lokaler Name
  (unterhalb von `localhost`) zeigt auf den Host (`extra_hosts` mit `host-gateway`), und die
  Variable für zusätzliche Stammzertifikate nennt `certs/edge-trust.crt` (Plattform-CA und
  Rand-CA in einer Datei, nur öffentliche Zertifikate). Hat der Anmeldedienst einen
  öffentlichen Namen, enthält die Datei auch die Stammzertifikate, denen dieser Host
  vertraut: Die Dienste erreichen ihn dann auch mit einem Zertifikat einer öffentlichen
  Zertifizierungsstelle auf seinem Proxy-Host. Die Anmeldung im Chat braucht dafür
  kein `--allow-direct-port-access`. Der Rand muss auf der Adresse antworten, für die
  `host-gateway` steht: mit dem Standard `HOST_IP=0.0.0.0` tut er das; mit `HOST_IP=127.0.0.1`
  auf Docker Desktop ja, auf Docker Engine unter Linux **nicht** (ein Container erreicht dort
  nur Listener an der Adresse der Bridge). Dann `--host-ip` auf `0.0.0.0` oder die Adresse des
  Hosts setzen. Eine verteilte Installation deckt das Override nicht ab.
- **Add-on-Dienste mit Anmeldung.** Ein Add-on nennt die Dienste, die sich über den
  Anmeldedienst anmelden, mit den Variablen für ihre lokale CA unter `local_ca_env` in seinem
  Manifest. Für ein registriertes Add-on schreiben `setup` und `render`
  `$PAPAIA_CONFIG_DIR/overrides/addons/docker-compose.<Add-on>-edge-reach.override.yml`, das
  `addon start` und `start --addons` mit dem Add-on anwenden: denselben Namen auf dem Host für
  diese Dienste und, wo eine solche Variable `local-ca.crt` im eingehängten Verzeichnis
  `certs/` der Konfiguration nennt, `edge-trust.crt` daneben. Eine leere oder auf eine andere
  Datei gesetzte Variable behält ihren Wert. Die Datei eines nicht mehr registrierten Add-ons
  wird entfernt.
- **Eigenes Zertifikatspaket.** Mit einem PEM-Paket als Antwort auf Frage 3 entsteht keine
  Rand-CA; das Paket wird wie bisher im Proxy hinterlegt.
- **Sicherung.** `certs/`, `keys/` und `pki/` gehören zur Sicherung des Konfigurationsverzeichnisses; nach einer
  Wiederherstellung auf dieselben Namen bleibt das Vertrauen erhalten.

## Start

`papaia-ctl start` prüft zuerst jedes Image, das die Installation ausführt, gegen die
Stückliste (Digest und Signatur, siehe [Lizenz und Bezug](lizenz-und-bezug.md#3-bezug-der-images)),
startet dann die Container und richtet danach Proxy, Anmeldedienst, Chat-Rolle und
Modellschlüssel ein.

- **Hilfscontainer des Anmeldedienstes.** Veröffentlicht der mitgelieferte Keycloak keinen Port
  (der Regelfall hinter dem Rand), laufen der Rollenabgleich und die übrigen Verwaltungsschritte
  von Keycloak in einem kurzlebigen Container mit dem Image von papaia-manager
  (`src/manager/docker-compose.yml`). Dieses Image gilt als Image der Installation: `start`,
  `upgrade`, `restore` und die `addon`-Befehle prüfen es vor dem ersten Container mit, auch wenn
  das Profil `manager` aus ist, und es steht in der Stückliste der Installation. Mit
  `PAPAIA_IMAGE_MIRROR` kommt es über den Spiegel, mit demselben Digest. Mit direktem Portzugang
  und Profil `keycloak` oder mit einem fremden Anmeldedienst läuft kein Hilfscontainer.
- **Abbruch bei fehlgeschlagenem Rollenabgleich.** Schlägt der Rollenabgleich fehl, fehlen dem
  Realm Clients, Rollen und Rechte. `start` lässt die Container laufen, führt die übrigen
  Schritte aus und endet dann mit Ausgang 3, der Ursache und dem Befehl zum Wiederholen
  (`papaia-ctl keycloak-role-sync`); die Zeile `start complete.` fehlt. Ebenso endet `start`,
  wenn die Chat-Rolle von papaia-replay (Wiederholen: `papaia-ctl start`) oder die
  Modellschlüssel der Module (Wiederholen: `papaia-ctl start --addons`) nicht eingerichtet
  werden konnten oder ein Add-on mit neuem Modellschlüssel nicht neu gestartet werden konnte
  (die Meldung nennt das Add-on; Wiederholen: `papaia-ctl start --addons`). Ein fehlgeschlagener Proxy-Abgleich bleibt eine Warnung. `upgrade` und
  `restore` starten über `start` und schlagen dann mit fehl.
- **Add-on ohne Modellschlüssel beim ersten Start.** Beim ersten `start` läuft LiteLLM noch
  nicht, wenn die Add-ons hochfahren. Ein Add-on, das ohne seinen Modellschlüssel nicht
  hochkommt, startet `start` nach dem Einrichten der Schlüssel erneut. Läuft es dann, nennt
  `start` es nicht als gescheitert und hängt die Kerndienste an seine Netze.

## Upgrade und Rückweg

`papaia-ctl upgrade` hebt den Kern auf eine neue Version; jedes Upgrade legt vorher einen
Wiederherstellungspunkt und einen einmaligen Rückwegschlüssel an. Der Rückweg ist
`papaia-ctl rollback` (siehe [Wiederherstellung](../wiederherstellung.md#rückweg-nach-einem-upgrade)).
Der Rückweg von 1.14.0 auf 1.13.0 braucht Handarbeit: Seit dem Upgrade deaktivierte Konten sind
wieder aktiv, und einige Add-ons starten nicht. Mit dem Profil `lifecycle` (ab Werk aus) sind
stattdessen Konten deaktiviert, oft auch alle Administratoren. **Vor dem Upgrade** lesen:
[Rückweg von 1.14.0 auf 1.13.0](../wiederherstellung.md#rückweg-von-1140-auf-1130).
Ein Modul hebt `papaia-ctl addon upgrade <modul> --path=<verzeichnis>`.

**Neue Pairings der Suite.** Bringt die Ziel-Suite Austauschrechte mit, über die noch niemand
entschieden hat, zeigt `upgrade` sie nach der Frage, ob fortgefahren werden soll – je Zeile Client,
Ziel, Wirkungen und ob gelesen oder geschrieben wird, dazu den Prüfwert (`sha256`) der ganzen
Liste – und fragt einmal (Vorgabe: Nein). Ein Ja wird vor dem Start der neuen Version geschrieben,
ein weiterer `start` ist nicht nötig. Ohne Terminal leistet `--approve-pairings=<sha256>` dasselbe,
auch mit `upgrade --resume`; ein Prüfwert einer anderen Liste wird abgelehnt, bevor sich etwas
ändert. `--dry-run` zeigt die offenen Pairings samt Prüfwert und ändert nichts. `-y` bestätigt nie:
Das Upgrade läuft weiter und nennt am Ende die Zahl der offenen Pairings und den Befehl zum
Bestätigen. Mit `approvals.four_eyes: on` warten schreibende Pairings weiterhin auf eine zweite
Person. `papaia-ctl doctor` warnt, solange Pairings der installierten Suite nicht erfasst sind.
Ein Upgrade, das auf 1.16.x beginnt, fragt noch nicht und zeigt nur den Abschlussbericht.

**Release-Tags holen.** `upgrade` holt zuerst die Tags vom Remote und fragt dabei nichts: `git`
stellt keine Rückfrage, SSH läuft im Batch-Modus, außer Sie haben einen eigenen Befehl gesetzt
(`GIT_SSH_COMMAND`, `GIT_SSH` oder `core.sshCommand`), und auch der findet kein Terminal für eine
Rückfrage. Nach 60 Sekunden bricht das Holen ab. Scheitert es, nennt eine Warnung den Grund von
`git`, und das Upgrade arbeitet mit den Tags im Checkout weiter; mit `--version` und einem dort
vorhandenen Tag reicht das. Lautet der Grund „Host key verification failed“, den Host-Schlüssel des
Remotes für das Konto bekannt machen, unter dem `papaia-ctl` läuft (etwa root), oder die Tags vorher
mit einem Konto holen, das Zugang hat.

**Neue Images eines mitgehobenen Moduls.** Mit `--addon-path=<modul>=<verzeichnis>` prüft Stufe 0
auch die Images der neuen Version, mit `--dry-run` ebenso; ein Image, das nicht starten dürfte, hält
das Upgrade an, bevor sich etwas ändert. Listet die Stückliste die Image-Repositories des Moduls
nicht (Data), nimmt `--accept-unlisted-images=<modul>` die laufenden und die neuen Digests an, sodass
`addon rollback` die Prüfung weiter besteht. Lassen sich die neuen Images nicht auflisten, das
Upgrade ohne `--addon-path` für dieses Modul ausführen und es danach mit
`papaia-ctl addon upgrade <modul> --path=<verzeichnis>` heben. Ein Lauf, den ein früheres Release
begonnen hat (von 1.16.x aus), prüft die neuen Images erst in der Stufe des Moduls: Lehnt sie sie
als nicht gelistet ab, führt `papaia-ctl upgrade --resume --accept-unlisted-images=<modul>` weiter.

**Dateien der Module.** Ein Modul mit einem Namen der Suite braucht genau die Dateien einer
Veröffentlichung, die eine geprüfte Stückliste nennt; das gilt auch für Studio, Flow und Assist.
Datendateien für Studio liegen deshalb außerhalb des Moduls, ab Werk in
`addon-data/papaia-studio/file-sources` unter `PAPAIA_WORKSPACE_DIR`. Nennt die `.env` in
`PAPAIA_STUDIO_FILE_SOURCES_HOST_DIR` noch `./file-sources`: Dateien dorthin verschieben und den
Wert leeren. Ein Paperless-Ordner, den die `.env` innerhalb des Moduls,
aber nicht unter `./data/` nennt, zählt jetzt ebenfalls zu den Dateien: nach `./data/` oder nach
außerhalb verschieben. Führt keine Stückliste das Modul (Data, oder ein Add-on
mit dem Namen `papaia-knowledge-map`; die Wissenskarte des Kerns ist kein Add-on), bestätigen Sie
seine Dateien mit `papaia-ctl addon install <modul> --accept-unlisted-images` und starten es mit
`papaia-ctl addon start <modul>`, beides auf dem Host: Der Manager kann Data weder installieren
noch aktualisieren. Sonst bleibt das Modul installiert, die Plattform bietet es aber nicht an, und
die Clients und Dienstkonten, die der Realm-Abgleich für es angelegt hat, sind abgeschaltet
(Schlüssel bleiben erhalten). Die Anmeldung an der eigenen Oberfläche des Moduls bleibt möglich.
`papaia-ctl doctor addon_files` nennt Modul, Dateien und Abhilfe. Das Verzeichnis der
Verarbeitungen umfasst es weiterhin, Auskunft und Löschung fragen es ab. Eine Löschung endet dann
mit `teilweise`, und das Konto der Person bleibt, bis das Modul wieder geprüfte Dateien hat und ein
neuer Antrag gestellt ist. Bei `qdrant`, `qdrant-connect` und `qdrant-ingest` endet auch eine
Auskunft mit `teilweise`; dafür reicht eine zusätzliche Datei im Ordner.

**Module außerhalb der Stückliste (Data).** Die Stückliste von 1.16.0 listet die Images von Studio,
Flow und Assist, die von papaia Data nicht. In 1.12.0 bis 1.15.0 fehlen alle vier. Für ein Modul,
dessen Image-Repositories die Stückliste nicht listet, gilt: Ohne weitere Angabe lehnt
`addon upgrade` die neuen Digests ab, bevor es
etwas ändert. Mit `--accept-unlisted-images` zeigt es die Images der neuen Version, deren
Repositories die Stückliste nicht kennt (mit `--dry-run` ebenfalls, ohne etwas festzuhalten). Ist
das Modul auf die neue Version umgestellt, nimmt es genau diese Digests für dieses Modul an und
schreibt eine Auditzeile (Ereignis `addon_images_accepted`, `command` `addon-upgrade`). Was für die
Vorversion angenommen war, bleibt gültig, damit `addon rollback` die Prüfung besteht. Ein Image aus
einem Repository der Stückliste nimmt die Option nie an; sie geht nicht mit `--insecure-images`.
Auf einem Vorabstand mit `--test-trust-anchor=<datei>` prüft auch das Festhalten gegen diesen
Anker.

**Studio, Flow und Assist beim Upgrade auf 1.16.0.** Die Stückliste von 1.16.0 listet Studio 0.3.0,
Flow 0.3.0 und Assist 0.2.0, die von 1.12.0 bis 1.15.0 listen keines davon. Solange Studio 0.2.0,
Flow 0.1.0 oder Assist 0.1.0 aktiv ist, hält `papaia-ctl upgrade --version=1.16.0` in Stufe 0 an, bevor es etwas ändert
(„is not in the suite matrix for core 1.16.0“). `--addon-path` und `--force`, die die Meldung
nennt, führen hier nicht weiter, `--accept-unlisted-images` auch nicht, und `addon upgrade` kann
die neuen Versionen auf 1.15.0 nicht vorab installieren, weil sie Kern 1.16.0 brauchen. Der Weg:

1. `papaia-ctl backup`, solange sie aktiv sind.
2. Erst Assist, dann Studio, dann Flow (nur, was installiert ist): `papaia-ctl addon stop <modul> --clean-up`, danach
   `papaia-ctl addon remove <modul>`. Einstellungen und Volumes bleiben. Nicht
   `addon uninstall --purge-data` verwenden, das löscht beides.
3. `papaia-ctl upgrade --version=1.16.0 --dry-run`, dann ohne `--dry-run`. Nennt
   Stufe 0 papaia Data, bei beiden Aufrufen `--accept-unlisted-images=papaia-data` angeben; sonst
   gilt die Annahme von der Installation weiter. Nach dem Upgrade die Dateien von Data auf dem Host
   bestätigen, sonst hält der Kern das Modul zurück (siehe „Dateien der Module“):
   `papaia-ctl addon install papaia-data --accept-unlisted-images`, dann
   `papaia-ctl addon start papaia-data`. Solange Data 0.1.0 aktiv ist, zeigt der
   Arbeitsplatz keine Widgets auf der Startseite, von keinem Modul: Data liest den Katalog mit
   einem älteren Kit, deshalb lässt der Kern sie weg und nennt es beim Rendern.
4. Erst Flow, dann Studio, dann Assist: `papaia-ctl addon install <modul> --path=<verzeichnis der neuen
   Version>`, die genannten Schlüssel mit `CHANGE_ME` in `$PAPAIA_CONFIG_DIR/addons/<modul>/.env`
   ausfüllen (Assist 0.2.0 fragt neu nach `PAPAIA_ASSIST_NOTIFY_OWNER` und
   `PAPAIA_ASSIST_NOTIFY_DEPUTY`, den Konto-IDs der zwei verantwortlichen Personen; die Zeile
   `PAPAIA_ASSIST_NOTIFY_CLIENT_SECRET` löschen, sie wird nicht mehr gelesen),
   `papaia-ctl addon start <modul>`. Mit Studio danach `papaia-ctl addon start papaia-flow`
   noch einmal, damit Flow dem Netz von Studio beitritt. Zum Schluss `papaia-ctl realm sync` und
   `papaia-ctl doctor`.

Bei Studio einen benutzten Schlüssel `PAPAIA_STUDIO_*_KEY` nie leeren oder ändern, sonst sind die
gespeicherten Daten nicht mehr lesbar. Vor Schritt 1 in Studios `docs/operations/upgrades.md` den
Abschnitt „Before the upgrade to 0.3“ lesen: Freigaben, Rollen und verbundene Chat-Programme
verhalten sich ab 0.3.0 anders.

Von Schritt 2 bis Schritt 4 stehen die Module nicht zur Verfügung. Der Wiederherstellungspunkt des
Upgrades (R0) entsteht ohne sie, und die neuen Versionen heben beim ersten Start ihre
Datenbanken. `papaia-ctl rollback` löscht die Volumes jedes aktiven Add-ons, das R0 nicht enthält:
Sind die neuen Versionen installiert, entfernt es ihre Daten. Der Rückweg zu Studio 0.2.0, Flow
0.1.0 und Assist 0.1.0 mit ihren Daten ist deshalb die Sicherung aus Schritt 1; bewahren Sie sie
auf, bis sich die neuen Versionen bewährt haben.

**Paperless vor 3.2.0 beim Upgrade auf 1.16.0.** Ein aktives Paperless 3.1.0 oder älter
(papaia-addons 1.6.0 und älter) hält dasselbe Upgrade in Stufe 0 an, bevor es etwas ändert: Es
nutzt `postgres:18.7` mit einem älteren Digest, als die Stückliste von 1.16.0 unter diesem Tag
nennt. `--accept-unlisted-images` hilft nicht. Deshalb zuerst auf Kern 1.15.0 sichern und das
Add-on auf 3.2.0 heben (papaia-addons 1.7.0):
`papaia-ctl addon upgrade paperless --path=<papaia-addons-1.7.0>/paperless`, danach den Kern.
Paperless 3.3.0 (papaia-addons 1.8.0) braucht Kern 1.16.0 und folgt erst danach.

**Wechsel zu agentgateway beim Upgrade von 1.16.** Läuft die Installation mit LiteLLM, stellt
das Upgrade von 1.16 sie am Ende auf agentgateway um, nach allen Stufen. Dafür fragt es das
laufende LiteLLM, was nur dort liegt, und was agentgateway an der Konfiguration nicht bedient.

- Bleibt nichts zurück, ist die Vorgabe der Frage „ja“. **Ohne Terminal** (Ein- oder Ausgabe
  ist keines, etwa bei einem Upgrade aus dem Manager) wechselt die Installation dann **ohne
  Rückfrage**.
- Bleibt etwas zurück, nennt das Upgrade jeden Punkt; ohne ein „ja“ bleibt LiteLLM. Dazu
  zählen jedes Modell, das noch in der Datenbank von LiteLLM steht (auch wenn die Modelldatei
  es schon nennt: nur dort liegt sein Serverschlüssel), Schlüssel, Budgets, Ratengrenzen und
  Sperren, Teams und Routen.
- LiteLLM bleibt außerdem, wenn `PAPAIA_MODEL_GATEWAY=litellm` gesetzt ist (ein Host), wenn bei
  eigenem Reverse Proxy nicht bestätigt ist, dass keine Weiterleitung auf Port 4000 mehr besteht
  (auf einem Terminal fragt das Upgrade danach), oder wenn LiteLLM nicht antwortet.

Das Upgrade ist in jedem Fall abgeschlossen. Wer LiteLLM behalten will, setzt vorher
`papaia-ctl setup --model-gateway=litellm` (ein Host) oder antwortet mit „nein“. Zurück geht es
mit `papaia-ctl setup --model-gateway=litellm` und `papaia-ctl start`.

**Vorher ansehen:** `papaia-ctl model-gateway migrate-report` nennt, was in der Datenbank von
LiteLLM liegt. Mit `--write` übernimmt der Befehl Modelle und Schlüssel, soweit das geht, in
`models.yaml` und `keys.yaml`; einen noch nicht angegebenen Modellserver außerhalb der
Installation trägt er nur mit `--declare-servers` ein. Schlüsselwerte schreibt er nicht: den
Serverschlüssel eines Modells vor dem Löschen in LiteLLM eintragen. Solange LiteLLM das Modell
noch führt, steht sein Name in `PAPAIA_MODEL_DATABASE_ROUTES` und es gilt die niedrigere
Datenklasse; den Namen danach dort entfernen.

**Was mit dem Wechsel wegfällt,** auch wenn nichts genannt wird: die Nutzungshistorie von
LiteLLM wird nicht mehr angezeigt (sie bleibt in seiner Datenbank), Bildgenerierung und die
Ollama-API werden nicht bedient, und es gibt keine Budgets, Benutzer und Teams. In einer
verteilten Installation entfällt die eigene Adresse von LiteLLM. Einzelheiten:
[model-gateway.md](../../model-gateway.md#the-move-at-the-upgrade-from-116).

**Nach dem Wechsel gleicht der Befehl den Kern ab.** Lief das Modul, bindet `addon upgrade` die
neue Version danach an den laufenden Kern an, wie `addon start`: Netze, Proxy-Hosts und in Keycloak
die Clients, Rollen, Scopes und öffentlichen Schlüssel der neuen Version. `addon rollback` macht
dasselbe mit der alten Version. Scheitert ein Schritt, bleibt das Upgrade bestehen, und eine Warnung
nennt den Befehl, der ihn nachholt (meist `papaia-ctl keycloak-role-sync`). Mit `--no-restart` oder
bei einem angehaltenen Modul holt es der nächste `addon start` nach, bei angehaltenem Kern oder in
einer verteilten Installation der nächste `papaia-ctl start`. Kerne vor 1.14.0 ließen diesen Schritt
aus: Wer ein Modul dort aktualisiert und seitdem weder das Modul noch den Kern neu gestartet hat,
ruft einmal `papaia-ctl keycloak-role-sync` auf.

**Images in der `.env` eines Moduls (Flow, Data, Assist).** Diese Module nennen ihre Images in
`$PAPAIA_CONFIG_DIR/addons/<modul>/.env`. `addon upgrade` stellt einen Wert, der noch der Vorgabe
der installierten Version entspricht, auf die neue Version um. Einen selbst gesetzten Wert, etwa
ein Image aus einer eigenen Registry, lässt es stehen und nennt ihn in einer Warnung: Die neue
Version läuft dann mit diesem Image. `addon rollback` stellt die alten Werte wieder her. Der Plan
(`--dry-run`) zeigt alle Änderungen.

**Daten im Ordner einer Version (Paperless).** Ohne `MEDIA_DIRECTORY`, `EXPORT_DIRECTORY` und
`CONSUME_DIRECTORY` liegen die Dokumente von Paperless im Ordner der installierten Version. Die
nächste Version ist ein anderer Ordner und würde ohne sie starten; wer den alten Ordner löscht,
löscht die Dokumente. `addon upgrade` lehnt deshalb ab, bevor es etwas ändert, und nennt je
Ordner die Variable und die Schritte: Add-on stoppen, Ordner nach
`<PAPAIA_WORKSPACE_DIR>/addon-data/paperless` verschieben (Eigentümer und Rechte bleiben
erhalten), die absoluten Pfade in `$PAPAIA_CONFIG_DIR/addons/paperless/.env` eintragen, Add-on
starten und prüfen, neu sichern, Netzfreigaben und Scanner umstellen, Upgrade wiederholen.
Wurde Paperless schon früher so aktualisiert, liegen die älteren Dokumente noch im Ordner der
vorigen Version: nicht löschen. `papaia-ctl doctor` nennt ihn in der Prüfung `addon_data`;
zurückholen lassen sie sich wie in der README unter „Data in the directory of a version“
beschrieben.

**Eigener Proxy (`external_proxy`) beim Sprung über 1.10.** Bis 1.9 veröffentlichten die
Kerndienste je einen Port (`KEYCLOAK_EXT_PORT`, `MANAGER_EXT_PORT` und so fort), auf den ein
eigener Proxy auf demselben oder einem anderen Rechner weiterleitete. Ab 1.10 veröffentlicht
nur noch der Rand einen Port; ein Proxy, der auf `HOST_IP:<Port>` weiterleitet, antwortet
danach für jeden Kern-Hostnamen mit 502. `papaia-ctl upgrade` ab 1.12.0 hält deshalb in Stufe 0
an, bevor es etwas sichert oder stoppt, und nennt die gesetzten `*_EXT_PORT`-Werte. Der Weg:

- **Proxy auf demselben Rechner:** den Proxy-Container an `papaia-net` hängen
  (`docker network connect papaia-net <proxy>`) und auf die Ziele aus `papaia-ctl proxy list`
  weiterleiten.
- **Proxy auf einem anderen Rechner:** auf den mitgelieferten Rand wechseln
  (`papaia-ctl setup --reverse-proxy-provider=internal_nginx` mit denselben `--app-host` und
  `--auth-host`) und am anderen Proxy jeden Namen aus `papaia-ctl hostnames` auf
  `https://<HOST_IP>:<INGRESS_HTTPS_EXT_PORT>` weiterleiten, mit dem ursprünglichen
  `Host`-Header und den `X-Forwarded-*`-Headern. Der Direktzugriff auf Ports
  (`--allow-direct-port-access`) ist dafür kein Weg: `setup` verweigert ihn, solange `me-web`
  oder ein Modul mit Header-Identität oder Vollmacht dabei ist, und er veröffentlichte die
  Dienste ohne TLS unter `<Rechner>:<Port>`. Die Schritte stehen im README unter
  „External reverse proxy“.

Erst wenn der Proxy die Ports nicht mehr nutzt, läuft das Upgrade mit
`--external-proxy-checked` weiter. Das ist die ausdrückliche Bestätigung des Betriebs; ohne sie
bricht das Upgrade ab.

Dieser Halt gehört zur ersten Phase des Upgrades, und die läuft immer aus der installierten
Version. Ein Sprung über 1.10 beginnt bei einer Version vor 1.10; deren erste Phase kennt
weder den Halt noch `--external-proxy-checked` (unbekannte Option, Exit-Code 2) und hält nicht
an. Stellen Sie den Proxy vor einem solchen Upgrade selbst um.

## Vorabversionen testen (Test-Vertrauensanker)

Nur für Testinstallationen einer Vorabversion, nie im Produktivbetrieb. Ein Kern, dessen
`VERSION` eine Vorabversion ist (zum Beispiel `1.10.0-rc.1`), lässt sich gegen eine Stückliste
mit Geltungsbereich `test` prüfen, die mit einem lokalen Testschlüssel signiert ist. Dafür nehmen
`papaia-ctl setup`, `start`, `upgrade`, `restore`, `restore-scoped`, `pairing list`,
`pairing confirm`, `suite verify`, `addon install` und `addon start` die Option
`--test-trust-anchor=<öffentlicher Schlüssel>` an:

- Bei `setup` wirkt sie nur auf die beiden Schritte, die die Stückliste lesen: die Anzeige und
  Bestätigung der Paarungen und das anschließende Modulangebot. Alle anderen Schritte bleiben
  unverändert. Ohne die Option endet `setup` auf einer Vorabversion mit Test-Stückliste wie
  bisher mit Rückgabewert 3.
- Bei `restore` und `restore-scoped` wirkt sie nur auf die Imageprüfungen der
  Wiederherstellung: die Images des Profils `keycloak` samt Hilfscontainer des Anmeldedienstes
  vor dem ausstehenden Schritt `post-restore`, die Images jedes wiederhergestellten Add-ons vor
  seinem Start und bei einer vollständigen Wiederherstellung die Prüfung des abschließenden
  `start`. Ohne die Option endet die Wiederherstellung einer Vorabversion mit Test-Stückliste
  wie bisher mit Rückgabewert 3, bevor Keycloak startet. So lassen sich Sicherung und
  Wiederherstellung eines Kandidaten gegen dieselben Prüfungen testen wie eine Auslieferung.
- Bei `addon install`, `addon start`, `addon upgrade` und `addon rollback` wirkt sie nur auf die
  Prüfung der Images des Add-ons und, außer bei `addon start`, auf die Prüfung, ob die
  Stückliste das Add-on zulässt (Paperless nur mit seinem Gate). Auch `addon upgrade --dry-run`
  schreibt mit der Option die unten genannten Zeilen in das Audit-Log.

- Sie gilt nur für diesen einen Befehl. Keine Umgebungsvariable, kein Eintrag in der `.env` und
  kein gespeicherter Zustand schaltet sie ein.
- Ein Kern mit Release-Version lehnt sie ab, bevor er irgendetwas anderes liest. Bei einem
  Upgrade müssen installierter Kern und Ziel Vorabversionen sein.
- Angenommen wird nur eine Stückliste mit Geltungsbereich `test`, signiert mit genau diesem
  Schlüssel. Eine Lieferstückliste (`delivery`) braucht weiter den festgeschriebenen
  Release-Schlüssel `compat/release-key.pub`; mit der Option wird sie abgelehnt.
- Am Anfang und am Ende des Befehls steht ein Warnhinweis mit dem Fingerabdruck des Schlüssels
  und „NOT FOR PRODUCTION“. Jede Prüfung mit dem Testschlüssel schreibt eine Zeile in das
  Audit-Log `$PAPAIA_CONFIG_DIR/audit/papaia-ctl.jsonl` (Befehl, Fingerabdruck, Prüfsumme der
  Stückliste, ausführende Person, Korrelationskennung).

Beispiele:

```bash
papaia-ctl setup -y --app-host=https://papaia.example.org --test-trust-anchor=/pfad/zum/testschluessel.pub
papaia-ctl start --test-trust-anchor=/pfad/zum/testschluessel.pub
papaia-ctl restore -y --identity=/pfad/zum/sicherungsschluessel.age --test-trust-anchor=/pfad/zum/testschluessel.pub
papaia-ctl restore-scoped --only=addon:flow -y --identity=/pfad/zum/sicherungsschluessel.age --test-trust-anchor=/pfad/zum/testschluessel.pub
papaia-ctl addon install papaia-flow --path=/pfad/zu/papaia-flow --test-trust-anchor=/pfad/zum/testschluessel.pub
papaia-ctl addon start papaia-flow --test-trust-anchor=/pfad/zum/testschluessel.pub
papaia-ctl addon upgrade paperless --path=/pfad/zu/paperless-neu --test-trust-anchor=/pfad/zum/testschluessel.pub
papaia-ctl addon rollback paperless --test-trust-anchor=/pfad/zum/testschluessel.pub
```

Der nächste Befehl ohne Option prüft wieder streng gegen den Release-Schlüssel.

### Notfallkonto in einer Testinstallation (`--test-password-file`)

Ein Test einer Vorabversion läuft auf einer frischen Installation ohne Person am Terminal.
`papaia-ctl breakglass create` und `breakglass rotate` zeigen das Passwort sonst nur auf dem
Terminal (`/dev/tty`). Auf einer Vorabversion nehmen beide Befehle die Option
`--test-password-file=<Datei>` an, die das neue Passwort zusätzlich in eine neue Datei schreibt.
Für sie gelten dieselben Grenzen wie für den Test-Vertrauensanker:

- Ein Kern mit Release-Version lehnt die Option ab, ebenso jeder Zweifel an der Version, bevor
  Keycloak aufgerufen oder irgendetwas geschrieben wird.
- Nur die Kommandozeile schaltet sie ein: keine Umgebungsvariable, kein Eintrag in der `.env`
  und kein gespeicherter Zustand.
- Die Datei darf nicht existieren und kein symbolischer Link sein. Sie wird mit dem Modus `0600`
  angelegt und enthält das Passwort und einen Zeilenumbruch, sonst nichts. Scheitert der Befehl,
  wird sie wieder entfernt. Das Konto, seine Rechte, die Pflichtaktion `CONFIGURE_TOTP`, der
  Kontoeintrag und die Audit-Zeile `breakglass_change` bleiben wie ohne die Option; der zweite
  Faktor wird bei der ersten Anmeldung eingerichtet. Ist ein Terminal angeschlossen, zeigt es das
  Passwort wie bisher; nötig ist es nicht mehr.
- Am Anfang und am Ende des Befehls steht ein Warnhinweis auf der Fehlerausgabe. Eine Zeile
  `test_password_file_used` im Audit-Log `$PAPAIA_CONFIG_DIR/audit/papaia-ctl.jsonl` hält die
  Benutzung fest (Befehl, ausführende Person, Kernversion, Korrelationskennung, nie das Passwort
  oder die Datei).

```bash
papaia-ctl breakglass create --address=betrieb@example.org --test-password-file=/pfad/zur/neuen-datei
papaia-ctl breakglass rotate --test-password-file=/pfad/zu/einer-anderen-neuen-datei
```

Ohne die Option ändert sich nichts: das Passwort erscheint nur auf dem Terminal.

## Begriffe

Das Handbuch schreibt die Begriffe wie die Oberflächen: „Upgrade“, „Löschjournal“,
„Audit-Log“, „Assistant“, „Mein Bereich“ (kurz „Me“).
