# Wiederherstellung aus einer Sicherung

Kurzanleitung für den Betrieb. Die vollständige Beschreibung der Schalter steht im README,
Abschnitt `restore`.

## Ablauf

1. Sicherungsziel einhängen und den Punkt wählen: `tools/papaia-ctl restore --from=<Ziel> --list`.
2. Wiederherstellen, den Sicherungsschlüssel auf der Standardeingabe:

   ```bash
   tools/papaia-ctl restore --from=<Ziel> --restore-point=<ID> --identity=- -y
   ```

   Ohne `--from` gilt das in der Einrichtung angegebene Sicherungsziel.

   Schlüssel einfügen, dann Strg-D. Alternativ `--identity=<Schlüsseldatei>`; eine durch
   Kennsatz geschützte Datei fragt den Kennsatz einmal ab. Der Schlüssel wird nicht auf die
   Platte geschrieben und erscheint in keinem Protokoll.
3. `tools/papaia-ctl doctor` prüfen.

Ohne Schlüssel bricht `restore` mit Ausgang 2 und der Meldung „The key for restore point
<ID> is missing (recipients: …)“ ab, bevor etwas geändert wird. Ein Schlüssel, der kein
Empfänger des Punkts ist, oder ein verändertes Archiv führt ebenso zum Abbruch ohne Änderung.

Jeder Punkt trägt neben den verschlüsselten Archiven die unverschlüsselte Datei
`<Ziel>/<Punkt>/RELEASE` mit Kern-Tag, Suite-Version und Installations-ID, ohne Personendaten
und ohne Schlüssel. `<Ziel>/latest/RELEASE` ist die Datei des jüngsten vollständigen Punkts mit
Ergebnis `ok`, `<Ziel>/latest/POINT` nennt dessen ID. Passt der Checkout nicht zum Tag des
Punkts, bricht `restore` vor jeder Änderung mit Ausgang 2 ab und nennt den Befehl, etwa
`git checkout v1.10.0`. Läuft hier noch eine Installation, vor dem Wechsel auf eine ältere Version
`tools/papaia-ctl stop --clean-up --addons` ausführen: Die ältere Version kennt nicht alle
Dienste und Add-ons der neueren und kann Netze davon stehen lassen. Die Meldung selbst nennt
diesen Schritt nicht.

## Wiederherstellung nach Verlust des Hosts

Übrig sind nur das Sicherungsziel und ein Sicherungsschlüssel.

Vorarbeiten: neuer Host mit Docker, Sicherungsziel einhängen, DNS auf die neue Adresse (entfällt
bei gleicher Adresse).

1. Tag lesen: `<Ziel>/latest/RELEASE` mit einem Texteditor oder Dateibrowser öffnen, Zeile `tag:`.
   Dafür ist kein `papaia-ctl` nötig.
2. Kern holen: `git clone --branch <Tag> https://github.com/Fidonis/papaia.git`. Die Add-ons an
   den Pfaden bereitstellen, die die Installation benutzt hat (`addons` in
   `<Ziel>/<Punkt>/manifest.yaml`).
3. Im Checkout:

   ```bash
   tools/papaia-ctl restore --from=<Ziel> --restore-point=latest --identity=- -y
   ```

   Schlüssel einfügen, dann Strg-D. Ein vorheriges `setup` ist nicht nötig: die Konfiguration
   kommt aus dem Punkt. Im neuen Checkout baut `restore` zuerst die Laufzeitumgebung von
   `papaia-ctl` (`tools/.runtime/`); dafür braucht es den Paketindex oder einen Spiegel
   (`PIP_INDEX_URL`, `PIP_FIND_LINKS`). Dasselbe gilt nach einem Upgrade über
   papaia-manager für den ersten Befehl auf dem Host; bis 1.15.0 ist dort vorher einmal
   `tools/papaia-ctl setup -y` nötig. Fehlende Datenordner der installierten Add-ons, etwa die
   Dokumente von Paperless, legt `restore` an und füllt sie. Lässt sich ein Ordner nicht anlegen,
   nennt `restore` ihn und endet mit `restore completed with errors`: den Ordner mit
   `sudo mkdir -p` anlegen, dann noch einmal wiederherstellen. Eigentümer und Rechte kommen aus
   dem Backup.

   **Nach dem Umzug eines Datenordners ein neues Backup anlegen.** Ein älterer Punkt legt die
   Daten an den alten Ort zurück. Bei `restore --only` zeigt die `.env` des Add-ons aber weiter
   auf den neuen Ort: Das Add-on sieht die zurückgespielten Daten dann nicht, und es gibt zwei
   Ablagen. `restore` warnt davor, bevor es fragt. Abhilfe: einen Punkt von nach dem Umzug nehmen
   oder den ganzen Punkt zurückspielen.
4. `tools/papaia-ctl doctor`.

Ohne Einrichtung verlangt `restore` den Schalter `--from` und stellt nur den ganzen Punkt
wieder her (kein `--only`). Das Ziel muss die Kennungsdatei `.papaia-target` tragen; ein Punkt,
dessen `RELEASE` eine andere Installation nennt als das Ziel, wird abgewiesen.

Gleich bleiben müssen Basis-Domain, App-Domain und Aussteller-URL der Anmeldung, also die
Hostnamen der Installation. Das TLS-Material kommt aus dem Punkt. Abweichende Namen unterstützt
dieser Ablauf nicht, denn die Konfiguration aus dem Punkt trägt die alten Namen: DNS-Einträge
auf den neuen Host zeigen lassen.

Die Wiederherstellungszeit wird vom ersten Befehl bis `doctor` ohne Fehler gemessen; Ziel sind
höchstens 60 Minuten.

## Was nach dem Zurückspielen geschieht

- **Löschungen bleiben gelöscht.** Vor dem ersten Start jedes Moduls spielt `restore` dessen
  Löschjournal am Sicherungsziel ein (Modulaktion `erasure-replay`), danach den Schritt
  `post-restore` der Vollmachtshalter. Erst dann startet das Modul. Scheitert ein Schritt,
  bleibt das Modul aus; der nächste `start --addons` oder `addon start <name>` wiederholt den
  Schritt zuerst.
- **Ohne Profil `lifecycle` gibt es am Sicherungsziel kein Löschjournal.** Dann spielt das
  Modul seine eigene Kopie ein, wenn seine Version das kann. Kann sie es nicht, startet das
  Add-on trotzdem, und `papaia-ctl` warnt: Was seit dem Sicherungspunkt im Add-on selbst
  gelöscht wurde, kann wieder da sein (bei papaia-flow ein Lauf, Benachrichtigungen). Nach
  `rollback` und `restore --restart-clean` ist das so, denn sie löschen auch die eigene Kopie,
  es sei denn, das Add-on benennt deren Volume (Label `de.fidonis.erasure.volume`,
  [lifecycle.md](../lifecycle.md#restore-without-the-lifecycle-profile)). (Auf 1.13.0 startet es nicht: [Rückweg von 1.14.0 auf 1.13.0](#rückweg-von-1140-auf-1130).)
  Vollmachten gelten nach jedem Zurückspielen nicht mehr, auch widerrufene nicht. Das
  ist dann zu tun:
  1. Diese Löschungen im Add-on wiederholen. Soweit das Add-on sie aufzeichnet, stehen sie im
     Audit. Ein ganzes Zurückspielen setzt auch die Audit-Datenbank zurück; das Audit vor dem
     Zurückspielen exportieren.
  2. Bestätigen: `papaia-ctl erasure-journal accept-loss --module=<name> --confirm`. Bis dahin
     meldet `papaia-ctl doctor state_epoch` `warn`.

  Löschanträge von Personen sind nicht betroffen: `papaia-ctl person erase` verweigert ohne
  den Ordner des Löschjournals.

  Liegt am Sicherungsziel doch ein Löschjournal des Add-ons, bleibt es aus, bis das Profil
  eingeschaltet ist: `lifecycle` in `COMPOSE_PROFILES` eintragen, dann `papaia-ctl start` und
  `papaia-ctl addon start <name>`. Wer sich auf das Zurückspielen verlassen will, schaltet das Profil vorher ein.
  Einzelheiten: [docs/lifecycle.md](../lifecycle.md#restore-without-the-lifecycle-profile).
- **Endet das Löschjournal am Ziel zu früh, startet das Add-on mit Warnung.** Meldet das Modul,
  dass sein Journal am Sicherungsziel vor dem Stand seiner Daten endet, fehlen darin Einträge:
  Was sie gelöscht haben, kann wieder da sein. `papaia-ctl` warnt, und `papaia-ctl doctor
  state_epoch` meldet `warn`, bis die fehlenden Löschungen wiederholt und mit
  `papaia-ctl erasure-journal accept-loss --module=<name> --confirm` bestätigt sind. Fehlt
  zugleich eine Journaldatei, bestätigt ein Lauf zuerst diesen Verlust und nennt den zweiten
  Fall; er wird mit einem weiteren Lauf bestätigt.
- **Jedes Modul schreibt nur sein eigenes Löschjournal.** Ein Modul sieht am Sicherungsziel
  nur seine eigene Datei `erasure-journal/<modul>.jsonl`; `epoch`, die Journale des Kerns und
  die anderer Module erreicht es nicht. So kann kein Modul Einträge eines anderen entfernen
  oder ihm eine Löschung unterschieben. `papaia-ctl doctor erasure_journal` meldet `fail`,
  wenn ein Container außer `papaia-lifecycle` den Ordner, das Sicherungsziel oder eine fremde
  Datei beschreiben kann, wenn eine Datei ein Verweis ist, einen zweiten Namen hat, einem
  anderen Konto gehört oder von anderen beschreibbar ist, und wenn in einem Journal eine Zeile
  eines anderen Moduls steht. Ein solches Journal spielt das Modul nicht ein: Herkunft der
  Zeile klären, erst dann die Zeile entfernen.
- **Fehlt das Löschjournal eines Add-ons, bleibt dieses Add-on aus.** Zählt `epoch` Einträge
  des Add-ons, seine Datei aber fehlt (ein Zurückspielen ohne sie, eine verlorene Datei),
  legt `render` keine leere an (`journal_missing`): Sonst endete `erasure-replay` ohne Arbeit,
  und gelöschte Personen kämen zurück. `start` und `addon start` lassen dieses Add-on aus,
  `papaia-ctl doctor erasure_journal` meldet `fail` mit dem Modul; Kern und andere Add-ons
  starten. Das Journal aus dem Spiegel oder der lokalen Kopie des Moduls zurückholen, dann
  neu starten. Gibt es keine Kopie, lässt sich der Verlust einmal je Modul bewusst annehmen:
  `papaia-ctl stop --profiles=lifecycle` und `papaia-ctl addon stop <name>`, dann
  `papaia-ctl erasure-journal accept-loss --module=<name>` ohne `--confirm`: Es nennt die
  Folgen und die Löschaufträge der Kern-Journale und ändert nichts. Erst mit `--confirm` legt
  es ein leeres Journal an (eine Audit-Zeile vorab; `epoch` bleibt). Danach
  `papaia-ctl start --addons` und die Löschungen der Liste, die nach der Sicherung lagen,
  erneut ausführen. Ablauf und Grenzen:
  [docs/lifecycle.md](../lifecycle.md#the-erasure-journal-identity), Absatz *The modules'
  journals*.
- **Konten nach einem Start mit leerem Dienst-Volume** (Profil `lifecycle`, nach
  `--restart-clean` und nach dem Verlust des Hosts). `papaia-lifecycle` hat dann keinen
  eigenen Stand und wendet das Löschjournal der Konten neu an. Die Sicherung merkt sich
  dafür den Stand des Journals, und `restore` gibt dem Dienst vor dem Start mit,
  was der Punkt schon enthält. Deaktiviert werden nur Konten mit einer Änderung nach dem
  Punkt: geändertes Kennwort, entzogene Rolle, Deaktivierung. Löschungen und entzogene Gruppen
  werden immer alle nachgeholt, und alle Personen werden abgemeldet. Meldet `restore` „The
  start gate replays the whole erasure journal“, enthält der Punkt diese Angabe nicht (Punkte
  von vor 1.14.0) oder das Journal passt nicht dazu. Dann sind auch Konten deaktiviert, deren
  Änderung länger zurückliegt: weiter unter
  [Konten nach dem Rückweg freigeben](#konten-nach-dem-rückweg-freigeben).
- **Konten nach einem normalen `restore`** (Profil `lifecycle`). Das Volume von
  `papaia-lifecycle` bleibt dabei stehen. Schreibt `restore` die Datenbank des Anmeldedienstes
  zurück (ganz oder mit `--only`), setzt `papaia-ctl` den Stand des Dienstes auf den des
  Sicherungspunkts zurück. Vor dem Öffnen der Plattform wird dann alles erneut angewendet, was
  seitdem im Löschjournal steht: Löschungen, Deaktivierungen, entzogene Rollen und Gruppen und
  geänderte Kennwörter (diese Konten sind danach deaktiviert). Die Löschungen in Chat und
  Modell-Gateway werden von Anfang an angewendet, und alle Personen werden abgemeldet. Enthält
  der Punkt keine Angabe zum Journal (vor 1.14.0) oder passt sie nicht, gilt das ganze
  Journal, mit den Folgen wie oben („replays the whole erasure journal“). Bricht der Lauf ab
  oder läuft er mit `--no-restart`, holt der nächste `papaia-ctl start` das nach; vorher
  `papaia-ctl stop` ausführen. In einer verteilten Installation liegt der Stand auf dem Knoten
  des Anmeldedienstes, und ein Sicherungspunkt hält nicht fest, was das Journal dort enthielt.
  Deshalb zählt die Zeit: Angewendet werden alle gelöschten Konten und entzogenen Gruppen und
  jede Änderung seit dem Tag vor dem Sicherungspunkt, und alle Personen werden abgemeldet.
  Steht der Rückweg einer früheren Wiederherstellung noch aus, gilt die frühere der beiden
  Zeiten. Konten, deren Kennwort oder direkt zugewiesene Rolle sich seitdem geändert hat, sind danach
  deaktiviert, auch Administratoren; `restore` sagt das vor der Bestätigung
  ([Konten nach dem Rückweg freigeben](#konten-nach-dem-rückweg-freigeben), dort auf dem
  Knoten des Anmeldedienstes). Wie nach einem zurückgerollten Server-Abbild setzt die Schranke
  außerdem die Chat-Sitzungen zurück und wendet die Löschungen und Schlüsselwiderrufe aus den
  Journalen von Chat und Modell-Gateway erneut an. Wo `papaia-replay` das nicht kann, bleibt der
  Zugang geschlossen, auch wenn seit dem Sicherungspunkt nichts gelöscht wurde
  ([Nachspielen, das hier nicht laufen kann](#nachspielen-das-hier-nicht-laufen-kann)).
- **Chat- oder Gateway-Daten nicht ohne die Datenbank des Anmeldedienstes.** Die Löschungen in
  Chat und Modell-Gateway werden nur zusammen mit dieser Datenbank erneut angewendet, denn ihre
  Konten benennen die Personen. Steht im Löschjournal eine Löschung nach dem
  Sicherungspunkt, lehnt `restore --only=…` das Ersetzen von `librechat-mongodb` oder
  `litellm-postgresql` ohne die Datenbank ab („Restore refused“), bevor etwas angefasst wird,
  ebenso bei einem nicht lesbaren Journal oder (Profil `lifecycle`) bei nicht eingehängtem
  Sicherungsziel. Dann die Datenbank mit auswählen (`volume:<Projekt>_keycloak-postgresql`) oder
  den ganzen Punkt zurücksichern. Enthält der Punkt diese Datenbank nicht, einen anderen Punkt
  wählen oder Chat und Gateway weglassen. Wird die ausgewählte Datenbank nicht geschrieben
  (Volume belegt, Archiv fehlt), schreibt `restore` auch die Chat- und Gateway-Daten nicht.
  Ohne das Profil `lifecycle` wendet nichts diese Löschungen erneut an: Eine Auswahl mit Chat-
  oder Gateway-Daten wird dann auch mit der Datenbank abgelehnt; das Zurücksichern des ganzen
  Punkts läuft und warnt, die Löschungen sind danach von Hand zu wiederholen. Das
  Anfrageprotokoll von agentgateway (`agentgateway-postgresql`) nennt Personen nur als
  Pseudonym der Chat-Konto-Kennung: Es braucht die Datenbank des Anmeldedienstes und, solange
  das Profil `librechat` aktiv ist, auch die des Chats (`librechat-mongodb`). Zurückgesichert
  wird es nur, wenn `papaia-replay` dieses Stands Löschungen darauf anwenden kann (der Dienst
  bekommt dann `--usage-db`). Sonst lehnt `restore` den ganzen Punkt ab, und mit `--only` jede
  Auswahl mit diesem Volume, solange die Profile `lifecycle` und `agentgateway` aktiv sind,
  jeweils unabhängig vom Inhalt der Löschjournale; `--only` mit den anderen Datenbanken
  bleibt möglich.
- **Vollmachten sind ungültig.** Die Vollmachtsschlüssel liegen nicht in der Sicherung;
  Anmeldedienst und Module beenden die alten Sitzungen und Vollmachten. Die Personen erteilen
  ihre Vollmachten neu.
- **Löschprobe.** Nach dem Start der Module prüft `restore`, dass seit dem Punkt Gelöschtes
  nicht zurückgekehrt ist. Für jedes Löschjournal am Ziel zählen die Einträge ab dem Zeitpunkt
  des Punkts. Ein Modul besteht, wenn sein `erasure-replay` in diesem Restore mit Ausgang 0 im
  Audit steht und nichts mehr fällig ist. Es fällt durch, wenn kein installiertes Add-on das
  Journal einspielt, das Add-on kein `erasure-replay` kennt, das Einspielen fehlte oder
  scheiterte oder das Journal unlesbar ist. Die Ausgabe nennt je Modul `pass`, `fail` oder
  `core` (Journale des Kerns: Konten, Chat, Modell-Gateway; nur aufgeführt, nicht geprüft).
  Startete ein Add-on ohne Profil `lifecycle`, ohne seine Löschungen nachzuholen, warnt die
  Probe (`erasure_probe=open`), fällt deshalb aber nicht durch.
  Personen, die seit dem Punkt gelöscht wurden, sind im Kern wieder da: jede mit
  `papaia-ctl person erase` erneut löschen; die Liste der Löschnachweise nennt sie. Das gilt
  auch für den Arbeitsplatz, solange er kein Löschjournal führt (siehe unten): Seine
  gelöschten Daten kommen dann mit der Datenbank zurück.
  Das Gedächtnis (Profil `memory`) wendet sein Löschjournal mit dem Profil `lifecycle` vor
  jedem Start selbst an; dafür ist nichts zu wiederholen. Für die eigenen Dokumente im
  Suchserver (Journal `knowledge-base`) siehe unten.
  Fällt die Probe durch, endet `restore` mit Ausgang 3; `backup.log` zeigt
  `erasure_probe=fail`, das Audit den Eintrag `erasure_probe`. Mit `--no-restart` läuft die
  Probe nicht.
- **Arbeitsplatz.** Ab papaia-work 0.6.0 führt der Arbeitsplatz (Profil `work`) mit dem
  Profil `lifecycle` auf einem Host das Löschjournal `papaia-work.jsonl`. `restore` mit
  seiner Datenbank, `rollback` und `recover-snapshot` setzen `erasure-replay` und
  `post-restore` auf fällig; `restore` und `rollback` vermerken das, bevor sie die Datenbank
  schreiben, sodass auch ein abgebrochener Lauf beide fällig lässt. Während `restore` oder
  `recover-snapshot` Einträge aus dem Spiegel in das Journal übernehmen, ist ein laufender
  Arbeitsplatz angehalten. `start` führt beide gegen die Datenbank aus, solange der
  Arbeitsplatz steht, und startet ihn erst danach. Scheitert ein Schritt, ist das
  Sicherungsziel nicht eingehängt oder fehlt das Journal, legt `start` `papaia-work-bff` und
  `work-web` nicht an, nennt den Arbeitsplatz als nicht gestartet und endet mit Ausgang 3;
  der übrige Kern startet. Ursache beheben, dann erneut `papaia-ctl start`. Ein verlorenes
  Journal aus dem Spiegel oder der lokalen Kopie zurückholen; gibt es beide nicht, hält nach
  `papaia-ctl stop --profiles=lifecycle,work` der Befehl
  `papaia-ctl erasure-journal accept-loss --module=papaia-work --confirm` den Verlust fest.
  Nach einem zurückgespielten VM- oder Volume-Snapshot antwortet der Arbeitsplatz mit 503,
  solange seine Datenbank hinter dem Journal liegt; `papaia-ctl recover-snapshot` spielt es
  ein. Die Startsperre wartet nicht auf ihn.
  Unter Linux ohne Root gehören die Schlüssel von `papaia-work-bff` bis dahin dem Nutzer
  seines Images: Einmalig `sudo tools/papaia-ctl pki renew` übergibt sie dem Eigentümer des
  Konfigurationsverzeichnisses; bis dahin startet der Arbeitsplatz nicht. Das Upgrade, das
  papaia-work 0.6.0 erstmals bringt, hält deshalb am Start des Arbeitsplatzes an (Ausgang 3,
  die Schreibsperre bleibt): erst dann den Befehl ausführen und mit
  `papaia-ctl upgrade --resume` fortsetzen; vorher ausgeführt hilft er nicht. Vom
  Verzeichnis `state/` sieht der Arbeitsplatz mit Journal nur `state/signals/` mit Kopien von
  Not-Halt und Schreibsperre ([Not-Halt](../halt.md#in-the-core)).
  Ohne Journal (ältere Version, Profil `lifecycle` aus, kein `PAPAIA_BACKUP_DIR`, verteilte
  Installation) kommen Gelöschtes und Widerrufenes aus dem Arbeitsplatz mit der Datenbank
  zurück; ab papaia-work 0.6.0 warnt `papaia-ctl doctor erasure_journal` dann und nennt den
  Grund. Auch mit
  Journal steht eine Person nicht darin, die gelöscht wurde, solange keins geführt wurde:
  Liegt die Löschung nach dem Stand des Punktes, diese Person erneut löschen. `person
  verify-erasures` prüft den Arbeitsplatz nicht.
- **Eigene Dokumente im Suchserver.** Was `person erase` dort entfernt (Profil `rag`: die
  eigene Sammlung der Person und die Freigaben, die sie nennen), steht mit dem Profil
  `lifecycle` auf einem Host im Löschjournal `knowledge-base.jsonl`. `restore` mit dem Volume
  `qdrant-storage`, `rollback` und `recover-snapshot` setzen `erasure-replay` auf fällig, vor
  dem Schreiben des Volumes. Geschrieben wird das Volume nur, während Suchserver und Qdrant
  stehen; mit `--no-restart` hält `restore` sie dafür selbst an. `start` hält den Suchserver dafür an, bringt allein Qdrant hoch,
  entfernt je gelöschter Person die Dokumente bis zum Zeitpunkt der Löschung (später
  hinzugefügte bleiben) und startet ihn erst danach. Leere persönliche Sammlungen ohne
  Freigabe gehen dabei mit: Wem sie gehörten, ist nicht zu erkennen. Scheitert der Schritt
  oder ist das Journal nicht nutzbar, legt `start` `qdrant-mcp` und `qdrant-mcp-tls` nicht an
  und endet mit Ausgang 3; der übrige Kern startet. Ursache beheben, dann erneut
  `papaia-ctl start`. Ein verlorenes Journal ohne Spiegel und lokale Kopie bestätigen Sie
  nach `papaia-ctl stop --profiles=lifecycle,rag` mit
  `papaia-ctl erasure-journal accept-loss --module=knowledge-base --confirm`. Nicht im Journal
  stehen Löschungen mit dem Werkzeug `erase_personal_data` des Suchservers und Löschungen aus
  der Zeit ohne Journal: Liegen sie nach dem Stand des Punktes, diese Person mit
  `person erase` erneut löschen.
- **Löschprüfung.** Danach (auch nach `rollback` und `recover-snapshot`, mit dem Profil
  `lifecycle`) läuft `papaia-ctl person verify-erasures`, sobald die Startsperre das Löschjournal
  im Anmeldedienst nachgespielt hat (höchstens 300 Sekunden Wartezeit): Ist ein gelöschtes Konto wieder da, eine seit dem Punkt deaktivierte
  Person wieder aktiv, eine entzogene Gruppe wieder zugeordnet oder melden Add-ons mit der
  Prüfaktion `erasure-verify` Daten gelöschter Personen, nennt die Ausgabe Anzahlen und
  Journal-Nummern (keine Namen) und die Startsperre bleibt zu (`doctor startgate`:
  `CORE-STARTGATE-ERASURE-HOLD`). Die Prüfung sieht zwei Minuten lang noch bis zu viermal nach
  und öffnet selbst, wenn die Konten inzwischen gelöscht sind. Sonst endet `restore` mit einer
  Warnung und Exit-Code 3, obwohl die Daten zurückgespielt sind. Dann zuerst
  `papaia-ctl person verify-erasures` ausführen: Läuft es sauber durch, öffnet die Plattform.
  Was dann noch da ist, erneut löschen und noch einmal prüfen, oder eine Administratorin bestätigt
  mit `papaia-ctl person verify-erasures --ack --reason=<Text>` (ein Audit-Eintrag).
  Meldet die Ausgabe „could not be held closed“, ließ sich die Sperre nicht setzen, weil
  `papaia-lifecycle` nicht läuft, nicht antwortet oder zu alt ist: Dann kommen Personen
  möglicherweise hinein. `papaia-ctl start` ausführen, danach die Prüfung erneut; sie setzt die
  Sperre. Gelingt das nicht, die Plattform mit `papaia-ctl stop` geschlossen halten.
- **Widerrufene Modulschlüssel bleiben widerrufen.** Jeder `start` löscht am Modell-Gateway
  alle Schlüssel, die das Journal `model-gateway` als widerrufen führt, und stellt den
  betroffenen Modulen neue aus. Ohne das Profil `lifecycle` gibt es dieses Journal nicht:
  dann nach dem Restore die Modulschlüssel von Hand ersetzen
  ([model-gateway.md](../model-gateway.md#revocation-and-the-erasure-journal)).
- **Was seit dem Punkt entzogen oder ersetzt wurde, gilt sonst wieder.** Der Punkt enthält
  Anmeldedienst und Konfiguration, wie sie damals waren. Nach dem Restore deshalb wiederholen,
  was seither geschah:
  - geänderte Passwörter und entfernte zweite Faktoren, vor allem nach einem Verdacht auf
    Missbrauch: Das alte Passwort gilt wieder. Zugangsdaten der Person neu setzen.
    `person verify-erasures` nennt nur die Anzahl (`not comparable`).
  - entzogene Rollen, die nicht an einer Gruppe hingen (dieselbe Zeile nennt die Anzahl),
  - aufgehobene Kopplungen und Chat-Freigaben: `papaia-ctl pairing list` prüfen, dann
    `papaia-ctl pairing revoke` und `papaia-ctl addon chat revoke`. Auch eine Freigabe durch
    zwei Personen gilt wieder wie zum Zeitpunkt des Punkts.
  - getauschte Schlüssel von Dienstkonten (`papaia-ctl service-account rotate`), das
    Notfallkonto (`papaia-ctl breakglass rotate`, auf einer üblichen Installation erst ab
    1.14.1, siehe Fidonis/papaia#805) und jedes andere seither ersetzte Geheimnis der
    Konfiguration, zum Beispiel `LITELLM_MASTER_KEY`,
  - Schlüssel, die jemand in der Oberfläche von LiteLLM selbst angelegt und seither gelöscht
    hat: dort erneut löschen.

  Das Audit auf diesem Host steht nach einem ganzen Restore ebenfalls auf dem Stand des
  Punkts. Was seither geschah, zeigen ein angeschlossenes SIEM oder die eigenen Unterlagen.
  Rufen Sie nach dem Start `papaia-ctl doctor siem` auf: Hat eine Quelle während der Sicherung
  Zeilen geliefert, lehnt der Audit-Speicher ihre neuen Zeilen ab, bis `papaia-ctl audit
  continue` sie freigibt; verloren geht dabei nichts. Das kann mehrere Quellen betreffen, siehe
  [Störung S-11](betrieb/stoerungen.md#s-11-audit-zeilen-einer-quelle-werden-abgelehnt).
- **Dauer.** `restore` gibt „Restore took N s“ aus und schreibt die Dauer in `backup.log`
  (`duration=`) und in das Audit (`restore_applied`, `duration_s`). Das ist die gemessene
  Wiederherstellungszeit; Ziel sind höchstens 60 Minuten.

## Zurückgesetzter Server (VM- oder Volume-Schnappschuss)

Mit dem Profil `lifecycle` hält `papaia-lifecycle` nach jedem Start den Zugang über den
Proxy geschlossen, bis sein Stand nicht älter ist als das Löschjournal am Sicherungsziel.
Die Nutzenden sehen bis dahin eine Wartungsseite; die Verwaltung des Proxys bleibt
erreichbar. Ist der Stand älter (ein zurückgesetzter Schnappschuss), spielt der Dienst
Kontosperren, Löschungen und entzogene Rechte nach, meldet alle Personen ab und öffnet
danach. Löschungen in Chat und Modell-Gateway (Gespräche und Konto einer gelöschten
Person, gespeicherte Chat-Sitzungen, widerrufene Modulschlüssel) führt dabei der Dienst
`papaia-replay` aus; er erhält Aufträge nur von `papaia-lifecycle` und meldet nur
Anzahlen zurück ([replay.md](../replay.md)). Er braucht die Rolle `papaia-replay-chat` in
der Chat-Datenbank, die `papaia-ctl start` anlegt. Meldet `start` „The chat role of
papaia-replay could not be set up“, `papaia-ctl start` wiederholen, sobald die
Chat-Datenbank läuft; bis dahin bleibt ein Rückstand im Chat geschlossen. `papaia-ctl doctor startgate` zeigt den Zustand mit einer Kennung:

| Kennung | Bedeutung | Was tun |
|---|---|---|
| `CORE-STARTGATE-CHECK` | Die Prüfung nach dem Start läuft. | Einige Minuten warten. |
| `CORE-STARTGATE-BEHIND` | Der Stand ist älter als das Löschjournal; es wird nachgespielt. | Das Ende abwarten; der Zugang öffnet danach selbst. |
| `CORE-STARTGATE-UNVERIFIED` | Das Löschjournal am Sicherungsziel ist nicht erreichbar. | Das Sicherungsziel wieder einhängen; die Prüfung läuft jede Minute. |
| `CORE-STARTGATE-REPLAY-FAILED` | Das Nachspielen ist für einen Teil fehlgeschlagen; dieser Teil bleibt geschlossen. | Den genannten Teil mit `papaia-ctl doctor` prüfen. Kann er in einer verteilten Installation nicht laufen: [Nachspielen, das hier nicht laufen kann](#nachspielen-das-hier-nicht-laufen-kann). |
| `CORE-STARTGATE-UNREPLAYED` | Die Plattform ist geöffnet, ohne dass alle Löschungen nachgespielt wurden. | Von Hand prüfen und bestätigen, siehe [unten](#nachspielen-das-hier-nicht-laufen-kann). |
| `CORE-STARTGATE-UNREPLAYED-UNREADABLE` | Ob Aufträge ohne Nachspielen übernommen wurden, lässt sich nicht lesen. | Die Datei `startgate-unreplayed.json` im Volume von `papaia-lifecycle` prüfen. |
| `CORE-STARTGATE-CREDENTIAL-REPLAY` | Konten, deren Zugangsdaten nach dem Schnappschuss geändert wurden, sind deaktiviert. | Zugangsdaten neu setzen und die Konten aktivieren. |
| `CORE-STARTGATE-ROLE-REPLAY` | Konten, denen nach dem Schnappschuss eine Rolle entzogen wurde, sind deaktiviert. | Rollen prüfen und die Konten aktivieren. |
| `CORE-STARTGATE-ERASURE-HOLD` | Nach der Wiederherstellung sind Daten gelöschter Personen wieder vorhanden; die Plattform bleibt geschlossen. | Zuerst `papaia-ctl person verify-erasures` erneut ausführen. Was dann noch da ist, erneut löschen und wieder prüfen, oder mit `papaia-ctl person verify-erasures --ack --reason=<Text>` bestätigen. |

Ist das Sicherungsziel dauerhaft verloren (`CORE-STARTGATE-UNVERIFIED`), öffnen zwei
Personen mit `papaia-admin` den Zugang ohne Prüfung. Diese Übersteuerung öffnet kein
fehlgeschlagenes Nachspielen (`CORE-STARTGATE-REPLAY-FAILED`): dort hilft, den genannten
Teil wieder lauffähig zu machen. In einer verteilten Installation gibt es sie nicht.

1. Die bestätigende Person meldet sich frisch über den Verwaltungsweg an: Sie öffnet die
   Verwaltung des Proxys (`NPM_ADMIN_HOST`, zum Beispiel `https://npm.example.org`) und
   meldet sich dort an. Diese Anmeldung beim Anmeldedienst ist auch bei geschlossenem
   Zugang möglich; alles andere auf dem Anmeldedienst und auf den übrigen Adressen bleibt
   gesperrt. Ohne Mitgliedschaft in `npm-admin` endet die Anmeldung auf einer Fehler- oder
   Wartungsseite; die Anmeldung zählt trotzdem.
2. Innerhalb von 5 Minuten danach:

```sh
papaia-ctl startgate open --unverified --reason="Sicherungsplatte getauscht" \
  --requested-by=<Konto-ID> --confirmed-by=<Konto-ID>
```

Eine Person allein genügt nur, wenn das Vier-Augen-Prinzip ausgeschaltet ist, nie im Profil
`kritis`. Die Übersteuerung steht im Audit und geht per Mail an die Betriebsadresse; sie
endet, sobald das Sicherungsziel wieder erreichbar ist.

Wird eine der beiden Personen danach gesperrt oder geändert
(`CORE-STARTGATE-OVERRIDE-REVOKED-ACTOR`), meldet `papaia-ctl doctor startgate` einen
Fehler, bis eine andere Person mit `papaia-admin` die Prüfung bestätigt. Sie meldet sich
dazu ebenfalls frisch über den Verwaltungsweg an:

```sh
papaia-ctl startgate acknowledge --reason="Übersteuerung mit der Betriebsadresse geprüft" \
  --by=<Konto-ID>
```

### Nachspielen, das hier nicht laufen kann

In einer verteilten Installation erreicht `papaia-replay` die Chat-Datenbank und das
Modell-Gateway nur, wenn es mit ihnen auf dem Controller läuft
([replay.md](../replay.md#distributed-installations)). Sonst scheitern die Aufträge dafür
bei jeder Prüfung, und der Zugang bleibt geschlossen; eine Wiederholung ändert daran nichts.
Zwei Personen mit `papaia-admin` können ihn dann ohne diese Aufträge öffnen. Die Löschungen
werden damit **nicht** ausgeführt; das Nötige erledigen Sie vorher von Hand. Auf einem
Einzelhost gibt es diesen Weg nicht, weil `papaia-replay` dort alles erreicht. Wo er nötig wird,
weist `restore` vor der Bestätigung darauf hin.

**Welche Administratoren.** Solange das Nachspielen fehlschlägt, kann jede Prüfung alle Konten
erneut abmelden. Nach einem zurückgerollten Server-Abbild wendet sie außerdem das Löschjournal
der Konten seit dem Abbild jedes Mal erneut an: Ein Konto, das seitdem deaktiviert wurde, neue
Zugangsdaten erhalten oder eine Rolle oder Gruppe verloren hat, wird dann bei jeder Prüfung
wieder geändert, auch das eines Administrators. Nach einer Wiederherstellung in einer verteilten
Installation werden diese Änderungen einmal angewendet. Wählen Sie zwei Personen, auf die nichts
davon zutrifft. `doctor startgate` nennt nur die Konten, die wegen geänderter Zugangsdaten oder
wegen einer nicht benannten Rolle deaktiviert sind, nicht die schlicht deaktivierten und nicht
die mit entzogener Gruppe. Die Anmeldung über den Verwaltungsweg zählt auch nach der Abmeldung.
Nach einem zurückgerollten Server-Abbild hält es nicht, ein Konto vor dem Öffnen wieder zu
aktivieren: Aktivieren Sie die Konten erst, wenn der Zugang offen ist. Nach einer
Wiederherstellung können Sie einen Administrator schon vor dem Öffnen wieder aktivieren.
Vergeben Sie bei geänderten Zugangsdaten ein neues Kennwort (Befehle:
[Konten nach dem Rückweg freigeben](#konten-nach-dem-rückweg-freigeben)). Trifft es alle
Administratoren, geben Sie über das Konto `admin` des Realm `master` einem Konto ohne solchen
Eintrag die Rolle `papaia-admin`.

1. Auf dem Controller die offenen Aufträge ansehen. Der Befehl ändert nichts. Er nennt, was
   offen ist, was zu prüfen ist, die Befehle dafür und einen Code für genau diese Aufträge:

   ```sh
   papaia-ctl startgate open --unreplayed
   ```

2. Von Hand prüfen und erledigen:
   - **Beendete Chat-Sitzungen.** Ein zurückgespielter Stand enthält Sitzungen, die beendet
     waren. Auf dem Knoten des Chats alle Sitzungen löschen und nachsehen, dass keine mehr
     da ist (`db.sessions.countDocuments()` ergibt 0).
   - **Widerrufene Gateway-Schlüssel.** `papaia-ctl start` löscht die Schlüssel, die das
     Löschjournal des Controllers nennt, erneut. Danach in LiteLLM nachsehen, dass keiner
     der genannten Schlüssel vorhanden ist, und vorhandene löschen. Mit agentgateway ist hier
     nichts zu tun: Seine Konfiguration lässt widerrufene Schlüssel weg.
   - **Gelöschte Personen.** Ihre Daten dürfen weder im Chat noch in LiteLLM wieder
     vorhanden sein; der Befehl nennt die Konten und das Skript für die Chat-Datenbank.
     Zeilen im Anfrageprotokoll von agentgateway laufen mit der Aufbewahrungsfrist aus.
3. Beide Personen melden sich frisch über den Verwaltungsweg an (wie oben beschrieben).
   Die frische Anmeldung zeigt, dass das Konto gerade benutzt wird, nicht, dass die Person
   zustimmt; dafür müssen beide tatsächlich zusammenwirken. Innerhalb von 5 Minuten danach,
   mit dem Code aus Schritt 1:

   ```sh
   papaia-ctl startgate open --unreplayed --checked=<Code> --reason="<Grund>" \
     --requested-by=<Konto-ID> --confirmed-by=<Konto-ID>
   ```

   Es sind immer zwei verschiedene Personen nötig, auch bei ausgeschaltetem
   Vier-Augen-Prinzip. Scheitert bei dieser Prüfung etwas anderes im Kern, sind inzwischen
   andere Aufträge offen oder läuft gerade eine Prüfung, bleibt der Zugang geschlossen, und
   nichts wird übernommen. Scheitert das Nachspielen eines Moduls, bleibt nur dessen Adresse
   geschlossen; die Aufträge werden trotzdem übernommen. Der Code gilt bis zum nächsten Start
   von `papaia-lifecycle`: Nach einem Neustart oder Zurücksetzen mit Schritt 1 beginnen.
4. `papaia-ctl doctor startgate` warnt mit `CORE-STARTGATE-UNREPLAYED`, bis eine Person mit
   `papaia-admin` nach frischer Anmeldung bestätigt, dass die Prüfungen erledigt sind:

   ```sh
   papaia-ctl startgate acknowledge --unreplayed --reason="<Grund>" --by=<Konto-ID>
   ```

Die Entscheidung steht im Audit mit beiden Personen und den nicht ausgeführten Aufträgen und
geht per Mail an die Betriebsadresse, wo ein Mailweg eingerichtet ist. Nach einem neuen
Zurücksetzen schließt der Zugang wieder und braucht eine neue Bestätigung.

### Nach dem Zurückspielen: `recover-snapshot`

Eine VM- oder Volume-Sicherung des Hypervisors ist zulässig, ersetzt aber `backup` nicht. Sie
enthält Vollmachts- und Rückwegschlüssel: verschlüsselt ablegen und nicht länger aufbewahren
als die Sicherungspunkte. Nach jedem Zurückspielen, bevor die Personen wieder arbeiten:

1. VM starten. Die Startsperre hält die Plattform geschlossen und spielt Kontosperren und
   Löschungen nach (siehe oben).
2. `papaia-ctl doctor` zeigt `state_epoch` mit `fail` oder `warn` und den Zustand von
   `startgate`.
3. `papaia-ctl recover-snapshot`.
4. `papaia-ctl doctor` endet mit Ausgang 0.
5. Den Personen den Mustertext zur Neuerteilung ihrer Vollmachten senden.

`recover-snapshot` braucht keinen Betreiberschlüssel und fragt nichts. Es

- übernimmt Einträge, die nur der Spiegel des Löschjournals hat, an das Sicherungsziel
  (siehe „Kopien außer Haus“),
- löscht alle Rückwegschlüssel unter `state/rollback/`; sie stammen aus dem Schnappschuss.
  Ein Rückweg nach einem Upgrade geht danach nur noch mit `--identity`,
- setzt im Anmeldedienst realmweit „not before“ und entfernt die Einwilligungen der
  Vollmachtshalter (Schritt `post-restore` des Kerns),
- hält jedes Add-on an und startet es erst wieder, nachdem es sein Löschjournal eingespielt
  (`erasure-replay`, auch Widerrufe von Vollmachten) und seinen Schritt `post-restore`
  ausgeführt hat,
- gibt je Add-on die Zahl der nachgeholten Löschungen und Widerrufe aus, schreibt einen
  Audit-Eintrag (`recover_snapshot`) und eine Zeile `recover` in `backup.log`,
- endet mit `papaia-ctl doctor` und dessen Ausgang.

Scheitert das Einspielen eines Add-ons, bleibt es aus, `recover-snapshot` endet mit Ausgang 3,
und ein erneuter Aufruf wiederholt die offenen Schritte. Ist das Löschjournal am
Sicherungsziel oder der Spiegel nicht erreichbar, ändert `recover-snapshot` nichts und endet
mit Ausgang 3; ebenso, wenn die Installation nie ein Löschjournal hatte (Profil `lifecycle`
aus). Einspielen geschieht nur über `restore`, `rollback` und `recover-snapshot`;
`addon run` bietet die Schritte nicht an.

`doctor state_epoch`:

| Ergebnis | Bedeutung | Was tun |
|---|---|---|
| `fail` | Ein Add-on hat sein Löschjournal noch nicht eingespielt, die Startsperre ist im Rückstand oder ihr Nachspielen scheiterte, oder `epoch` am Ziel ist beschädigt. Satz: „Datenstand älter als das Löschjournal (z. B. nach Rückspielen einer VM-Sicherung). Ausführen: papaia-ctl recover-snapshot“. | `papaia-ctl recover-snapshot`; bei beschädigtem `epoch` das Sicherungsziel prüfen. Hält die letzte Löschprüfung die Startsperre: erneut löschen und `papaia-ctl person verify-erasures`, oder `--ack --reason=<Text>`. |
| `warn` | Das Löschjournal am Ziel oder der Spiegel ist nicht erreichbar (die Prüfung ist dann nur vorläufig), oder die Startsperre hat nach einem Schnappschuss nachgespielt und `recover-snapshot` steht noch aus, oder die letzte Löschprüfung fand Daten oder konnte nicht alles prüfen, oder ein Add-on startete ohne Profil `lifecycle`, ohne seine Löschungen nachzuholen, oder sein Löschjournal am Ziel endete vor dem Stand seiner Daten. | Ziel bzw. Spiegel einhängen; `papaia-ctl recover-snapshot`; `papaia-ctl person verify-erasures`; Löschungen wiederholen und mit `accept-loss` bestätigen (siehe oben). |
| `pass` | Kein Add-on und kein Kerndienst steht hinter dem Löschjournal. | – |

## Kopien außer Haus

Eine Kopie des Sicherungsziels außer Haus trägt ein Löschjournal, das mit dem Tag der Kopie
endet. Deshalb wird das Löschjournal zusätzlich an eine zweite Ablage gespiegelt, die Sie
angeben, am besten Speicher außer Haus, der nur Anhängen erlaubt:

```sh
papaia-ctl backup mirror --erasure-mirror=/mnt/offsite/papaia-loeschjournal \
  --offsite-retention=180
```

- `--erasure-mirror` ist ein eingehängter Ordner außerhalb des Sicherungsziels; `none`
  entfernt den Spiegel. Der Ordner wird nie angelegt: ein nicht eingehängter Spiegel gilt als
  nicht erreichbar, nicht als leer.
- `--offsite-retention` ist die längste Zeit, die Sie eine Kopie außer Haus aufbewahren, in
  Tagen (0 bis 3650, Vorgabe 90).
- Ohne Werte zeigt `papaia-ctl backup mirror` die Einstellung.

Jedes `backup` hängt an den Spiegel an, was das Journal am Ziel hat und der Spiegel nicht. Ist
der Spiegel nicht erreichbar, endet die Sicherung mit `partial`. `restore` und
`recover-snapshot` lesen Ziel und Spiegel und spielen die Vereinigung ein (Entdoppelung über
die Folgenummer je Modul). Der Spiegel behält jeden Eintrag, bis er älter ist als der älteste
Sicherungspunkt plus 30 Tage und älter als die Aufbewahrung außer Haus plus 30 Tage; das
Löschjournal am Ziel räumen die Module selbst auf.

Ohne Spiegel gibt `restore` diesen Satz aus, und er gilt: „Wird von einer Kopie außer Haus
wiederhergestellt, kehren Löschungen nach dem Tag dieser Kopie zurück. Führen Sie danach für
jede Person aus der Liste der Löschnachweise seit diesem Tag `person erase` erneut aus.“

## Rückweg nach einem Upgrade

Jedes Upgrade erzeugt in Stufe 0 einen einmaligen Rückwegschlüssel. Der Wiederherstellungspunkt
R0 ist an die Sicherungsempfänger und an diesen Schlüssel verschlüsselt. Der private Teil liegt
nur auf dem Host (`state/rollback/<upgrade-id>.key`, Ordner `0700`, Datei `0600`) und nie am
Sicherungsziel.

- **Ein Befehl.** Scheitert das Upgrade, nennt die Ausgabe `tools/papaia-ctl rollback -y`. Der
  Befehl baut Container und Netze der laufenden Version ab (nie ein Volume), wechselt den
  Checkout auf die Ausgangsversion, spielt R0 mit `--restart-clean` zurück
  (Löschjournale und `post-restore` laufen vor dem Start der Module), hebt die Schreibsperre
  auf, löscht den Rückwegschlüssel und endet mit `doctor`. Ein Betreiberschlüssel ist dafür
  nicht nötig.
- **Abbau vor dem Wechsel.** Die ältere Version kennt später hinzugekommene Dienste und Add-ons
  nicht und kann Netze davon stehen lassen. Mit `PAPAIA_SUBNET_POOL` verweigert sie dann den
  Start, wenn das Netz eines erst nach dem Upgrade installierten Add-ons im Bereich liegt. Deshalb
  baut die laufende Version vorher alles ab, was Docker zu den Compose-Projekten dieser
  Installation führt, auch das Netz eines vorher angehaltenen Add-ons und, wenn es keine
  Container mehr hat, die Netze eines entfernten. Bleibt ein Container übrig oder ein Netz eines
  Add-ons, das R0 nicht enthält, hält `rollback` vor dem Wechsel mit Ausgang 3 an, nennt, was
  noch da ist, und wie es weitergeht. Nach der Behebung denselben Befehl erneut ausführen.
- **Datenbank des Gedächtnisses** (Profil `memory`). Ihr Schema trägt ab 1.17.0 eine Version,
  und Änderungen laufen nur vorwärts. Zurück führt allein der Wiederherstellungspunkt von vor
  dem Upgrade. Ein `papaia-memory` ab 1.17.0 startet nicht auf einer neueren Datenbank; bis
  1.16.x erkennt es das nicht.
- **Volumes, die nur die neuere Version kennt** (etwa die Datenbank von agentgateway oder des
  Profils `memory`), löscht die ältere Version nicht. `rollback` nennt sie vor der Bestätigung und
  löscht sie endgültig, sobald der Checkout gewechselt hat; bis dahin bleibt jedes Volume
  erhalten. Die eigene Kopie eines Löschjournals (`work-erasure`) bleibt und wird genannt. Lässt
  sich ein Volume nicht löschen oder nicht zuordnen, nennt die Ausgabe den `docker volume`-Befehl,
  und der Rückweg läuft weiter.
- **Add-ons, die R0 nicht enthält**, nennt `rollback` vor der Bestätigung, zusammen mit ihren
  Volumes. Sie sind danach nicht mehr installiert, und ihre Daten sind gelöscht. Bleibt ein Volume
  stehen, etwa weil Docker es nicht löscht oder weil es auch zu einem anderen Add-on gehören kann,
  nennt die Ausgabe es mit dem Grund. Volumes anderer Add-ons und des Kerns fasst `rollback` nicht
  an. Ausnahme für einen Rückweg von 1.16.0: Schritt 4 im nächsten Punkt.
- **Löschprobe nach einem Rückweg.** Ab 1.16.0 führen der Arbeitsplatz und das Gedächtnis eigene
  Löschjournale (`papaia-work.jsonl`, `papaia-memory.jsonl`). 1.15.0 kennt sie nicht; ab 1.17.0
  gibt es das Journal `knowledge-base` des Suchservers, das keine frühere Version kennt. Wurde
  seit dem Upgrade in einem davon etwas gelöscht, spielt `rollback` R0 vollständig zurück und startet
  die Module, endet dann aber mit Ausgang 3 und „erasure probe failed“; in der Ausgabe stehen
  diese Module auf `fail … not_installed`. Dasselbe gilt für ein Add-on, das R0 nicht enthält.
  `rollback` nennt die Journale vor der Bestätigung. Der Ausgang ist dann zu erwarten: Die Daten
  von R0 sind zurück, und mit ihnen das seither dort Gelöschte. Steht ein anderes Modul auf
  `fail`, ist es ein echter Fehler. Der Aufforderung der Ausgabe, `restore` erneut auszuführen,
  nicht folgen, sie endet genauso; auch `recover-snapshot` hilft nicht. Stattdessen:
  1. War das Upgrade **nicht abgeschlossen**, die Schreibsperre lösen:
     `tools/papaia-ctl upgrade --release-lock -y`. Das löscht auch den Rückwegschlüssel.
     War es **abgeschlossen**, gibt es keine Schreibsperre, und der Befehl meldet „No upgrade is
     in progress“. Dann `rollback` nicht noch einmal ausführen: Es verwirft alles, was seit dem
     Rückweg geschrieben wurde. Der Rückwegschlüssel geht mit dem Ende seiner Frist.
  2. `tools/papaia-ctl doctor` ausführen; `rollback` ist nicht mehr dazu gekommen.
  3. Löschen, was gelöscht bleiben muss: Personen mit `tools/papaia-ctl person erase`, einzelne
     Unterhaltungen und Einträge in der Oberfläche.
  4. Nur nach einem Rückweg von 1.16.0 (ab 1.16.1 löscht `rollback` diese Volumes selbst). Auch
     ohne Fehler der Löschprobe, wenn die Installation früher schon einmal aus einer Sicherung
     wiederhergestellt wurde und `rollback` Add-ons als endgültig gelöscht genannt hat: Mit
     `docker volume ls` nachsehen, ob Volumes dieser Add-ons stehen geblieben sind, und jedes mit
     `docker volume rm <Name>` löschen. Sie enthalten noch die Daten der neueren Version. Die Namen
     beginnen mit dem Namen des Add-ons und `_` (Ausnahmen im README, „Deleting the data of an
     add-on“). Volumes des Kerns und noch installierter Add-ons nicht anfassen
     ([#1076](https://github.com/Fidonis/papaia/issues/1076)).

  Die Journale am Sicherungsziel nicht löschen oder verschieben. Sie sind der Nachweis der
  Löschungen, und das nächste Upgrade wendet sie wieder an.
- **Schritt für Schritt** beginnt der Rückweg mit
  `tools/papaia-ctl stop --clean-up --addons`, vor dem `git checkout`. Anders als `rollback` sucht
  `stop` nicht nach Resten: mit
  `docker ps --all --filter label=com.docker.compose.project=<Projekt>` prüfen, ob noch Dienste
  eines inzwischen ausgeschalteten Profils da sind. Volumes, die nur die neuere Version kennt,
  bleiben dabei stehen.
- **Von 1.14.0 auf 1.13.0** ist danach oft Handarbeit nötig: Einige Add-ons starten nicht, oder
  Konten sind deaktiviert. Vor dem Upgrade lesen:
  [Rückweg von 1.14.0 auf 1.13.0](#rückweg-von-1140-auf-1130).
- **Frist.** Nach einem erfolgreichen Upgrade bleibt der Schlüssel 72 Stunden
  (`PAPAIA_ROLLBACK_WINDOW_HOURS`, 24 bis 168). `tools/papaia-ctl upgrade --finalize -y` löscht
  ihn früher. `tools/papaia-ctl doctor rollback_window` zeigt die Restzeit und meldet `fail`,
  wenn ein Schlüssel nach Fristende noch vorhanden ist. Die geplante Sicherung entfernt
  abgelaufene Schlüssel.
- **Nach der Frist** verlangt `rollback` den Sicherungsschlüssel eines Empfängers
  (`--identity=<Datei>` oder `--identity=-` mit `-y`). Er wird vor jeder Änderung gegen alle
  Archive von R0 geprüft.
- **Datenverlust.** War das Upgrade schon abgeschlossen, hat die Installation seither
  Änderungen angenommen; sie gehen verloren. `rollback` sagt das und verlangt
  `--accept-data-loss` oder die Eingabe „ja“; `-y` ersetzt diese Bestätigung nicht.
- **R0 ist vollständig oder das Upgrade beginnt nicht.** Kann ein Archiv von R0 nicht
  geschrieben werden (Sicherungsziel voll, Volume nicht lesbar), hält `upgrade` an, nennt, was R0
  fehlt, und ändert nichts; `-y` hebt den Halt nicht auf. Ein Volume, das sich von selbst wieder
  füllt (der Modell-Zwischenspeicher `papaia_localai-models`), nimmt der Betrieb ausdrücklich mit
  `upgrade --exclude-volume=<Name>` aus. R0 enthält es dann nicht: `rollback` löscht das Volume
  mit `--restart-clean`, der Dienst lädt seine Daten neu, und die Ausgabe von `rollback` (und von
  `restore`) nennt jedes so ausgenommene Volume, bevor etwas ersetzt wird. Ein Name, der kein
  Volume der Installation ist, wird abgelehnt. Der Halt und die Option gehören zur ersten
  Phase des Upgrades und gelten ab dem Upgrade, dessen erste Phase aus 1.12.0 oder neuer läuft;
  beim Upgrade von 1.11.x auf 1.12.0 fehlen sie (siehe [Sicherung](betrieb/sicherung.md)).
- **Ohne Rückwegschlüssel** (`upgrade --no-rollback-key`) prüft Stufe 0 des Upgrades den
  Sicherungsschlüssel (`--identity`) und bricht ohne passenden Schlüssel ab: „Without a
  matching backup key there is no way back; the upgrade was not started.“
- **Zurück auf 1.15.0: Warnung `state_epoch` übergehen.** Mit dem Profil `lifecycle` meldet
  `papaia-ctl doctor` von 1.15.0 nach einem Rückweg oder einem `restore` „a returned snapshot is not
  finished; run 'papaia-ctl recover-snapshot'“; `rollback` weist vor der Bestätigung darauf hin. Die
  Startsperre hat das Löschjournal nach der Wiederherstellung einmal nachgespielt, und 1.15.0 zählt
  das nicht dazu. Führen Sie `recover-snapshot` nur aus, wenn wirklich ein Schnappschuss der VM oder
  eines Volumes zurückkam: Mit papaia Flow 0.1.0 scheitert es, und Flow bleibt aus; außerdem löscht
  es den Rückwegschlüssel eines Upgrades. Die Warnung kann nach dem nächsten Upgrade bis zum
  nächsten `restore` bleiben und lässt sich auch dort übergehen.

### Rückweg von 1.14.0 auf 1.13.0

**Vor dem Upgrade lesen und kopieren.** Nach dem Rückweg liegt im Checkout die Fassung von 1.13.0,
in der diese Schritte fehlen. Alle Befehle laufen auf dem Host, in einer Shell und mit dem Konto,
das `papaia-ctl` ausführt. `PAPAIA_CONFIG_DIR` und `PAPAIA_BACKUP_DIR` sind auf den
Konfigurationsordner und das Sicherungsziel gesetzt.

Was zu tun ist, hängt vom Profil `lifecycle` ab. Ab Werk ist es aus.

```sh
grep '^COMPOSE_PROFILES=' "$PAPAIA_CONFIG_DIR/.env" | grep -w lifecycle
ls -l "$PAPAIA_BACKUP_DIR/erasure-journal/identity.jsonl"
```

- Der erste Befehl gibt nichts aus, und der zweite findet keine Datei: Das Profil war nie an. Es
  gelten nur die [drei Schritte](#profil-nie-an-drei-schritte).
- Sonst gilt [Profil an: vor dem Upgrade ausschalten](#profil-an-vor-dem-upgrade-ausschalten).

Unabhängig vom Profil ist zu tun:

- **Freigaben der Module.** Der Rückweg setzt sie auf R0 zurück. Vor dem Rückweg die Liste sichern:

  ```sh
  tools/papaia-ctl pairing list | grep -F '[confirmed' | sort > freigaben-vorher.txt
  ```

  Nach dem Rückweg vergleichen:

  ```sh
  tools/papaia-ctl pairing list | grep -F '[confirmed' | sort | diff freigaben-vorher.txt -
  ```

  - `<`: seit dem Upgrade erteilt, fehlt jetzt. Was auf 1.13.0 weiter gebraucht wird, neu erteilen,
    zum Beispiel für `papaia-me -> flow (r)`:
    `tools/papaia-ctl pairing approve --client=papaia-me --audience=flow --effects=r`. Nennt die
    Zeile `roles:`, diese Rollen mit `--roles=` angeben. Enthält die Klammer `w` oder `d`, gilt die
    Freigabe erst, wenn ein zweites Konto des Hosts sie mit
    `sudo tools/papaia-ctl pairing approve --client=… --audience=…` bestätigt, auf 1.13.0 immer.
  - `>`: seit dem Upgrade entzogen, gilt jetzt wieder. Erneut entziehen:
    `tools/papaia-ctl pairing revoke --client=<Client> --audience=<Ziel>`.
  - Zeilen mit `papaia-chat-relay` sind Freigaben für den Chat; dafür gilt
    `tools/papaia-ctl addon chat allow <Add-on>` oder `addon chat revoke <Add-on>`.

  Zum Schluss `tools/papaia-ctl realm sync` und `tools/papaia-ctl realm sync --check` ausführen,
  erwartet ist „Realm check: ok (0 deviation(s))“.
- **Dateisuche im Chat.** Auf 1.13.0 sendet sie wieder Text der Dateien und den Schlüssel des
  Modell-Gateways nach außen, und ein seit dem Upgrade getauschter `LITELLM_MASTER_KEY` ist
  wieder der alte. Vor dem nächsten Upload die Abhilfe aus dem Sicherheitshinweis zu
  1.14.0 ([GHSA-5m6g-c2fr-4v95](https://github.com/Fidonis/papaia/security/advisories/GHSA-5m6g-c2fr-4v95)) anlegen, dann den Schlüssel erneut tauschen.
- **Modulschlüssel.** Ein seit dem Upgrade widerrufener Schlüssel des Modell-Gateways gilt
  wieder, und 1.13.0 löscht ihn nicht von selbst. In `$PAPAIA_CONFIG_DIR/addons/<modul>/.env`
  die Zeile `PAPAIA_MODEL_KEY=` entfernen, dann `tools/papaia-ctl addon start <modul>`: Das
  Modul bekommt einen neuen, der alte wird gelöscht. Ein seit dem Upgrade deinstalliertes
  Add-on ist wieder installiert; erneut deinstallieren.
- **`.env`-Dateien.** 1.13.0 macht sie wieder für alle Konten des Servers lesbar
  ([GHSA-cc5r-rgjx-hvg5](https://github.com/Fidonis/papaia/security/advisories/GHSA-cc5r-rgjx-hvg5)). Gibt es
  weitere Konten, die Ordner schließen: `chmod go-rwx "$PAPAIA_CONFIG_DIR"`, ebenso den Checkout.

#### Profil nie an: drei Schritte

Der Rückweg setzt alles auf R0 zurück. Danach sind seit dem Upgrade deaktivierte Konten wieder
aktiv, und papaia-flow, papaia-data und papaia-studio starten nicht: `rollback` endet mit Ausgang 3
und „erasure-replay of add-on … failed“. Was Personen seit dem Upgrade in Add-ons gelöscht haben,
ist wieder da.

**Vor dem Rückweg**, solange die Plattform läuft, neben den Freigaben der Module (oben) drei Dinge
festhalten. Später geht es nicht mehr:

- **Konten.** Die Verwaltung des Anmeldedienstes öffnen (Schritt 1 unter
  [Konten nach dem Rückweg freigeben](#konten-nach-dem-rückweg-freigeben)), dann:

  ```sh
  kc get users -r papaia -q max=100000 --fields id,username,enabled \
    --format csv --noquotes | tr -d '\r' | sort > konten-vorher.csv
  ```

- **Audit.** In papaia-manager unter „Audit-Log“ die Ereignisse seit dem Upgrade exportieren.
- **Löschaufzeichnung der Add-ons.** Für jedes installierte Add-on die Zeile ausführen. Findet sie
  keine Datei, wurde dort nie etwas gelöscht:

  ```sh
  docker cp papaia-flow-flow-lifecycle-1:/var/lib/flow/erasure/papaia-flow.jsonl .
  docker cp papaia-data-data-1:/var/lib/papaia-data/erasure/papaia-data.jsonl .
  docker cp papaia-studio-papaia-studio-control-plane-1:/var/lib/papaia-studio/erasure/papaia-studio.jsonl .
  docker cp papaia-assist-assist-api-1:/var/lib/papaia-assist/erasure/papaia-assist.jsonl .
  ```

  Der Rückweg löscht diese Dateien. Sie nennen jede Löschung mit Zeitpunkt und Kennung, ohne Inhalt
  und ohne Namen. Die Kopien aufbewahren, auch wenn der Rückweg gelungen ist.

  Mit einer echten Datei ist dieser Weg noch nicht erprobt: Beim Testlauf war in papaia-flow nichts
  gelöscht, und der Befehl fand richtig keine Datei. Deshalb vor dem Rückweg mit
  `wc -l papaia-*.jsonl` nachsehen, ob jede Kopie Zeilen enthält.

**1. Wieder aktive Konten sperren.** Die Verwaltung des Anmeldedienstes erneut öffnen und die
Listen vergleichen:

```sh
kc get users -r papaia -q max=100000 --fields id,username,enabled \
  --format csv --noquotes | tr -d '\r' | sort > konten-nachher.csv
test -s konten-vorher.csv && awk -F, 'NR == FNR { vorher[$1] = $NF; next }
  !($1 in vorher) { print "gelöscht: " $0; next }
  vorher[$1] == "false" && $NF == "true" { print "deaktiviert: " $0 }' \
  konten-vorher.csv konten-nachher.csv
```

Jede Zeile nennt ein Konto, das seit dem Upgrade deaktiviert oder im Anmeldedienst gelöscht wurde
und jetzt wieder da ist. Diese Konten sofort sperren:

```sh
kc update users/<Konto-ID> -r papaia -s enabled=false
```

Ohne `konten-vorher.csv` helfen die Austrittsmeldungen seit dem Tag des Upgrades und, falls
vorhanden, das SIEM.

**2. Add-ons starten.** Auf 1.13.0 brauchen sie nach jedem `restore` ein Löschjournal am
Sicherungsziel, und das gibt es nur mit dem Profil. In `$PAPAIA_CONFIG_DIR/.env` am Ende der Zeile
`COMPOSE_PROFILES=` `,lifecycle` anhängen. Dann starten, die dritte Zeile für jedes Add-on, das
nicht läuft; `doctor startgate` meldet `pass`. Es wird kein Konto deaktiviert:

```sh
tools/papaia-ctl start --no-addons
tools/papaia-ctl doctor startgate
tools/papaia-ctl addon start papaia-flow
```

**3. Löschungen in den Add-ons wiederholen.** Das betrifft papaia-flow, papaia-data, papaia-studio
und papaia-assist. Sie können es nicht selbst nachholen, denn ihre Aufzeichnung ist mit dem Rückweg
gelöscht. Was zu wiederholen ist, steht in den gesicherten Kopien: alle Zeilen, deren `at` (UTC)
nach R0 liegt. `object_ref` nennt den Gegenstand, in papaia-flow zum Beispiel `run:42` für einen Lauf und
`notifications` für die Benachrichtigungen einer Person.

Vollmachten beendet papaia-flow, sobald es in Schritt 2 wieder startet, auch die älteren. Bis dahin
stehen sie in seiner Datenbank noch als aktiv. Einen Widerruf wiederholen Sie nicht, die Personen
erteilen ihre Vollmachten neu.

Zum Schluss die Listen entfernen:

```sh
rm -f konten-vorher.csv konten-nachher.csv freigaben-vorher.txt
```

**Danach** das Profil an lassen. Nach jedem späteren `restore` Schritt 3 noch einmal ausführen, für
alles, was seit dem Wiederherstellungspunkt in den Add-ons gelöscht wurde: Das neue Löschjournal
zählt wieder ab 1, und ein Add-on, in dem früher schon gelöscht wurde, hält die ersten neuen
Einträge für erledigt. Vor dem nächsten Upgrade auf 1.14.0 gilt der folgende Abschnitt.

#### Profil an: vor dem Upgrade ausschalten

Bleibt das Profil beim Upgrade an, deaktiviert ein Rückweg jedes Konto, dessen Kennwort je geändert
wurde, oft auch alle Administratoren. Ist es aus, wird niemand ausgesperrt. Deshalb vor dem Upgrade
ausschalten und wieder einschalten, sobald kein Rückweg mehr in Frage kommt.

In der Zwischenzeit

- **keine Person löschen**: `papaia-ctl person erase` löscht dann nicht vollständig, das Konto
  bleibt bestehen. Anträge bis nach dem Einschalten aufschieben;
- werden Sperren aus einem angebundenen Firmenverzeichnis nicht übernommen. Konten, die dort
  gesperrt werden, in papaia-manager von Hand deaktivieren;
- beendet das Deaktivieren eines Kontos erteilte Vollmachten nicht mehr von selbst;
- starten nach einem `restore` die Add-ons mit Löschjournal erst, wenn das Profil wieder an ist.

Wer darauf nicht verzichten kann, lässt das Profil an und hält vor dem Upgrade die aktiven Konten
fest (Schritt 2 unter [Konten nach dem Rückweg freigeben](#konten-nach-dem-rückweg-freigeben)).

**Ausschalten.** `papaia-ctl doctor startgate` muss `pass` melden. Dann in der Zeile
`COMPOSE_PROFILES=` `lifecycle` streichen und die Plattform einmal starten:

```sh
tools/papaia-ctl start --addons
docker volume ls --quiet --filter name=papaia-lifecycle-key
```

Das Volume muss weiter aufgeführt sein. Es und den Ordner `erasure-journal` am Sicherungsziel nicht
löschen: Dort steht, welche Änderungen schon angewendet sind. Das Upgrade direkt danach starten. War
das Profil schon aus, genügt der zweite Befehl. Fehlt das Volume, sperrt der Dienst beim nächsten
Einschalten Konten; dann vorher die aktiven Konten festhalten.

**Nach einem Rückweg** gelten die [drei Schritte](#profil-nie-an-drei-schritte) oben.

**Wieder einschalten**, wenn kein Rückweg mehr in Frage kommt: `,lifecycle` wieder anhängen, dann

```sh
tools/papaia-ctl start --addons
tools/papaia-ctl doctor startgate
```

Der Dienst holt Kontoänderungen der letzten sieben Tage nach. Löschungen aus der Zwischenzeit trägt
papaia-flow beim Start ins Löschjournal nach. papaia-data, papaia-studio und papaia-assist tun das
erst mit der nächsten Löschung; bis dahin überstehen sie ein `restore --restart-clean` oder den
Verlust des Hosts nicht.

**Das Profil nie zwischen Upgrade und Rückweg umschalten.** Wird es in dieser Zeit ausgeschaltet,
öffnet die Startsperre nach dem Rückweg, ohne etwas nachzuholen: Wer seit dem Upgrade deaktiviert
oder gelöscht wurde, ist dann ohne Hinweis wieder aktiv. Wird es eingeschaltet, sperrt der Dienst
Konten, sobald das Profil nach dem Rückweg wieder an ist.

---

#### Konten nach dem Rückweg freigeben

**Wen es trifft.** Nur Installationen, bei denen das Profil `lifecycle` beim Upgrade an blieb und
die von 1.14.0 auf 1.13.0 zurückgehen. Ein Upgrade ohne Rückweg ist nicht betroffen. Dasselbe
geschieht nach jedem `restore` und nach dem Verlust des Hosts, wenn `restore` meldet
„The start gate replays the whole erasure journal“.

**Was geschieht.** Der Rückweg läuft mit dem Code von 1.13.0. Dessen `papaia-lifecycle` beginnt
mit leerem Volume und wendet das ganze Löschjournal der Konten erneut an. Deaktiviert ist danach
jedes Konto, dessen Kennwort je geändert, dem je eine Rolle direkt entzogen oder das je
deaktiviert wurde, auch wenn das lange vor R0 war. Das kann alle Administratoren und das
Notfallkonto treffen. Durch das Deaktivieren gehen keine Daten verloren. Das Konto `admin` im
Realm `master` des Anmeldedienstes ist nicht betroffen. Über dieses Konto führt der Weg zurück.
Personen, die seit dem Upgrade gelöscht wurden, löscht der Dienst dabei erneut, im Anmeldedienst und
im Chat. Zur Kontrolle danach `papaia-ctl person verify-erasures` ausführen und die Liste der
Löschnachweise durchgehen ([Auskunft und Löschung](betrieb/auskunft-und-loeschung.md), Schritt 6).

**Vorher erkennen.** Der erste Befehl zeigt, ob das Profil an ist. Der zweite zählt die
betroffenen Konten, gelöschte eingeschlossen; `0` heißt, niemand wird deaktiviert:

```sh
grep '^COMPOSE_PROFILES=' "$PAPAIA_CONFIG_DIR/.env" | grep -w lifecycle
grep -E '"kind":"(credential_reset|account_disable)"|"kind":"role_revoke","object_ref":"(realm-roles|client-roles|upstream-group)' \
  "$PAPAIA_BACKUP_DIR/erasure-journal/identity.jsonl" | grep -o '"subject_ref":"[0-9a-f]*"' | sort -u | wc -l
```

**Die Schritte.** Auch diesen Abschnitt vor dem Upgrade kopieren.

**1. Verwaltung des Anmeldedienstes öffnen:**

```sh
KC=papaia-keycloak-1   # <COMPOSE_PROJECT_NAME>-keycloak-1
kc() { docker exec -i "$KC" /opt/keycloak/bin/kcadm.sh "$@" --config /tmp/kcadm-freigabe.config; }
docker exec "$KC" sh -c 'KC_CLI_PASSWORD="$KC_BOOTSTRAP_ADMIN_PASSWORD" \
  /opt/keycloak/bin/kcadm.sh config credentials --server http://localhost:8080 \
  --realm master --user admin --config /tmp/kcadm-freigabe.config'
```

Das Kennwort kommt aus dem Container (`KC_ADMIN_PASSWORD` in `infra/keycloak/.env`) und
erscheint nicht auf dem Bildschirm. Nach einem Neustart von Keycloak den letzten Befehl
wiederholen.

*Wird `admin` abgewiesen* (Kennwort im Anmeldedienst geändert, Konto deaktiviert oder gelöscht),
legt Keycloak selbst einen befristeten Administrator an. Dafür braucht es kein Konto, nur Zugang
zum Host; Keycloak läuft dabei weiter:

```sh
export NOTZUGANG="$(openssl rand -hex 16)"
docker exec -e NOTZUGANG "$KC" /opt/keycloak/bin/kc.sh bootstrap-admin user \
  --username notzugang --password:env NOTZUGANG
docker exec -e KC_CLI_PASSWORD="$NOTZUGANG" "$KC" /opt/keycloak/bin/kcadm.sh config credentials \
  --server http://localhost:8080 --realm master --user notzugang \
  --config /tmp/kcadm-freigabe.config
```

Danach `admin` wieder in Ordnung bringen, denn `papaia-ctl` braucht das Konto mit dem Kennwort
aus `infra/keycloak/.env`, und `notzugang` in Schritt 7 löschen.

**2. Aktive Konten festhalten**, am besten schon vor dem Upgrade auf 1.14.0, spätestens vor dem
Rückweg. Nur so ist später sicher, wer vorher schon deaktiviert war, zum Beispiel ausgeschiedene
Personen. Scheitert das Upgrade, läuft Keycloak womöglich nicht mehr:

```sh
kc get users -r papaia -q enabled=true -q max=100000 --fields id,username \
  --format csv --noquotes | tr -d '\r' | sort > aktiv-vorher.csv
```

**3. Deaktivierte Konten auflisten.** Nach dem Rückweg warten, bis `papaia-ctl doctor startgate`
weder `CORE-STARTGATE-CHECK` noch `CORE-STARTGATE-BEHIND` meldet, und Schritt 1 wiederholen:

```sh
kc get users -r papaia -q enabled=false -q max=100000 --fields id,username \
  --format csv --noquotes | tr -d '\r' | sort > deaktiviert.csv
comm -12 aktiv-vorher.csv deaktiviert.csv > freigeben.csv
```

Fehlt `aktiv-vorher.csv`, `deaktiviert.csv` nach `freigeben.csv` kopieren und jede Person
streichen, die deaktiviert bleiben soll.

**4. Änderungen seit R0 erkennen.** Wer das Kennwort nach R0 geändert hat, hat jetzt wieder das
alte. War die Änderung die Antwort auf einen Vorfall, darf das Konto nicht mit dem alten Kennwort
offen sein. Als `kennwoerter.py` speichern:

```python
import datetime, hashlib, hmac, json, os, sys
r0, liste = sys.argv[1:]
ab = datetime.datetime.strptime(r0, "%Y-%m-%d_%H-%M-%S").astimezone(datetime.timezone.utc)
key = bytes.fromhex(open(os.environ["PAPAIA_CONFIG_DIR"] + "/security/erasure-hmac").read())
was = {"credential_reset": "neues Kennwort", "role_revoke": "Rollen prüfen"}
seit = {}
for zeile in open(os.environ["PAPAIA_BACKUP_DIR"] + "/erasure-journal/identity.jsonl"):
    e = json.loads(zeile)
    if e["kind"] in was and e["at"] >= ab.strftime("%Y-%m-%dT%H:%M:%S"):
        seit.setdefault(e["subject_ref"], set()).add(was[e["kind"]])
for zeile in open(liste):
    uid, name = zeile.strip().split(",", 1)
    ref = hmac.new(key, uid.encode(), hashlib.sha256).hexdigest()
    print(name, ", ".join(sorted(seit.get(ref, ["nur aktivieren"]))), sep=": ")
```

```sh
export PAPAIA_CONFIG_DIR PAPAIA_BACKUP_DIR
python3 kennwoerter.py <Name von R0> freigeben.csv
```

**5. Eine Administratorin zuerst.** Steht bei ihr „neues Kennwort“, zuerst das Kennwort setzen
(der Befehl fragt danach; bei der Anmeldung wählt sie ein eigenes), dann aktivieren:

```sh
docker exec -it "$KC" /opt/keycloak/bin/kcadm.sh set-password -r papaia \
  --userid <Konto-ID> --temporary --config /tmp/kcadm-freigabe.config
kc update users/<Konto-ID> -r papaia -s enabled=true
```

**6. Die übrigen Konten** in papaia-manager unter „Benutzer“ freigeben: bei „neues Kennwort“ und
„Rollen prüfen“ zuerst das, dann aktivieren. Die mit „nur aktivieren“ gehen auch auf einmal,
nachdem die anderen aus `freigeben.csv` gestrichen sind:

```sh
while IFS=, read -r id name; do
  kc update "users/$id" -r papaia -s enabled=true < /dev/null && echo "$name aktiviert"
done < freigeben.csv
```

**7. Abschließen.** Fehlt einer Person eine Gruppe, neu zuweisen: Ein Gruppenentzug wird auch dann
nachgeholt, wenn die Gruppe später wieder zugewiesen wurde. `papaia-ctl doctor startgate` nennt
danach keine Konten mehr. Anmeldung und Listen entfernen, und den befristeten Administrator, falls
er angelegt wurde:

```sh
ID=$(kc get users -r master -q username=notzugang -q exact=true --fields id \
  --format csv --noquotes | tr -d '\r'); [ -z "$ID" ] || kc delete "users/$ID" -r master
docker exec "$KC" rm -f /tmp/kcadm-freigabe.config
rm -f aktiv-vorher.csv deaktiviert.csv freigeben.csv kennwoerter.py
```

**Ein Add-on zeigt weiter die Wartungsseite.** Meldet `papaia-ctl doctor startgate` auf Dauer
`CORE-STARTGATE-REPLAY-FAILED` mit dem Namen eines Add-ons, bleibt dessen Adresse geschlossen,
obwohl es läuft. Die übrigen Adressen sind nicht betroffen. Auf 1.13.0 gibt es dafür keinen
Befehl. Auch deshalb ist das Upgrade mit ausgeschaltetem Profil empfohlen.

## Probewiederherstellung neben dem laufenden Stapel

Eine Probe läuft in einer zweiten Installation mit eigener Docker-Engine (zweiter Host oder
virtuelle Maschine), nie in derselben Engine wie das Original: `restore` schreibt die Volumes
unter den Namen aus dem Punkt und übernimmt dessen Konfiguration. In der zweiten Installation
`setup` ohne `start`, dann `restore --from=<Kopie des Sicherungsziels>` wie oben und
`doctor`. Die Zeit vom Befehl `restore` bis `doctor` ohne Fehler ist die gemessene
Wiederherstellungszeit.
