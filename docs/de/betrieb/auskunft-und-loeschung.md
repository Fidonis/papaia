# Auskunft und Löschung ohne Konto

Dieses Dokument beschreibt, wie der Betrieb einer Person Auskunft gibt oder ihre Daten löscht,
wenn ihr Konto deaktiviert oder gelöscht ist und sie Mein Bereich nicht mehr erreicht. Die
technischen Einzelheiten stehen in [Information and erasure without an account](../../person-requests.md).

## Voraussetzungen

- Die Identität der anfragenden Person ist geprüft (Sache des Betriebs), zum Beispiel durch
  Vorlage des Ausweises bei der Personalabteilung, einen Rückruf unter der bekannten
  Telefonnummer oder eine Antwort an die bisher bekannte Mail-Adresse.
- Zwei Personen sind beteiligt: eine stellt den Antrag (`--requested-by`), eine zweite
  bestätigt ihn im Manager (`--confirmed-by`, Rolle `papaia-confirm` oder `papaia-admin`).
  Dieselbe Person kann ihren eigenen Antrag nicht bestätigen.
- Profile `audit` (Antragsablage) und `lifecycle` (Suche, Installationsschlüssel
  `erasure-hmac`) aktiv; für die Löschung zusätzlich das Sicherungsziel eingehängt (Ordner
  `erasure-journal`).
- Die Installation läuft auf einem Host.

## Ablauf in sechs Schritten

1. **Person finden.** Ist die Kennung (`sub`) nicht bekannt, sucht der Betrieb nach
   Benutzername oder Mail-Adresse, auch für gelöschte Konten:

   ```sh
   papaia-ctl person find --email=anna.berger@example.org
   ```

   Die Eingabe wird auf dem Host gehasht (HMAC), `papaia-lifecycle` kennt nur Hashes. Die
   Ausgabe nennt Kennung, Status (`active`, `disabled`, `deleted`) und Tage, nie einen Namen.

2. **Antrag stellen.** Auskunft oder Löschung:

   ```sh
   papaia-ctl person export --sub=<sub> --requested-by=<sub Antragsteller> --confirmed-by=<sub Bestätiger>
   papaia-ctl person erase  --sub=<sub> --now --requested-by=<sub> --confirmed-by=<sub> \
       [--transfer-to=<sub der neuen Eigentümerin>]
   ```

   Die Ausgabe nennt die Antragskennung. Es läuft noch nichts.

3. **Bestätigen.** Die zweite Person meldet sich im Manager neu an (höchstens 5 Minuten
   vorher) und bestätigt oder lehnt ab. Bei einer Auskunft zeigt der Manager ihr **einmal**
   eine Passphrase; sie wird nirgends gespeichert. Ein offener Antrag verfällt nach 7 Tagen.

4. **Ausführen.** Innerhalb von 24 Stunden nach der Bestätigung:

   ```sh
   papaia-ctl person status <antrag>
   papaia-ctl person run <antrag>
   ```

   Die Ausgabe nennt je Zeile des Verzeichnisses der Verarbeitungstätigkeiten „included“ oder
   „not included“ mit Grund. Chat, Modell-Gateway (Nutzungssumme und Endnutzer-Einträge) und
   Anmeldedienst sind enthalten (für den Anmeldedienst muss das Profil `lifecycle` aktiv
   sein), mit dem Profil `agentgateway` auch dessen Anfrageprotokoll. Die Nutzungszeilen des
   Modell-Gateways je Anfrage und die Tagessummen je Endnutzer sind es nicht (siehe „Noch nicht enthalten“). Exit 1 heißt „teilweise“: ein Modul
   oder Kerndienst fehlt (Auskunft) oder eine Übergabe, Löschung oder der Abgleich scheiterte
   (Löschung). Nach Behebung einen neuen Antrag stellen.

   **Add-ons ohne Angabe.** Ein aktives Add-on, das in seinem Manifest keine Personendaten
   angibt (`storage.personal_data: true` fehlt), kann nicht gefragt werden. Die Ausgabe und
   `index.json` nennen es mit Grund („not included <Add-on> (add-on)“). Sieht man dem Manifest
   an, dass es doch welche hält (Aktion `person-export`, `person-erase` oder
   `transfer-ownership`, Daten im persönlichen Bereich), endet der Antrag „teilweise“, bei einer
   Löschung wird das Konto nicht gelöscht (mit dem Profil `lifecycle` ist es deaktiviert, ohne
   das Profil bleibt es unverändert), und das Audit-Log hält je Add-on eine Zeile
   `not_asked` fest. Dann die Daten in diesem Add-on selbst beauskunften oder löschen; ein neuer
   Antrag fragt es, sobald eine Version installiert ist, die ihre Daten angibt. Ohne solches
   Anzeichen kann der Antrag „erledigt“ enden: selbst prüfen, ob das genannte Add-on Daten der
   Person hält. Ein mit `addon remove` herausgenommenes Add-on wird nicht genannt; seine Volumes
   bleiben bis `addon uninstall` und sind gesondert zu prüfen.

   **Mit papaia Flow, papaia Studio, papaia Assist oder papaia Data** endet deshalb jede Löschung
   „teilweise“, und das Konto bleibt, bis eine Version des Add-ons installiert ist, die ihre Daten
   angibt; die Versionen zum Stand von Core 1.16.2 tun das nicht. Ein erneuter Antrag ändert daran
   nichts. Bis dahin:

   - Die Löschung trotzdem ausführen; sie löscht in allen übrigen Teilen.
   - Die Daten der Person in jedem genannten Add-on mit dessen eigenen Mitteln löschen. Bei einer
     Auskunft die Daten dort beschaffen und mit dem Archiv übergeben.
   - Ohne das Profil `lifecycle` das Konto im Anmeldedienst von Hand deaktivieren, aber nicht
     löschen: Der nächste Antrag braucht die Kennung.
   - Danach einen neuen Antrag stellen, der das angibt, je Add-on einmal:

     ```sh
     papaia-ctl person erase --sub=<sub> --now --requested-by=<sub> --confirmed-by=<sub> \
         --erased-by-hand=papaia-flow
     ```

     Das heißt: Die Daten dieser Person in diesem Add-on sind von Hand gelöscht. Die Plattform
     prüft das nicht. Der Manager zeigt die Angabe, und die zweite Person bestätigt sie mit dem
     Antrag. Gelingt alles Übrige, endet der Antrag „erledigt“, und das Konto wird endgültig
     gelöscht (mit dem Profil `lifecycle`). Die Angabe deshalb erst machen, wenn das Konto
     deaktiviert und im Add-on gelöscht ist.
   - Nach einer Wiederherstellung auf einen Stand vor dieser Löschung im Add-on erneut löschen:
     Kein Löschjournal enthält sie. `person verify-erasures` nennt das Add-on als nicht geprüft.

   Angenommen wird `--erased-by-hand` nur für ein Add-on, das nicht gefragt werden konnte, und nie
   für alle auf einmal. Die Angabe gilt für diesen einen Antrag, ein späterer braucht eine eigene.
   Je Add-on steht eine Zeile `person.erased_by_hand` im Audit-Log, ohne Freitext. Nötig ist
   papaia-manager ab 1.15.0; mit einem älteren lehnt der Befehl ab, und es entsteht kein Antrag.
   Sobald eine Version installiert ist, die ihre Daten angibt, fragt ein neuer Antrag das Add-on
   selbst, und die Angabe entfällt.

   Reihenfolge einer Löschung: Zuerst wird das Konto deaktiviert, Sitzungen und
   Einwilligungen enden. Dann folgen Übergaben, Module, Chat und Modell-Gateway mit je einem
   Eintrag im Löschjournal (`core-chat`, `model-gateway`). Das Konto wird zuletzt gelöscht.
   Scheitert vorher ein Schritt, bleibt das Konto deaktiviert und wird nicht gelöscht
   („disabled, not deleted“); die Kennung bleibt für einen neuen Antrag zugeordnet.
   Scheitert schon das Deaktivieren, wird nichts gelöscht und das Konto bleibt, wie es ist
   („failed identity/account“). Ohne Profil `lifecycle` wird das Konto vor der Löschung nicht
   deaktiviert; die Ausgabe sagt das in einer Zeile „note“. Dann das Konto im Anmeldedienst
   deaktivieren und einen neuen Antrag stellen.

   **Gemerkte Chat-Konto-Kennungen.** Die Löschung im Chat entfernt die Konten und damit die
   einzige Quelle ihrer Kennungen; das Modell-Gateway führt Einträge unter diesen Kennungen.
   Deshalb hält `person run` die Chat-Konto-Kennungen und Mail-Adressen der Person **vor** dem
   Löschen im Chat fest, in
   `<config-dir>/state/person-chat-ids/<SHA-256 der Kennung>.json` (Ordner 0700, Datei 0600,
   Kennungen und Adressen im Klartext). Die Rechte halten andere Konten des Hosts fern;
   Dienste, die `state/` oder das ganze Konfigurationsverzeichnis einbinden und als root
   (LiteLLM, model-guard) oder als dessen Eigentümer laufen (der Manager), können die Datei lesen. Lässt sich die Datei nicht schreiben, wird im Chat
   nichts gelöscht. Antwortet das Modell-Gateway nicht, bleibt die Datei liegen, die Ausgabe
   nennt sie in einer Zeile „note“, und der Antrag endet „teilweise“. Ein neuer Antrag löscht
   unter diesen Kennungen; eine Auskunft in der Zwischenzeit enthält die Nutzung darunter und
   nennt sie (`kept_for_an_unfinished_erasure`). Entfernt wird die Datei, sobald Chat und
   Modell-Gateway gelöscht haben und der Abgleich dort nichts mehr findet.

   - Ist LiteLLM beim neuen Antrag abgeschaltet (Profil `litellm`), obwohl es beim ersten Lauf
     dazugehörte, wird alles Übrige gelöscht, das Konto und die Datei bleiben, und der Antrag
     endet „teilweise“. Profil einschalten und einen neuen Antrag stellen. Nur wenn die
     Datenbank von LiteLLM endgültig entfernt wurde, vorher die genannte Datei löschen.
   - Eine nicht lesbare Datei hält Auskunft und Löschung dieser Person an, bevor etwas läuft.
     Eigentümer und Rechte prüfen oder die Datei reparieren. Sie zu löschen ist keine
     Reparatur: Sind die Chat-Konten schon gelöscht, findet danach kein Antrag mehr die
     Einträge des Gateways unter ihren Kennungen.
   - Die Datei liegt in keiner Sicherung, und `restore` lässt `state/` stehen. Nach einer
     Wiederherstellung auf den Stand vor der Löschung ist das Chat-Konto wieder da, und ein
     neuer Antrag findet seine Kennung dort. **Nach einem Verlust des Hosts** ist die Datei
     weg: Kennt die wiederhergestellte Chat-Datenbank das Konto nicht mehr, findet kein Antrag
     die Einträge des Gateways unter dieser Kennung.

5. **Übergeben (Auskunft).** Das Archiv liegt in
   `<config-dir>/state/person-export/<antrag>.zip.age`. Archiv und Passphrase gehen auf
   **zwei getrennten Wegen** an die Person (`age -d` öffnet es mit der Passphrase). Danach:

   ```sh
   papaia-ctl person handover <antrag>
   ```

   Spätestens nach 14 Tagen wird das Archiv gelöscht (`papaia-ctl person sweep`, läuft auch
   vor jedem anderen `person`-Befehl); `doctor person_export` warnt, solange eines wartet.

6. **Nachweis ablegen (Löschung).** Die Ausgabe von `person run` ist der Löschnachweis: je
   Modul und Kategorie die Anzahl gelöschter Einträge und ob der Eintrag im Löschjournal am
   Sicherungsziel liegt („pending“: noch nicht am Ziel, das Modul liefert ihn nach), oder bei
   Daten mit Aufbewahrungspflicht bzw. Löschsperre das Datum, bis zu dem sie bleiben. Ohne
   `--transfer-to` bleiben eigene Objekte mit dem Kennzeichen „Eigentümer nicht mehr aktiv“
   stehen; scheitert eine Übergabe, wird nichts gelöscht. Am Ende steht der Abgleich: Chat,
   Modell-Gateway, Wissensbasis (mit Profil `rag`) und Anmeldedienst werden erneut nach der
   Kennung, den Chat-Konten und der Mail-Adresse der Person gefragt. „reconciliation: nothing of the person left in the places
   checked“ heißt ohne Fund an den abgefragten Stellen; jede Zeile „left“ nennt Ort und
   Anzahl (nie Inhalte) und macht den Antrag „teilweise“. Jede Zeile „not checked“ nennt
   eine Stelle, die der Abgleich nicht abfragt; dort können Daten der Person liegen (siehe
   „Noch nicht enthalten“). Die Zeile „not erased model-gateway/usage_rows“ gehört in den
   Nachweis. Den Nachweis in der Betriebsablage aufbewahren und mit Datum und Kennung in
   die Liste der Löschnachweise eintragen; sie wird gebraucht, wenn von einer älteren Kopie
   wiederhergestellt wird (siehe [Kopien außer Haus](sicherung.md#kopien-außer-haus)).

Die Antwort an die Person ist ohne Verzögerung, spätestens innerhalb eines Monats nach Eingang
der Anfrage fällig (Art. 12 Abs. 3 DSGVO,
<https://eur-lex.europa.eu/eli/reg/2016/679/oj>); der Eingang ist deshalb mit Datum
festzuhalten.

Wer `person export` ausführt und die Passphrase erhält, kann das Archiv lesen. Antrag und
Bestätigung durch zwei Personen machen das sichtbar, verhindern es aber nicht.

Antrag, Bestätigung, jeder Schritt des Laufs, jeder Aufruf eines Moduls und jeder Aufruf
eines Kerndienstes (je Sammlung des Chats eine Zeile mit Anzahl) stehen im Audit-Log (ohne
Inhalte), mit der Antragskennung als Korrelationskennung.

`doctor model_gateway_content` schlägt fehl, wenn das Modell-Gateway Inhalte von Anfragen
oder Antworten speichern würde; die Nutzung, die Auskunft und Löschung erfassen, enthält
dann keine Inhalte.

**Anfrageprotokoll von agentgateway** (nur mit dem Profil `agentgateway`). Es hält je Anfrage
nur Metadaten fest und die Person nur als Pseudonym
([Protokollierung](../datenschutz/protokollierung.md#anfrageprotokoll-von-agentgateway)).
`person run` rechnet die Kennungen der Person in Pseudonyme um, exportiert die Zeilen mit
allen Spalten (nur Metadaten) und löscht sie. Ist das Profil abgeschaltet und das Protokoll
noch vorhanden, steht es als „not included“ da: Für die Auskunft das Profil einschalten und
einen neuen Antrag stellen; eine Löschung merkt die Pseudonyme vor (mit dem Profil
`litellm`), und die Zeilen werden gelöscht, sobald das Profil wieder eingeschaltet ist. Ist
`librechat` abgeschaltet, sind die Chat-Konto-Kennungen der Person nicht bekannt: Zeilen
darunter, die aus einer Zeit mit Chat stammen, sind nur erfasst, wenn eine frühere Löschung
die Kennung vorgemerkt hat oder eine offene Löschung sie noch kennt. Das Ergebnis nennt diese
Lücke (`model-gateway/usage_rows_of_chat_ids`); die Zeilen entfallen mit der
Aufbewahrungsfrist. Auf Installationen, auf denen der Chat nie neben dem Protokoll lief,
wird sie nicht genannt.

**Liste der Löschungen.** Jede Löschung hält ihre Pseudonyme mit dem Zeitpunkt in
`$PAPAIA_CONFIG_DIR/state/model-usage/erased.json` fest (keine Kennung im Klartext). Die
Datenbankpflege `agentgateway-db-maintenance` löscht beim Start und danach stündlich die
Zeilen unter diesen Pseudonymen, die bis zum Zeitpunkt der Löschung abgeschlossen waren. So
kommen gelöschte Zeilen auch nach einer Wiederherstellung nicht zurück; spätere Zeilen
bleiben. Einträge, die älter als die Aufbewahrungsfrist sind, entfallen bei der nächsten
Löschung. Die Grenze: Die Liste liegt nur auf dem Host und in keiner Sicherung. Nach einem
Verlust des Hosts wirken nur die Löschjournale; Zeilen unter einer Chat-Konto-Kennung, die
die wiederhergestellte Chat-Datenbank nicht mehr kennt, bleiben bis zum Ablauf der Frist.
Ist die Liste beschädigt, schlagen Auskunft und Löschung fehl, und `papaia-ctl doctor
model_usage` nennt die Datei. Sie lässt sich nicht aus einer Sicherung holen: reparieren oder
beiseitelegen; die darin vorgemerkten Zeilen werden dann nach einer Wiederherstellung nicht
mehr erneut gelöscht.

## Namenssperre

Legt jemand ein Konto mit dem Benutzernamen oder der Mail-Adresse eines gelöschten Kontos an,
deaktiviert `papaia-lifecycle` das neue Konto einmal und meldet es (`ALERT`). So übernimmt
niemand über den Namen die Daten der früheren Person. Nach Prüfung aktiviert die Verwaltung
das Konto wieder; es wird nicht erneut gesperrt.

## Sicherungen

Eine Löschung wirkt in den Sicherungen erst, wenn diese gelöscht werden (nach der Aufbewahrung
von `backup --retention-period-days` bzw. `--keep`, oder mit `backup-delete`). Bis dahin
enthalten ältere Sicherungen die gelöschten Daten noch. Das Löschjournal verhindert ihre
Rückkehr: `restore` und `rollback` spielen vor dem Start jedes Moduls dessen Löschjournal wieder
ein (siehe [Wiederherstellung](../wiederherstellung.md)).

## Noch nicht enthalten

`papaia-lifecycle` (der Grabstein bleibt so lange wie das Löschjournal), der pseudonyme Auszug
aus dem Audit-Log und die Inhalte hochgeladener Chat-Dateien auf dem Datei-Volume samt
Suchindex werden als „not included“ gelistet; die Dateieinträge in der Chat-Datenbank werden
gelöscht. Ebenso gelistet, mit Aufbewahrung:

- Die Nutzungszeilen des Modell-Gateways je Anfrage (`LiteLLM_SpendLogs`) und die
  Tagessummen je Endnutzer (`LiteLLM_DailyEndUserSpend`) mit der Chat-Konto-Kennung der
  Person: Anzahlen und Kosten, keine Inhalte. Sie bleiben, solange die Datenbank des
  Gateways besteht; eine Frist ist nicht eingestellt. Die Löschung über das Gateway entfernt
  nur den Endnutzer-Eintrag. Ein Löschweg für diese Zeilen fehlt, bis er gegengezeichnet ist
  (Nachweis MN-17).
- Ist LiteLLM abgeschaltet und seine Datenbank noch vorhanden (`litellm`), oder ist
  `librechat` abgeschaltet und die Chat-Konto-Kennungen der Person daher unbekannt
  (`litellm-chat-ids`): die Einträge unter diesen Kennungen. Das Profil einschalten und einen
  neuen Antrag stellen. Wie sich die Datenbank löschen lässt, steht in
  [model-gateway.md](../../model-gateway.md#which-gateway-serves-the-consumers).
- Die Container-Protokolle von Chat (Kennung, Benutzername und Mail-Adresse bei der
  Anmeldung, dazu die Protokolldateien im Volume `librechat-logs`) und Modell-Gateway
  (Chat-Konto-Kennung): Rotation nach Größe, 5 × 10 MiB je Container, ohne Frist; sie
  verschwinden mit dem Container. Die Seite im Manager zum Bestätigen folgt.
- Mit Profil `rag`: die eigene Sammlung der Person im Suchserver (`core:rag`,
  `qdrant-personal`, ab qdrant-mcp-rbac 0.7.0) ist enthalten (Kernpfad `knowledge-base`,
  Fidonis/papaia#866). Die Auskunft enthält ihre Dokumente (Titel, Metadaten, Zeitpunkt,
  zusammengesetzter Text) und die Freigaben, die sie als `user:<sub>` nennen. Die Löschung
  entfernt die Sammlung samt Eintrag in der Meta-Sammlung und diese Freigaben, vor dem
  Löschen des Kontos; als gelöscht gemeldet wird das erst, wenn Qdrant davon nichts mehr
  enthält. Sie steht noch nicht im Löschjournal: Wird Qdrant aus einer
  Sicherung von vor der Löschung wiederhergestellt, sind die Dokumente wieder da, und die
  Löschung muss erneut laufen. Die Ausgabe sagt das in einer `note`-Zeile.
- Mit Profil `rag`: Dokumente geteilter Sammlungen, deren Freigabe die Person in
  `acl_users` nennt (`qdrant-shared`). Sie gehören zur Quelle, die der Ingester liest, und
  werden genannt, nicht gelöscht; die Freigabe endet mit dem Konto.
