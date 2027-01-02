# Module

Der Kern trägt Anmeldung, Modell-Gateway, Manager, Mein Bereich, Arbeitsplatz, Audit-Log und
Rand, dazu den Chat als Profil, das sich abschalten lässt.
Die Module Studio, Data, Flow, Assistant und Paperless kommen als Add-ons dazu, jedes mit
eigenem Compose-Projekt, eigener Datenbank und eigenem Netz. Welches Modul ein anderes
braucht, steht im Manifest jedes Moduls (`papaia-app.yaml`, Feld `requires.addons`); die
Matrix unten gibt diese Angaben wieder.

## Abhängigkeitsmatrix

Lesart: Die Zeile braucht die Spalte. „nötig“ heißt, das Modul startet nicht ohne die Spalte;
„erweitert um …“ heißt, das Modul läuft auch ohne die Spalte und bietet mit ihr die genannte
Funktion zusätzlich; „unabhängig“ heißt, keines der beiden sieht das andere.

| braucht ↓ / von → | Kern | Studio | Data | Flow | Assistant | Paperless |
|---|---|---|---|---|---|---|
| Kern | – | unabhängig | unabhängig | unabhängig | unabhängig | unabhängig |
| Studio | nötig | – | erweitert um die Übergabe von Apps an Data | unabhängig | unabhängig | unabhängig |
| Data | nötig | unabhängig | – | unabhängig | unabhängig | unabhängig |
| Flow | nötig | unabhängig | unabhängig | – | unabhängig | unabhängig |
| Assistant | nötig | unabhängig | unabhängig | erweitert um das Starten von Abläufen in Flow | – | unabhängig |
| Paperless | nötig | unabhängig | unabhängig | unabhängig | unabhängig | – |

- Jedes Modul braucht den Kern in der Version seiner Suite (`requires.addon_api`);
  `papaia-ctl addon check` prüft das vor jeder Installation.
- Mein Bereich, der Arbeitsplatz und das Verbindungsregister sind Profile des Kerns (`me`,
  `work`, `connect`), keine Module. Mein Bereich und der Arbeitsplatz starten vor jedem Modul.
- Es gibt keinen Kreis aus „nötig“: Jedes Modul lässt sich allein mit dem Kern betreiben.

## Mein Bereich und das Verbindungsregister

Mein Bereich ist ein Pflichtbestandteil des Kerns: Jedes `papaia-ctl setup` schaltet ihn ein,
auch auf einer Installation, die ohne ihn eingerichtet wurde. `setup --no-me` wird abgelehnt,
ebenso das Löschen seiner Einstellungen oder Daten (`module-purge --module=me`, `stop --volumes
--profiles=me`); der Manager zeigt ihn unter Einstellungen > Module als immer an. Auch in zwei
Fällen, in denen er früher aus blieb, läuft er:

- Der Mail-Ausgang ist an, aber Mein Bereich hat keine https-Adresse (http, `no_proxy`):
  `prefs` startet mit ausgeschaltetem Mail-Kanal (siehe unten), der Kanal Chatfenster geht.
- Die Anmeldung läuft über einen externen Identitätsanbieter: `setup`, `start` und die
  Add-on-Befehle schreiben die Freigabeliste des Einstellungsdienstes aus den bestätigten
  Kopplungen mit `papaia-prefs`. Den Tausch des Tokens für jeden Client darauf richten Sie im
  Anbieter ein; die Handgriffe, die `setup` ausgibt, nennen ihn je Kopplung. Ist der
  Aussteller kein Keycloak-Realm, nennen Sie die Kontoseite des Anbieters mit `papaia-ctl
  setup --me-account-url=https://...`; bis dahin warnt `setup`.

Der Arbeitsplatz (Profil `work`, papaia-work) ist ebenso Pflicht: Jedes `setup` schaltet ihn
ein und leitet seine Adresse `work.<domain>` ab (`WORK_PUBLIC_URL`); `module-purge
--module=work` und `stop --volumes --profiles=work` werden abgelehnt. Der Manager zeigt ihn
unter Einstellungen > Module als immer an. Ohne https-Adresse (http, `no_proxy`) läuft er, aber
der Modulwechsler des Plattform-Katalogs nennt ihn nicht. Wer ihn nutzt, braucht die Rolle
`work-user`; wer MCP-Server und ihre Werkzeuge für ihn freigibt, die Rolle `work-admin`. Seine
Modelle ruft er mit einem eigenen Schlüssel des Modell-Gateways auf, nie mit dem
Master-Schlüssel; die Klassenprüfung des Gateways beurteilt also jeden Aufruf. Neben
`papaia-chat` können Sie ihm [weitere Modelle](#weitere-modelle-für-den-arbeitsplatz)
geben (`WORK_EXTRA_MODELS`). Ab papaia-work 0.6.0 zeigt er statt des Alias den Namen des
Modells, das dahinter steht; der Core schreibt ihn in
`$PAPAIA_CONFIG_DIR/platform/model-names.json`. Kann eine Anfrage an den Alias ein Modell
erreichen, das die Modellliste des Gateways nicht nennt (eines aus der Datenbank von LiteLLM
oder eines, das ein Platzhaltereintrag bedient), liest die Person den Alias. Dieselbe Datei
nennt je Alias unter `target` einen Fingerabdruck dessen, was hinter ihm antwortet: Er ändert
sich mit dem Modell oder der Adresse und bleibt über Neustarts gleich. Gebildet wird er mit
einem Schlüssel der Installation (`$PAPAIA_CONFIG_DIR/security/model-names-hmac.key`, Teil
der Sicherung); Adressen und Schlüssel stehen nicht in der Datei. Ist die Schlüsseldatei
unbrauchbar, fehlt `target`, das Rendern warnt mit ihrem Pfad, und der Start läuft weiter:
Stellen Sie die Datei aus der Sicherung wieder her oder löschen Sie sie für einen neuen
Schlüssel ([Names persons read](../../model-gateway.md#names-persons-read)).

Mit dem Profil `rag` zeigt die Startseite des Arbeitsplatzes das Widget „Meine Dokumente“, die
Zahl der eigenen Dokumente in der Wissensbasis (höchstens 1000), nur Personen mit der Rolle
`rag-user` („Wissensbasis nutzen“). Der Realm-Abgleich legt sie an, solange das Profil an ist;
Sie weisen sie zu wie `work-user`. Wird das Profil wieder abgeschaltet, bleibt die Rolle
im Realm stehen (nur ohne Wirkung); löschen Sie sie dort, wenn sie nicht mehr gebraucht wird. Sie steuert nur die Anzeige, der Suchserver prüft jeden
Aufruf weiter gegen seine Rechteliste. Das Widget ruft den Suchserver mit dem getauschten Token
der Person auf und braucht dafür die bestätigte Kopplung `papaia-work` -> `mcp-qdrant` mit
mindestens der Wirkung `r`; ohne sie zeigt es seinen Fehlerzustand. Die eigene Sammlung einer
Person trägt die Datenklasse `personal`, der Aufruf braucht deshalb die Routenklasse im Header
`X-Papaia-Route-Class`. Der Arbeitsplatz schickt ihn ab papaia-work 0.6.0 mit, höchstens mit der
Klasse, bis zu der der Suchserver dort freigegeben ist. Steht sie auf `internal`, zeigt das Widget
0, solange eine Person keine Dokumente hat, und danach seinen Fehlerzustand: unter „Verwaltung ›
Werkzeuge“ auf `personal` anheben.
Außerdem lehnt der Arbeitsplatz Antworten über 256 KiB ab (Vorgabe), was die Liste bei einigen
hundert Dokumenten erreicht. Solange ein
Add-on mit älterem Katalogleser läuft (etwa Flow vor 0.2.0,
Studio vor 0.3.0), lässt der Kern alle Widgets aus dem Katalog weg. Einzelheiten in
[docs/rag.md](../../rag.md#start-page-widget).

Sprache, Darstellung und Zeitzone einer Person nimmt der Arbeitsplatz ab papaia-work 0.3.0 aus
dem Einstellungsdienst `prefs` von Mein Bereich, wie der Manager, mit dem getauschten Token der
Person (Kopplung `papaia-work` -> `papaia-prefs`). Zum Lesen genügt die Wirkung `r`; die
Formulare in Fußzeile und Kontomenü schreiben und brauchen auch `w`. Solange
`approvals.four_eyes` aus ist (Vorgabe, nie im Profil `kritis`), gibt das anfragende Konto diese
Kopplung selbst frei (im Audit als `selbstfreigabe` vermerkt, ADR 0042, ADR 0047), sonst ein
zweites Konto des Hosts. Bis dahin antworten sie mit „nicht eingerichtet“. Hat die Installation die Kopplung mit
`r` bestätigt und nennt eine spätere Stückliste sie mit `rw`, bleibt die bestätigte Kopplung, wie
sie ist; `papaia-ctl pairing list` zeigt sie als `confirmed with r` und nennt die Befehle, mit
denen Sie ihr die neue Wirkung geben:

```sh
papaia-ctl pairing revoke  --client=papaia-work --audience=papaia-prefs
papaia-ctl pairing approve --client=papaia-work --audience=papaia-prefs --effects=rw
# nur mit approvals.four_eyes on, als zweites Konto des Hosts, mit sudo:
sudo papaia-ctl pairing approve --client=papaia-work --audience=papaia-prefs
papaia-ctl start
```

Zwischen dem Entziehen und der Freigabe liest der Arbeitsplatz nichts aus `prefs` und
zeigt die Werte, die er selbst hält.

Auch die Flow-Konsole (Add-on `papaia-flow`) liest und speichert Sprache und Darstellung der
Person in `prefs` (Profil `me`, Kopplung `flow-console` -> `papaia-prefs`). Die Stückliste der
Suite 1.16.0 führt diese Kopplung; `papaia-ctl pairing list` zeigt sie und den Prüfwert der
Liste, `papaia-ctl pairing confirm --approve-pairings=<sha256>` bestätigt die
Liste. Einzeln gibt der Betreiber sie mit den Befehlen unten frei. Ohne sie speichert Flow die Wahl
nicht. Es ist eine Schreibkopplung: Die Regel zu `approvals.four_eyes` von oben gilt auch hier.
`prefs` beschränkt eine Kopplung nicht auf einzelne Angaben: Mit `w` ändert das getauschte Token
jede Angabe im eigenen Datensatz der angemeldeten Person, auch Benachrichtigungskanal und
Ruhezeiten, und kann die Test-Mail an deren eigene Adresse auslösen. Für andere Personen
schreibt es nichts, ebenso wenig den Begrüßungshinweis einer Oberfläche.

```sh
papaia-ctl pairing approve --client=flow-console --audience=papaia-prefs --effects=rw
# nur mit approvals.four_eyes on, als zweites Konto des Hosts, mit sudo:
sudo papaia-ctl pairing approve --client=flow-console --audience=papaia-prefs
papaia-ctl start
```

Der Werkzeug-Server eines Add-ons (`mcp-paperless`, `mcp-espocrm`) kann mit dem Token, das er
von der Person erhält, deren Vorlieben aus `prefs` lesen (ADR 0046). Das ist eine Lesekopplung
mit genau der Wirkung `r`; ein anderes Ziel, Schreiben oder Rollen lehnt `pairing approve` ab.
Ohne die Freigabe lehnt die Anmeldung den Tausch ab:

```sh
papaia-ctl pairing approve --client=mcp-paperless --audience=papaia-prefs --effects=r
papaia-ctl start
```

Wirksam wird die Kopplung, wenn außerdem Mein Bereich (Profil `me`) läuft und das Add-on seinen
öffentlichen Schlüssel hinterlegt hat (`client_keys`); fehlt etwas, nennt `papaia-ctl realm sync`
es in einem Hinweis und der Client bleibt ohne Anmeldung. Ist die Schlüsseldatei unbrauchbar,
warnt der Lauf, verwendet nichts daraus und nimmt dem Server das Recht; alles Übrige wird
angewendet. Tauschen kann der Server nur das Token
einer Person, das der Chat oder ein mit dem Server gekoppelter Client ausgestellt bekommen hat
und das den Server als Ziel nennt, und nur in ein Token für `papaia-prefs`.
`papaia-ctl pairing revoke --client=mcp-paperless --audience=papaia-prefs` nimmt das Recht mit
dem nächsten Realm-Sync zurück. Bei einem externen Identitätsanbieter setzt der Kern keine dieser
Grenzen: Richten Sie den Tausch dort mit denselben Einschränkungen ein; die Checkliste von
`papaia-ctl setup` nennt sie.

Das Verbindungsregister wird wie die anderen optionalen Module ein- und ausgeschaltet: mit
`papaia-ctl setup --connect` / `--no-connect` oder im Manager unter Einstellungen > Module. Bei
einer neuen Installation ist es aus; ein späteres `setup` behält die gespeicherte Wahl.
Ausgeschaltet bleiben seine Daten liegen (`connect-db`, `connect-keys`), bis `papaia-ctl stop
--clean-up --profiles=connect --volumes` sie löscht.

Mein Bereich, der Arbeitsplatz und das Verbindungsregister liefern ihre Audit-Zeilen mit einem
Client-Zertifikat der Audit-Ablage; `start` stellt es für jedes eingeschaltete Profil selbst aus, wenn
es fehlt oder unbrauchbar ist, und ersetzt nie ein brauchbares (erneuern: `papaia-ctl audit cert
<quelle>`). Unter Linux `start` als root ausführen (`sudo tools/papaia-ctl start`): Nur dann
übergibt es die Dateien des Ordners an den Benutzer der Dienste (uid 10001, beim Arbeitsplatz
uid 999), der Ordner selbst
bleibt bei root (0711); sonst warnt `start`, dass die Dienste ihn nicht lesen können.

### Testnachricht über E-Mail

Auf der Seite „Benachrichtigungen“ in Mein Bereich kann jede Person je Kanal eine
Testnachricht senden. Die Mail geht über den Mail-Ausgang der Plattform: `prefs` übergibt sie
dem Mail-Relais `smtp-relay` (Port 587, im Stack-Netz, ohne Anmeldung); `prefs` hält keine
Zugangsdaten eines Mailservers. Von Hand ist dafür nichts einzustellen: `setup` und jedes
`start` tragen die Werte in `infra/me/.env` ein (`PREFS_SMTP_HOST`, `PREFS_MAIL_FROM`,
`PREFS_INSTALLATION_NAME`, `PREFS_NOTIFICATIONS_URL`), nämlich die Absenderadresse des
Relais, den Namen der Installation (denselben, unter dem jede Mail hinausgeht) und den
https-Verweis auf die Seite „Benachrichtigungen“.

- Ist das Profil `smtp` aus (kein `papaia-ctl setup --smtp`), bleibt `PREFS_SMTP_HOST` leer.
  Die Testnachricht über E-Mail meldet dann, dass der Mail-Ausgang nicht eingerichtet ist;
  alles andere in Mein Bereich läuft normal.
- Hat Mein Bereich keine https-Adresse (http, `no_proxy`), bleibt `PREFS_NOTIFICATIONS_URL`
  leer: `prefs` startet mit ausgeschaltetem Mail-Kanal und meldet `no_address`. Abhilfe: Mein
  Bereich über den Rand oder einen externen Proxy mit https bereitstellen.
- `setup` und `start` brechen vor dem Start ab und nennen die Variable, wenn die
  Absenderadresse nicht in der Absenderdomäne des Relais liegt (`PREFS_MAIL_FROM`), wenn die
  https-Adresse von Mein Bereich kein schlichter Verweis ist (`PREFS_NOTIFICATIONS_URL`, aus
  `ME_PUBLIC_URL`) oder wenn der Name der Installation länger als 60 Zeichen ist
  (`PREFS_INSTALLATION_NAME`). Abhilfe: `papaia-ctl setup --smtp-from=<adresse>`, die Adresse
  in `ME_PUBLIC_URL` berichtigen, `name` in `overlay/platform/branding.yaml` kürzen oder das
  Profil `smtp` ausschalten.
- Das Relais nimmt die Mail an und stellt sie zu; ist der Mailserver gerade nicht
  erreichbar, wartet sie in der Warteschlange des Relais (`papaia-ctl doctor` meldet das).
- Verteilte Installation: Läuft das Relais auf einem anderen Knoten als der Controller (das
  Preset `dmz-split` stellt es an den Rand), erreicht `prefs` es über den Link. Das Link-Gateway
  des Controllers trägt den Namen `smtp-relay` und reicht Port 587 über mTLS an den Knoten des
  Relais weiter, wie schon für die Mails von Keycloak. `papaia-ctl topology firewall` nennt
  dann `smtp-relay:587` auf der Verbindung des Controllers zu diesem Knoten (Port 7443);
  von Hand ist nichts einzustellen.

Sind beide Profile an (`me` und `connect`), zeigt Mein Bereich einer Person ihre Konten,
Vollmachten und Nutzungen im Verbindungsregister, und sie kann dort eine Vollmacht beenden.
Dafür erhält `me-web` ein Client-Zertifikat der Plattform-PKI, tritt dem Netz des Registers
bei, und das Register nimmt `papaia-me` als Personen-Client an. Ein selbst gesetzter Wert von
`CONNECT_PERSON_CLIENTS` bleibt erhalten. Ist eines der beiden Profile aus, entfällt all das.
Mit Profil `manager` nimmt das Register ebenso `papaia-manager` als Personen-Client an; mit
Profil `rag` zusätzlich `svc-rag-ingest=rag` als Dienst-Client und `rag` in
`CONNECT_PERSON_TOKEN_SERVICES`, aber erst, wenn das Namensregister des Kerns
`svc-rag-ingest` als Dienstkonto von `papaia-rag` führt (Fidonis/papaia#879; ab dem
Kit-Release mit Fidonis/papaia-kit#123). Dann legt der Realm-Abgleich auch das Konto
`svc-rag-ingest` an: nur Client-Credentials, Zielgruppe allein `papaia-connect`, keine Rolle.
Es meldet sich mit `QI_CONNECT_CLIENT_SECRET` aus `ai/rag/.env` an, das der Abgleich einmal
erzeugt und nie ersetzt. Zertifikat, Netz und Adressen des Ingesters für das Register
verdrahtet der Kern unter derselben Bedingung (siehe „RAG-System“ unten).

Die Konten, die ein Dienst besitzt, etwa die Quellzugänge des Ingesters, verwaltet eine Person mit
der Rolle `connect-admin` im Manager (ab Suite 1.16.1 mit papaia-manager 1.14.1). Dafür müssen die
Profile `manager` und `connect` auf demselben Host laufen: `papaia-manager` erhält dann ein
Client-Zertifikat der Plattform-PKI und tritt dem Netz des Registers bei. Das Tauschrecht kommt
aus der Kopplung `papaia-manager` -> `papaia-connect` der Stückliste mit genau den Wirkungen `r`
(lesen), `w` (anlegen) und `d` (löschen); für ihre Freigabe gilt dasselbe wie für die Kopplung von
Mein Bereich im nächsten Absatz. In Suite 1.16.0 geht das noch nicht; dort bleiben die
Quellzugänge in `secrets.yaml`.

Das Tauschrecht kommt aus der Kopplung `papaia-me` -> `papaia-connect` der Stückliste,
Wirkungen `r` (lesen) und `d` (Vollmacht beenden). Solange `approvals.four_eyes` aus ist
(Vorgabe), gibt die Bestätigung der Stückliste sie mit frei (im Audit als `selbstfreigabe`).
Ist die Einstellung an (im Profil `kritis` immer), braucht sie danach die Freigabe durch ein
zweites Konto des Hosts (ADR 0042, ADR 0047):

```sh
papaia-ctl pairing list
papaia-ctl pairing confirm --approve-pairings=<sha256>
# nur bei approvals.four_eyes an: als zweites Konto des Hosts, nicht dasselbe wie oben, mit sudo:
sudo papaia-ctl pairing approve --client=papaia-me --audience=papaia-connect --effects=rd
# wieder als Eigentümer des Konfigurationsverzeichnisses:
papaia-ctl start
```

Die zweite Freigabe läuft mit `sudo`, weil `security/pairings.yaml` dem Konto gehört, dem das
Konfigurationsverzeichnis gehört. Das zweite Konto braucht dafür eine sudoers-Regel für genau
`tools/papaia-ctl` dieses Checkouts. Als root vertrauen die Befehle `pairing` der Datei und dem
Ordner `security/` auch dann, wenn sie dem Eigentümer des Konfigurationsverzeichnisses gehören;
das Verzeichnis selbst darf kein symbolischer Link und für Gruppe und andere nicht beschreibbar
sein. Eine Datei oder ein Ordner eines dritten Kontos, eine für Gruppe oder andere beschreibbare
Datei und ein symbolischer Link werden abgelehnt. root liest und schreibt nur über die geöffneten
Verzeichnisse und übergibt alles, was es anlegt (neue `pairings.yaml`, Sperrdatei, Audit-Ausgang),
dem Eigentümer des Konfigurationsverzeichnisses; danach gehört dort nichts root, und `start` des
Eigentümers liest die Datei. Die Audit-Zeile der Freigabe nennt das zweite Konto.

Was die zweite Freigabe leistet und was nicht: Sie ist eine organisatorische Kontrolle mit
Nachweis (die Zeile `pairing.approve` des zweiten Kontos), kein Schutz gegen das Konto, dem das
Konfigurationsverzeichnis gehört. Dieses Konto hat die Admin-Zugangsdaten des Anmeldedienstes
(`infra/keycloak/.env`) und darf `pairings.yaml` von Hand ändern; es kann ein Tauschrecht also
auch ohne zweite Person vergeben.

Vor der Freigabe zeigt Mein Bereich keine Daten des Registers. Die Kopplung hat genau die
Wirkungen `r` und `d`; mehr oder weniger lehnt der Kern ab, die Freigabe durch ein zweites Konto
ist also immer nötig. Mein Bereich ruft nur die Routen auf, die Konten, Mandate und Nutzungen
auflisten, und die eine, die ein Mandat beendet. Das Register selbst beschränkt einen
Personen-Client noch nicht auf diese Aufrufe: Es nimmt ein Token von `papaia-me` wie das der
Person selbst an. Eine Beschränkung der Aufrufe je Client im Register steht noch aus.

Ein Stapel aus Kern, Manager, Mein Bereich und Assistant ohne Flow, Studio und Data ist
vollständig: Assistant läuft ohne Flow und bietet dann nur das Starten von Abläufen nicht an.

## Module nachrüsten

Ein Modul lässt sich jederzeit mit zwei Befehlen nachrüsten; die vorhandenen Module und ihre
Daten bleiben unverändert:

```sh
papaia-ctl addon install papaia-flow --path=/opt/papaia-flow/deploy/papaia-addon
papaia-ctl addon start papaia-flow
papaia-ctl doctor
```

- `<modul>` in den Befehlen `addon install`, `start`, `stop`, `remove`, `uninstall` und
  `upgrade` von `papaia-ctl` ist der Manifestname des Moduls (`name` in `papaia-app.yaml`): `papaia-studio`
  (Studio), `papaia-data` (Data), `papaia-flow` (Flow), `papaia-assist` (Assistant) und
  `paperless` (Paperless). `addon install` lehnt einen neuen Eintrag ab, dessen Name
  nicht der Manifestname ist (`… is the manifest of 'papaia-flow', not of 'flow'.`), bevor etwas
  geschrieben wird. Ein bereits eingetragenes Modul unter einem anderen Namen läuft weiter;
  `addon install` warnt dann mit dem Manifestnamen, und `addon upgrade`, das Auditzertifikat, der
  Abgleich der Anmeldeclients, die Reihenfolge beim Start und die Hinweise beim Entfernen gelten
  nur, wenn dieser Name der Manifestname ist. Zum Beheben `addon uninstall` und neu installieren.
- `addon install` prüft vor jeder Änderung die Verträglichkeit mit dem Kern und der Suite und
  die Images gegen die signierte Stückliste.
- Sind zwei Module mit „erweitert um …“ beide vorhanden, startet und hebt der Kern sie in der
  Reihenfolge der Matrix: Data vor Studio, Flow vor Assistant.
- Studio, Data, Flow und der Assistant liefern ihre Audit-Zeilen mit einem Client-Zertifikat
  der Audit-Ablage. `addon install`, `addon start` und `start` stellen es für das Modul selbst
  aus, bevor seine Container starten, wenn es fehlt oder unbrauchbar ist, und ersetzen nie ein
  brauchbares; ein `papaia-ctl audit cert` von Hand ist dafür nicht nötig. Erneuern:
  `papaia-ctl audit cert <modul>`; das Modul übernimmt es beim nächsten `addon start`.
- `papaia-ctl pairing list` zeigt danach die Kopplungen, die das neue Modul mitbringt;
  `papaia-ctl pairing confirm --approve-pairings=<sha256>` gibt sie frei; den Prüfwert nennt
  `pairing list`.
- Aufgabenquellen („Meine Aufgaben“) sind Kopplungen mit der Wirkung `r` (lesen), keine
  Schreibkopplungen. Die Stücklisten der Suites 1.10.1 bis 1.11.1 führen `flow-console` ->
  `papaia-data` mit `r`. Suite 1.16.0 führt `papaia-me` -> `flow` und `papaia-me` ->
  `papaia-studio` mit `r`, aber keine Kopplung von Data. Wer Flow und Data betreibt, ergänzt
  sie so; ein Konto des Hosts bestätigt sie:

  ```sh
  papaia-ctl pairing approve --client=flow-console --audience=papaia-data --effects=r
  ```

## Schlüsseldateien der Module

Die öffentlichen Schlüssel seiner Clients legt ein Modul in Dateien seines
Konfigurationsordners ab (`client_keys`); `papaia-ctl realm sync` und
`papaia-ctl realm keys apply <modul>` tragen sie im Realm ein. Ist eine Datei unbrauchbar (nicht
lesbar, keine reguläre Datei, für Gruppe oder andere schreibbar oder ohne gültigen öffentlichen
Schlüsselsatz), warnt der Lauf mit Client und Grund und verwendet nichts daraus. Der Client gilt
dann als ohne Schlüssel: Die eingetragenen Schlüssel werden entfernt, er kann sich nicht mehr
anmelden, und `papaia-ctl realm sync --check` meldet eine Abweichung. Alles Übrige wird
angewendet. Danach die Datei in Ordnung bringen und `papaia-ctl realm sync` oder
`papaia-ctl realm keys apply <modul>` ausführen; der zweite Befehl endet mit Fehlerstatus, solange
eine Datei des Moduls unbrauchbar ist. Für den Server, der Vorlieben liest, gilt der Abschnitt
[Mein Bereich und das Verbindungsregister](#mein-bereich-und-das-verbindungsregister).

## Rollen der Person im getauschten Token

Ein Modul mit Token-Tausch, etwa der Arbeitsplatz (`papaia-work`), erreicht einen
Werkzeug-Server mit einem Token, das es für dessen Zielgruppe tauscht. Ohne weitere Angabe trägt
dieses Token nur die Rollen des Moduls selbst (seine eigenen Rollen, die `visible_for_roles` der
installierten Module, die Rollen ihrer Widgets und `papaia-confirm`). Ein Server, der nach Rollen berechtigt, etwa der
Qdrant-Server mit Zugriffsliste, sieht dieselbe Person über den Arbeitsplatz dann mit weniger
Rollen als über den Chat.

Eine Kopplung kann deshalb Rollen nennen, die der Server im getauschten Token sehen darf
(ADR 0040):

```sh
papaia-ctl pairing revoke  --client=papaia-work --audience=mcp-qdrant
papaia-ctl pairing approve --client=papaia-work --audience=mcp-qdrant --effects=rwdx \
    --roles=qdrant-readers,qdrant-admin
# als zweites Konto des Hosts, mit sudo; es sieht die Rollen in `pairing list`:
sudo papaia-ctl pairing approve --client=papaia-work --audience=mcp-qdrant
papaia-ctl start
```

- Die Rollen gehören zur Kopplung und brauchen dieselbe Freigabe: Schreibt oder löscht die
  Kopplung, bestätigt sie samt Rollen ein zweites Konto des Hosts, solange
  `approvals.four_eyes` an ist, sonst das anfragende Konto selbst. Andere Rollen für eine
  eingetragene Kopplung lehnt `pairing approve` ab; die Kopplung wird dann zuerst entzogen und
  neu freigegeben.
- Weniger Wirkungen als eingetragen brauchen keinen Entzug: `pairing approve` mit einer
  echten Teilmenge (etwa `--effects=r` für eine Anfrage über `rwdx`, wie sie die
  Installationshinweise eines Add-ons empfehlen) verengt die Kopplung. Schreibt oder löscht
  sie danach noch, gilt weiter das zweite Konto; eine bestätigte Kopplung bleibt bestätigt.
  Mehr oder andere Wirkungen brauchen zuerst `pairing revoke`.
- Ein Token trägt eine genannte Rolle nur, wenn die Person sie hat; die Kopplung fügt keine
  Rolle hinzu.
- Nie genannt werden können `papaia-admin`, `offline_access`, `uma_authorization` und
  `default-roles-*`, höchstens 16 Rollen, nur Rollen des Realms (keine Client-Rollen). Eine
  Rolle, die als Komposit Rollen außerhalb der genannten enthält, ordnet der Abgleich nicht zu
  und meldet das; ihre Teile sind dann einzeln zu nennen.
- Die Rollen wirken je Zielgruppe: Halten mehrere Clients dieselbe Zielgruppe, gilt nur, was
  alle ihre Kopplungen nennen. Der Abgleich meldet zurückgehaltene Rollen.
- Hält ein deklariertes Dienstkonto dieselbe Zielgruppe und keine der genannten Rollen, fehlt sie
  danach in seinen Tokens, und der Server lehnt es mit 401 ab. `pairing approve` und
  `realm sync` warnen und nennen das Konto. Ausweg: die Kopplung mit `pairing revoke`
  entziehen und `papaia-ctl realm sync` ausführen.
- Solange das Dienstkonto `svc-flow-knowledge` die Zielgruppe `mcp-qdrant` hält, ordnet der
  Abgleich ihrem Scope keine Rolle aus einer Kopplung zu, auch für keinen anderen Client. Das
  Beispiel oben wirkt dann nicht; Personen brauchen eine Freigabe, die sie selbst nennt
  (`user:<Benutzer-ID>`), oder eine Rolle, die die Tokens des Arbeitsplatzes ohnehin tragen
  ([rag.md](../../rag.md#workflows-that-read-the-knowledge-base)).
- Eine Rolle, die es im Realm noch nicht gibt, ordnet der Abgleich zu, sobald sie angelegt
  ist.
- Jede Freigabe schreibt je Rolle eine Audit-Zeile (`pairing_role`), der Abgleich je
  zugeordnete oder entfernte Rolle eine (`<scope>/<rolle>`).
- Das getauschte Token nennt die Rollen zweimal: in `realm_access.roles` und im flachen Claim
  `roles`, den jeder Scope `aud-<audience>` schreibt. Werkzeug-Server auf Basis von papaia-kit
  lesen die Modulrollen nur aus `roles`. Beide nennen dieselben Rollen; der Claim fügt keine
  hinzu. Ein Scope aus einem älteren Kern bekommt ihn beim nächsten `papaia-ctl realm sync`
  (der auch bei jedem `papaia-ctl start` läuft); bis dahin lehnt ein solcher Server jede Person
  wegen fehlender Rolle ab, und Mein Bereich zeigt für die Verbindung keinen Zugriff.

## Gruppen und Qualifikationsstufe für papaia Studio

papaia Studio entscheidet nach den Gruppen der Person, welche Apps sie sieht und welche Prüfungen
sie übernehmen darf. Mein Bereich (`papaia-me`) und der Arbeitsplatz (`papaia-work`) lesen
Aufgaben und App-Listen aus Studio mit einem Token, das sie tauschen; der Arbeitsplatz ruft so
auch den Baukasten-Server auf. Deshalb nennen diese Tokens die Gruppen der Person:

- Die Scopes `aud-papaia-studio` und `aud-papaia-studio-builder-mcp` schreiben den Claim
  `groups` mit **vollem Pfad** (`/einkauf`, `/verkauf/innendienst`), so wie jedes Token von
  `flow-console`. Kein anderer Scope `aud-<audience>` schreibt Gruppen. Eine Person ohne Gruppe
  bekommt keinen Claim `groups`.
- Die beiden Scopes schreiben den Claim nur in das Access-Token und in die Introspection.
  ID-Token und Userinfo gehören dem anfragenden Client und bekommen daraus keine Gruppen.
- Die **Qualifikationsstufe** (0 bis 4) kommt als Gruppe `papaia-studio-q<Stufe>` an, etwa
  `papaia-studio-q3`. Es muss eine Gruppe der obersten Ebene sein; bei mehreren zählt die
  höchste. Ausgewertet wird die Gruppe ab papaia Studio 0.3.
- Das Benutzerattribut `ty_qual` nehmen diese Scopes nicht auf. Steht die Stufe nur im Attribut,
  nennt das getauschte Token keine. Hat eine Person Attribut und Gruppe mit verschiedenen Stufen,
  gilt im getauschten Token die Gruppe. Die Stufe deshalb als Gruppe vergeben oder beide Angaben
  gleich halten.

Eine bestehende Installation bekommt die Zuordnung beim nächsten `papaia-ctl realm sync` (der
auch bei jedem `papaia-ctl start` läuft); je Scope steht `mapper groups set` im Abgleich und im
Audit. Gruppen, Mitgliedschaften, Benutzerattribute und eigene Zuordnungen an den Clients bleiben
unverändert.

Wer als Behelf selbst eine Gruppen-Zuordnung (`groups`) an den Client `papaia-me` oder
`papaia-work` gesetzt hat, **entfernt sie danach**. Der Abgleich lässt sie stehen; sie nennt die
Gruppen dann in Tokens dieses Clients für jede Zielgruppe, und Keycloak führt beide Zuordnungen
in einem Claim zusammen. Ohne vollen Pfad stehen deshalb die kurzen Namen neben den Pfaden.

## Der Chat

Der Chat ist ein Profil des Kerns (`librechat`): LibreChat mit seinen Speichern und das
Chat-Relais. Er ist bei einer neuen Installation und nach einem Upgrade an. Ein- und
ausschalten: `papaia-ctl setup --librechat` / `--no-librechat`.

- Die Websuche bleibt ohne den Chat für den Arbeitsplatz an; nur ihr Werkzeugserver für
  den Chat und der Reranker (Profil `librechat-websearch`) gehen mit ihm aus
  (`docs/web-search.md`).
- Seine Daten und Einstellungen bleiben liegen, bis `papaia-ctl stop --clean-up
  --profiles=librechat --volumes` die Daten löscht.
- Solange er aus ist, meldet sein Client niemanden an, und freigegebene Werkzeug-Server
  außerhalb der Suite warten, bis er wieder an ist.
- Das Ausschalten wirkt mit dem nächsten `papaia-ctl start`: es entfernt die Container des
  Profils (LibreChat, seine Speicher, das Chat-Relais, ebenso den Werkzeugserver der
  Websuche für den Chat und den Reranker) und nennt sie;
  die Daten bleiben. Derselbe Lauf nimmt den Proxy-Host des Chats samt Zertifikat aus dem
  Nginx Proxy Manager und deaktiviert den Client des Chats im Realm, sodass früher
  begonnene Sitzungen enden. Ein Host, den ein Betreiber auf ein anderes Ziel gelegt hat,
  bleibt. `papaia-ctl status` und `papaia-ctl doctor` nennen einen Container, der läuft,
  obwohl sein Profil aus ist. Dasselbe gilt für jedes andere Profil, das `setup` ausschaltet.
- Add-ons, die an den Chat andocken, bleiben verträglich (Generation 21 des
  Add-on-Vertrags); was sie für den Chat mitbringen, liegt bis zum Einschalten ungenutzt.
- Der Chat ruft die Modelle mit dem Hauptschlüssel von LiteLLM oder, mit agentgateway, mit
  einem eigenen Schlüssel auf. Die Datenklassen der Routen prüft das Gateway für ihn
  nicht, und er bietet jedes Modell des Gateways an, gehostete eingeschlossen. Welche
  Inhalte in den Chat dürfen, entscheidet der Betreiber. Wer technisch ausschließen muss,
  dass Inhalte oberhalb einer Klasse ein Modell erreichen, nimmt dieses Modell aus dem
  Gateway oder betreibt die Installation ohne Chat.

## Werkzeug-Server außerhalb der Suite im Chat

Ein Werkzeug-Server, der nicht zur Suite gehört (`trust: addon` im Katalog), erreicht den
Chat nur über das Chat-Relais `papaia-chat-relay` (Profil `librechat`). Der Server bekommt
nie das Token des Chats, sondern ein Token, das nur für ihn gilt. Einzelheiten:
[docs/chat-relay.md](../../chat-relay.md).

- Ohne freigegebenen Server lehnt das Relais jeden Aufruf ab. Freigegeben ist ein Server,
  wenn er in `$PAPAIA_CONFIG_DIR/chat-relay/servers.json` steht und die Kopplung
  `papaia-chat-relay` → `<audience>` in `security/pairings.yaml` bestätigt ist.
- Freigeben, zurücknehmen und anzeigen:

  ```sh
  papaia-ctl addon chat allow  <add-on>
  papaia-ctl addon chat revoke <add-on>
  papaia-ctl addon chat list
  ```

  `allow` zeigt das Add-on, seine Audience, seine Werkzeuge mit Wirkung und die höchste
  Datenklasse und fragt dann. Ohne Terminal nennt `--approve=<audience>` die angezeigte
  Audience; `-y` wird abgelehnt. Freigegeben werden kann nur ein installiertes Add-on
  außerhalb der Suite mit genau einem Werkzeug-Server für Personen, mindestens einem
  Werkzeug und einem eigenen App-Netz (`networks.app_network`), dem nur das Relais
  beitritt (erzeugte Datei `overrides/docker-compose.chat-relay-<add-on>.override.yml`).
  Abgelehnt werden Module der Suite (sie brauchen keine Freigabe), unbekannte
  Namen, Add-ons, die `librechat` an eines ihrer Netze hängen, und Audiences, die selbst
  Tokens tauschen.
- Schreibt, sendet oder löscht ein Werkzeug, oder gilt das Vier-Augen-Prinzip
  (`approvals.four_eyes`, im Profil `kritis` immer), wartet die Freigabe auf ein zweites
  Host-Konto, das denselben Befehl ausführt. Dasselbe Konto wird abgelehnt.
  Die Befehle zur Freigabe von Kopplungen (`pairing`) lehnen den Client
  `papaia-chat-relay` ab; die Freigabe hat nur diesen einen Weg.
- Eine bestätigte Freigabe eines laufenden Add-ons schreibt `servers.json` und erzeugt im
  Chat einen Eintrag mit dem Namen der Audience, der auf das Relais zeigt
  (`http://papaia-chat-relay:8080/servers/<audience>/mcp`), nie auf das Add-on. Der
  Katalog-Eintrag behält `trust: addon`; die Audience des Add-ons kommt nicht in das Token
  des Chats. Erst `papaia-ctl start` gibt dem Relais den Scope und lädt den Eintrag in
  LibreChat.
- `addon chat revoke`, `addon uninstall` und `addon stop` nehmen das Add-on sofort von der
  Liste; ab dann lehnt das Relais es ab. Eintrag im Chat und Scope des Relais entfallen beim
  nächsten `papaia-ctl start`. Deklariert das Add-on nach einem Upgrade andere Wirkungen
  (etwa ein neues schreibendes Werkzeug), bleibt es draußen, bis es zurückgenommen und neu
  freigegeben ist; `addon chat list` nennt den Grund.
- Jede Entscheidung und jede Ablehnung ist eine Zeile `papaia.audit/1` im Audit-Ausgang des
  Kerns (`chat_relay.allow`, `chat_relay.approve`, `chat_relay.revoke`) mit Host-Konto,
  Add-on, Katalog-Eintrag und Datenklasse; jedes Schreiben der Liste ist eine Zeile
  `chat_relay.list_write`.
- `papaia-ctl realm sync` legt dann den Client `papaia-chat-relay` im Realm an, gibt ihm
  genau die bestätigten Scopes `aud-<audience>` und löscht ihn wieder, wenn keine Freigabe
  mehr besteht. Den Schlüssel des Clients erzeugt `papaia-ctl start` unter
  `security/chat-relay/` (nur für den Eigentümer lesbar).
- Eine Kopplung des Relais mit einem Server der Suite, einem Kerndienst oder einem Add-on,
  das den Chat an eines seiner Netze hängt, bricht den Realm-Abgleich vor jeder Änderung ab.
- Jeder Aufruf mit geprüfter Identität steht als Zeile `papaia.audit/1` im Log des
  Containers (`docker compose logs papaia-chat-relay`): Person, Add-on, Werkzeug, Ergebnis,
  Fehlercode und Korrelations-ID, nie ein Token, die Argumente oder das Ergebnis.
- Grenzen: 1 MiB je Anfrage, 8 MiB je Antwort, 60 s je Aufruf (auch wenn das Add-on langsam
  sendet), 60 Aufrufe je Minute je Person und Add-on, höchstens 128 Anfragen gleichzeitig
  (sonst 503 `busy`). Fehlercodes und ihre Ursachen stehen in der Tabelle „Operation“ von
  docs/chat-relay.md.

## Personen eines Moduls

Ein Modul, das wissen muss, wer es nutzt (wen es benachrichtigt, wer vertreten kann, wer
gegangen ist), liest diese Personen über `papaia-people` (Profil `people`) und bekommt dafür
kein Recht in Keycloak. Einzelheiten:
[docs/people.md](../../people.md#module-members).

- Das Modul erklärt in seinem Manifest ein Dienstkonto mit der Audience `papaia-people` und
  unter `module_members.fields` die Angaben, die es je Person braucht. Kennung, aktiv oder
  gesperrt und die Rollen des Moduls erhält es immer.
- Erst die Bestätigung gibt dem Konto Zugriff:

  ```sh
  papaia-ctl addon members allow  <add-on>
  papaia-ctl addon members list
  papaia-ctl addon members revoke <add-on>
  ```

  `allow` zeigt das Konto und die Angaben und fragt dann. Ohne Terminal nennt
  `--approve=<Konto>` das angezeigte Konto; `-y` wird abgelehnt. Die Freigabe gilt ab dem
  nächsten `papaia-ctl start`. Verlangt eine neue Version des Moduls weitere Angaben, ist
  `allow` erneut nötig.
- `revoke` nimmt das Konto sofort von der Liste, `addon uninstall` entfernt die Bestätigung.
- `papaia-ctl doctor` warnt (`people_members`), solange das Profil `people` aus ist oder eine
  Bestätigung fehlt.
- Verteilte Installation: Läuft Keycloak auf einem anderen Knoten als der Controller, erreicht
  die Bestätigung den Realm-Abgleich dort nicht, und jede Anfrage wird abgelehnt.

## Rollen, die eine neue Version nicht mehr hat

Deklariert und nennt die Version, auf die `addon upgrade` oder `addon rollback` wechselt, eine
Realm-Rolle nicht mehr, listet der Befehl die Rolle mit den Benutzern und Gruppen, die sie
tragen, bevor er etwas ändert; ohne Terminal nennt die Liste dafür nur Anzahlen. Mit
`--delete-roles` bricht der Befehl ab, bevor er etwas ändert, wenn er die Rollen nicht
auflisten kann. Gelöscht wird die Rolle mit allen Zuweisungen erst, wenn die neue
Version läuft, und nur nach Bestätigung: mit „ja“ auf die Rückfrage am Terminal oder mit
`--delete-roles`. `-y` bestätigt das nicht. Ohne Bestätigung bleiben Rolle und Zuweisungen
stehen, und der Befehl sagt es. Das Löschen lässt sich nicht zurücknehmen; weder der
Sicherungsstand des Upgrades noch `addon rollback` bringen die Zuweisungen zurück.
`addon upgrade --dry-run` nennt die Rollen.

Gelöscht wird nur eine Rolle, die das Namensregister der Plattform oder das Register der
Installation diesem Modul zuordnet, die der Core für dieses Modul angelegt hat und die kein
installiertes Modul, kein Kernprofil und kein Pairing deklariert oder nennt, auch kein
eigenes Pairing des Moduls und keine `required_roles` einer Wissensquelle. Eine Rolle, die
ein entferntes Modul belegt hält, bleibt ebenfalls. `--delete-roles` geht nicht zusammen mit
`--no-restart`. Gelöscht wird erst, wenn kein Container der alten Version mehr laufen kann:
nach dem Neuerstellen der Container oder wenn das Modul nachweislich gestoppt ist; sonst
bleiben die Rollen. `rollback --restore-data` behält sie auch dann, wenn nicht alles
wiederhergestellt wurde oder noch ein Container eines Dienstes läuft, den nur die neuere
Version hat. Eine verteilte Installation behält sie und lehnt `--delete-roles` ab. Die
Modulschritte von `papaia-ctl upgrade` behalten die Rollen. Bei einem externen Identity
Provider nennt der Befehl die Rollen und löscht nichts.

Lässt sich die Audit-Zeile nicht schreiben, endet das Löschen; die noch nicht gelöschten
Rollen bleiben, und der Befehl warnt, auch wenn die fehlende Zeile die der zuletzt
gelöschten Rolle ist. Bricht ein Lauf ab, nachdem die neue Version übernommen hat und bevor
gelöscht wurde, bietet ein neuer Lauf die Rollen nicht noch einmal an: in der
Keycloak-Administration löschen oder zusammen mit dem Modul
(`addon uninstall --delete-roles`).

## Module entfernen

```sh
papaia-ctl addon remove <modul>        # abschalten; Einstellungen und Daten bleiben
papaia-ctl addon uninstall <modul>     # Container, Netze, Proxy-Hosts, Anmeldeclients und Modulschlüssel weg;
                                       # Einstellungen und Volumes nur mit --purge-data
papaia-ctl addon forget <modul>        # den noch belegten Modulnamen freigeben
```

Ohne `--purge-data` bleiben die Einstellungen des Moduls (`addons/<modul>/` im
Konfigurationsverzeichnis) mit allen erzeugten Geheimnissen stehen. Ein späteres
`addon install` übernimmt sie unverändert, sodass das Modul seine behaltenen Volumes wieder
öffnet, etwa die Datenbank mit ihrem Passwort. Nur der Modulschlüssel verlässt die
Einstellungen, weil die Deinstallation ihn sperrt; der nächste `addon start` erzeugt einen
neuen.

`--purge-data` löscht alle Volumes, die die Compose-Dateien des Moduls angeben, auch solche, die eine
Wiederherstellung vor 1.16.0 ohne die Labels von Compose angelegt hat. Bleibt eines stehen, etwa
weil ein Container es noch benutzt oder weil es einem anderen Projekt gehört, nennt der Befehl es
mit dem Grund und endet mit 3: Seine Daten sind noch da, und das Modul bleibt installiert. Danach
den Befehl wiederholen. Bis 1.15.0 konnte er solche Volumes stehen lassen und Erfolg melden; wie
man sie findet, steht im [README](../../../README.md#deleting-the-data-of-an-add-on).

Braucht ein anderes aktives Modul das zu entfernende („nötig“), lehnen beide Befehle ab, bevor
sie etwas ändern, und nennen das abhängige Modul:

```
ERROR: addon '<modul>' is required by '<abhängiges modul>'. Remove those first, or pass --force.
```

In dieser Suite braucht kein Modul ein anderes Modul mit „nötig“; die Ablehnung greift für
Module, die ein Betreiber oder Dritte mit einer solchen Abhängigkeit hinzufügen.

Bei „erweitert um …“ läuft das Entfernen; ein Hinweis nennt das Modul, das danach ohne die
Zusatzfunktion weiterläuft.

### Name und Rollen eines entfernten Moduls

`addon uninstall` belegt den Modulnamen weiter für die Quelle, aus der das Modul installiert
wurde.

Die Clients und Dienstkonten des Moduls verlassen den Realm, mit und ohne Terminal: die vom
Realm-Abgleich verwalteten und die, die der Core aus Export-Dateien des Moduls importiert hat
(`client_secrets`). Einen importierten Client löscht er nur, wenn der Name zum Modul gehört
(`<modul>`, `mcp-<modul>`, auch mit Anhang, oder laut Namensregister dem Modul zugeordnet), er
kein Client der Plattform ist und kein anderes installiertes Modul ihn mitbringt oder bedient.
Jeder andere bleibt und wird genannt, ebenso ein von Hand importierter.

Die Realm-Rollen listet der Befehl, bevor er etwas entfernt, mit den Benutzern und Gruppen,
die sie tragen. Das Löschen einer Rolle entfernt jede Zuweisung und lässt sich nicht
zurücknehmen, deshalb fragt er nach. Ohne Terminal bleiben die Rollen stehen, solange nicht
`--delete-roles` angegeben ist, und die Liste nennt nur Anzahlen. Kann der Befehl die Rollen
nicht auflisten, bricht er mit `--delete-roles` ab, bevor er etwas entfernt. Gelöscht wird nur eine Rolle, die der Core für genau dieses
Modul angelegt hat, die kein anderes installiertes Modul (auch ein abgeschaltetes) und kein
Kernprofil deklariert oder nennt (auch in `visible_for_roles`) und die kein Pairing anderer
Beteiligter nennt. Ist ein solches Manifest oder `security/pairings.yaml` nicht lesbar, wird
keine Rolle gelöscht. Von Hand angelegte Rollen bleiben immer.

Was stehen bleibt oder nicht entfernt werden konnte, ist vorgemerkt. War Keycloak nicht
erreichbar, entfernt `addon uninstall <modul>` die Clients später, mit `--delete-roles` auch
die Rollen, auch wenn das Modul schon entfernt ist. Bei einem externen Identity Provider
löscht der Core dort nichts und nennt, was zu entfernen ist.

`addon forget <modul>` gibt den Namen frei. Der Befehl lehnt ab, solange das Modul
installiert ist oder der Realm noch Rollen oder Clients davon hat. Dazu zählen eine Rolle des
Moduls, die stehen bleibt, weil sie noch genannt wird oder von Hand angelegt ist (außer ein
anderes installiertes Modul deklariert sie), und ein Client ohne Kennzeichen des Core, der den
Namen trägt (`<modul>`, `mcp-<modul>`, auch mit Anhang): Zuerst die Nennung entfernen oder
Rolle bzw. Client in Keycloak löschen. Er löscht danach
`addons/<modul>/` mit allen erzeugten Geheimnissen, die Freigabelisten seiner Audiences und
die Schlüssel seiner Dienstkonten. Ordner darin, die ein Container als root geschrieben hat
(etwa `keys`), löscht er über einen kurzlebigen Container. Geht das nicht, endet er mit Status 3,
ändert nichts und nennt den nötigen Befehl `sudo chown`. Behaltene Volumes lassen sich mit neu erzeugten
Geheimnissen nicht mehr öffnen. Er fragt nach; ohne Terminal braucht er `-y`.

Bei einem Modul mit eigenem Dienstkonto lässt `addon forget` auch papaia-connect entfernen,
was es für den Dienst hält: die Zugänge seiner Dienstkonten samt Zugangsdaten, seine
Bindungen an Konten von Personen und Gruppen und seine Vollmachten. Der nächste Träger des
Namens beginnt ohne sie. Der Befehl zeigt zuerst, was wegfällt (Anzahlen und Kennungen der
Zugänge, nie ein Wert), entfernt nach der Bestätigung und gibt den Namen erst frei, wenn
papaia-connect meldet, dass nichts mehr da ist. Die Entfernung steht als `service-removed` im
Journal von papaia-connect und im Audit beider. Solange das nicht geht, bleibt der Name belegt,
nichts anderes wird gelöscht, und die Meldung nennt den nächsten Schritt:

- das Register läuft nicht oder läuft in einer Fassung vor 0.3.0: `papaia-ctl start`, auf dem
  Host, der es betreibt;
- das Profil `connect` ist aus und sein Datenbank-Volume ist noch da: zuerst wieder
  einschalten (`papaia-ctl setup --connect`, `papaia-ctl start`). Wo das Register nie lief,
  gibt es nichts zu entfernen;
- ein Client des Dienstes steht noch in `CONNECT_SERVICE_CLIENTS` oder
  `CONNECT_DELEGATE_CLIENTS`: herausnehmen und `papaia-ctl start` ausführen.

Nach einem Abbruch `forget` erneut ausführen: Der Befehl erledigt den Rest. Solange der Name
belegt ist, lässt sich dasselbe Modul darunter wieder installieren, außer es hat eigene Namen
und kam aus einem lokalen Verzeichnis; ein anderes Modul braucht einen anderen Namen.

Mit dem Entfernen verfällt auch die Bestätigung der Namen. Aus demselben Katalog lässt sich
das Modul mit neuer Bestätigung wieder installieren. Ein Modul mit eigenen Namen aus einem
lokalen Verzeichnis wird abgelehnt, bis `addon forget` den Namen freigibt; dabei gehen auch
seine Einstellungen verloren. Ein Client, den ein belegter Name zurückgelassen haben kann,
bleibt dessen Client; kein anderes Modul darf ihn exportieren.

Ein Restore der Konfiguration behält die Namen, die seit dem Sicherungsstand belegt wurden, und
die höchste angenommene Seriennummer jedes Katalogs. Ein danach freigegebener Name ist wieder
belegt, weil mit dem Stand auch dessen Realm zurückkommt.

Der erste Realm-Abgleich nach einem Restore der Konfiguration oder der Keycloak-Datenbank
meldet, wo die Namen der Module abweichen, bevor er Rollen oder Clients ändert: Namen im Realm, die der Core
nirgends verzeichnet hat, verzeichnete oder deklarierte Namen, die im Realm fehlen, und Rollen
oder Clients eines entfernten Moduls, dessen Name belegt ist. Er meldet nur; aus diesem Bericht
wird nichts gelöscht. Eine Rolle, die der Abgleich neu anlegt, hat keine Zuweisungen. Nach
`papaia-ctl realm sync --check` erscheint der Bericht beim nächsten Abgleich noch einmal.

### Ganze Installation entfernen

```sh
papaia-ctl uninstall --clean-up -y     # Kern-Container, alle Volumes und Netze des Kerns,
                                       # dann das Konfigurationsverzeichnis
```

`--clean-up` entfernt die Volumes und Netze aller Profile des Kerns, auch eines Profils, das
vorher abgeschaltet wurde (etwa die Datenbank und die Schlüssel des Verbindungsregisters nach
dem Abschalten von `connect`). Der Befehl fährt den Kern mit allen Profilen und den
Override-Dateien herunter und löscht danach jedes Volume und jedes Netz, das noch das Label
`com.docker.compose.project=<projekt>` dieser Installation trägt, dazu jedes Volume ohne Label,
das die Compose-Dateien des Kerns angeben (so legte eine Wiederherstellung vor 1.16.0 sie an). Er
nennt, was er gelöscht hat. Volumes und Netze anderer Projekte bleiben unberührt; es wird
nichts per `prune` gelöscht.
Die Volumes der Add-ons gehören zu eigenen Projekten und bleiben (dafür
`addon uninstall <modul> --purge-data`).

Lässt sich ein Volume oder Netz nicht löschen (ein Container eines anderen Projekts hängt
noch daran), endet der Befehl mit 1, nennt es mit dem Befehl, der es löscht, und lässt das
Konfigurationsverzeichnis stehen. Danach `papaia-ctl uninstall --clean-up` wiederholen.

## Add-on-Kataloge anbinden

Ein Add-on-Katalog ist ein Git-Repository oder ein Verzeichnis mit Add-ons. `papaia-ctl
catalog` bindet Kataloge an die Installation an und führt sie als Zustand des Cores
(Einzelheiten: [Attached add-on catalogs](../../attached-catalogs.md)). Das ist nicht der
Dienstekatalog der Plattform aus dem nächsten Abschnitt.

```bash
papaia-ctl catalog add https://git.example.org/acme/addons.git --key=acme.pub
papaia-ctl catalog list
papaia-ctl catalog refresh
papaia-ctl catalog confirm addons
papaia-ctl catalog detach addons
```

- `add` zeigt Herausgeber, beanspruchte Namensräume, Namen und Schlüssel und verlangt eine
  Bestätigung. Ohne Terminal endet der Befehl mit Rückgabewert 4 und nennt den Hash für
  `--accept=<hash>`; `-y` bestätigt keine Namen.
- Abgelehnt werden Namensräume, die sich mit Namen der Plattform, mit einem anderen
  Katalog, einem installierten fremden Add-on oder einem vorgemerkten Namen überschneiden.
- Git-Kataloge holt der Core nur über `https` oder `ssh`. Die URL trägt weder Passwort noch
  Token; Zugangsdaten kommen aus dem Host (Credential-Helper, SSH) oder aus einer
  Umgebungsvariable (`--token-env`).
- Den Katalog der Plattform-Add-ons erkennt der Core an seiner Adresse. Nennt `--ref` einen
  Commit-Hash oder den Ref eines Pull Requests, wird er wie ein fremder Katalog angebunden:
  Solche Stände kann unter derselben Adresse auch ein anderer als der Herausgeber liefern.
- `refresh` übernimmt neue Inhalte von selbst. Ändern sich Namensräume, Herausgeber oder
  Kontakt, oder gilt ein neuer Schlüssel oder Ref, verlangt `confirm` eine Bestätigung. Eine
  niedrigere `serial` wird abgelehnt, ein signierter Katalog bleibt signiert.
- `detach` geht nur, wenn kein Add-on des Katalogs installiert ist. Die Kopien unter
  `$PAPAIA_CONFIG_DIR/catalogs/` bleiben liegen, weil Add-ons dort Daten ablegen können.

## Quelle und Namen eines Add-ons bestätigen

Bringt ein Add-on Rollen, Dienstkonten oder Audiences mit, die das Namensregister der
Plattform nicht führt, oder kommt es aus einem fremden Katalog, registriert `papaia-ctl` es
erst nach einer Bestätigung (Einzelheiten:
[Source and names of an add-on](../../addon-names.md)). Add-ons mit ausschließlich
Plattform-Namen aus einem Verzeichnis oder dem Plattform-Katalog laufen unverändert.

```bash
papaia-ctl addon install <addon> --catalog=<katalog> --dry-run
papaia-ctl addon install <addon> --catalog=<katalog> --accept-names=sha256:...
```

- Auf dem Terminal fragt der Befehl. Ohne Terminal ändert er nichts, endet mit Rückgabewert 4
  und nennt den Hash für `--accept-names=<hash>`; bei `papaia-ctl upgrade` heißt die Option
  `--accept-names=<addon>=<hash>`. `-y` bestätigt keine Namen.
- Gezeigt werden Quelle, Inhalts-Hash, Rollen (auch, welche `papaia-admin` erhält),
  Dienstkonten, Audiences mit den Wirkungen ihrer Werkzeuge und die Images.
- Ein Add-on wechselt nicht von einem Katalog auf eine andere Quelle. Nach der Bestätigung
  geänderte Dateien starten nicht; `addon install` zeigt das Add-on erneut, und der
  Realm-Sync liest das geänderte Manifest nicht. Das gilt auch beim Start durch `restore`.
- Kein Add-on heißt wie ein Modul des Cores (`papaia-connect`, `papaia-manager`, `papaia-me`,
  `papaia-rag`, `papaia-work`), deklariert einen Namen, den das Register diesen Modulen gibt,
  oder exportiert einen ihrer Clients.
- Bei Add-ons mit eigenen Namen oder aus fremdem Katalog liegen Manifest, Compose-Datei,
  `.env.example`, Client-Exporte und die darin genannten Dateien außerhalb der
  Datenverzeichnisse, was die Compose-Datei per `include`, `extends` oder `build` einbindet,
  liegt im Add-on, und kein Link führt in ein Datenverzeichnis oder aus dem Add-on hinaus.
- `papaia-ctl upgrade --resume` kennt die Bestätigungen der Add-on-Stufen nicht mehr: Er
  fragt erneut; ohne Terminal ist `--accept-names` noch einmal anzugeben.
- `Fidonis/papaia-addons` gilt nur über Standardzweig, Branch oder Tag als Plattform-Katalog.
  Mit einem Commit-Hash eingebunden ist er ein Katalog wie jeder andere: Seine Add-ons, die
  wie Plattformmodule heißen, werden abgelehnt.
- Für alle Add-ons gilt: Ein exportierter Keycloak-Client gehört zum eigenen Modul
  (`<modul>[-...]`, `mcp-<modul>[-...]`) oder zu einer Plattform-Audience, die das Add-on
  bedient. Andere Exporte werden abgelehnt.

## Datenklasse eines Katalogeintrags senken

Ein Anbieter erklärt die höchste Datenklasse jeder Operation, ohne zu wissen, was eine
Installation enthält. Paperless erklärt für alle Inhalts-Operationen `professional_secret`,
weil ein Archiv Gesundheits- oder Mandantendaten enthalten kann. Damit dürfen Abläufe und
Assistent Archivinhalte nur über Modell-Routen der Klasse `professional_secret` lesen, in der
Praxis also nur über lokale Modelle. Enthält das Archiv nur gewöhnliche Geschäftsunterlagen,
kann der Betreiber die Klasse senken, für einen ganzen Eintrag oder eine Operation:

```sh
papaia-ctl catalog ceiling request --entry=paperless.documents --class=confidential \
    --justification="Archiv enthält nur Rechnungen und Lieferscheine, keine Personalakten."
# bestätigen; bei eingeschaltetem Vier-Augen-Prinzip als zweites Konto des Hosts:
sudo papaia-ctl catalog ceiling approve --entry=paperless.documents
papaia-ctl catalog render        # oder papaia-ctl start
papaia-ctl catalog ceiling list
```

- Eine Obergrenze senkt nur; eine höhere Klasse als erklärt gibt es nicht. Ohne bestätigte
  Obergrenze zeigt der Katalog die erklärten Klassen.
- Solange das Vier-Augen-Prinzip (`approvals.four_eyes`) eingeschaltet ist, im Profil
  `kritis` immer, bestätigt sie ein anderes Konto des Hosts als das beantragende. Ist es
  ausgeschaltet (Standard), kann auch das beantragende Konto bestätigen; die Audit-Zeile
  nennt das `selbstfreigabe`. Eine so bestätigte Obergrenze wirkt nur, solange das Prinzip
  ausgeschaltet bleibt, danach wartet sie auf ein zweites Konto. Eine wartende Obergrenze
  wirkt nicht.
- `revoke` nimmt sie zurück; der nächste Katalogstand zeigt wieder die erklärte Klasse.
- Der Katalog nennt jeden gesenkten Eintrag als Hinweis („Datenklasse … vom Betreiber
  gesenkt“). Wer den Katalog liest, etwa Flow und der Assistent, sieht die wirksame Klasse.
- Neben der wirksamen Klasse nennt der Katalog die vom Modul erklärte
  (`data_class_declared`). Das Feld entfällt, solange ein Leser mit einem papaia-kit vor
  0.4.0 installiert ist, weil er sonst den ganzen Katalog ablehnt:
  Data, Assist vor 0.2.0, Studio vor 0.3.0 und Flow vor 0.2.0. Die
  gesenkte Klasse gilt in beiden Fällen. Solange ein solcher Leser installiert ist, stehen
  auch die Widgets der Module (Startseite) nicht im Katalog; das Rendern warnt und nennt ihn.
- Jede Entscheidung und jeder abgelehnte Versuch ist eine Audit-Zeile mit der Obergrenze und
  einer Prüfsumme über Eintrag, Operation, Klasse, Begründung und beantragendes Konto. Die
  Begründung selbst steht nur in `security/class-ceilings.yaml`.

Verantwortung und Risiko: Mit der Obergrenze erklärt der Betreiber, was die Installation
tatsächlich enthält. Ist sie zu niedrig, erreichen Inhalte Modell-Routen und Abläufe, die für
weniger schutzbedürftige Daten gedacht sind, etwa ein externes Modell. Die Begründung sollte
deshalb prüfbar sein (welche Dokumente, welcher Bestand), und die Obergrenze ist zu
überprüfen, sobald neue Dokumentarten ins Archiv kommen. Das Konto, dem das
Konfigurationsverzeichnis gehört, kann die Datei wie `pairings.yaml` auch von Hand ändern;
die Freigabe (bei eingeschaltetem Vier-Augen-Prinzip durch ein zweites Konto) ist eine
organisatorische Kontrolle mit Nachweis, keine technische Sperre gegen dieses Konto.

## Datenklasse der Modell-Routen

Jeder Modellname des Modell-Gateways (`papaia-chat`, `papaia-structured`, `papaia-embed` und
jeder Name, unter dem der Betreiber im Overlay ein Modell einträgt, auch ohne Präfix
`papaia-`) trägt die höchste Datenklasse, die über ihn an das Modell gehen darf. Ohne Entscheidung des Betreibers ist das `intern` (`internal`). Die Klasse wird so
festgelegt:

- für alle Aliasse in der Root-`.env` mit `PAPAIA_MODEL_MAX_CLASS=<klasse>`;
- für einen einzelnen Alias im Overlay `$PAPAIA_CONFIG_DIR/overlay/ai/litellm/config.yaml`
  mit `model_info.papaia_max_class: <klasse>` (dieser Wert hat Vorrang).

Zulässig sind nur die Kennungen der Skala: `public`, `internal`, `partner_contact`,
`personal`, `employee`, `confidential`, `special`, `professional_secret`. Ein anderer Wert,
auch in anderer Schreibweise oder leer, lässt `papaia-ctl start` mit dem Alias und dem Wert
abbrechen. Ein in der Admin-Oberfläche von LiteLLM angelegtes Modell sieht der Render nicht.
Soll ein Schlüssel es aufrufen dürfen, nennen Sie seine Klasse in der Root-`.env`, höchstens
`internal`: `PAPAIA_MODEL_DATABASE_ROUTES=mein-modell=internal`. Eine von Hand in
`model-routes.json` ergänzte Zeile geht mit dem nächsten `start` verloren. Fallbacks und
Gruppen der gerenderten Konfiguration zählen mit: Ein genanntes Modell erhält nie mehr als eine
Route, bei der seine Anfragen landen können, und ein Alias, der auf ein genanntes Modell
ausweicht, nie mehr als dessen Klasse. Die Klasse, die der Chat dem Suchserver von `rag` nennt,
zählt jedes genannte Modell mit, auch wenn der Chat es nicht anbietet: Mit `public` durchsucht
der Chat nur noch öffentliche Sammlungen. Ein extern gehostetes Testmodell erhält nie mehr als
`internal`. Ein Wert aus einem Add-on wird nicht übernommen und gemeldet.

Ein Modellname beginnt mit einem Buchstaben oder einer Ziffer und enthält danach nur
Buchstaben, Ziffern, `.`, `_`, `:`, `/` und `-`, höchstens 128 Zeichen. Ein anderer Name,
etwa eine Platzhalter-Route mit `*`, bekommt keine Route; das Gateway lehnt jede
Modulanfrage an ihn mit `route_class_unknown` ab. `all-proxy-models`, `all-team-models` und
`no-default-models` hat LiteLLM reserviert; sie sind keine Modellnamen: ein Modellbedarf mit
einem davon wird abgewiesen, und ein Modell der Liste unter einem solchen Namen kommt auf
keinen Modulschlüssel. Ein Add-on mit einem solchen Modellbedarf startet nicht und hat keinen
Modulschlüssel; `start` nennt es bei den nicht gestarteten Add-ons.

Nach `papaia-ctl start` steht die Klasse in der Routendatei
`$PAPAIA_CONFIG_DIR/ai/litellm/model-routes.json` und für die Namen mit Präfix `papaia-` im
Katalog der Plattform (Block `models`); jede geänderte Klasse ist eine Zeile im Audit-Log.
Namen ohne Präfix fehlen im Katalog, bis alle Module der Suite ihn mit einem Kit lesen, das
solche Namen annimmt. Die Module lesen die Klasse aus dem Katalog und lehnen Inhalte
oberhalb der Klasse ab.

Fallbacks legt der Betreiber im Overlay unter `router_settings.fallbacks` (oder in
`litellm_settings`) zwischen Modellen der `model_list` fest; die Route erhält dann die
niedrigste Klasse aller erreichbaren Modelle. `fallbacks`, `context_window_fallbacks`,
`content_policy_fallbacks`, `context_window_fallback_dict` und `silent_model` in den
`litellm_params` eines Modells, ein `model` mit dem Präfix `auto_router/` und
`router_settings.default_litellm_params` lehnt `papaia-ctl start` ab, aus welcher Schicht
sie auch kommen. Was zur Laufzeit in der Datenbank des Gateways eingestellt
wird (etwa „Router Settings“ der Admin-Oberfläche), kennt die Routendatei nicht: Routing
nur im Overlay festlegen.

`papaia-ctl addon start <modul>` warnt, wenn ein Modul für einen Alias eine höhere Klasse
angibt, als die Route zulässt; das Modul startet trotzdem. `papaia-ctl doctor
model_gateway_classes` meldet dieselben Fälle als Warnung und schlägt fehl, wenn die
Routendatei fehlt oder nicht zur Konfiguration passt; dann hilft `papaia-ctl start`.
Beides gilt auch für den Arbeitsplatz (`papaia-work`): `papaia-ctl start` warnt für ihn, und
die Prüfung nennt ihn wie ein Add-on.

Der Arbeitsplatz gibt für `papaia-chat` die Klasse
`professional_secret` als Obergrenze an, denn ein Gespräch kann beliebige Inhalte enthalten.
Jede Anfrage nennt ihre Klasse im Kopf `x-papaia-data-class`: die höchste aus den Klassen
dessen, was das Gespräch enthält, den Klassen der Werkzeugergebnisse und der Klasse, die das
Gespräch schon hat. Ab papaia-work 0.6.0 trennen die Einstellungen, was eine Person eingibt:

| Inhalt des Gesprächs | Einstellung | Ohne Wert |
|---|---|---|
| getippte Nachrichten und Notizen | `WORK_TEXT_DATA_CLASS` | `internal` |
| hochgeladene Dateien und Tabellen | `WORK_FILE_DATA_CLASS` | `professional_secret` |
| Post, neben einem Postfach | `WORK_MAIL_DATA_CLASS` | `professional_secret` |

Die Einstellungen stehen in `$PAPAIA_CONFIG_DIR/infra/work/.env`. `WORK_INPUT_DATA_CLASS`,
bisher die eine Einstellung für Text und Dateien, bleibt erhalten: Ist sie gesetzt, gilt sie
für jede der beiden, die nicht selbst gesetzt ist. Nur sie liest ein Arbeitsplatz vor 0.6.0,
und ein neuerer nimmt sie für Gespräche ohne eigene Klasse (ohne Wert `professional_secret`).
Ein leerer Wert gilt als nicht gesetzt.

Mit diesen Standardwerten geht ein Gespräch, das nur getippten Text enthält, als `internal` an
das Gateway: Jede Route dieser Klasse oder höher erhält ihn, auch die eines externen Anbieters.
Bei eingeschalteter Websuche kann getippter Text außerdem in eine Suchanfrage gelangen.
Personen dürfen dann nichts eingeben, was über `internal` liegt, oder der Betreiber setzt
`WORK_TEXT_DATA_CLASS` höher. Nach einem Hochladen oder neben einem Postfach ist die Anfrage
`professional_secret`, und eine Route mit der Standardklasse `internal` antwortet mit `403`
und `class_exceeded`. Der Betreiber hat dann zwei Wege:

- Er gibt der Route diese Klasse: im Overlay mit `model_info.papaia_max_class:
  professional_secret` für `papaia-chat`, oder für alle Aliasse mit
  `PAPAIA_MODEL_MAX_CLASS=professional_secret` in der Root-`.env`, danach `papaia-ctl start`.
  Das darf nur für ein Modell geschehen, das solche Daten erhalten darf, etwa ein Modell
  innerhalb der Installation.
- Laden Personen nichts über einer niedrigeren Klasse hoch und steht in der Post nichts
  darüber, senkt er stattdessen `WORK_FILE_DATA_CLASS` und `WORK_MAIL_DATA_CLASS` auf diese
  Klasse, danach `papaia-ctl start`. Hebt ein Werkzeugergebnis ein Gespräch über die Route,
  lehnt das Gateway dessen Anfragen weiter mit `class_exceeded` ab. Ebenso die eines Gesprächs
  aus der Zeit vor papaia-work 0.6.0, solange `WORK_INPUT_DATA_CLASS` nicht gesetzt ist: Es
  zählt als `professional_secret`.

`papaia-ctl start` und `papaia-ctl doctor model_gateway_classes` beurteilen den Arbeitsplatz
nach der höchsten Klasse, die sich aus den Einstellungen ergibt, höchstens nach
seiner Obergrenze: Sie nennen eine Route, die ablehnt, was die Einstellungen eine Anfrage
nennen lassen, und schweigen, sobald Einstellungen oder Routen passen. Ein Wert außerhalb der
Skala lässt die Prüfung fehlschlagen.

### Weitere Modelle für den Arbeitsplatz

Ohne weitere Einstellung bietet der Arbeitsplatz das Modell hinter `papaia-chat` an. Bis
Release 1.15.0 gehörte auch `papaia-structured` dazu, und Personen können es gewählt haben. Ab
papaia-work 0.6.0 gilt eine solche Wahl als keine: Die Unterhaltung läuft mit dem Standardmodell
weiter. Ein älteres papaia-work lehnt sie ab: Eine damit geführte Unterhaltung nimmt keine
Nachricht mehr an, und wer es als Standardmodell gewählt hat, kann auf der Startseite keine
Unterhaltung mehr beginnen. Sollen Personen es weiterhin wählen können, nennen Sie
`papaia-structured` hier. Ein weiteres Modell tragen Sie im Overlay
`$PAPAIA_CONFIG_DIR/overlay/ai/litellm/config.yaml` unter einem Namen ein, der mit `papaia-`
beginnt, nennen den Namen in `$PAPAIA_CONFIG_DIR/infra/work/.env` und führen `papaia-ctl start`
aus:

```
WORK_EXTRA_MODELS=papaia-large
```

Mehrere Namen trennen Sie durch Kommas. `start` nimmt sie in den Schlüssel des Arbeitsplatzes
auf; Personen können sie dann wählen. Ein nicht genanntes Modell steht nicht auf dem Schlüssel:
Der Arbeitsplatz zeigt es nicht an, und das Gateway lehnt es mit `403` ab. Die Einstellung
bleibt beim Upgrade erhalten.

- **Name.** `papaia-`, danach 1 bis 40 Kleinbuchstaben, Ziffern oder Bindestriche. Er muss ein
  Chat-Modell der gerenderten Konfiguration sein (Overlay oder ein von LocalAI geliefertes
  Modell); ein in der Admin-Oberfläche von LiteLLM angelegtes Modell zählt nicht. Jeder andere
  Name lässt `start` abbrechen, bevor etwas gerendert oder gestartet wird.
- **Datenklasse.** Es gilt die Klasse der Route (oben). Eine Anfrage oberhalb dieser Klasse
  lehnt das Gateway mit `class_exceeded` ab, und der Arbeitsplatz bietet das Modell für ein
  solches Gespräch nicht an. Nennt eine Anfrage keine Klasse, gilt `professional_secret`.
  Ein Modell, dessen Route unter der Klasse dessen liegt, was eine Person eingibt, lässt sich
  gar nicht wählen: Diese Klasse ist `WORK_TEXT_DATA_CLASS`, bei einem papaia-work vor 0.6.0
  `WORK_INPUT_DATA_CLASS`, das ohne Angabe `professional_secret` ist.
- **Werkzeuge.** Der Arbeitsplatz erfährt nicht, welche Fähigkeiten ein weiteres Modell hat,
  und schickt ihm dieselben Werkzeuge wie `papaia-chat`. Nennen Sie nur Modelle, die
  Werkzeugaufrufe beherrschen.
- **Vorgabe.** Ein neues Gespräch beginnt weiter mit `papaia-chat`; `WORK_DEFAULT_MODEL` kann
  stattdessen ein weiteres Modell nennen. Ist `WORK_MODELS` gesetzt, muss die Liste auch die
  weiteren Modelle nennen, sonst bietet der Arbeitsplatz sie nicht an; `start` und `doctor`
  warnen dann.
- **Verschwundenes Modell.** Fehlt ein genanntes Modell später (aus dem Overlay entfernt oder
  mit seinem Add-on oder Download weggefallen), meldet `papaia-ctl doctor
  model_gateway_classes` das als Warnung, und der nächste `start` bricht ab, bis der Name aus
  `WORK_EXTRA_MODELS` entfernt ist. `upgrade` prüft die Namen gegen die Gateway-Konfiguration
  des Zielreleases und bricht ab, bevor etwas gesichert oder angehalten wird; stehen
  Migrationen an, warnt es nur.

### Ablehnung am Modell-Gateway

Das Gateway prüft jede Modellanfrage eines Moduls ein zweites Mal, bevor sie ein Modell
erreicht. Ein Modul nennt die Klasse einer Anfrage im Kopf `x-papaia-data-class`; ohne den
Kopf gilt die Klasse, die das Modul für den Alias angegeben hat, und ohne solche Angabe die
höchste Klasse (`professional_secret`). Das Gateway lehnt ab:

| Fall | Antwort |
|---|---|
| Klasse der Anfrage über der Klasse der Route oder über der angegebenen Klasse des Moduls | `403`, `class_exceeded` |
| Kopf ungültig (leer, Liste, zu lang, nicht ASCII, Steuerzeichen, nicht auf der Skala) | `400`, `invalid_data_class` |
| Routendatei fehlt, ist unlesbar oder nennt den Modellnamen nicht | `503`, `route_class_unknown` |
| Die Anfrage bestimmt ihr Routing selbst (Felder unten) | `400`, `routing_field_refused` |

Wohin eine Anfrage geht, legt allein die Konfiguration fest. Ein Body mit `fallbacks`,
`context_window_fallbacks`, `content_policy_fallbacks`, `context_window_fallback_dict`,
`silent_model`, `router_settings_override`, `user_config`, `model_list`, `api_base`, `base_url`,
`custom_llm_provider`, `specific_deployment`, `deployment_id`, `model_id`, `aws_region_name`,
`region_name`, `watsonx_region_name`, `watsonx_region`, `azure`, `use_litellm_proxy`, `text_completion`, `prompt_id`,
`litellm_credential_name`, `backend`, `extra_headers`, `organization`, `api_key`, `headers` oder
`provider_specific_header` wird abgelehnt, unabhängig vom Wert. Die Groß- und Kleinschreibung zählt
dabei nicht; das Modell steht nur im Feld `model`, und `extra_body` muss ein Objekt sein, das weder
ein Modell noch eines dieser Felder nennt. Auch die Query der URL nennt weder `model` noch eines
dieser Felder.
Router-Einstellungen, die an einem Schlüssel oder Team gespeichert sind, gehören nicht zum
Body und führen nicht zur Ablehnung.

Bei aktivem Not-Halt kommt zuerst `platform_halt`. Die Antwort trägt den Fehlercode im Kopf
`x-papaia-error-code` und die Korrelationskennung in `x-papaia-correlation-id`. Anfragen
mit dem Hauptschlüssel (Chat) werden nicht geprüft.

Jede Ablehnung ist eine Zeile `papaia.audit/1` in
`$PAPAIA_CONFIG_DIR/audit/outbox/litellm.jsonl` (Zähler in `litellm.seq` daneben): Modul,
Alias, Klasse der Anfrage, Fehlercode und Korrelationskennung, nie Inhalt oder Schlüssel.
`papaia-ctl start` legt beide Dateien an, dazu die Quarantäne `litellm.quarantine.jsonl`;
Docker darf sie nicht anlegen. Das Gateway liefert die Zeilen als Audit-Quelle `litellm` an
`papaia-audit`, mit dem Client-Zertifikat, das `start` für das Profil `litellm` ausstellt
(erneuern: `papaia-ctl audit cert litellm`); eine Zeile verlässt die Datei erst, wenn
`papaia-audit` sie bestätigt hat. Eine Zeile, die `papaia-audit` als ungültig ablehnt, kommt
in die Quarantäne; eine Markerzeile übernimmt ihre `source_seq`, und
`papaia-ctl doctor audit_outbox` warnt. Ein Format, das `papaia-audit` noch nicht kennt, ein
laufendes Upgrade, drei Quarantänen innerhalb einer Stunde und eine volle Quarantäne halten
die Zeilen stattdessen an. Sie warten auch, wenn `papaia-audit` unter ihrer Nummer schon ein
anderes Ereignis gespeichert hat ([§S-11](stoerungen.md#s-11-audit-zeilen-einer-quelle-werden-abgelehnt)). Bis 1.11 schrieb das Gateway für einen Schlüssel ohne Alias Zeilen
ohne Akteur, die `papaia-audit` ablehnt; nach dem Upgrade auf 1.12.0 kommen sie alle in die
Quarantäne, als Altzeilen markiert und ohne für die drei je Stunde zu zählen, und die
Zeilen dahinter folgen. `papaia-ctl audit quarantine --source=litellm` zeigt die Einträge;
`--archive` legt erledigte Einträge ab, `--resume` lässt nach einem Halt wegen dreier
Quarantänen die nächsten sofort durch (Einzelheiten:
[docs/audit.md](../../audit.md#rows-papaia-audit-refuses)). Läuft das Gateway in
einer verteilten Installation nicht auf dem Controller, bleiben die Zeilen in der Datei
seines Knotens.

Modulschlüssel erreichen nur noch die Chat- und Embedding-Routen und die Modellliste; jede
andere Route des Gateways antwortet `403`. Der erste `papaia-ctl start` nach dem Update
ersetzt deshalb jeden Modulschlüssel einmal.

Eine geänderte Klasse (oder Konfiguration) gilt am laufenden Gateway erst nach dessen
Neustart, zum Beispiel mit `docker compose restart litellm` im Projekt der Installation.

## Textextraktion für den Arbeitsplatz

Der Arbeitsplatz nimmt Dokumente und Bilder an. Sein Backend liest keine fremde Datei selbst,
sondern gibt sie an `papaia-extract` und bekommt den Text zurück (Vertrag, Grenzen und
Fehlercodes: [docs/extraction.md](../../extraction.md), Entscheidung:
[ADR 0050](../../adr/0050-extract-document-text-for-the-workplace-with-tika-behind-a-gate.md)).

- **Mit jedem Arbeitsplatz, auch ohne `rag`.** `papaia-extract` und der Apache-Tika-Server
  (Image `-full` mit Tesseract, Deutsch und Englisch) gehören zum Profil `work`. Sind `work`
  und `rag` an, läuft Tika einmal für beide.
- **Eigenes internes Netz** `papaia-extract-net` mit dem Backend des Arbeitsplatzes,
  `papaia-extract` und Tika: kein Weg nach außen, kein veröffentlichter Port, kein Modul darf
  den Dienst anbinden.
- **Grenzen je Datei:** 20 MiB, 500 Seiten, davon 50 per OCR (Scans), zwei Dateien
  gleichzeitig. Die ersten drei stellt die Wurzel-`.env` ein (`EXTRACT_MAX_BYTES`,
  `EXTRACT_MAX_PAGES`, `EXTRACT_MAX_OCR_PAGES`). Nach der Antwort bleibt nichts gespeichert;
  Dateinamen und Inhalte werden nicht protokolliert.
- **Speicher:** Tika braucht etwa 0,9 GB im Leerlauf und bis etwa 2 GB beim Lesen von Scans,
  begrenzt auf `QI_TIKA_MEM_LIMIT` (6 GB). Das Image belegt 2,1 GB.
- **Prüfung:** `papaia-ctl doctor extract` meldet einen Fehler, wenn einer der beiden Dienste
  fehlt, nicht gesund ist oder in einem Netz mit Weg nach außen hängt.
- **`papaia-ctl stop --profiles=rag`** stoppt auch den gemeinsamen Tika-Server bis zum
  nächsten `papaia-ctl start`; der Arbeitsplatz nimmt so lange nur Textdateien an.

## Code-Sandbox

Personen des Arbeitsplatzes lassen das Modell mit ausgeführtem Code rechnen und Daten
auswerten: der Code läuft in einem Container des Kerns, die Person sieht die Ausgabe und lädt
erzeugte Dateien herunter. Einzelheiten, Grenzen und Werkzeuge:
[docs/sandbox.md](../../sandbox.md), Entscheidung:
[ADR 0061](../../adr/0061-run-model-written-code-in-a-sandbox-without-privileges.md).

- **Aus, bis der Betreiber sie einschaltet:** `papaia-ctl setup --sandbox`, danach
  `papaia-ctl start`. Freigabe wie bei jedem Werkzeugserver:
  `papaia-ctl pairing approve --client=papaia-work --audience=mcp-sandbox --effects=rx`,
  dann genehmigt ein Arbeitsplatz-Admin den Server `sandbox.code`.
- **Ohne Privilegien:** kein Docker-Socket, kein privilegierter Container, keine Capability.
  Die Ausführungscontainer haben kein Netz, keine Geheimnisse und keine Konfiguration; Zeit,
  Speicher, Prozesse und Dateigrößen sind begrenzt.
- **Was nicht geschützt ist:** eine Lücke im Linux-Kern, den Sandbox und Host teilen, und
  Seitenkanäle des Prozessors. Wer mehr braucht, betreibt den Ausführungsdienst mit einer
  Laufzeit wie gVisor oder Kata (nicht vom Projekt getestet).
- **Netz nur auf Wunsch:** `SANDBOX_NETWORK_ALLOW` (Wurzel-`.env`) nennt Hosts; dann fragt
  der Arbeitsplatz vor jedem Aufruf mit Netz nach, und der Verkehr geht nur über
  `papaia-egress`. Die Freigabe braucht dafür die Wirkungen `rwx`.
- **Dateien** liegen nur im Arbeitsspeicher, je Person und Gespräch getrennt, und
  verschwinden nach vier Stunden ohne Nutzung oder bei einem Neustart.
- **Dokumente:** der Server erstellt außerdem PDF-, Word- und Excel-Dateien und vergleicht zwei
  Dokumente (PDF, Word, Text). Ein Scan ohne Textebene lässt sich nicht vergleichen; Kopf- und
  Fußzeilen einer Word-Datei werden nicht verglichen.
- **Dokumentvorlagen der Installation** legt der Betreiber als `<id>.docx`, `<id>.xlsx` oder
  `<id>.pdf` (Briefpapier) unter `$PAPAIA_CONFIG_DIR/sandbox/templates/` ab, für alle lesbar;
  eine `<id>.yaml` daneben nennt Titel und Beschreibung. Jede Person mit diesem Server kann
  jede Vorlage nutzen. Platzhalter und Grenzen: [docs/sandbox.md](../../sandbox.md). Die
  „Vorlagen für den Arbeitsplatz" unten sind etwas anderes (Assistenten).
- **Größe:** je Ausführungscontainer bis zu `SANDBOX_MEMORY_MB` (1024) Arbeitsspeicher, in der
  Vorgabe zwei Container (`SANDBOX_EXECUTORS`); das Image belegt rund 500 MB.

## Vorlagen für den Arbeitsplatz

Eine Vorlage ist ein vorbereiteter Assistent: Anweisungen, eine Auswahl von Werkzeugen und ein
Modell. Add-ons bringen Vorlagen mit; eigene legt der Betreiber ab, eine Datei je Vorlage unter
`$PAPAIA_CONFIG_DIR/overlay/platform/presets/`:

```yaml
# overlay/platform/presets/protokoll.yaml
id: operator.protokoll            # eigene Vorlagen beginnen mit "operator."
version: "1"                      # jede Änderung gilt als neue Version
title: {de: "Protokoll"}
description: {de: "Fasst Notizen als Protokoll zusammen."}
instructions:
  de: |
    Fasse die Notizen als Protokoll mit Beschlüssen und Aufgaben zusammen.
tools: []                         # ids von Katalogeinträgen der Art mcp
```

```sh
papaia-ctl catalog render        # oder papaia-ctl start
```

- Die vollständigen Felder und Grenzen stehen in
  [architecture.md](../../architecture.md#workplace-presets-platformpresetsjson).
- Eine fehlerhafte Vorlage, eine doppelte id oder ein Werkzeug, das weder ein installiertes
  Add-on noch ein eingeschaltetes Modul anbietet, hält weder `setup` noch `start` an: Die
  Vorlage wird mit einer Warnung weggelassen. `catalog render` endet dann mit Status 3.
- `addon install` und `addon upgrade` lehnen ein Add-on mit einer solchen Vorlage ab.
- Der Arbeitsplatz bietet eine neue Vorlage erst an, wenn seine Verwaltung sie freischaltet.
  Den neuen Inhalt einer freigeschalteten Vorlage, aus einer eigenen Datei wie aus einem
  Add-on-Update, übernimmt er erst, wenn die Verwaltung die neue Version annimmt.
- Wer eine Vorlage sieht, entscheidet die Verwaltung des Arbeitsplatzes; eine Vorlage gibt
  keine Rechte.

## RAG-System: Netze, Schlüssel und Datenklassen

Das Profil `rag` trennt seine Dienste so (Einzelheiten in [docs/rag.md](../../rag.md),
Entscheidung in [ADR 0048](../../adr/0048-separate-the-rag-system-by-network-key-and-route-class.md)):

- **Textextraktion ohne Weg nach außen.** Tika und, mit `setup --rag-docling`, docling-serve
  liegen mit Ingester und Suchserver im internen Netz `papaia-rag-extract-net`. Sie erreichen
  nichts außerhalb des Hosts; Tika liest zusätzlich Dateien für den Arbeitsplatz und liegt
  dafür auch in dessen internem Netz (siehe
  [Textextraktion für den Arbeitsplatz](#textextraktion-für-den-arbeitsplatz)). `papaia-ctl doctor rag`
  meldet einen Fehler, wenn ein Extraktor in einem Netz mit Weg nach außen hängt.
- **Kein Weg nach außen für Qdrant, Suchserver, Ingester und Brücken.** Qdrant, `qdrant-mcp`,
  `qdrant-mcp-tls`, der Ingester und `qdrant-ingest-tls` liegen im internen Netz `papaia-rag-net`. Nur die Dienste,
  die das Profil aufrufen oder die es aufruft (Keycloak, LiteLLM, LibreChat, Manager,
  Mein Bereich, Rand-Proxy, Link-Gateway), treten diesem Netz über den erzeugten Override
  `docker-compose.rag-net.override.yml` bei. `doctor rag` meldet einen Fehler, wenn einer der
  vier Dienste in einem Netz mit Weg nach außen hängt. Ausnahmen, mit Warnung: direkter
  Portzugriff (`no_proxy`) für Qdrant und Ingester, ein externer Anmeldedienst für Suchserver
  und Ingester.
- **Weg vom Arbeitsplatz.** Sind `rag` und `work` an, legt der Override das interne Netz
  `<project>-papaia-rag-work` an. Darin liegen nur `papaia-work-bff`, `qdrant-mcp-tls` und
  `qdrant-ingest-tls`: Der Arbeitsplatz ruft die Adressen aus dem Katalog
  (`https://qdrant-mcp-tls:8443/mcp`, `https://qdrant-ingest-tls:8443/mcp`) mit dem Token der
  Person und prüft das Zertifikat gegen die Plattform-CA. Er tritt `papaia-rag-net` nicht bei;
  über das neue Netz sind weder Qdrant noch der unverschlüsselte Port des Ingesters offen. Über die Brücke
  des Ingesters antworten auch dessen REST-API (`/v1`, mit eigenem festen Token, das der
  Arbeitsplatz nicht hat) und `/health`. `papaia-ctl doctor rag` nennt den Weg und warnt,
  solange ein Teil nicht in dem Netz hängt. Mit Adresspool belegt das Netz einen Block
  zusätzlich ([Netze](netz.md)).
- **Quellen des Ingesters nur über papaia-egress.** Der Ingester erreicht seine Quellen allein
  über den Ausgang `papaia-egress` (Quelle `papaia-rag`). Erlaubt sind die Hosts, die der
  Einlese-Katalog nennt (bei SFTP, SMB, FTP und IMAP Host und Port der Quelle: 22, 445, 21,
  993 bzw. 143 mit STARTTLS), und `RAG_INGEST_EGRESS_ALLOW` (`host:port,…`, ein Bereich als
  `host:erster-letzter` mit höchstens 64 Ports) der Wurzel-`.env`.
  Nach dem Anlegen oder Ändern einer Quelle im Manager einmal ausführen:

  ```bash
  papaia-ctl rag egress
  ```

  (`start` tut es auch). Bis dahin schlägt ein Lauf mit dem Fehler
  `egress_refused: not_allowed <host>:<port>: …` fehl; papaia-manager zeigt ihn beim Lauf mit
  diesem Schritt an, und der Ausgang schreibt eine Audit-Zeile `not_allowed` mit Host und Port.
  Eine nicht freigegebene interne Adresse meldet `egress_refused: blocked_address` (nächster
  Punkt).
- **Quelle im Firmennetz (Regelfall: Nextcloud im LAN).** Interne Adressen (RFC 1918 usw.)
  lehnt der Ausgang ab, bis der Betreiber die Adresse freigibt. Eintrag in
  `$PAPAIA_CONFIG_DIR/security/egress-internal-targets.yaml`, danach `papaia-ctl rag egress`:

  ```yaml
  - name: nextcloud-lan
    ranges: [192.168.10.20/32]
    addons: [papaia-rag]
  ```

  Nur die eine Adresse freigeben, nicht das ganze LAN. Bereiche im Adresspool des Stacks
  (`PAPAIA_SUBNET_POOL`) werden abgelehnt.
- **Nur Tunnel.** Der Ausgang tunnelt nur (`CONNECT`), und ein Tunnel trägt jedes
  TCP-Protokoll. WebDAV, S3, Azure Blob, Google Drive, SharePoint, OneDrive und http erreicht
  der Ingester über https. **SFTP, FTP, SMB und IMAP** gehen ebenfalls durch den Ausgang: der
  Ingester (ab qdrant-ingest 1.4.0) baut den Tunnel selbst auf, bei IMAP mit TLS Ende zu Ende
  im Tunnel (ADR 0048, Entscheidung 23). Ein Dateiserver im LAN braucht seine Adresse
  freigegeben wie die Nextcloud oben:

  ```yaml
  - name: fileserver-lan
    ranges: [192.168.10.30/32]
    addons: [papaia-rag]
  ```

  Den Server mit vollem Namen (`fs01.firma.local`) oder Adresse eintragen, nicht mit
  NetBIOS-Namen (`FS01`): ein Name aus einem Teil gilt der Erlaubnisliste als Dienstname des
  Stacks und wird abgelehnt (`doctor rag` nennt ihn).
- **FTP im Passivmodus** öffnet Datenverbindungen zu Ports, die der Server ansagt. Den
  Passivbereich des Servers auf höchstens 64 Ports begrenzen und eintragen:
  `RAG_INGEST_EGRESS_ALLOW=ftp.firma.local:50000-50031`. `doctor rag` nennt eine FTP-Quelle
  ohne diesen Eintrag.
- **Reines http** kommt nicht durch den Ausgang: entweder dieselben Dateien über https
  anbinden oder `RAG_INGEST_DIRECT_ROUTE=true` in die Wurzel-`.env` setzen und `start`
  ausführen. Dann hat der Ingester einen eigenen Weg nach außen; `doctor rag` warnt, solange
  das gilt, und nennt ohne die Einstellung jede Quelle des Katalogs, die nicht durch den
  Ausgang kommt.
- **Reranking über das Gateway.** Mit `PAPAIA_DEFAULT_RERANK_MODEL=bge-reranker-v2-m3` (Wurzel-`.env`,
  mehrsprachig, lokal über LocalAI, Download etwa 440 MB) ordnet ein Reranker die Treffer der
  Textsuche neu. `setup --local-ai` trägt ihn ein, solange die Variable leer ist;
  `--no-local-ai` nimmt ihn wieder heraus, ein selbst gewählter Reranker bleibt. Der Suchserver ruft `papaia-rerank` mit seinem Modulschlüssel und nennt die
  Datenklasse der Sammlung; liegt sie über der Klasse der Reranker-Route, lehnt das Gateway
  ab (`class_exceeded`, Audit-Zeile), und die Suche antwortet in ihrer eigenen Reihenfolge.
  Ein gehosteter Reranker mit `public` sieht so nie interne oder vertrauliche Texte. Auch
  der lokale Reranker beginnt wie jede Route bei `internal` (ADR 0031: Klassen darüber setzt
  nur der Betreiber); vertrauliche Sammlungen werden erst gererankt, wenn der Betreiber
  `papaia-rerank` im Overlay auf `confidential` hebt (`model_info.papaia_max_class`) oder
  `PAPAIA_MODEL_MAX_CLASS` setzt.
- **Ingester am Verbindungsregister.** Laufen `rag` und `connect` auf dem Host und führt das
  Namensregister `svc-rag-ingest`, liegen Ingester und Register in einem eigenen internen
  Netz; der Ingester erhält Client-Zertifikat der Plattform-PKI, CA-Datei und Adressen von
  Register und Token-Endpunkt. Quellen können dann `${connect:<Konto>}` statt eines
  gespeicherten Geheimnisses nennen.
- **Text eigener Dokumente.** Lädt eine Person in Mein Bereich eine PDF- oder DOCX-Datei
  hoch, zieht der Suchserver den Text über Tika heraus (`RBAC_EXTRACT_URL`, höchstens 20 MiB
  je Datei, `RBAC_EXTRACT_MAX_BYTES`; Fidonis/papaia-me#101). Mein Bereich selbst bekommt
  weder Extraktion noch ein neues Netz. Der angeheftete Suchserver 0.8.0 nimmt Dateien an
  (Fidonis/papaia#864).
- **Eigene Schlüssel am Modell-Gateway.** Suchserver und Ingester betten mit den
  Modulschlüsseln `papaia-rag-search` und `papaia-rag-ingest` ein, nicht mehr mit dem
  Hauptschlüssel. `papaia-ctl start` ersetzt beim ersten Start nach dem Upgrade den alten Wert
  in `ai/rag/.env` und startet beide Dienste neu; `doctor rag` warnt, solange noch der
  Hauptschlüssel eingetragen ist. Die Schlüssel umfassen nur Embedding-Routen der
  Gateway-Konfiguration (Aliase, LocalAI-Modelle, Overlay). Ein Embedding-Modell, das nur in
  der Admin-Oberfläche von LiteLLM angelegt ist, steht auf keinem Schlüssel; die Sammlungen
  dieses Modells werden dann weder durchsucht noch befüllt. `doctor rag` meldet dafür einen
  Fehler und nennt Modell und Sammlungen. `papaia-ctl upgrade` hält ab 1.15 nur dann vor jeder
  Änderung an, wenn erst das Upgrade die Route wegnähme: Die installierte Gateway-Konfiguration
  führt das Modell als Embedding-Route, die des Ziels nicht. Hatte das Modell schon vorher keine
  Route, warnt es mit Modell, Sammlungen und Reparaturweg und läuft weiter; `doctor rag` meldet
  den Fehler, bis die Route da ist. Ist der Stand vor dem Upgrade unbekannt (installierte
  Gateway-Konfiguration nicht lesbar, oder die RAG-Dienste halten noch den Hauptschlüssel),
  hält es ebenfalls an; `papaia-ctl start` klärt beides, danach das Upgrade wiederholen.
  Halten die Dienste noch den Hauptschlüssel, die Overlay-Einträge **vor** diesem `start`
  anlegen: Er ersetzt den Schlüssel durch Modulschlüssel; ein Modell ohne Eintrag, das bisher
  über den Hauptschlüssel lief, wird danach nicht mehr erreicht, und das wiederholte Upgrade
  warnt nur noch. Solange Migrationen des Core fällig sind, warnt es nur.
  Das Upgrade von 1.14 prüft das noch nicht, es zeigt nur den Hinweis des
  Änderungsmanifests. **Vor dem Upgrade von 1.14 prüfen:** Ein Overlay-Eintrag unter eigenem
  Namen auf einem Modellserver im Stack braucht `model_info.mode: embedding`. Ein Modell der
  Admin-Oberfläche auf einem Server außerhalb des Stacks kommt erst nach dem Upgrade ins
  Overlay (unter demselben Namen, mit `model_info.mode: embedding`, per `https` oder, bei
  einer privaten IP-Adresse im LAN, per `http` mit Routenklasse höchstens `internal`, und in
  `PAPAIA_MODEL_TRUSTED_ENDPOINTS` deklariert), denn 1.14 lehnt einen solchen Eintrag ab;
  danach `papaia-ctl start` und `doctor rag`. Ein Job, der noch nie lief, wird nicht erfasst.
  In einer verteilten Installation vergleicht `doctor rag` nur, wenn auf dem Host des
  Suchservers auch die gerenderte Gateway-Konfiguration liegt. Läuft der Suchserver auf einem
  anderen Node als dem Controller und LiteLLM woanders, wird ohne Hinweis nicht verglichen:
  dann die Modelle von Hand prüfen.
  Beispiel und Grenzen: [docs/rag.md](../../rag.md#embedding-models-at-the-upgrade).
- **Routenklasse des Chats.** Der Chat gibt dem Suchserver im Kopf `X-Papaia-Route-Class` die
  niedrigste Klasse aller Modellrouten mit. Eine gehostete Route mit `public` senkt die Klasse
  für den ganzen Chat: Er findet dann nur noch Sammlungen der Klasse `public`. Der Betreiber
  kann den Kopf im Overlay `overlay/ai/librechat/librechat.yaml` setzen; liegt der Wert über
  der berechneten Klasse, warnen Render und `doctor rag`, denn dann lesen alle Modelle des
  Chats Sammlungen bis zu dieser Klasse. Das gilt gleich für den Suchserver eines Add-ons
  (`qdrant`, `qdrant-connect`): Sein Eintrag im Chat heißt nicht `Qdrant`, sondern
  `mcp-qdrant`, und unter diesem Namen setzt ihn auch das Overlay. `doctor rag` meldet die
  Klasse dann auch ohne das Profil `rag`, solange der Chat an ist. Ein Suchserver vor qdrant-mcp-rbac 0.7.0 liest den
  Kopf nicht.
- **Websuche.** Laufen Websuche oder Scraper des Chats (Profil `librechat-websearch`) neben
  einer Routenklasse über `public`, warnt `doctor rag`. Ein neuer Chat hält beides getrennt
  (Fidonis/papaia#862): Ein Model-Spec, der den Suchserver nennt (`Qdrant`, beim Add-on
  `mcp-qdrant`), selbst oder über `chat.default_mcp_servers`, bekommt dann keine Websuche und keinen Scraper aus den Vorgaben
  der Installation; ohne den Kopf gilt die Standardklasse `internal` des Suchservers, also
  ebenso. Setzt ein Model-Spec `webSearch: true` oder nennt er `FirecrawlMCP` selbst, bleiben
  beide, und die Warnung bleibt. Das ist eine Vorauswahl, keine Sperre: Im Chat lässt sich die
  Websuche wieder einschalten.
- **Eigene Sammlung je Person.** Ab qdrant-mcp-rbac 0.7.0 bettet der Suchserver die eigenen
  Dokumente einer Person mit der Klasse `personal` ein. Eine neue Sammlung merkt sich den
  Namen des Modells hinter `papaia-embed`, damit ein späterer Wechsel des Standardmodells
  keine Vektoren zweier Modelle mischt; bestehende Sammlungen behalten `papaia-embed`. Ab
  diesem gepinnten Release nennen `papaia-ctl start` und `doctor model_gateway_classes` die
  Routen des Modells und von `papaia-embed`, solange ihre Klasse unter `personal` liegt; der
  Betreiber hebt sie am Modell im Overlay (`model_info.papaia_max_class: personal`), nur wenn
  das Modell in der Installation bleibt. Ein Eintrag im Overlay ersetzt den erzeugten, er muss
  deshalb auch dessen `litellm_params` nennen. Ist nur `papaia-embed` angehoben, bleibt es bei
  diesem Namen. Ein Modell, das eine Sammlung sich gemerkt hat, bleibt im Modell-Gateway,
  solange es die Sammlung gibt (`docs/rag.md`).
- **Wissenskarte je Sammlung.** Mit eingeschalteter Wissenskarte erhält jede Sammlung, die
  der Ingest-Katalog nennt, einen Eintrag `rag.<sammlung>` neben `rag.qdrant`, mit den Jobs
  und Zeitplänen, die sie auffrischen. Rollen und Datenklasse liegen in Qdrant. Der Render
  liest sie nicht dort, sondern aus `platform/rag-collections.json`, die papaia-manager
  stündlich und nach einer Änderung von Rechten oder Datenklasse schreibt
  (`docs/knowledge-map.md`). Der Render hält in `knowledge-map/lints.yaml` fest, was er
  daraus übernommen hat; weichen Klasse, Rollen oder der Tag eines letzten Laufs davon ab und
  läuft die Wissenskarte, stößt der Manager ein neues Rendern an. Eine angehaltene Karte
  startet er nicht. Mit einer aktuellen Datei nennt der Eintrag die Datenklasse
  (`data_class`), ist für `qdrant-admin` und die lesenden Rollen sichtbar und nennt den
  letzten erfolgreichen Ingest-Lauf, Stand des letzten Renders. Fehlt die Datei, ist sie
  älter als 7 Tage oder unbrauchbar, bleibt der Eintrag nur für `qdrant-admin` sichtbar und
  nennt keine Datenklasse; `doctor rag` sagt das. Ein eigener Eintrag des Betreibers mit
  derselben Kennung (der Manager speichert dort einen Entwurf) behält seine Texte;
  Zugriffsweg, Rollen, Datenklasse und Vorschlag bleiben abgeleitet. Nennt sein Zugriffsweg
  eine andere Sammlung als die, die jetzt unter der Kennung steht (umbenannt, ersetzt oder
  ein zweiter Name mit derselben Kennung), bleibt er nur für `qdrant-admin` sichtbar. Ein
  Eintrag in `overrides.yaml` hängt allein an der Kennung; er ist zu entfernen, wenn die
  Sammlung darunter ersetzt wird.
- **Rollen eines Eintrags.** `required_roles` ist eine Liste von Rollennamen, am Eintrag und
  am Zugriffsweg. Ein einzelner Rollenname als Text gilt als diese eine Rolle. Jeden anderen
  Wert meldet der Render, am Terminal und unter `warnings` in `knowledge-map/lints.yaml`,
  und der Eintrag oder Zugriffsweg bleibt beschränkt (`docs/knowledge-map.md`). Das gilt auch
  für ein `required_roles:` ohne Wert; nur an einem Eintrag in `overrides.yaml` ändert es die
  Rollen nicht.
- **Routing-Telemetrie bei Berufsgeheimnis.** Die Wissenskarte hält ihre Routing-Telemetrie
  30 Tage (`KM_TELEMETRY_RETENTION_DAYS`). Steht in der Wurzel-`.env`
  `PAPAIA_PROFESSIONAL_SECRECY=true`, ist die Vorgabe ab dem nächsten `papaia-ctl start` 0:
  keine Telemetrie, damit auch keine Vorschläge und keine Liste unbeantworteter Fragen. Ein
  gesetztes `KM_TELEMETRY_RETENTION_DAYS` gilt immer. Die 0 löscht nichts: ältere
  Aufzeichnungen bleiben im Volume `knowledge-map-telemetry`, bis der Betreiber sie löscht
  (`docs/knowledge-map.md`). `knowledge-map/lints.yaml` nennt unter `telemetry` den Wert und
  seinen Grund.
- **Wissenskarte ohne Fragetexte.** `KM_LEARNING_MODE` ist als Vorgabe `off` statt
  `aggregate`, weil die Maskierung keine Namen erfasst. Wo weder `ai/knowledge-map/.env` noch
  die Wurzel-`.env` einen Wert setzt, wechselt der Modus mit dem Update. Häufigkeiten,
  Rückmeldungen und die Vorschläge ohne Text (führende Quelle, Beschreibung eines Servers)
  bleiben. Die Vorschläge für Beispielfragen, Abgrenzungen und Testfragen sowie die Liste
  unbeantworteter Fragen erhalten keine neuen Fragetexte. Neue Aufzeichnungen tragen den
  vollen Zeitstempel statt nur den Tag und bleiben personenbezogen. Früher aufgezeichnete
  Texte bleiben bis zum Ende der Aufbewahrung (30 Tage) gespeichert und sichtbar; sofort
  löschen:
  `docker compose -p <COMPOSE_PROJECT_NAME> exec knowledge-map-mcp sh -c 'rm -f /telemetry/routing-*.jsonl'`.
  Sicherungen von vorher enthalten die Texte weiter. Wieder mit Texten:
  `KM_LEARNING_MODE=aggregate` setzen, dann `papaia-ctl start`.
- **Ausgelassene Listenpunkte.** Ein Eintrag in `overrides.yaml` ersetzt Listen ganz. Fehlt
  darin ein Punkt der Deklaration, meldet der Render das je Eintrag als Befund mit niedriger
  Stufe (`override_omits_declared`). Der Befund nennt die Punkte sowie Kennung und
  Fingerabdruck, mit denen der Betreiber den Stand unter `accepted_omissions` annimmt; er
  kehrt wieder, wenn sich die Deklaration der Liste ändert.
- **Eigene Dokumente in Mein Bereich.** Die Kopplung `papaia-me` -> `mcp-qdrant` hat genau
  die Wirkungen `r`, `w` und `d` und braucht als schreibende Kopplung die Freigabe wie
  andere. Die Stückliste führt sie seit Suite 1.15.0 (Fidonis/papaia-me#100).
- **Kopplung für Abläufe.** Die Stückliste führt seit Suite 1.15.0 `flow-engine` ->
  `mcp-qdrant` mit `r`, damit ein Ablauf als die delegierende Person in einer Sammlung sucht.
- **Kopplung mit dem Ingester von Hand.** Die Stückliste führt keine Kopplung mit
  `mcp-qdrant-ingest`: Der Ingester verlangt die Rolle `qdrant-ingest-operator`, und eine
  Stückliste kann keine Rollen nennen. Soll der Arbeitsplatz ihn aufrufen, geben Sie die
  Kopplung mit der Rolle frei, für Flow ebenso mit `--client=flow-engine`:

  ```sh
  papaia-ctl pairing approve --client=papaia-work --audience=mcp-qdrant-ingest --effects=r \
      --roles=qdrant-ingest-operator
  papaia-ctl start
  ```

  Sind beide gekoppelt, muss die Rolle in beiden stehen. Die Person braucht die Rolle selbst.
  Der Ingester prüft den aufrufenden Client nicht: `r` verhindert `trigger_reindex` nicht, dort
  entscheidet die Rolle der Person.
- **Freigegebene Aufrufer im Katalog.** Jeder Katalogeintrag mit einer Zielgruppe nennt in
  `azp` die Clients der bestätigten Kopplungen mit dieser Zielgruppe, deren beide Seiten
  installiert sind; eine selbst freigegebene schreibende Kopplung nur, solange
  `approvals.four_eyes` aus ist. Ein Manifest kann das Feld nicht setzen. `pairing approve`,
  `pairing revoke` und der Realm-Abgleich schreiben den Katalog neu, ein Modul sieht die
  Änderung also ohne Add-on-Befehl. Mit `sudo` (zweites Konto) folgt der Katalog beim
  nächsten `papaia-ctl start`. Flow fordert Lauf-Token nur für Einträge an, deren `azp`
  `flow-engine` nennt (Fidonis/papaia#880).
- **Wirkungen je Client am Suchserver.** Der Suchserver erhält dieselben Kopplungen als Datei
  `security/addon-azp/mcp-qdrant/azp-allowlist.json` (Ordner schreibgeschützt eingehängt,
  Austausch per Umbenennen). Ein Client darf dann nur die Wirkungen seiner Kopplung nutzen,
  `flow-engine` mit `r` also nur lesen. Der Chat steht fest mit `librechat=rwdm` in der
  Konfiguration, damit `qdrant-admin` im Chat verwalten kann; ein unbekannter Client liest
  nur. Der festgelegte Suchserver 0.8.0 liest Datei und Einstellungen
  (Fidonis/qdrant-mcp-rbac#127).
- **Ereignisse des Ingesters.** Der Kern stellt dem Ingester Adresse, Geheimnis, Quelle und
  CA für `document.added@1`, `document.updated@1` und `document.removed@1` in
  `ai/rag/.env` bereit; sein Katalogeintrag `qdrant.ingest` steht in
  `src/ai/rag/exposes.yaml` (Fidonis/papaia#868) und nennt die TLS-Brücke
  `https://qdrant-ingest-tls:8443/mcp` (siehe unten). Der Chat erreicht den Ingester weiter
  direkt über den Server, den der Kern aus diesem Eintrag erzeugt (`mcp-qdrant-ingest`); das Chat-Fragment
  des Profils nennt nur noch den Suchserver. Die Quelle ist
  `urn:papaia:addon:qdrant-ingest`, wie Flow sie aus dem Eintrag ableitet; eine andere
  Quelle lehnt Flow ab (Fidonis/papaia#882). Sobald der Versand gilt, tritt der Ingester
  dem internen Netz `papaia-flow-modules` bei, in dem Flows Empfänger `flow-link-in`
  lauscht (Override des Kerns für `papaia-flow`); App- und Ausgangsnetz von Flow bleiben
  ihm verschlossen.
- **TLS-Brücke vor dem Suchserver.** Flow schickt das Token der Person nur über TLS, der
  Suchserver hat aber keinen TLS-Port. Der Dienst `qdrant-mcp-tls` (HAProxy, dasselbe
  Abbild wie das Link-Gateway) beendet TLS mit einem Zertifikat der Plattform-PKI und reicht
  die Bytes an `qdrant-mcp:8000` weiter; er liest keine Anfrage und hält kein Token. Der
  Katalogeintrag `qdrant.collections` nennt `https://qdrant-mcp-tls:8443/mcp`, der Chat ruft
  den Suchserver weiter direkt auf. Mein Bereich vertraut der CA der Brücke über
  `personal-settings/module-ca/qdrant.collections.pem`. Die Brücke tritt dem Netz
  `${PAPAIA_PROJECT:-papaia}-papaia-flow-p-link` bei, auf dem Flows `provider-link` die Token
  sendet, nicht dem App-Netz von Flow, solange die Kopplung `flow-engine` -> `mcp-qdrant`
  gilt (Fidonis/papaia-flow#69). Nach `papaia-ctl pki renew`
  die Brücke neu starten, sie liest ihr Zertifikat nur beim Start (Fidonis/papaia#882).
- **TLS-Brücke vor dem Ingester.** Dieselbe Brücke gibt es für den Werkzeugserver des
  Ingesters: `qdrant-ingest-tls` reicht `https://qdrant-ingest-tls:8443/mcp` an
  `qdrant-ingest:8300` weiter, mit eigenem Zertifikat der Plattform-PKI. Der Katalogeintrag
  `qdrant.ingest` nennt diese Adresse, der Chat ruft den Ingester weiter direkt auf. Die
  Brücke tritt Flows Netz `papaia-flow-p-link` bei, solange die Kopplung `flow-engine` ->
  `mcp-qdrant-ingest` gilt (Fidonis/papaia#868). Erneuerung und Platzierung wie bei
  `qdrant-mcp-tls`.
- **Dokumente von anderen Modulen.** Mit dem Profil `manager` nennt der Katalog den Eintrag
  `rag.uploads` des Managers (Zielgruppe `papaia-manager-api`): ein anderes Modul, etwa ein
  Ablauf in Flow, legt ein Dokument in den Ordner eines Einlesejobs und stößt ihn an
  (Fidonis/papaia#881). Der Manager prüft jedes Token gegen
  `security/manager-api/azp-allowlist.json`; der Kern schreibt die Liste vor dem ersten
  Realm-Abgleich leer, danach mit den bestätigten Kopplungen (`flow-engine` mit `w` ergibt
  `write`). Diese Kopplung führt die Stückliste seit Suite 1.15.0.
  Der Katalog nennt `https://manager-tls:8443`: Der Manager hat keinen TLS-Port,
  darum läuft mit dem Profil `manager` die TLS-Brücke `manager-tls` davor (HAProxy,
  Zertifikat der Plattform-PKI, Fidonis/papaia#952). Sie liegt wie der Manager im Kernnetz
  und reicht den ganzen Port durch; die Seiten des Managers verlangen dort dieselbe
  Anmeldung wie sonst. Gilt eine Kopplung, tritt die Brücke dem Netz des Add-ons bei (bei
  Flow `papaia-flow-p-link`), der Manager selbst nicht mehr. Ein Add-on, das bisher
  `http://papaia-manager:8000` fest eingetragen hat, nimmt die Adresse aus dem Katalog.
  Zusätzlich gibt eine Verwalterin den Client je Job im Manager frei. Nach
  `papaia-ctl pki renew` die Brücke neu starten, sie liest ihr Zertifikat nur beim Start;
  mit `PAPAIA_PKI_MODE=external` liegt das Zertifikat unter
  `pki/external/core/manager-tls/`. Startet ein Befehl im Manager den
  Realm-Abgleich, tritt die Brücke dem Netz erst beim nächsten `papaia-ctl start` bei.
- **Kein Startseiten-Widget.** Ein Widget mit den Sammlungen der Person (Fidonis/papaia#869)
  ist nicht deklariert: Keine Operation der Suche listet die Sammlungen in der Form, die ein
  Widget liest.
- **Interne Signaturschlüssel.** Suchserver und Ingester erhalten die interne Adresse der
  Signaturschlüssel (`OIDC_JWKS_URL`); mit externem Anmeldedienst leert der Override sie.
- **Verschlüsselung der Datenträger.** `papaia-ctl doctor rag_encryption` warnt, wenn das
  Datenverzeichnis von Docker (dort liegen die Volumes von Qdrant und Ingester) weder auf
  dm-crypt/LUKS noch auf einem verschlüsselten ZFS-Dataset liegt.

Der Katalogeintrag `qdrant.collections` nennt auch die Operationen des Suchservers 0.8.0: die
Suche über alle eigenen Sammlungen (`search_my_collections`), Stichwortsuche, Lesen eines
Dokuments, Schreiben von Dokumenten als Text und die eigene Sammlung einer Person
(`add_personal_document` und folgende, Datenklasse `personal`) mit Export und Löschung durch
Sammlungsverwalter (`export_personal_data`, `erase_personal_data`). Ab qdrant-mcp-rbac 0.8.0
kommen die Gliederung eines Dokuments (`outline_document`) und das Prüfen wörtlicher Zitate
(`check_quotes`) hinzu, und die Suchen nehmen wahlweise `mode`, `rerank`, `max_per_document`
und `phrase` (Version 2 dieser Operationen). `phrase` braucht einen Volltextindex für
Wortfolgen, sonst antwortet der Suchserver mit `phrase_not_supported`.

Das Schreiben in gemeinsame Sammlungen (`upsert_documents`, `upsert_points`) trägt ab Core
1.16.0 die höchste Datenklasse `internal` (vorher `confidential`): Module, die sich nach der
Klasse im Katalog richten, etwa der Arbeitsplatz, lehnen es aus einem Gespräch oberhalb von
`internal` ab. Die Klasse der Sammlung ändert daran nichts, und eine Obergrenze des Betreibers
kann den Wert nur weiter senken. Der Suchserver prüft diese Klasse nicht selbst, und der Chat
(LibreChat) richtet sich nicht nach ihr: Dort schreibt eine Person mit Schreibrecht wie bisher.
Lesen, die eigenen Dokumente einer Person und die Aufträge des Ingesters bleiben, wie sie sind.

Die Datenklasse je Sammlung, diese Operationen, die Audit-Zeilen des Suchservers (Quelle
`mcp-qdrant`) und docling-serve wirken erst mit den Versionen von Suchserver und Ingester, die sie auswerten
(Fidonis/papaia#864). Bis dahin ignorieren die eingesetzten Versionen die Einstellungen;
`--rag-docling` bleibt bis dahin besser aus.
