# Netz

Dieses Kapitel nennt jede Verbindung, die eine Installation annimmt oder aufbaut, und alles,
was das Netz des Betreibers verlässt. Die einzige Quelle ist die Datei
[`security/comm-matrix.yaml`](../../../security/comm-matrix.yaml) des Kerns; die Tabelle unten
gibt sie auf Deutsch wieder, ein Test hält beide gleich. Die englische Erklärung der Felder
steht in [Network routes](../../network.md).

## Kommunikationsmatrix

Richtung: „eingehend“ zum Rand, „intern“ zwischen den Docker-Netzen, „ausgehend“ aus einem
Container nach außen, „Host“ vom Docker-Host selbst. Weg: „Ausgang“ über den einzigen Ausgang
`papaia-egress` ([The single exit](../../egress.md)), „direkt“ ohne ihn, „–“ bleibt im Host.
„Pflicht“ heißt: nötig, sobald die Bedingung in „Wann“ gilt.

| Nr | Richtung | Von | Netz der Quelle | Nach | Port/Protokoll | Zweck | Wann | Pflicht | Weg |
|---|---|---|---|---|---|---|---|---|---|
| K-01 | eingehend | Browser (Betreibernetz) | Betreibernetz | Rand (`nginx-proxy-manager`) | 443, 80/tcp | alle Oberflächen und die Anmeldung; 80 leitet nur auf 443 um | immer | Pflicht | – |
| K-02 | intern | Rand | `papaia-net` | `keycloak` | 8443/tcp | Anmeldung (TLS) | immer | Pflicht | – |
| K-03 | intern | Rand | `papaia-net` | `librechat`, `papaia-manager` und die Oberflächen der Module | 3080, 8000/tcp | Oberflächen und APIs; die Ports eines Moduls stehen in seinem Manifest | je Modul | Pflicht | – |
| K-04 | intern | Module, `librechat`, `papaia-manager` | `papaia-net` oder Netz des Moduls | `keycloak` | 8443/tcp | Discovery, JWKS, Token-Tausch (RFC 8693) | immer | Pflicht | – |
| K-05 | intern | Module, `librechat` | `papaia-net` oder Netz des Moduls | `litellm`, `agentgateway` | 4000/tcp | Modellaufrufe über das Modell-Gateway, an das, das die Module bedient (`PAPAIA_MODEL_GATEWAY`). Die übrigen Ports von agentgateway lauschen in denselben Netzen, auch in denen der Module (K-25) | immer | Pflicht | – |
| K-06 | intern | `litellm` | `papaia-net` | `localai` (Container oder natives LocalAI auf `host.docker.internal`) | 8080/tcp | lokales Modell | Profil `localai` | wahlweise | – |
| K-07 | intern | Module | Netz des Moduls | Module | –/tcp | Verkehr zwischen Modulen, wie ihre Manifeste sie koppeln (HTTP, TLS, MCP) | je Kopplung | wahlweise | – |
| K-08 | intern | `mcp-paperless` | internes Netz des Moduls Paperless | `paperless` | –/tcp | Vertrauenskopf von Paperless, nie am Rand | Modul Paperless | wahlweise | – |
| K-09 | intern | `papaia-manager` | `papaia-docker-gate-net` | `papaia-docker-gate` (Docker-Socket; der Vermittler lässt nur die Aufrufe seines Filters durch) | –/tcp | Status, Sicherungsplan, Start und Stopp benannter Projekte | Profil `manager` | wahlweise | – |
| K-10 | ausgehend | `smtp-relay` | `papaia-net` | Mailserver des Betreibers | 587, 465/tcp | einziger Mail-Ausgang (STARTTLS oder TLS) | Profil `smtp` | wahlweise | Ausgang |
| K-11 | ausgehend | `papaia-audit` | `papaia-egress-net` | SIEM | 6514, 443/tcp | Audit-Export (Syslog über TLS nach RFC 5425 oder JSON-Zeilen über HTTPS) | sobald ein SIEM-Ziel eingetragen ist | Pflicht | Ausgang |
| K-12 | ausgehend | Sicherung (`papaia-ctl` auf dem Host) | Host | Sicherungsziel | –/file | Archive und Löschjournal (Dateisystem, NFS oder SMB) | immer | Pflicht | direkt |
| K-13 | Host | Docker-Host | Host | NTP-Server | 123/udp | Zeit | immer | Pflicht | – |
| K-14 | ausgehend | `mcp-mssql` | `papaia-sql-uplink` | SQL Server des Betreibers (geschützter Host mit Katalogeintrag `mssql`) | 1433/tcp | Lesezugriff der SQL-Quelle; einziger direkter Weg zu einem Produktivsystem, durch Host-Regeln auf die geschützten Hosts und ihre Ports begrenzt | geschützter Host mit Katalogeintrag `mssql.<name>` | wahlweise | direkt |
| K-15 | ausgehend | `papaia-audit` | Host | Sicherungsziel | –/file | Kettenköpfe (`audit-heads`) außerhalb des Hosts | immer | Pflicht | direkt |
| K-16 | ausgehend | `keycloak` | `papaia-egress-net` | vorgelagerter Anmeldedienst | 443/tcp | Token-, JWKS- und Discovery-Endpunkte | Föderation | wahlweise | Ausgang |
| K-17 | ausgehend | `papaia-lifecycle` | `papaia-egress-net` | Verzeichnis-API des vorgelagerten Anmeldedienstes | 443/tcp | Statusabgleich alle 60 Sekunden | Föderation | wahlweise | Ausgang |
| K-18 | ausgehend | `papaia-egress` | `papaia-egress-net` | Unternehmensproxy | –/tcp | einziger Ausgang der Dienste; der Port kommt aus `PAPAIA_EGRESS_UPSTREAM_PROXY` | `PAPAIA_EGRESS_UPSTREAM_PROXY` ist gesetzt | wahlweise | Ausgang |
| K-19 | Host | Docker-Daemon des Hosts | Host | Image-Registry oder Spiegel des Betreibers | 443/tcp | Images laden bei Installation und Upgrade | Installation und Upgrade | Pflicht | – |
| K-20 | ausgehend | `litellm`, `agentgateway` | `litellm-egress`, `agentgateway-egress` | Modellserver außerhalb der Installation | 443/tcp | Modellaufrufe an einen Modellserver, den papAIa nicht betreibt; die Inhalte der Anfragen verlassen das Netz; der Port kommt aus `api_base` des Modells | Modellroute außerhalb des Stapels | wahlweise | Ausgang |
| K-21 | intern | `papaia-audit` | `papaia-audit-idp-net` | `keycloak` | 8443/tcp | Berechtigungsbericht: Lesen des Realms als `svc-papaia-audit-report` (nur GET); das Netz teilen nur Keycloak und `papaia-audit`, ohne Weg nach außen | immer (Profil `audit`, mitgelieferter Keycloak) | Pflicht | – |
| K-22 | intern | `papaia-work-bff` | `papaia-extract-net` | `papaia-extract` | 8000/tcp | Text eines Dokuments oder Bildes, das dem Arbeitsplatz übergeben wird; das Netz hat keinen Weg nach außen | immer (Profil `work`) | Pflicht | – |
| K-23 | intern | `papaia-extract` | `papaia-extract-net` | `qdrant-ingest-tika` | 9998/tcp | Lesen und OCR dieser Datei durch den Apache-Tika-Server der Plattform | immer (Profil `work`) | Pflicht | – |
| K-24 | intern | `papaia-work-bff` | `papaia-rag-work` | `qdrant-mcp-tls`, `qdrant-ingest-tls` | 8443/tcp | Werkzeugserver des RAG-Systems, mit dem Token der Person über TLS an den Adressen aus dem Plattform-Katalog; in dem Netz sind nur das Backend des Arbeitsplatzes und die beiden TLS-Brücken, ohne Weg nach außen | Profile `rag` und `work` | Pflicht | – |
| K-25 | intern | Container in `papaia-net` | `papaia-net` | `agentgateway` | 4000/tcp, 15001/tcp, 15002/tcp, 15021/tcp, 15022/tcp | Modellaufrufe mit einem Modulschlüssel, von den Modulen, solange agentgateway sie bedient (K-05). Die anderen Ports lauschen dort mit: die Leserouten der Verwaltung mit eigenem Schlüssel (15001, papaia-manager), die Verwaltungsoberfläche hinter der Anmeldung (15002), die Bereitschaft (15021) und die Metriken mit eigenem Schlüssel (15022) | Profil `agentgateway` | wahlweise | – |
| K-26 | intern | `agentgateway` | `papaia-net` | `localai`, `speaches`, `chatterbox` (oder natives LocalAI auf `host.docker.internal`) | 8080, 8000, 8004/tcp | lokales Modell und Sprachdienste | Profil `agentgateway` | wahlweise | – |
| K-27 | intern | `agentgateway` | `papaia-model-guard-net` | `model-guard` | 8000/tcp | jede Anfrage wird geprüft, bevor sie an ein Modell geht | Profil `agentgateway` | wahlweise | – |
| K-28 | intern | `agentgateway` | `papaia-memory-gateway-net` | `papaia-memory-gateway` | 9001/tcp | Gedächtnis einer Person, für Anfragen mit dessen Kopfzeilen | Profile `agentgateway` und `memory` | wahlweise | – |
| K-29 | intern | `papaia-memory-gateway` | `papaia-memory-gateway-net` | `agentgateway` | 4000/tcp | zweiter Modellaufruf einer Antwort, die zurückgehalten wird | Profile `agentgateway` und `memory` | wahlweise | – |
| K-30 | intern | `papaia-memory-gateway` | `papaia-memory-processor-net` | `papaia-memory` | 8080/tcp | was einer Anfrage mitgegeben werden darf und was daraus gelernt wird | Profile `agentgateway` und `memory` | wahlweise | – |
| K-31 | intern | `model-gateway-prometheus` | `papaia-model-metrics-net` | `agentgateway` | 15022/tcp | Metriken von agentgateway, mit eigenem Schlüssel | Profil `agentgateway` | wahlweise | – |
| K-32 | intern | `agentgateway` | `papaia-model-db-net` | `agentgateway-db` | 5432/tcp | Anfrageprotokoll, nur Metadaten | Profil `agentgateway` | wahlweise | – |
| K-33 | intern | `agentgateway-db-maintenance` | `papaia-model-db-net` | `agentgateway-db` | 5432/tcp | Rollen der Datenbank und Aufbewahrungsfrist des Anfrageprotokolls | Profil `agentgateway` | wahlweise | – |
| K-34 | intern | `papaia-replay` | `papaia-replay-usage-net` | `agentgateway-db` | 5432/tcp | nach einer Wiederherstellung die Löschungen von Personen im Anfrageprotokoll | Profile `agentgateway` und `lifecycle` | wahlweise | – |
| K-35 | intern | Rand | `papaia-net` | `agentgateway` | 15002/tcp | die nur lesende Verwaltungsoberfläche von agentgateway, hinter der Anmeldung des Realms, und, solange agentgateway die Module bedient, Modellaufrufe unter `/v1` mit einem Schlüssel | Profil `agentgateway` | wahlweise | – |
| K-36 | intern | `agentgateway` | `papaia-net` | `keycloak` | 8443/tcp | Token-Austausch bei der Anmeldung an der Verwaltungsoberfläche (TLS) | Profil `agentgateway` | wahlweise | – |
| K-37 | ausgehend | `connect` (Verbindungsregister) | `papaia-egress-net` | Token-Endpunkt von Microsoft (`login.microsoftonline.com`) | 443/tcp | das Register löst die Tokens von Personen am Token-Endpunkt des Mandanten selbst ein | Profil `connect` und `CONNECT_M365_PERSONS=direct` | wahlweise | Ausgang |
| K-38 | ausgehend | `mcp-sandbox` | `papaia-sandbox-egress` | die für Code freigegebenen Hosts | 443/tcp | Code eines Modells erreicht genau die gelisteten Hosts (`run_code_online`); was er bekommen hat, kann das Netz verlassen; weitere Ports stehen in `SANDBOX_NETWORK_ALLOW` | Profil `sandbox` mit gesetztem `SANDBOX_NETWORK_ALLOW` | wahlweise | Ausgang |

Die Zeilen mit den Zielen dieser Installation (Adressen, Ports des Proxys, Mailserver,
SIEM, Verzeichnis des vorgelagerten Anmeldedienstes) gibt `papaia-ctl topology firewall`
aus, als Tabelle, JSON oder CSV (`--format=table|json|csv`). Diese Ausgabe ist die Vorlage für die Freigaben in der Firewall
und für die Liste der DNS-Namen vor der Installation (`papaia-ctl hostnames`).
`papaia-ctl doctor network` prüft den direkten Weg K-14 und seine Host-Regeln,
`papaia-ctl doctor egress` den einzigen Ausgang.

### Adressbereiche der Docker-Netze

Ohne Einstellung erhält jedes Netz der Installation einen Bereich aus den Standard-Pools von
Docker. Überschneiden sich diese mit dem Unternehmensnetz, sollen zwei Installationen auf
einem Host in fest geplanten Bereichen bleiben oder sind die Standard-Pools erschöpft, bekommt
die Installation einen eigenen Pool:

```sh
tools/papaia-ctl setup --subnet-pool=10.240.0.0/16
tools/papaia-ctl start
```

- Der Pool (`PAPAIA_SUBNET_POOL` in der Wurzel-`.env`, bleibt gespeichert) ist ein privater
  IPv4-Bereich in 10.0.0.0/8, 172.16.0.0/12 oder 192.168.0.0/16 mit Präfix /8 bis /20. Er wird
  in Blöcke zu /24 geteilt (`--subnet-block=24` bis `28`; mit /28 genügt ein Pool bis /24).
  Die Netze des Kerns belegen 15 Blöcke, die Textextraktion des Arbeitsplatzes einen sechzehnten
  (`papaia-extract-net`) und das Profil `rag`, solange es an ist, vier weitere (`papaia-rag-net`,
  `papaia-rag-extract-net`, den Ausgang des Ingesters und das Netz der TLS-Brücken mit dem
  Arbeitsplatz; einen fünften, solange der Ingester mit dem Verbindungsregister verbunden ist;
  das Profil `agentgateway` belegt, solange es an ist, weitere vier: `papaia-model-guard-net`,
  `papaia-memory-gateway-net`, `papaia-memory-processor-net`, `papaia-model-metrics-net`):
  ein Pool mit 16 Blöcken reicht weder für `rag` noch für
  ein Modul oder einen Ausgang. Für die Ausgänge und die Netze der Module braucht es mindestens 32
  Blöcke (/19 bei Blöcken zu /24, /23 bei /28). Ist der Pool zu klein, lehnen `setup` und `start`
  ab und nennen beide Einstellungen; `doctor network` warnt, sobald kein Block mehr frei ist.
- Die Netze des Kerns erhalten die ersten Blöcke in fester Reihenfolge, `papaia-net` den
  ersten; ihre Adressen hängen nur vom Pool ab. Alle übrigen Netze (Ausgänge von LiteLLM und agentgateway,
  `papaia-audit` und `papaia-lifecycle`, Netze der aktiven Module ohne eigenen Bereich)
  erhalten einmal den nächsten freien Block und behalten ihn. Der Block eines Ausgangs wird
  frei, wenn er abgeschaltet wird, die Blöcke eines Moduls, wenn es aus `deployment.yaml`
  entfernt wird. Docker behält das Netz eines abgeschalteten Ausgangs; ein anderes Netz
  bekommt den Block erst, wenn das alte entfernt ist (`docker network rm <Netz>`).
- Ein Netz mit eigenem Bereich behält ihn: ein Netz, für das ein Modul selbst `ipam`
  festlegt (Variablen aus der Wurzel-`.env` und der `.env` des Moduls aufgelöst), und die
  SQL-Verbindung mit `PAPAIA_SQL_UPLINK_SUBNET`. Ein solches Netz gilt nie als außerhalb
  des Pools. Überschneidet sein Bereich einen vergebenen Block, lehnen `setup` und jedes
  Rendern mit dem Namen des Netzes ab; dann einen Pool wählen, der den Bereich auslässt,
  oder den Bereich des Moduls verschieben.
- `setup` lehnt vor jedem Schreiben ab: keinen privaten IPv4-Bereich, ein Präfix außerhalb
  der Grenzen, einen zu kleinen Pool und einen Pool, der ein Docker-Netz eines anderen
  Stapels überschneidet (mit dessen Namen). `start` prüft vor dem ersten Container erneut
  und lehnt auch ab, solange ein Netz der Installation ohne eigenen Bereich außerhalb des
  Pools liegt.
  `papaia-ctl doctor network` meldet beides als `fail` mit der Abhilfe. Fremde Netze werden
  nie entfernt oder geändert.
- Mit Pool nimmt das Mail-Relais Post nur aus dem Pool an (statt aus allen privaten
  Bereichen), sofern `SMTP_RELAY_ALLOWED_CLIENTS` weder in `infra/smtp-relay/.env` noch in
  der Wurzel-`.env` gesetzt ist; eine Liste des Betreibers bleibt unverändert. Ein
  Modulnetz mit eigenem Bereich liegt bewusst außerhalb des Pools: Hängt es am
  `smtp-relay`, seinen Bereich zusammen mit dem Pool in `SMTP_RELAY_ALLOWED_CLIENTS`
  eintragen (etwa `127.0.0.0/8,10.240.0.0/16,10.231.21.0/24`), sonst können seine Dienste
  keine Mail senden. Interne Ziele des Ausgangs, die den Pool überschneiden, werden
  abgelehnt.
- **Pool ändern:** `setup --subnet-pool=NEU` nennt die Netze, die noch im alten Bereich
  liegen; dann `papaia-ctl stop --clean-up --addons` (Container und Netze werden entfernt,
  Volumes bleiben) und `papaia-ctl start`. `setup --no-subnet-pool` führt mit denselben
  Schritten zu den Standard-Pools zurück.
- Für eine verteilte Installation steht die Option nicht zur Verfügung. Alternative ohne
  papaia-ctl: `default-address-pools` im Docker-Daemon; das startet alle Container des
  Hosts neu.
- **Netz eines deinstallierten Moduls:** Ein Dienst des Kerns, der an einem Netz eines Moduls
  hängt (der Edge-Proxy, ein Dienst, den eine Kopplung erreicht, `papaia-egress`), behält es nach
  dem eigenen `down` des Moduls („Resource is still in use“). Das Netz behält den Bereich aus dem
  Pool, gehört zu keinem Projekt der Installation mehr, und `start` lehnt mit „overlaps the Docker
  network … which does not belong to this installation“ ab. `addon uninstall` löst deshalb die
  Container des Kerns von jedem Netz, das das Compose-Projekt des Moduls als Label trägt, und
  entfernt es; der Kern läuft weiter. Ein Netz, das noch ein Container eines anderen Projekts
  nutzt, bleibt stehen und wird mit dem Befehl zum Entfernen genannt. Hat ein früheres Release ein
  solches Netz hinterlassen, von Hand entfernen und neu starten:
  `docker network inspect <Netz> --format '{{range .Containers}}{{.Name}} {{end}}'`, je Container
  `docker network disconnect <Netz> <Container>`, dann `docker network rm <Netz>` und
  `papaia-ctl start`.
- **Standard-Pools erschöpft:** Ohne eigenen Pool nimmt jedes Netz eines Moduls, das keinen
  eigenen Bereich festlegt, einen Bereich aus den Standard-Pools von Docker, neben den Netzen
  aller anderen Compose-Projekte des Hosts. Paperless 3.1.0 (papaia-addons 1.6.0) legt
  sieben Netze an, drei mehr als 3.0.0 (`paperless-model-net`, `paperless-bridge-net`,
  `paperless-bridge-out`). Sind die Standard-Pools aufgebraucht, scheitern `start`,
  `addon start` oder `addon upgrade` beim Anlegen eines Netzes mit einer Meldung von Docker,
  je nach Version der Docker Engine `all predefined address pools have been fully subnetted`
  oder `could not find an available, non-overlapping IPv4 address pool among the defaults to
  assign to the network`. Dann einen eigenen Pool setzen, auch bei laufender Installation:
  `setup --subnet-pool=CIDR`, `stop --clean-up --addons` und `start` wie unter „Pool
  ändern“; danach liegen alle Netze der Installation, auch die der Module, im Pool. Auf
  einem Host mit vielen Netzen das vor `addon upgrade paperless` auf 3.1.0 erledigen oder
  `default-address-pools` des Docker-Daemons erweitern.

### Noch nicht umgesetzt

Bei diesen Zeilen gilt der Weg der Tabelle in dieser Version noch nicht:

- K-09: Der Manager bindet den Docker-Socket weiterhin auch selbst ein; der Weg allein über
  den Vermittler `papaia-docker-gate` ([The Docker socket broker](../../docker-gate.md)) gilt
  noch nicht. Zugriff auf den Docker-Socket entspricht Root-Rechten auf dem Host: Wer den
  Container `papaia-manager` steuert, steuert den Host. Ein nur lesend eingebundener Socket
  begrenzt die Docker-API nicht; begrenzt wird sie allein durch den Filter von
  `papaia-docker-gate`.
- K-10: SMTP lässt sich nicht durch `papaia-egress` leiten (nur CONNECT); das Mail-Relais
  sendet direkt.
- K-16: Die Föderation läuft in dieser Version nicht über `papaia-egress`.
- K-37: Das Verbindungsregister geht in dieser Version noch nicht durch `papaia-egress`:
  Sein Netz behält den Weg nach außen, und das Image beachtet keine Proxy-Einstellung
  ([The connection registry](../../egress.md#the-connection-registry)).

## Ausgangsliste

Alles, was das Netz des Betreibers verlässt. Zeilen ohne Matrixzeile laufen nicht über einen
Container mit eigenem Weg, sondern über den Host oder über `papaia-net`.

| Ziel | Matrixzeile | Wann | Abschaltbar |
|---|---|---|---|
| Image-Registry (`ghcr.io`, `docker.io`, `quay.io`) oder Spiegel des Betreibers | K-19 | Installation, Upgrade | ja, über einen eigenen Spiegel (Frage 13 von `setup`, `registry`) |
| `github.com` (Kern-Repo und Release-Tags) | keine; `git` auf dem Host | Installation, `papaia-ctl upgrade` | ja, über einen eigenen Spiegel des Repos |
| NTP-Server | K-13 | immer | nein |
| Sicherungsziel | K-12, K-15 | immer | nein |
| Mailserver des Betreibers | K-10 | Profil `smtp` | ja, Installation ohne Mail (`mail: none`) |
| SIEM | K-11 | sobald ein Ziel eingetragen ist | ja, ohne Ziel |
| SQL Server des Betreibers | K-14 | Data mit SQL-Quelle | ja, ohne SQL-Quelle |
| Vorgelagerter Anmeldedienst | K-16, K-17 | Föderation | ja, ohne Föderation |
| Token-Endpunkt von Microsoft (`login.microsoftonline.com`) | K-37 | Profil `connect` mit `CONNECT_M365_PERSONS=direct` | ja, ohne direkte Anbindung der Personen an Microsoft 365 |
| Unternehmensproxy | K-18 | `PAPAIA_EGRESS_UPSTREAM_PROXY` ist gesetzt | ja |
| Modellserver außerhalb der Installation | K-20 | Profil `small-no-model` oder `large`, oder eine eigene Modellroute | nein, nur durch Wechsel auf `small` mit lokalem Modell |
| Modellquellen (`huggingface.co`) | keine; Einrichtungscontainer `localai-model-init` und `speaches-model-init` | erster Start mit lokalem Modell oder Sprache | ja, Volumes `localai-models` bzw. `speaches-hf-cache` vorbefüllen |
| Websuche (Ziele von SearXNG und Firecrawl) | keine; Profil `web-search` | nur mit Websuche; den Suchtext erhalten die externen Suchmaschinen | ja, Profil aus |
| Hosts für die Code-Sandbox | K-38 | nur mit `SANDBOX_NETWORK_ALLOW`; Code kann an sie senden, was er bekommen hat | ja, Variable leer lassen (Vorgabe) |
| Let's Encrypt (ACME) | keine; der Rand | nur, wenn im Rand ein Let's-Encrypt-Zertifikat angelegt ist | ja, Zertifikat `internal` oder eigenes Bündel (Frage 3 von `setup`) |

**Eigener Inferenz-Host.** Ein Modellserver im Firmennetz, etwa ein GPU-Rechner, ist als
Modellroute zulässig, wenn der Betreiber ihn in `$PAPAIA_CONFIG_DIR/.env` erklärt und das
Overlay `overlay/ai/litellm/config.yaml` ihn anspricht:

```
PAPAIA_MODEL_TRUSTED_ENDPOINTS=https://inference.example.lan:8443
```

Grundsätzlich `https`; der Weg führt über `papaia-egress` (K-20). In einer verteilten
Installation beginnt er auf dem Node des Modellgateways. Läuft das Gateway nicht auf dem
Controller-Node (so in den Vorlagen `dmz-split` und `dmz-edge`), bekommt sein Node ein eigenes
`papaia-egress`. Dieses lässt nur das Gateway hinaus, und nur zu den erklärten Hosts. Die
geschützten Hosts bleiben auch dort gesperrt, der Unternehmensproxy gilt wie auf dem
Controller, und eine Quelle eines Add-ons oder eines anderen Dienstes kennt es nicht.
`papaia-ctl topology firewall` nennt die Verbindung dann von diesem Node; von ihm aus muss die
Firewall sie zulassen. Nach einer Änderung an den erklärten Hosts, den geschützten Hosts oder
dem Unternehmensproxy bekommt der Node die neue Konfiguration mit `papaia-ctl start`. Nach dem
Import einer Firmen-CA (`papaia-ctl setup --ca-bundle=DATEI`) und `start` ist zusätzlich der
Container des Gateways dort neu zu starten. Die Audit-Zeilen dieses Ausgangs stehen im
Protokoll seines Containers auf dem Node.

Der Node löst die Namen in `security/protected-hosts.yaml` selbst auf, und jeder davon muss
sich dort auflösen lassen: Solange einer fehlt, öffnet der Ausgang dort keinen privaten Bereich
und weist jeden Inferenz-Host mit privater Adresse ab (`blocked_address`). Ein System, das der
Node nicht auflösen kann, nur mit seinen Adressen eintragen; die Datei gilt für beide Ausgänge,
also erkennt dann auch der Controller dieses System nur an der Adresse. Die übrigen Systeme mit
Namen und Adressen eintragen, denn ein Name kann sich auf dem Node anders auflösen. Auch die
eigenen Adressen des Nodes als geschützte Hosts eintragen: seine LAN-Adresse, seine öffentliche
Adresse und die Gateways seiner Docker-Netze. Von sich aus sperrt der Ausgang nur seine eigenen
Gateways. Eine geschützte Adresse ist auf jedem Port gesperrt, ein Modellserver auf dem Node
selbst lässt sich also nicht unter ihr erklären.

Soll der Ausgang von einem Node verschwinden, zuerst die Route entfernen (oder das Gateway
verlegen), dann `papaia-ctl start`, und erst danach `papaia-ctl stop --clean-up` oder
`papaia-ctl node remove NAME`. In der anderen Reihenfolge kann er dort weiterlaufen: `stop`
richtet sich nach der gerenderten Route, und einen entfernten Node erreicht kein Befehl mehr.

`papaia-ctl doctor` prüft die erklärten Hosts von diesem Node aus und zeigt das Ergebnis unter
`model_endpoints` mit dem Namen des Nodes.
Ein Server im LAN ohne TLS lässt sich mit `http://` erklären, aber nur mit einer
privaten IP-Adresse (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`), nicht mit
einem Namen, etwa `PAPAIA_MODEL_TRUSTED_ENDPOINTS=http://10.20.0.15:8080`. Eine solche Route
erhält höchstens die Klasse `internal` (das Rendern senkt eine höhere Klasse und meldet es),
ihr Verkehr läuft unverschlüsselt durchs LAN, und `papaia-ctl start` sowie
`papaia-ctl doctor model_endpoints` warnen, solange sie besteht. Ohne TLS ist der Server auch
nicht ausgewiesen: wer die Verbindung abfangen kann, kann Anfragen und Antworten ändern und
liest den Schlüssel mit. Weiterleitungen eines `http`-Hosts gibt der Ausgang nicht weiter
(`502`, `redirect_refused`); `api_base` nennt deshalb die endgültige Adresse. Mit
Unternehmensproxy gehört die Adresse in `PAPAIA_EGRESS_NO_PROXY`.
Der Schlüssel heißt `INFERENCE_HOST_<NAME>` und steht in `ai/litellm/.env`; ein Host ohne
Anmeldung bekommt `api_key: none`. Löst der Name auf eine private Adresse auf, braucht es
zusätzlich einen Eintrag für `litellm` in `security/egress-internal-targets.yaml`. Stammt das
Zertifikat von der Firmen-CA, muss deren Wurzel mit `papaia-ctl setup --ca-bundle=DATEI`
eingespielt sein; nach einem späteren Import braucht LiteLLM einen Neustart. Solange eine
Route den Stack verlässt, gehen alle übrigen HTTP-Aufrufe von LiteLLM über den Ausgang und
werden abgewiesen, außer zu den Modelldiensten des Stacks, zum Identitätsanbieter und zu
`papaia-audit`. `papaia-ctl doctor model_endpoints` prüft die Verbindung,
`papaia-ctl topology firewall` führt sie auf. Die Datenklasse der Route setzt das Overlay
(`model_info.papaia_max_class`, sonst `PAPAIA_MODEL_MAX_CLASS`, sonst `internal`); mit der
Erklärung des Hosts verantwortet der Betreiber, was dorthin geht. Alle Einzelheiten:
[model-gateway.md](../../model-gateway.md#an-inference-host-of-your-own).

**Hosts eines Add-ons, die von der Installation abhängen.** Manche Add-ons erreichen Hosts, deren
Name von der Installation abhängt (etwa `<mandant>.sharepoint.com`); ins Manifest passen sie nicht.
Das Add-on erklärt dann unter `networks.egress.operator_hosts` einen Rahmen (`"*.sharepoint.com"`:
genau ein Namensteil unterhalb eines Suffixes aus mindestens zwei Teilen), und der Betreiber trägt
die genauen Hosts in `$PAPAIA_CONFIG_DIR/security/egress-operator-hosts.yaml` ein:

```yaml
- name: contoso
  hosts: [contoso.sharepoint.com, contoso-my.sharepoint.com]
  addons: [mein-addon]
```

Die Hosts gelten nur für die genannten Add-ons, nur auf Port 443, klein geschrieben, ohne
Wildcard, Adresse, Port und Schema. Ohne Rahmen im Manifest bekommt ein Add-on keinen solchen
Host; ein Host außerhalb des Rahmens bricht das Rendern mit einer Meldung ab, die Datei, Eintrag,
Host und Add-on nennt. Ein geschützter Host (`security/protected-hosts.yaml`) wird nicht in die
Liste aufgenommen; das Rendern meldet ihn und läuft weiter, damit die Schutzliste den Ausgang
erreicht. Nach der Änderung `papaia-ctl start` (oder ein beliebiger `addon`-Befehl) ausführen und
prüfen, dass der Befehl durchläuft. Der Ausgang prüft die
Adressen hinter jedem Namen wie sonst; interne Adressen bleiben gesperrt, bis der Betreiber den
Bereich freigibt. Ausnahme wie bei jedem erlaubten Namen: Mit Unternehmensproxy geht ein Name,
der im Stack nicht auflöst, nur nach dem Namen geprüft an den Unternehmensproxy weiter. Namen,
die auf eine Zahl enden (`127.1`), sind nicht zulässig. Ein Fehler in der Datei oder im Rahmen
eines Add-ons bricht das Rendern ab. Bis er behoben ist, bleiben die zuletzt gerenderte
Konfiguration und die Anbindungen in Kraft: **Ein aus der Datei entfernter Host bleibt so lange
erreichbar.** `addon install`, `addon upgrade` und `addon rollback` lehnen eine Version, deren
Rahmen einen eingetragenen Host nicht umfasst, ab, bevor sich etwas ändert. Ein Add-on-Name, der
nicht installiert ist (meist ein Tippfehler), wird beim Rendern gemeldet und übersprungen. Ein
Add-on, das den Rahmen erklärt, verlangt `requires.addon_api: [33]` und keine ältere Generation. Einzelheiten: [egress.md](../../egress.md#operator-hosts-operators).

Prüfen lässt sich die Liste mit einem Mitschnitt am Ausgang des Hosts (zum Beispiel
`tcpdump` auf der Schnittstelle nach außen) über einen Arbeitstag: Jede Verbindung muss zu
einer Zeile dieser Liste gehören.
