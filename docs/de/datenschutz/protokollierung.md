# Protokollierung: was festgehalten wird, wer es liest, wie lange

Diese Unterlage beschreibt in Alltagssprache, welche Ereignisse die Plattform über die Arbeit von
Personen festhält. Sie ist für den Datenschutzbeauftragten und den Betriebsrat geschrieben. Die
technische Beschreibung steht in [Der Audit-Speicher](../../audit.md).

## Was ein Audit-Ereignis ist

Ein Audit-Ereignis hält fest, **dass** etwas geschehen ist, nicht **was** darin stand: wer (als
Kennung der Person), wann, in welchem Modul, welche Art von Handlung (zum Beispiel „Ablauf
gestartet“, „Rolle entzogen“, „Personenfilter bestätigt“), mit welchem Ergebnis und mit einer
Korrelationskennung, die zusammengehörige Schritte verbindet.

Nie im Audit stehen: Inhalte der Arbeit (Titel, Suchtexte, Eingaben und Antworten des Modells,
Formularwerte, Werte aus Datenbankabfragen), Zugangsdaten und Token (PLT-19-A4). Eine Zeile mit solchen
Feldern weist der Audit-Speicher beim Eingang zurück.

## Woher Ereignisse kommen

Jedes Modul, der Manager, der Kontolebenszyklus (`papaia-lifecycle`, auch für Anmelde- und
Verwaltungsereignisse des Anmeldedienstes), der Ausgang (`papaia-egress`), die MCP-Server und
`papaia-ctl` liefern ihre Ereignisse an genau einen Dienst: `papaia-audit`. Kein Modul hat eine eigene
Leseseite für Audit-Ereignisse. Jede Quelle meldet sich mit einem eigenen Zertifikat an; die Quelle
eines Ereignisses steht damit fest und kann nicht von einer anderen Quelle vorgetäuscht werden.

Die Ereignisse einer Quelle bilden eine Kette: Jedes Ereignis trägt den Prüfwert seines Vorgängers.
Stündlich wird der Stand jeder Kette signiert und am Sicherungsziel abgelegt. Eine nachträgliche
Änderung oder Lücke wird damit erkannt und mit dem ersten nicht passenden Ereignis gemeldet.
Lehnt `papaia-audit` ein Ereignis des Modell-Gateways oder von `papaia-ctl` als ungültig ab,
bleibt es in einer Quarantänedatei auf dem Host; in der Kette steht an seiner Stelle ein
Markerereignis mit dem Grund und dem Prüfwert (SHA-256) des abgelehnten Ereignisses, sodass
die Kette lückenlos bleibt. `papaia-ctl doctor audit_outbox` warnt, solange eine Quarantäne
Einträge hat ([Der Audit-Speicher](../../audit.md#rows-papaia-audit-refuses)). Zeilen, die ein
Add-on noch in seiner eigenen Datenbank hält, sieht diese Prüfung nicht; sie nennt deshalb die
aktiven Add-ons. `papaia-ctl doctor siem` warnt, wenn von einem laufenden Add-on mit
Audit-Zertifikat noch nie ein Ereignis gespeichert wurde.

## Wer liest

| Wer | Was | Wie |
|---|---|---|
| Person mit der Rolle `papaia-auditor` (Audit-Prüfung) | Ereignisse aller Quellen, Personen nur als Pseudonym (`P-` und acht Zeichen) | im Manager ab 1.9.0 je Modul (Seite `/audit/modules/<id>`); die Lese-Schnittstelle von `papaia-audit` nehmen nur Manager und `papaia-ctl` mit ihrem Client-Zertifikat an |
| dieselbe Person mit bestätigtem Personenfilter | Ereignisse einer Person mit Namen, für höchstens 93 Tage Zeitraum, 60 Minuten lang | Antrag mit Begründung, Bestätigung durch eine zweite Person mit derselben Rolle (PLT-64-A2) |
| die betroffene Person | wann ihre Ereignisse mit Personenfilter gelesen wurden, mit Zeit und Rolle, ohne Namen der prüfenden Person | „Mein Bereich → Aktivität“ |
| die betroffene Person | ihre eigenen ändernden Vorgänge (Ereignis `operation`, Zeile des ausführenden Servers, Wirkung Schreiben, Senden oder Löschen) aller Quellen: Zeit, Katalogeintrag, Vorgang, Wirkung, Ergebnis, Korrelations-ID, Objekttyp und Datenklasse; nie Objekt-ID, Werte, Adresse, Quelle, aufrufender Client oder Fehlercode | „Mein Bereich → Aktivität“ |
| Betreiber des SIEM, wenn ein Ziel eingetragen ist | die ausgeleiteten Ereignisse | im SIEM des Betreibers, nach dessen Regeln |
| Personen mit Zugriff auf Host, Datenbank oder Sicherung | technisch alles, was gespeichert ist | siehe [Restwege](keine-leistungskontrolle.md#restwege) |

Die Manager-Seite „Audit-Log“ zeigt das eigene Protokoll des Managers, nicht die Ereignisse von
`papaia-audit`. `papaia-ctl` hat keinen Befehl zum Lesen der Ereignisse; `papaia-ctl audit idmap`
löst nur für die Person eines bestätigten Personenfilters ein Pseudonym auf.

Die Pseudonyme bildet nur `papaia-audit` mit einem eigenen Schlüssel. Ein Pseudonym bleibt für eine
Person gleich, verrät aber ohne bestätigten Personenfilter nicht, wer dahinter steht. Jede Abfrage
mit Personenfilter ist selbst ein Ereignis und erscheint bei der betroffenen Person (EXI-PLT-68-A6).

Gruppieren oder Zählen nach Person bietet die Lese-Schnittstelle nicht an; eine solche Anfrage wird
abgewiesen (GV-03).

## Wie lange

Ereignisse werden `PAPAIA_AUDIT_RETENTION_MONTHS` Monate aufbewahrt: Vorgabe 12, einstellbar von 6 bis
36. Ein täglicher Lauf um 03:30 UTC entfernt ältere Ereignisse und hält jede Entfernung selbst als
Ereignis fest. Länger bleiben nur:

- Ereignisse einer Person unter einer **Löschsperre** (zum Beispiel wegen eines Rechtsstreits). Eine
  Löschsperre setzen und aufheben zwei verschiedene Personen mit Begründung.
- Ereignisse, die ein eingetragenes SIEM-Ziel noch nicht übernommen hat.

Auf Wunsch einer Person werden Audit-Ereignisse nicht vor Ablauf der Frist gelöscht: Sie belegen, wer
was getan hat, auch zum Schutz der Person selbst.

Kopien außerhalb der Plattform (SIEM, Exporte, Postfächer) und deren Fristen liegen in der
Verantwortung des Betreibers.

## Betriebsprotokolle

Neben dem Audit schreiben die Dienste Betriebsprotokolle (Fehler, Start, Gesundheit). Sie dienen der
Fehlersuche, tragen keine Inhalte der Arbeit und keine Eingaben an das Modell (EXI-PLT-68-A4) und
werden von Docker mit Größenbegrenzung und Rotation gehalten (EXK-PLT-68-A1). Lesen kann sie nur, wer
Zugriff auf den Host hat.

## Anfrageprotokoll von agentgateway

Nur mit dem Profil `agentgateway`. Das Modell-Gateway agentgateway hält je Anfrage eine
Zeile in einer eigenen Datenbank fest: Zeit, Dauer und Ergebnis, Modul und Schlüsselkennung,
Modell, Tokenzahlen, die interne Adresse des aufrufenden Dienstes und bei einem Fehler den
Fehlercode des Gateways. Eingaben, Antworten, Werkzeugargumente, Fehlertexte, Adressen der
Anfrage (URL) und die Kennung des Programms (`User-Agent`) stehen nicht darin; dafür sorgt
auch ein Auslöser in der Datenbank selbst, und `papaia-ctl doctor model_usage` meldet, wenn
er fehlt.

Eine Person steht darin nur, wenn die Anfrage sie nennt (der Chat tut das), und nur als
Pseudonym: ein Prüfwert (HMAC-SHA-256) der Chat-Konto-Kennung mit einem Schlüssel der
Installation. Dasselbe Pseudonym steht im Betriebsprotokoll des Gateways (Rotation nach Größe).
Wer den Schlüssel und Zugriff auf Host und Chat-Datenbank hat, kann es einer Person zuordnen
([Restwege](keine-leistungskontrolle.md#restwege)).

Die Zeilen werden nach `PAPAIA_MODEL_USAGE_RETENTION_DAYS` Tagen gelöscht (Vorgabe 90), solange
das Profil eingeschaltet ist. Ist es abgeschaltet, bleibt die Datenbank stehen und nichts wird
gelöscht. Für gelöschte Personen führt `papaia-ctl` eine Liste ihrer Pseudonyme, damit die
Zeilen nach einer Wiederherstellung erneut gelöscht werden. Auskunft und Löschung auf Antrag
erfassen die Zeilen der Person
([Auskunft und Löschung](../betrieb/auskunft-und-loeschung.md)).

## Gemerkte Kennungen während einer Löschung

Bevor `person erase` die Chat-Konten einer Person löscht, hält der Host deren Kennungen und
Mail-Adressen in einer Datei fest (`state/person-chat-ids/`, Ordner 0700, Datei 0600, in
keiner Sicherung). Die Rechte halten andere Konten des Hosts fern, nicht aber jeden Dienst:
Wer `state/` oder das ganze Konfigurationsverzeichnis einbindet und als root läuft (LiteLLM,
model-guard) oder als das Konto, dem dieses Verzeichnis gehört (der Manager), kann die Datei
lesen.
Die Datei wird entfernt, sobald Chat und Modell-Gateway gelöscht
haben und der Abgleich dort nichts mehr findet. Scheitert ein Schritt, bleibt sie liegen:
Ohne sie fände ein neuer Antrag die Einträge des Gateways nicht
([Auskunft und Löschung](../betrieb/auskunft-und-loeschung.md)). Zweck ist allein, die
beantragte Löschung zu Ende zu führen.

## Messwerte

Messwerte (zum Beispiel Zahl der Anfragen je Modul) tragen keine Personenkennung, keinen
Benutzernamen und keine Mailadresse (EXI-PLT-68-A2). Nutzungssummen gibt es nur je Modul und Zeitraum
oder für Gruppen ab 5 Personen (EXI-PLT-68-A3).
