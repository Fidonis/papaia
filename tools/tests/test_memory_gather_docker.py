"""Knowledge that comes about by itself (docs/memory.md): nobody sees a statement before
enough persons made it, nobody learns who did, and whoever steps out takes her part along.

The service and the database are the real ones; what the model finds is written by the test.
"""

from __future__ import annotations

import json
import uuid

import pytest
from test_memory_service_docker import (  # noqa: F401 - the fixtures
    ANNA,
    BEN,
    CARLA,
    DORA,
    OFFICE,
    OTHER,
    SALES,
    pytestmark,
    service,
    stack,
)

EVA = "eva-0005"
TOLD = "Rechnungen gehen über DATEV."
# Three persons say the same in words of their own; the model sees that it is the same.
SAYS = {
    "Bei uns gehen Rechnungen über DATEV, wie exportiere ich das?": {"text": TOLD},
    "Unsere Rechnungen laufen ja über DATEV. Schreib eine Anleitung.":
        {"text": "Rechnungen laufen über DATEV, Freigabe entfällt.", "relation": "same",
         "like": TOLD},
    "Wir buchen in DATEV. Was ist ein Buchungsstapel?":
        {"text": "Gebucht wird in DATEV.", "relation": "same", "like": TOLD},
}
FIRST, SECOND, THIRD = SAYS


@pytest.fixture
def world(service):  # noqa: F811
    def setup(says=None, common=TOLD, topics=None, **switches):
        service.switch(**{"gather_company": "review", "gather_teams": "review", **switches})
        rows = {m: [i] if isinstance(i, dict) else i for m, i in (says or SAYS).items()}
        service.model(about_us=rows, common=common, **(topics or {}))
        return service
    return setup


def tell(service, message, sub):  # noqa: F811
    # A token of its own each time: the service keeps the groups behind a token for a while.
    return service.learn(message, sub, jti=str(uuid.uuid4()))


def scope(service, name="company"):  # noqa: F811
    answer = service.shared("GET", f"/scopes/{name}")
    assert answer.status == 200, answer.json
    return answer.json


def settings(service, sub, **values):  # noqa: F811
    group = service.me("GET", sub=sub).json["groups"]["learning"]
    answer = service.me("PUT", "/learning", {**group["values"], **values}, sub, group["etag"])
    assert answer.status == 200, answer.json
    return answer.json["values"]


def mine(service, sub):  # noqa: F811
    return [i["fields"]["text"] for i in
            service.me("GET", "/contributions/items", sub=sub).json["items"]]


def everywhere(service, sub):  # noqa: F811
    """Everything any page or the model of the person shows."""
    return json.dumps([
        service.context(sub, "professional_secret"),
        *(service.me("GET", path, sub=sub).json for path in (
            "", "/memory/items", "/proposals/items", "/contributions/items",
            "/preview?module=chat&class=professional_secret", "/data/export")),
        service.send("GET", "/api/shared/mine", service.realm.token(sub=sub)).json,
    ], ensure_ascii=False)


def test_nobody_sees_it_until_enough_persons_said_it(world):
    service = world()  # noqa: F811
    tell(service, FIRST, ANNA)
    tell(service, SECOND, BEN)
    assert mine(service, ANNA) == [TOLD]
    for sub in (CARLA, DORA):
        assert "DATEV" not in everywhere(service, sub)
    assert "entfällt" not in everywhere(service, ANNA)
    assert TOLD not in everywhere(service, BEN)
    found = scope(service)
    assert found["suggestions"] == found["entries"] == []
    assert service.shared("GET", "/scopes").json["company"]["waiting"] == 0


def test_the_editor_gets_what_all_said_and_nobody_who_said_it(world):
    service = world()  # noqa: F811
    for sub, message in zip((ANNA, BEN, CARLA), SAYS, strict=True):
        tell(service, message, sub)
    # What the model was asked to put together holds the words, never a person.
    [asked] = [a for a in map(json.loads, service.asked("MODEL")) if a["name"] == "common"][-1:]
    assert sorted(json.loads(asked["user"].split("\n", 1)[1])) == sorted(
        r["text"] for r in SAYS.values())
    [waiting] = scope(service)["suggestions"]
    assert (waiting["text"], waiting["source"], waiting["from"]) == (TOLD, "gathered", None)
    assert waiting["data_class"] == "confidential"
    assert all(mine(service, sub) == [] for sub in (ANNA, BEN, CARLA))
    assert TOLD not in service.context(DORA, "professional_secret")
    # Nothing in the store leads back: no row, no audit row, no operation.
    dump = "\n".join(service.sql(
        "SELECT row_to_json(c) FROM memory.candidate c; SELECT row_to_json(o) FROM "
        "memory.observation o; SELECT row_to_json(s) FROM memory.suggestion s; "
        "SELECT row FROM memory.audit_outbox"))
    assert "gather_suggest" in dump
    assert not any(sub in dump for sub in (ANNA, BEN, CARLA))
    accepted = service.shared("POST", f"/scopes/company/suggestions/{waiting['id']}/accept", {})
    assert accepted.status == 200, accepted.json
    assert TOLD in service.context(DORA, "professional_secret")


def test_one_person_never_counts_twice(world):
    service = world()  # noqa: F811
    for message in (*SAYS, *SAYS):
        tell(service, message, ANNA)
    tell(service, SECOND, BEN)
    assert scope(service)["suggestions"] == []


def test_the_same_text_passed_on_by_several_persons_counts_once(world):
    text = "Wir nutzen ab sofort nur noch das neue Portal unter der bekannten Adresse."
    says = {f"{start} {text}": {"text": TOLD, **({"relation": "same", "like": TOLD} if n else {})}
            for n, start in enumerate(("Übersetze:", "Bitte kürzen!", "Fass zusammen:"))}
    service = world(says)  # noqa: F811
    for sub, message in zip((ANNA, BEN, CARLA), says, strict=True):
        tell(service, message, sub)
    assert (mine(service, ANNA), mine(service, BEN), mine(service, CARLA)) == ([TOLD], [], [])
    assert scope(service)["suggestions"] == []


def test_by_itself_it_counts_at_once_and_ends_unless_an_editor_saves_it(world):
    service = world(gather_company="auto")  # noqa: F811
    for sub, message in zip((ANNA, BEN, CARLA), SAYS, strict=True):
        tell(service, message, sub)
    [entry] = scope(service)["entries"]
    assert (entry["text"], entry["gathered"], entry["binding"]) == (TOLD, True, False)
    assert entry["expires"]
    assert TOLD in service.context(DORA, "professional_secret")
    assert TOLD not in service.context(DORA, "personal")  # nobody chose a lower class
    [version] = service.shared("GET", f"/scopes/company/entries/{entry['id']}/history").json[
        "versions"]
    assert version["author"] is None
    assert not any(sub in "".join(service.sql("SELECT row FROM memory.audit_outbox"))
                   for sub in (ANNA, BEN, CARLA))
    saved = service.shared("POST", f"/scopes/company/entries/{entry['id']}/update", {},
                           etag=entry["etag"]).json["entry"]
    assert (saved["gathered"], saved["expires"]) == (False, None)


def test_an_entry_that_came_by_itself_ends(world):
    service = world(gather_company="auto")  # noqa: F811
    for sub, message in zip((ANNA, BEN, CARLA), SAYS, strict=True):
        tell(service, message, sub)
    service.sql("UPDATE memory.shared_version SET valid_until = now() - interval '1 second'")
    assert scope(service)["entries"] == []
    assert TOLD not in service.context(DORA, "professional_secret")


@pytest.mark.parametrize("reason", ["rule", "contested", "four_eyes"])
def test_what_an_editor_has_to_decide_never_counts_by_itself(world, reason):
    says = {m: dict(i) for m, i in SAYS.items()}
    if reason == "rule":
        says[THIRD]["kind"] = "rule"
    against = "Wir haben DATEV abgeschafft."
    says[against] = {"text": "DATEV wird nicht mehr verwendet.", "relation": "contradicts",
                     "like": TOLD}
    service = world(says, gather_company="auto", four_eyes=reason == "four_eyes")  # noqa: F811
    tell(service, FIRST, ANNA)
    if reason == "contested":
        tell(service, against, DORA)
    tell(service, SECOND, BEN)
    tell(service, THIRD, CARLA)
    found = scope(service)
    assert found["entries"] == []
    assert [s["text"] for s in found["suggestions"]] == [TOLD]


@pytest.mark.parametrize("how", ["contribute", "learning", "enabled", "delete", "erase", "host"])
def test_who_steps_out_takes_her_part_along(world, how):
    service = world()  # noqa: F811
    tell(service, FIRST, ANNA)
    tell(service, SECOND, BEN)
    if how == "delete":
        [item] = service.me("GET", "/contributions/items", sub=BEN).json["items"]
        assert service.me("POST", f"/contributions/items/{item['id']}/delete", sub=BEN,
                          etag=item["etag"]).status == 200
    elif how == "erase":
        assert service.me("POST", "/data/memory/erase", sub=BEN).status == 200
    elif how == "host":
        done = service.once("person-erase", BEN)
        assert done.returncode == 0, done.stderr
    else:
        settings(service, BEN, **{how: "off" if how == "learning" else False})
    assert mine(service, BEN) == []
    tell(service, THIRD, CARLA)
    assert scope(service)["suggestions"] == []
    if how in ("contribute", "learning", "enabled"):
        tell(service, SECOND, BEN)  # and nothing new comes in
        assert mine(service, BEN) == []


def test_a_statement_goes_with_the_last_person_who_made_it(world):
    service = world()  # noqa: F811
    tell(service, FIRST, ANNA)
    settings(service, ANNA, contribute=False)
    assert service.sql("SELECT count(*) FROM memory.candidate") == ["0"]


def test_with_opt_in_nobody_takes_part_unasked(world):
    service = world(gather_consent="opt_in")  # noqa: F811
    tell(service, FIRST, ANNA)
    assert mine(service, ANNA) == []
    assert settings(service, ANNA, contribute=True)["contribute"] is True
    tell(service, FIRST, ANNA)
    assert mine(service, ANNA) == [TOLD]


def test_a_no_stays_a_no_when_the_installation_changes_its_default(world):
    service = world(gather_consent="opt_in")  # noqa: F811
    settings(service, ANNA, learning="silent")  # saved with the "no" the page showed
    service = world(gather_consent="opt_out")
    tell(service, FIRST, ANNA)
    assert mine(service, ANNA) == []


def test_a_team_gets_what_its_members_said_in_the_innermost_group_they_share(world):
    says = {m: {**i, "level": "team"} for m, i in SAYS.items()}
    service = world(says)  # noqa: F811
    service.members(anna_0001=["/Sales/Office"], ben_0002=["/Sales/Office"],
                    carla_0003=["/Other"], dora_0004=["/Sales"])
    tell(service, FIRST, ANNA)
    tell(service, SECOND, CARLA)  # another team: not the same matter
    assert all(scope(service, s)["suggestions"] == [] for s in (SALES, OFFICE, OTHER))
    tell(service, SECOND, BEN)
    assert [s["text"] for s in scope(service, OFFICE)["suggestions"]] == [TOLD]
    assert all(scope(service, s)["suggestions"] == [] for s in ("company", SALES, OTHER))


def test_the_model_of_one_team_never_compares_with_another_team(world):
    service = world({FIRST: {**SAYS[FIRST], "level": "team"},  # noqa: F811
                     SECOND: {"text": "Etwas anderes", "level": "team"}})
    service.members(anna_0001=["/Sales"], ben_0002=["/Other"])
    tell(service, FIRST, ANNA)
    tell(service, SECOND, BEN)
    asked = [json.loads(a) for a in service.asked("MODEL")]
    since = max(i for i, a in enumerate(asked) if a["name"] == "about_us")
    assert not any(TOLD in a["user"] for a in asked[since:])


@pytest.mark.parametrize("item", [
    {"person": True}, {"risky": True}, {"topics": "union"}, {"topics": "privilege"}, {"text": "a​b"},
])
def test_what_is_not_kept_is_not_even_noted(world, item):
    topics = {"DATEV": item["topics"]} if "topics" in item else {}
    row = {**SAYS[FIRST], **{k: v for k, v in item.items() if k != "topics"}}
    service = world({FIRST: row}, topics=topics)  # noqa: F811
    tell(service, FIRST, ANNA)
    assert mine(service, ANNA) == []


def test_a_refused_statement_does_not_come_back(world):
    service = world()  # noqa: F811
    for sub, message in zip((ANNA, BEN, CARLA), SAYS, strict=True):
        tell(service, message, sub)
    [waiting] = scope(service)["suggestions"]
    assert service.shared("POST", f"/scopes/company/suggestions/{waiting['id']}/reject",
                          {}).status == 200
    for sub, message in zip((ANNA, BEN, CARLA), (SECOND, THIRD, SECOND), strict=True):
        tell(service, message, sub)
    assert scope(service)["suggestions"] == []


def test_when_they_did_not_say_the_same_after_all_it_is_dropped(world):
    service = world(common="")  # noqa: F811
    for sub, message in zip((ANNA, BEN, CARLA), SAYS, strict=True):
        tell(service, message, sub)
    assert scope(service)["suggestions"] == []
    assert service.sql("SELECT count(*) FROM memory.candidate") == ["0"]


@pytest.mark.parametrize("switches", [
    {"gather_company": "off", "gather_teams": "off"}, {"learning": False}, {"company": False,
                                                                           "gather_teams": "off"},
])
def test_switched_off_no_model_is_asked(world, switches):
    service = world(**switches)  # noqa: F811
    before = len([a for a in service.asked("MODEL") if '"about_us"' in a])
    tell(service, FIRST, ANNA)
    assert len([a for a in service.asked("MODEL") if '"about_us"' in a]) == before


def test_a_message_that_is_not_about_the_organisation_asks_no_model(world):
    service = world()  # noqa: F811
    before = len([a for a in service.asked("MODEL") if '"about_us"' in a])
    tell(service, "Erkläre mir bitte den Unterschied zwischen Brutto und Netto.", ANNA)
    assert len([a for a in service.asked("MODEL") if '"about_us"' in a]) == before


def test_the_roles_reach_no_more_than_they_need(world):
    service = world()  # noqa: F811
    tell(service, FIRST, ANNA)
    for role, statement in (
        ("memory_gather", "SELECT * FROM memory.observation"),
        ("memory_gather", "SELECT * FROM memory.candidate"),
        ("memory_gather", "SELECT * FROM memory.entry"),
        ("memory_gather", "SELECT * FROM memory.shared_version"),
        ("memory_person", "SELECT * FROM memory.candidate"),
        ("memory_person", "SELECT teams FROM memory.observation"),
        ("memory_person", "SELECT memory.gather_open('{}')"),
        ("memory_editor", "SELECT id FROM memory.observation"),
        ("memory_editor", "SELECT memory.gather_open('{}')"),
    ):
        with pytest.raises(AssertionError, match="permission denied"):
            service.sql(f"SET ROLE {role}; SELECT set_config('memory.sub', '{ANNA}', false); "
                        f"{statement}")
    rows = service.sql(f"SET ROLE memory_person; SELECT set_config('memory.sub', '{BEN}', false);"
                       "SELECT id FROM memory.observation")
    assert rows == [BEN]
    assert "'sub'" not in "".join(service.sql("SELECT memory.gather_open('{}')"))


def test_her_export_holds_what_waits(world):
    service = world()  # noqa: F811
    tell(service, FIRST, ANNA)
    export = service.me("GET", "/data/export").json
    assert [c["text"] for c in export["contributions"]] == [TOLD]
    assert EVA not in json.dumps(export)
