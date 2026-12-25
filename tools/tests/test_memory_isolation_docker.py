"""Nobody ever receives what is not hers: random installations against a second statement of
the rules (docs/adr/0052).

Every entry holds a mark of its own. For every person, module and class of a route the block
has to hold exactly the marks the rules below allow. The rules are written here again, in
other words than in the service, so that a mistake there is no mistake here. Needs Docker;
skipped without it.
"""

from __future__ import annotations

import json
import random
import re
from itertools import product

import pytest
from test_memory_service_docker import (
    GATEWAY,
    Service,
    _docker_available,
    _logs,
    service,  # noqa: F401  (fixture)
    stack,  # noqa: F401  (fixture)
)

pytestmark = pytest.mark.skipif(not _docker_available(), reason="Docker is not available")

LADDER = ["public", "internal", "partner_contact", "personal", "employee", "confidential",
          "special", "professional_secret"]
ROUTES = [*LADDER, "unknown", "", None, 5]
CLIENTS = {"chat": "librechat", "work": "papaia-work"}
MARK = re.compile(r"MARK[0-9]{5}")


def _tree(rng: random.Random) -> list[tuple[str, str, bool]]:
    """Groups up to four levels deep; some technical, some with names that begin alike."""
    paths = [f"/{name}" for name in rng.sample(["A", "AB", "A B", "Ä", "Team"], 3)]
    for _ in range(6):
        parent = rng.choice(paths)
        if parent.count("/") < 4:
            paths.append(f"{parent}/{rng.choice(['A', 'AB', 'X', 'Team'])}{len(paths)}")
    return [(f"g-{i}", path, rng.random() < 0.2) for i, path in enumerate(paths)]


def _world(rng: random.Random, service: Service) -> dict:  # noqa: F811
    groups = _tree(rng)
    persons = [f"person-{i}" for i in range(6)]
    members = {p: rng.sample([g[1] for g in groups], rng.randint(0, 3)) for p in persons}
    switches = {name: rng.random() < 0.8 for name in ("company", "teams", "personal")}
    entries, number = [], rng.randint(10_000, 80_000)
    settings = {p: {"enabled": rng.random() < 0.8,
                    "off": [m for m in CLIENTS if rng.random() < 0.2]} for p in persons}
    for _ in range(40):
        number += 1
        level = rng.choice(["person", "person", "team", "team", "company"])
        entry = {"mark": f"MARK{number}", "level": level, "live": rng.random() < 0.85}
        if level == "person":
            entry |= {"who": rng.choice(persons), "module": rng.choice([None, "chat", "work"]),
                      "state": rng.choice(["active", "active", "proposed", "replaced"])}
        else:
            entry |= {"team": rng.choice(groups)[0] if level == "team" else None,
                      "class": rng.choice(["public", "internal", "confidential"])}
        entries.append(entry)

    service.groups(groups)
    service.members(**members)
    service.switch(**switches)
    lines = []
    for p, s in settings.items():
        off = "{" + ",".join(s["off"]) + "}"
        lines.append("INSERT INTO memory.person_setting (sub, enabled, modules_off) VALUES "
                     f"('{p}', {s['enabled']}, '{off}')")
    for e in entries:
        if e["level"] == "person":
            module = f"'{e['module']}'" if e["module"] else "NULL"
            origin = "'learned'" if e["state"] == "proposed" or not e["live"] else "'manual'"
            until = "NULL" if e["live"] else "now() - interval '1 minute'"
            lines.append("INSERT INTO memory.entry (sub, module, kind, text, origin, state, "
                         f"valid_until) VALUES ('{e['who']}', {module}, 'fact', '{e['mark']}', "
                         f"{origin}, '{e['state']}', {until})")
        else:
            team = f"'{e['team']}'" if e["team"] else "NULL"
            for version, gone in ((1, False), *(() if e["live"] else ((2, True),))):
                key = f"md5('{e['mark']}')::uuid"
                lines.append("INSERT INTO memory.shared_version (entry_id, version, team, kind, "
                             f"text, data_class, withdrawn, author) VALUES ({key}, {version}, "
                             f"{team}, 'fact', '{e['mark']}', '{e['class']}', {gone}, 'x')")
    service.sql("; ".join(lines))
    return {"groups": groups, "persons": persons, "members": members, "switches": switches,
            "entries": entries, "settings": settings}


def _allowed(world: dict, person: str, module: str, route: object) -> set[str]:
    """The rules once more, from the side of the reader."""
    if route not in LADDER:
        return set()
    reach = set(LADDER[:LADDER.index(route) + 1])
    mine = {gid for gid, path, technical in world["groups"] if not technical and any(
        member == path or member.startswith(path + "/") for member in world["members"][person])}
    own = world["settings"][person]
    found = set()
    for e in world["entries"]:
        if not e["live"]:
            continue
        if e["level"] == "company":
            good = world["switches"]["company"] and e["class"] in reach
        elif e["level"] == "team":
            good = world["switches"]["teams"] and e["class"] in reach and e["team"] in mine
        else:
            good = (world["switches"]["personal"] and own["enabled"]
                    and module not in own["off"] and e["who"] == person
                    and e["state"] == "active" and e["module"] in (None, module)
                    and "personal" in reach)
        if good:
            found.add(e["mark"])
    return found


@pytest.mark.parametrize("seed", range(25))
def test_every_reader_gets_exactly_what_the_rules_allow(service, seed):  # noqa: F811
    rng = random.Random(seed)
    world = _world(rng, service)
    seen = 0
    for person, module, route in product(world["persons"], CLIENTS, ROUTES):
        token = service.realm.chat(person, azp=CLIENTS[module],
                                   memory_groups=world["members"][person])
        answer = service.send("POST", "/v1/context", token, {"route_class": route},
                              {"X-Papaia-Gateway-Key": GATEWAY})
        assert answer.status == 200
        got = set(MARK.findall(answer.json["block"]))
        assert got == _allowed(world, person, module, route), (seed, person, module, route)
        seen += len(got)
    assert seen  # the world was not empty for everybody
    # The page of a person: her own entries and her teams, nothing else.
    for person in world["persons"]:
        groups = world["members"][person]
        token = service.realm.token(sub=person, memory_groups=groups)
        for path, levels in (("/api/me/memory/items?limit=100", {"person"}),
                             ("/api/me/proposals/items?limit=100", {"person"}),
                             ("/api/me/data/export", {"person"}),
                             ("/api/shared/mine", {"team", "company"})):
            text = json.dumps(service.send("GET", path, token).json)
            foreign = {e["mark"] for e in world["entries"] if e["level"] not in levels
                       or e.get("who", person) != person}
            assert not foreign & set(MARK.findall(text)), (seed, person, path)
    # No mark in a log or an audit row.
    assert not MARK.search(_logs())
    assert not MARK.search("\\n".join(service.sql("SELECT row FROM memory.audit_outbox")))
