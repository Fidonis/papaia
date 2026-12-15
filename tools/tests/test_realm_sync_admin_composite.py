"""papaia-admin and the module admin roles (ADR 0003, #749): the realm sync adds a declared
`<module>-admin` role to the composite once and marks it (`papaia.admin-composite`); a
marked role an operator took out of the composite by hand stays out."""

from __future__ import annotations

from lib import realm_sync as rs
from tests.realm_fake import FakeRealm
from tests.test_realm_sync import _flow, _plan, _run, _studio

MARK = rs.ADMIN_COMPOSITE


def _both() -> rs.Plan:
    return _plan([_flow(), _studio()])


def _members(realm: FakeRealm) -> set[str]:
    return realm.roles["papaia-admin"]["_composites"]


def _marked(realm: FakeRealm, name: str) -> bool:
    return realm.roles[name]["attributes"].get(MARK) == ["added"]


def _composite_writes(realm: FakeRealm) -> list[tuple[str, str]]:
    return [w for w in realm.writes if w[1].startswith("/roles/papaia-admin/composites")]


def test_a_fresh_sync_adds_each_module_admin_role_and_marks_it():
    realm = FakeRealm()
    changes = _run(realm, _both())
    assert _members(realm) == {"flow-admin", "studio-admin"}
    for name in ("flow-admin", "studio-admin"):
        assert _marked(realm, name)
        # The role's own attributes survive the marker write.
        assert realm.roles[name]["attributes"]["papaia.managed"] == ["true"]
        assert realm.roles[name]["description"]
    assert not _marked(realm, "flow-member")
    marks = [c for c in changes if c.operation == "mark_admin_composite"]
    assert sorted(c.name for c in marks) == ["flow-admin", "studio-admin"]
    assert _run(realm, _both(), apply=False) == []
    realm.writes.clear()
    assert _run(realm, _both()) == []
    assert realm.writes == []


def test_a_member_without_the_mark_is_marked_and_nothing_else_changes():
    realm = FakeRealm()
    _run(realm, _both())
    # An installation from before the marker: members of the composite, no mark.
    for name in ("flow-admin", "studio-admin"):
        del realm.roles[name]["attributes"][MARK]
    realm.writes.clear()
    drift = _run(realm, _both(), apply=False)
    assert realm.writes == []
    assert sorted((c.name, c.operation) for c in drift) == [
        ("flow-admin", "mark_admin_composite"),
        ("studio-admin", "mark_admin_composite"),
    ]
    _run(realm, _both())
    assert _composite_writes(realm) == []
    assert _members(realm) == {"flow-admin", "studio-admin"}
    assert _marked(realm, "flow-admin") and _marked(realm, "studio-admin")
    assert realm.roles["flow-admin"]["attributes"]["papaia.owner"] == ["flow"]


def test_a_role_taken_out_by_hand_stays_out_and_check_notes_it(capsys):
    realm = FakeRealm()
    _run(realm, _both())
    realm.call("DELETE", "/roles/papaia-admin/composites", [{"name": "studio-admin"}])
    realm.writes.clear()
    capsys.readouterr()

    # Not a deviation: `--check` passes and names the role.
    assert _run(realm, _both(), apply=False) == []
    out = capsys.readouterr().out
    assert "note: studio-admin was taken out of papaia-admin by hand" in out
    assert _run(realm, _both()) == []
    assert realm.writes == []
    assert _members(realm) == {"flow-admin"}
    assert _marked(realm, "studio-admin")


def test_a_role_added_back_by_hand_is_a_member_again_and_kept():
    realm = FakeRealm()
    _run(realm, _both())
    realm.call("DELETE", "/roles/papaia-admin/composites", [{"name": "studio-admin"}])
    _run(realm, _both())
    realm.call("POST", "/roles/papaia-admin/composites", [{"name": "studio-admin"}])
    realm.writes.clear()
    assert _run(realm, _both()) == []
    assert realm.writes == []
    assert _members(realm) == {"flow-admin", "studio-admin"}


def test_separated_roles_are_removed_even_when_marked():
    realm = FakeRealm()
    _run(realm, _both())
    realm.call("POST", "/roles", {"name": "papaia-operator", "attributes": {MARK: ["added"]}})
    realm.call("POST", "/roles/papaia-admin/composites", [{"name": "papaia-operator"}])
    _run(realm, _both())
    assert "papaia-operator" not in _members(realm)


def test_a_stale_admin_role_is_removed_with_its_mark_and_rejoins_with_its_module():
    realm = FakeRealm()
    _run(realm, _both())
    # Studio uninstalled: its admin role is stale. The role keeps papaia.managed after
    # the marker write, so the stale check still finds it.
    drift = _run(realm, _plan([_flow()]), apply=False)
    assert ("papaia-admin", "remove_composite") in {(c.name, c.operation) for c in drift}
    _run(realm, _plan([_flow()]))
    assert _members(realm) == {"flow-admin"}
    assert not _marked(realm, "studio-admin")
    assert realm.roles["studio-admin"]["attributes"]["papaia.managed"] == ["true"]
    # Installed again: the sync took it out, not an operator, so it joins again.
    _run(realm, _both())
    assert _members(realm) == {"flow-admin", "studio-admin"}
    assert _marked(realm, "studio-admin")


def test_check_writes_nothing_on_a_fresh_realm():
    realm = FakeRealm()
    drift = _run(realm, _both(), apply=False)
    assert realm.writes == []
    assert {c.name for c in drift if c.operation == "mark_admin_composite"} == {
        "flow-admin",
        "studio-admin",
    }


def test_a_core_role_the_role_sync_marked_is_left_to_it():
    # A member of papaia-admin from the realm template (not a module role, not managed)
    # that an operator took out: the realm sync neither adds it back nor clears its mark.
    realm = FakeRealm()
    _run(realm, _both())
    realm.call("POST", "/roles", {"name": "litellm-admin", "attributes": {MARK: ["added"]}})
    realm.writes.clear()
    assert _run(realm, _both(), apply=False) == []
    assert _run(realm, _both()) == []
    assert realm.writes == []
    assert "litellm-admin" not in _members(realm)
    assert _marked(realm, "litellm-admin")
    # Still a member: left there, mark and all.
    realm.call("POST", "/roles/papaia-admin/composites", [{"name": "litellm-admin"}])
    assert _run(realm, _both()) == []
    assert "litellm-admin" in _members(realm)
