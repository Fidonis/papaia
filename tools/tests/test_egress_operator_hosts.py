"""Exact egress hosts the operator sets per add-on (`security/egress-operator-hosts.yaml`).

Some add-ons reach hosts that depend on the installation (a tenant name in the host), so the
manifest cannot list them. The add-on declares a frame under `networks.egress.operator_hosts`
(`*.example.org`: one label below a suffix of at least two labels), and the operator names
exact hosts inside that frame. The render merges them into the allow list of the add-on with
port 443. Protected hosts still win; an add-on without a frame gets nothing.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
import yaml
from test_egress import NET, _addon, _env, _protected, _rendered

from lib import cli, compat, deployment, egress, envtree, gen_override

REPO = Path(__file__).resolve().parents[2]
FRAME = "*.sharepoint.com"


def _hosts(config_dir: Path, entries) -> None:
    path = config_dir / egress.OPERATOR_HOSTS_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(entries), encoding="utf-8")


def _entry(*hosts: str, addons=("probe",), name="tenant") -> dict:
    return {"name": name, "hosts": list(hosts), "addons": list(addons)}


def _probe(tmp_path: Path, config_dir: Path, frames=(FRAME,), allow=None, **kwargs) -> None:
    declared: dict = {"network": NET}
    if frames is not None:
        declared["operator_hosts"] = list(frames)
    if allow is not None:
        declared["allow"] = allow
    _addon(tmp_path, config_dir, "probe", {"egress": declared}, **kwargs)


def _allow(config_dir: Path, source: str = "probe") -> dict[str, list[int]]:
    found = {s["name"]: s for s in _rendered(config_dir)["sources"]}[source]
    return {rule["host"]: rule["ports"] for rule in found["allow"]}


def test_the_file_is_named_next_to_the_other_operator_lists():
    assert egress.OPERATOR_HOSTS_FILE == "security/egress-operator-hosts.yaml"
    assert egress.OPERATOR_PORT == 443


def test_the_operator_hosts_join_the_allow_list_on_port_443(tmp_path, config_dir):
    _env(config_dir)
    _probe(tmp_path, config_dir, allow=[{"host": "api.example.org", "ports": [443]}])
    _hosts(config_dir, [_entry("contoso.sharepoint.com", "contoso-my.sharepoint.com")])

    egress.render(config_dir)

    assert _allow(config_dir) == {
        "api.example.org": [443],
        "contoso.sharepoint.com": [443],
        "contoso-my.sharepoint.com": [443],
    }


def test_an_operator_host_adds_443_to_a_host_the_manifest_lists(tmp_path, config_dir):
    _env(config_dir)
    _probe(tmp_path, config_dir, allow=[{"host": "contoso.sharepoint.com", "ports": [8443]}])
    _hosts(config_dir, [_entry("contoso.sharepoint.com")])

    egress.render(config_dir)

    assert _allow(config_dir) == {"contoso.sharepoint.com": [443, 8443]}


def test_the_proxy_configuration_keeps_its_format(tmp_path, config_dir):
    _env(config_dir)
    _probe(tmp_path, config_dir)
    _hosts(config_dir, [_entry("contoso.sharepoint.com")])

    egress.render(config_dir)

    config = _rendered(config_dir)
    assert config["format"] == "papaia.egress/1"
    (source,) = config["sources"]
    assert set(source) == {"name", "alias", "allow", "internal"}
    assert source["allow"] == [{"host": "contoso.sharepoint.com", "ports": [443]}]


def test_one_entry_serves_several_addons_inside_each_frame(tmp_path, config_dir):
    _env(config_dir)
    _probe(tmp_path, config_dir)
    _addon(
        tmp_path, config_dir, "other",
        {"egress": {"network": "papaia-other-egress", "operator_hosts": ["*.sharepoint.com"]}},
    )
    _hosts(config_dir, [_entry("contoso.sharepoint.com", addons=["probe", "other"])])

    egress.render(config_dir)

    assert _allow(config_dir, "probe") == {"contoso.sharepoint.com": [443]}
    assert _allow(config_dir, "other") == {"contoso.sharepoint.com": [443]}


def test_a_host_of_one_addon_never_reaches_another(tmp_path, config_dir):
    _env(config_dir)
    _probe(tmp_path, config_dir)
    _addon(
        tmp_path, config_dir, "other",
        {"egress": {"network": "papaia-other-egress", "operator_hosts": ["*.sharepoint.com"]}},
    )
    _hosts(config_dir, [_entry("contoso.sharepoint.com")])

    egress.render(config_dir)

    assert _allow(config_dir, "probe") == {"contoso.sharepoint.com": [443]}
    assert _allow(config_dir, "other") == {}


def test_without_the_file_nothing_changes_and_nothing_is_created(tmp_path, config_dir):
    _env(config_dir)
    _probe(tmp_path, config_dir)

    egress.render(config_dir)

    assert _allow(config_dir) == {}
    assert not (config_dir / egress.OPERATOR_HOSTS_FILE).exists()


def test_an_empty_file_changes_nothing(tmp_path, config_dir):
    _env(config_dir)
    _probe(tmp_path, config_dir)
    (config_dir / "security").mkdir(parents=True)
    (config_dir / egress.OPERATOR_HOSTS_FILE).write_text("", encoding="utf-8")

    egress.render(config_dir)

    assert _allow(config_dir) == {}


def test_entries_of_addons_that_are_not_active_are_ignored(tmp_path, config_dir):
    _env(config_dir)
    _probe(tmp_path, config_dir, active=False)
    _hosts(
        config_dir,
        [_entry("contoso.sharepoint.com", addons=["probe", "gone"], name="tenant")],
    )

    egress.render(config_dir)

    assert _rendered(config_dir)["sources"] == []


@pytest.mark.parametrize(
    "host",
    [
        "contoso.sharepoint.com.",  # trailing dot
        "Contoso.sharepoint.com",  # upper case
        "*.sharepoint.com",  # wildcard
        "contoso.sharepoint.com:443",  # port
        "https://contoso.sharepoint.com",  # scheme
        "contoso.sharepoint.com/path",  # path
        "203.0.113.7",  # address
        "2001:db8::1",  # address
        "contoso",  # single label
        "contoso.sharepoint.com\n",  # final line feed
        " contoso.sharepoint.com",  # blank
        "",  # empty
        "con toso.sharepoint.com",
        "-contoso.sharepoint.com",
        "contoso..sharepoint.com",
        "egress-contoso.sharepoint.com",  # names a service of the stack
        "papaia-contoso.sharepoint.com",
        "contoso.docker.internal",
        7,
        None,
        ["contoso.sharepoint.com"],
    ],
)
def test_a_malformed_operator_host_stops_the_render(tmp_path, config_dir, host):
    _env(config_dir)
    _probe(tmp_path, config_dir, frames=("*.sharepoint.com",))
    _hosts(config_dir, [_entry(host)])

    with pytest.raises(egress.EgressError, match="egress-operator-hosts.yaml"):
        egress.render(config_dir)
    with pytest.raises(egress.EgressError, match="egress-operator-hosts.yaml"):
        gen_override.generate_overrides(config_dir, tmp_path)


@pytest.mark.parametrize(
    "host",
    [
        "sharepoint.com",  # the suffix itself is not below the frame
        "a.b.sharepoint.com",  # two labels below it
        "contoso.example.org",  # another suffix
        "contoso.sharepoint.com.example.org",
        "contososharepoint.com",
    ],
)
def test_a_host_outside_the_frame_stops_the_render_and_names_it(tmp_path, config_dir, host):
    _env(config_dir)
    _probe(tmp_path, config_dir)
    _hosts(config_dir, [_entry(host)])

    with pytest.raises(egress.EgressError, match="probe") as caught:
        egress.render(config_dir)
    assert host in str(caught.value)
    assert FRAME in str(caught.value)


def test_a_host_may_sit_in_any_frame_of_the_addon(tmp_path, config_dir):
    _env(config_dir)
    _probe(tmp_path, config_dir, frames=("*.sharepoint.com", "*.office.example"))
    _hosts(config_dir, [_entry("contoso.sharepoint.com", "files.office.example")])

    egress.render(config_dir)

    assert set(_allow(config_dir)) == {"contoso.sharepoint.com", "files.office.example"}


@pytest.mark.parametrize("frames", [None, []])
def test_an_addon_without_a_frame_gets_no_operator_host(tmp_path, config_dir, frames):
    _env(config_dir)
    _probe(tmp_path, config_dir, frames=frames)
    _hosts(config_dir, [_entry("contoso.sharepoint.com")])

    with pytest.raises(egress.EgressError, match="probe") as caught:
        egress.render(config_dir)
    assert "operator_hosts" in str(caught.value)
    with pytest.raises(egress.EgressError):
        gen_override.generate_overrides(config_dir, tmp_path)


def test_an_addon_without_an_egress_network_gets_no_operator_host(tmp_path, config_dir):
    _env(config_dir)
    _addon(tmp_path, config_dir, "probe", {})
    _hosts(config_dir, [_entry("contoso.sharepoint.com")])

    with pytest.raises(egress.EgressError, match="probe"):
        egress.render(config_dir)


def test_a_protected_host_wins_over_an_operator_host(tmp_path, config_dir, capsys):
    _env(config_dir)
    _probe(tmp_path, config_dir)
    _hosts(config_dir, [_entry("contoso.sharepoint.com", "other.sharepoint.com")])
    egress.render(config_dir)
    assert "contoso.sharepoint.com" in _allow(config_dir)
    capsys.readouterr()

    # Protecting a host that is listed reaches the proxy at the next render.
    _protected(config_dir, [{"name": "erp", "hosts": ["contoso.sharepoint.com", "10.0.0.5"]}])
    egress.render(config_dir)

    assert _allow(config_dir) == {"other.sharepoint.com": [443]}
    assert _rendered(config_dir)["protected"][0]["hosts"] == [
        "contoso.sharepoint.com", "10.0.0.5",
    ]
    err = capsys.readouterr().err
    assert err.count("WARNING") == 1
    assert "'contoso.sharepoint.com'" in err and "'probe'" in err and "protected host" in err


def test_a_protected_host_is_compared_in_normal_form(tmp_path, config_dir):
    _env(config_dir)
    _probe(tmp_path, config_dir)
    _protected(config_dir, [{"name": "erp", "hosts": ["Contoso.SharePoint.com."]}])
    _hosts(config_dir, [_entry("contoso.sharepoint.com")])

    egress.render(config_dir)

    assert _allow(config_dir) == {}


def test_a_render_that_stops_leaves_the_configuration_in_force(tmp_path, config_dir):
    _env(config_dir)
    _probe(tmp_path, config_dir)
    _hosts(config_dir, [_entry("contoso.sharepoint.com")])
    egress.render(config_dir)

    _hosts(config_dir, [_entry("not a host")])
    with pytest.raises(egress.EgressError):
        egress.render(config_dir)

    assert _allow(config_dir) == {"contoso.sharepoint.com": [443]}


def test_a_key_that_is_no_string_is_an_error_that_names_the_file(tmp_path, config_dir):
    _env(config_dir)
    _probe(tmp_path, config_dir)
    _hosts(config_dir, [{**_entry("contoso.sharepoint.com"), 1: "x"}])

    with pytest.raises(egress.EgressError, match="egress-operator-hosts.yaml"):
        egress.render(config_dir)


def test_other_protected_hosts_do_not_stop_the_render(tmp_path, config_dir):
    _env(config_dir)
    _probe(tmp_path, config_dir)
    _protected(config_dir, [{"name": "erp", "hosts": ["erp.example.local", "10.0.0.0/8"]}])
    _hosts(config_dir, [_entry("contoso.sharepoint.com")])

    egress.render(config_dir)

    assert _allow(config_dir) == {"contoso.sharepoint.com": [443]}
    assert _rendered(config_dir)["protected"][0]["name"] == "erp"


@pytest.mark.parametrize(
    "entries",
    [
        {"name": "t"},  # not a list
        ["contoso.sharepoint.com"],  # not a mapping
        [{"name": "t", "hosts": ["a.sharepoint.com"], "addons": ["probe"], "x": 1}],
        [{"name": "t", "hosts": [], "addons": ["probe"]}],
        [{"name": "t", "hosts": ["a.sharepoint.com"], "addons": []}],
        [{"name": "t", "hosts": "a.sharepoint.com", "addons": ["probe"]}],
        [{"name": "t", "hosts": ["a.sharepoint.com"], "addons": "probe"}],
        [{"name": "t", "hosts": ["a.sharepoint.com"], "addons": ["Probe X"]}],
        [{"name": "t", "hosts": ["a.sharepoint.com"], "addons": [3]}],
        [{"name": "T X", "hosts": ["a.sharepoint.com"], "addons": ["probe"]}],
        [{"hosts": ["a.sharepoint.com"], "addons": ["probe"]}],
    ],
)
def test_an_invalid_file_stops_the_render(tmp_path, config_dir, entries):
    _env(config_dir)
    _probe(tmp_path, config_dir)
    _hosts(config_dir, entries)

    with pytest.raises(egress.EgressError, match="egress-operator-hosts.yaml"):
        egress.render(config_dir)


def test_a_file_that_is_not_yaml_stops_the_render(tmp_path, config_dir):
    _env(config_dir)
    _probe(tmp_path, config_dir)
    (config_dir / "security").mkdir(parents=True)
    (config_dir / egress.OPERATOR_HOSTS_FILE).write_text("- {", encoding="utf-8")

    with pytest.raises(egress.EgressError, match="egress-operator-hosts.yaml"):
        egress.render(config_dir)


def test_too_many_hosts_stop_the_render(tmp_path, config_dir):
    _env(config_dir)
    _probe(tmp_path, config_dir)
    _hosts(config_dir, [_entry(*(f"t{i}.sharepoint.com" for i in range(257)))])

    with pytest.raises(egress.EgressError, match="at most"):
        egress.render(config_dir)


@pytest.mark.parametrize(
    "frames",
    [
        "*.sharepoint.com",  # not a list
        ["sharepoint.com"],  # not a frame
        ["*"],
        ["*."],
        ["*.com"],  # one label: a whole top-level domain
        ["**.sharepoint.com"],
        ["*.*.sharepoint.com"],
        ["a.*.sharepoint.com"],
        ["*.Sharepoint.com"],
        ["*.sharepoint.com."],
        ["*.sharepoint.com:443"],
        ["https://*.sharepoint.com"],
        ["*.203.0.113.7"],
        ["*.0.0.1"],  # a suffix that ends in a number reads as an address
        ["*.1.2"],
        ["*.0.113.7"],
        ["*.example.0x7f"],
        ["*.localhost"],
        ["*.docker.internal"],
        ["*.papaia-x.example.org"],
        [7],
        [None],
    ],
)
def test_an_unusable_frame_in_the_manifest_stops_the_render(tmp_path, config_dir, frames):
    _env(config_dir)
    _addon(tmp_path, config_dir, "probe", {"egress": {"network": NET, "operator_hosts": frames}})

    with pytest.raises(egress.EgressError, match=r"operator_hosts: "):
        egress.render(config_dir)
    with pytest.raises(egress.EgressError, match=r"operator_hosts: "):
        gen_override.generate_overrides(config_dir, tmp_path)


def test_a_frame_alone_opens_nothing(tmp_path, config_dir):
    _env(config_dir)
    _probe(tmp_path, config_dir)

    egress.render(config_dir)

    assert json.loads((config_dir / egress.CONFIG_FILE).read_text())["sources"][0]["allow"] == []


def test_the_attachment_override_is_written_as_before(tmp_path, config_dir):
    _env(config_dir)
    _probe(tmp_path, config_dir)
    _hosts(config_dir, [_entry("contoso.sharepoint.com")])

    written = gen_override.generate_overrides(config_dir, tmp_path)

    assert egress.override_path(config_dir, "probe") in written


def test_the_declaration_carries_the_frames(tmp_path, config_dir):
    _env(config_dir)
    _probe(tmp_path, config_dir, frames=("*.sharepoint.com", "*.office.example"))

    (declared,) = egress.declarations(config_dir, tmp_path)

    assert declared["operator_hosts"] == ["*.sharepoint.com", "*.office.example"]


# ─────────────────────────────────────────────────────────────────────────
# add-on contract generation 33
# ─────────────────────────────────────────────────────────────────────────


def _core(current: int) -> compat.CoreTarget:
    target = compat.resolve_core_target(REPO)
    return compat.CoreTarget(
        platform_version=target.platform_version,
        addon_api=(1, current),
        services=target.services,
        networks=target.networks,
    )


def _manifest(frames=(FRAME,)) -> dict:
    return {
        "name": "crm",
        "requires": {"addon_api": [33]},
        "networks": {"egress": {"network": "papaia-crm-egress", "operator_hosts": list(frames)}},
    }


def test_the_frame_belongs_to_generation_33():
    assert compat.GENERATION_FEATURES["networks.egress.operator_hosts"] == 33
    assert compat.resolve_addon_api_window(REPO) == (1, 33)
    assert 33 in compat.ADDON_API_GENERATIONS


def test_a_manifest_with_a_frame_is_listed_with_its_generation():
    used = dict(compat.manifest_generation_features(_manifest()))

    assert used["networks.egress.operator_hosts"] == 33
    assert used["networks.egress"] == 7


def test_a_manifest_without_a_frame_still_needs_only_generation_7():
    manifest = {"name": "crm", "networks": {"egress": {"network": "papaia-crm-egress"}}}

    used = dict(compat.manifest_generation_features(manifest))

    assert "networks.egress.operator_hosts" not in used


def test_an_empty_key_counts_as_a_use_of_the_generation():
    manifest = {"name": "crm", "networks": {"egress": {"network": "n", "operator_hosts": None}}}

    used = dict(compat.manifest_generation_features(manifest))

    assert used["networks.egress.operator_hosts"] == 33


def test_a_core_below_the_generation_refuses_the_key():
    result = compat.evaluate_addon("crm", _manifest(), _core(32))

    assert result.status == compat.STATUS_INCOMPATIBLE
    assert "missing generation 33" in result.reason

    manifest = _manifest()
    manifest["requires"] = {"addon_api": [7, 16]}
    result = compat.evaluate_addon("crm", manifest, _core(32))
    assert result.status == compat.STATUS_INCOMPATIBLE
    assert "`networks.egress.operator_hosts` (addon_api 33)" in result.reason


def test_the_current_core_serves_the_key():
    result = compat.evaluate_addon("crm", _manifest(), _core(33))

    assert result.status != compat.STATUS_INCOMPATIBLE


def test_a_frame_of_one_label_says_that_it_takes_in_a_whole_top_level_domain(
    tmp_path, config_dir
):
    _env(config_dir)
    _addon(tmp_path, config_dir, "probe", {"egress": {"network": NET, "operator_hosts": ["*.com"]}})

    with pytest.raises(egress.EgressError, match="top-level domain"):
        egress.render(config_dir)


def test_an_entry_for_an_addon_that_is_not_installed_warns_and_stops_nothing(
    tmp_path, config_dir, capsys
):
    _env(config_dir)
    _probe(tmp_path, config_dir)
    _hosts(config_dir, [_entry("contoso.sharepoint.com", addons=["probe", "prboe"])])

    egress.render(config_dir)

    assert _allow(config_dir) == {"contoso.sharepoint.com": [443]}
    err = capsys.readouterr().err
    assert "WARNING" in err and "'prboe'" in err and "not installed" in err
    assert "'probe'" not in err


def test_an_installed_but_inactive_addon_is_not_reported_as_missing(
    tmp_path, config_dir, capsys
):
    _env(config_dir)
    _probe(tmp_path, config_dir, active=False)
    _hosts(config_dir, [_entry("contoso.sharepoint.com")])

    egress.render(config_dir)

    assert "not installed" not in capsys.readouterr().err


@pytest.mark.parametrize(
    "host", ["0x7f.0.0.1", "127.1", "contoso.1", "contoso.0x1", "contoso.sharepoint.0x7f"]
)
def test_a_host_that_ends_in_a_number_is_refused_with_its_reason(tmp_path, config_dir, host):
    _env(config_dir)
    _probe(tmp_path, config_dir)
    _hosts(config_dir, [_entry(host)])

    with pytest.raises(egress.EgressError, match="egress-operator-hosts.yaml") as caught:
        egress.render(config_dir)
    assert repr(host) in str(caught.value)
    assert "ends in a number" in str(caught.value)


def test_the_warning_for_an_unknown_addon_comes_once_from_the_render_only(
    tmp_path, config_dir, capsys
):
    _env(config_dir)
    _probe(tmp_path, config_dir)
    _hosts(config_dir, [_entry("contoso.sharepoint.com", addons=["probe", "prboe"])])

    egress.declarations(config_dir, tmp_path)
    gen_override.generate_overrides(config_dir, tmp_path)
    assert capsys.readouterr().err == ""

    egress.render(config_dir)
    assert capsys.readouterr().err.count("'prboe'") == 1


# ─────────────────────────────────────────────────────────────────────────
# commands that change the registered version
# ─────────────────────────────────────────────────────────────────────────


def _version(root: Path, number: int, frames) -> Path:
    """One version of the add-on `probe` in a directory of its own."""
    path = root / f"v{number}" / "probe"
    path.mkdir(parents=True)
    declared: dict = {"network": NET}
    if frames is not None:
        declared["operator_hosts"] = list(frames)
    manifest = {
        "name": "probe", "version": f"{number}.0.0", "papaia_compat": ">=0.1.0",
        "description": "probe",
        "networks": {"app_network": "probe-net", "attach": [], "egress": declared},
    }
    (path / "papaia-app.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")
    compose = {"services": {}, "networks": {"egress": {"name": NET, "internal": True}}}
    (path / "docker-compose.yml").write_text(yaml.safe_dump(compose), encoding="utf-8")
    (path / ".env.example").write_text("", encoding="utf-8")
    return path


@pytest.fixture
def run(repo_root: Path, config_dir: Path):
    """The command line of lib/cli.py, as papaia-ctl calls it, on a core of this
    contract generation."""
    envtree.init(config_dir, repo_root, env_name="papaia")
    shutil.copy(REPO / "ADDON_API", repo_root / "ADDON_API")
    (config_dir / "deployment.yaml").write_text("addons: []\n", encoding="utf-8")

    def call(command: str, *args: str) -> int:
        return cli.main(["--repo-root", str(repo_root), "--config-dir", str(config_dir),
                         command, "--name=probe", *args])

    return call


def _registered(config_dir: Path) -> str:
    return (config_dir / "deployment.yaml").read_text(encoding="utf-8")


@pytest.mark.parametrize("command", ["addon-upgrade-plan", "addon-upgrade-apply"])
def test_an_upgrade_that_loses_a_listed_host_is_refused_before_anything_changes(
    tmp_path, config_dir, run, capsys, command
):
    assert run("addon-install", f"--path={_version(tmp_path, 1, [FRAME])}") == 0
    _hosts(config_dir, [_entry("contoso.sharepoint.com")])
    before = _registered(config_dir)
    narrower = _version(tmp_path, 2, ["*.example.org"])
    capsys.readouterr()

    assert run(command, f"--path={narrower}") == 2

    assert "'contoso.sharepoint.com'" in capsys.readouterr().err
    assert _registered(config_dir) == before


@pytest.mark.parametrize("command", ["addon-rollback-plan", "addon-rollback-apply"])
def test_a_rollback_to_a_version_without_the_frame_is_refused_before_anything_changes(
    tmp_path, config_dir, run, capsys, command
):
    assert run("addon-install", f"--path={_version(tmp_path, 1, None)}") == 0
    assert run("addon-upgrade-apply", f"--path={_version(tmp_path, 2, [FRAME])}") == 0
    _hosts(config_dir, [_entry("contoso.sharepoint.com")])
    before = _registered(config_dir)
    capsys.readouterr()

    assert run(command) == 2

    assert "'contoso.sharepoint.com'" in capsys.readouterr().err
    assert _registered(config_dir) == before

    # With the host out of the file the way back is open.
    (config_dir / egress.OPERATOR_HOSTS_FILE).unlink()
    assert run("addon-rollback-apply") == 0


def test_the_way_back_of_a_failed_upgrade_is_not_held_by_the_file(tmp_path, config_dir, run,
                                                                  capsys):
    """The containers still run the old version: the registration goes back to it, the command
    succeeds and names the host and the next step; the render waits for the corrected file."""
    assert run("addon-install", f"--path={_version(tmp_path, 1, None)}") == 0
    assert run("addon-upgrade-apply", f"--path={_version(tmp_path, 2, [FRAME])}") == 0
    _hosts(config_dir, [_entry("contoso.sharepoint.com")])
    capsys.readouterr()

    assert run("addon-rollback-apply", "--automatic") == 0

    err = capsys.readouterr().err
    assert "is refused" not in err and "'contoso.sharepoint.com'" in err
    assert "papaia-ctl start" in err
    registered = deployment.load(config_dir)["addons"][0]
    assert Path(registered["path"]).parent.name == "v1"


def test_an_install_that_cannot_take_a_listed_host_is_refused_before_anything_changes(
    tmp_path, config_dir, run, capsys
):
    _hosts(config_dir, [_entry("contoso.sharepoint.com")])
    before = _registered(config_dir)

    assert run("addon-install", f"--path={_version(tmp_path, 1, None)}") == 2

    assert "'contoso.sharepoint.com'" in capsys.readouterr().err
    assert _registered(config_dir) == before
    assert not (config_dir / "addons" / "probe").exists()
    assert run("addon-install", f"--path={_version(tmp_path, 2, [FRAME])}") == 0
