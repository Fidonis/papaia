"""Env prompts filled from another add-on's exported value (`default_from_addon`, #316)."""

from __future__ import annotations

from pathlib import Path

import pytest

from lib import addons

_MANIFEST = {
    "requires": {"addons": ["provider"]},
    "env_prompts": {
        "API_KEY": {"label": "API key", "default_from_addon": "provider:PROVIDER_API_KEY"}
    },
}


def _provider_bundle(config_dir: Path, content: str) -> None:
    bundle = config_dir / "addons" / "provider"
    bundle.mkdir(parents=True)
    (bundle / ".env").write_text(content, encoding="utf-8")


def test_resolve_reads_only_exported_keys(tmp_path):
    _provider_bundle(tmp_path, "PROVIDER_API_KEY=abc\nPROVIDER_DB_PASSWORD=secret\n")
    providers = {"provider": {"exports": ["PROVIDER_API_KEY"]}}
    assert addons.resolve_addon_defaults(_MANIFEST, providers, tmp_path) == {"API_KEY": "abc"}


@pytest.mark.parametrize(
    ("manifest", "providers", "message"),
    [
        (
            {**_MANIFEST, "requires": {"addons": []}},
            {"provider": {"exports": ["PROVIDER_API_KEY"]}},
            "not listed in requires.addons",
        ),
        (_MANIFEST, {}, "not installed and active"),
        (_MANIFEST, {"provider": {}}, "does not export 'PROVIDER_API_KEY'"),
        (
            {"env_prompts": {"API_KEY": {"default_from_addon": "provider"}}},
            {},
            "must be '<addon>:<KEY>'",
        ),
    ],
)
def test_resolve_rejects(tmp_path, manifest, providers, message):
    with pytest.raises(ValueError, match=message):
        addons.resolve_addon_defaults(manifest, providers, tmp_path)


def test_resolve_skips_a_value_that_is_not_set_yet(tmp_path):
    _provider_bundle(tmp_path, "PROVIDER_API_KEY=CHANGE_ME\n")
    providers = {"provider": {"exports": ["PROVIDER_API_KEY"]}}
    assert addons.resolve_addon_defaults(_MANIFEST, providers, tmp_path) == {}


def test_interactive_prompt_offers_the_value_without_echoing_it(tmp_path, monkeypatch, capsys):
    env_path = tmp_path / ".env"
    env_path.write_text("API_KEY=CHANGE_ME\n", encoding="utf-8")
    monkeypatch.setattr(addons.sys.stdin, "isatty", lambda: True)
    asked: list[str] = []

    def fake_input(prompt: str) -> str:
        asked.append(prompt)
        return ""

    monkeypatch.setattr("builtins.input", fake_input)
    updates = addons.prompt_change_me_vars(env_path, _MANIFEST, tmp_path, {"API_KEY": "abc"})

    assert updates == {"API_KEY": "abc"}
    assert asked == ["  API key [value from provider]: "]
    assert "abc" not in capsys.readouterr().out


# ── the addresses the core gives an add-on's web interfaces ───────────────────────────

_LOCAL_ROOT = (
    "PAPAIA_HOST=https://localhost\nCOMPOSE_PROJECT_NAME=papaia-itest\n"
    "PAPAIA_PROJECT=papaia-itest\nREVERSE_PROXY_PROVIDER=internal_nginx\n"
    "INGRESS_HTTPS_EXT_PORT=57143\n"
)
_DATA = {
    "name": "papaia-data",
    "networks": {"app_network": "${PAPAIA_PROJECT:-papaia}-papaia-data-net"},
    "integration": {"nginx": [{"host_key": "data", "service": "data", "port": 8080}]},
    "env_prompts": {
        "DATA_PUBLIC_URL": {"default_from_core": "DATA_HOST", "type": "url"},
        "DATA_HOST": {"type": "url"},
        "OTHER_URL": {"type": "url"},
    },
}


def _non_interactive(tmp_path: Path, monkeypatch, root: str, bundle: str) -> dict[str, str]:
    (tmp_path / ".env").write_text(root, encoding="utf-8")
    env_path = tmp_path / "addons" / "papaia-data" / ".env"
    env_path.parent.mkdir(parents=True)
    env_path.write_text(bundle, encoding="utf-8")
    monkeypatch.setattr(addons.sys.stdin, "isatty", lambda: False)
    return addons.prompt_change_me_vars(env_path, _DATA, tmp_path)


def test_default_from_core_reads_the_host_the_core_gives_the_interface(tmp_path, monkeypatch):
    """papaia-data takes DATA_PUBLIC_URL from DATA_HOST "in the core's .env"; the core names
    the host `data.<domain>` itself, so the install fills it without a DATA_HOST line. A
    CHANGE_ME key `<HOST_KEY>_HOST` of the add-on's own interface gets the same address;
    any other CHANGE_ME key stays for the operator."""
    updates = _non_interactive(
        tmp_path, monkeypatch, _LOCAL_ROOT,
        "DATA_PUBLIC_URL=CHANGE_ME\nDATA_HOST=CHANGE_ME\nOTHER_URL=CHANGE_ME\n",
    )
    assert updates == {
        "DATA_PUBLIC_URL": "https://data.itest.papaia.localhost:57143",
        "DATA_HOST": "https://data.itest.papaia.localhost:57143",
    }


def test_a_host_set_in_the_root_env_wins_and_no_proxy_names_none(tmp_path, monkeypatch):
    updates = _non_interactive(
        tmp_path, monkeypatch, _LOCAL_ROOT + "DATA_HOST=https://data.example.org\n",
        "DATA_PUBLIC_URL=CHANGE_ME\n",
    )
    assert updates == {"DATA_PUBLIC_URL": "https://data.example.org"}

    no_proxy = tmp_path / "no-proxy"
    no_proxy.mkdir()
    updates = _non_interactive(
        no_proxy, monkeypatch, _LOCAL_ROOT.replace("internal_nginx", "no_proxy"),
        "DATA_PUBLIC_URL=CHANGE_ME\n",
    )
    assert updates == {}


def test_the_install_listing_takes_the_same_addresses(tmp_path):
    """`addon install` lists the images with what the install writes (image_listing_env):
    the address of the add-on's own interface, not a stand-in."""
    import yaml

    (tmp_path / ".env").write_text(_LOCAL_ROOT, encoding="utf-8")
    bundle = tmp_path / "papaia-data" / "deploy" / "papaia-addon"
    bundle.mkdir(parents=True)
    (bundle / "papaia-app.yaml").write_text(yaml.safe_dump(_DATA), encoding="utf-8")
    (bundle / ".env.example").write_text(
        "DATA_PUBLIC_URL=CHANGE_ME\nDATA_HOST=CHANGE_ME\nOTHER_URL=CHANGE_ME\n", encoding="utf-8"
    )
    text = addons.image_listing_env(bundle, tmp_path, "papaia-data", "S")
    env = dict(line.split("=", 1) for line in text.splitlines())
    assert env == {
        "DATA_PUBLIC_URL": "https://data.itest.papaia.localhost:57143",
        "DATA_HOST": "https://data.itest.papaia.localhost:57143",
        "OTHER_URL": "S",
    }
