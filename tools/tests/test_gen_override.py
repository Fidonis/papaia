from __future__ import annotations

from pathlib import Path

import yaml

from lib import common, envtree, gen_override

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def test_generate_overrides_empty_on_lean_core(repo_root, config_dir):
    envtree.init(config_dir, repo_root, env_name="papaia")
    written = gen_override.generate_overrides(config_dir)
    assert written == []
    # overrides/ contains only the addons/ subdirectory — no override files
    assert list((config_dir / "overrides").glob("*.yml")) == []


def test_generate_override_synthetic_fixture():
    manifest = yaml.safe_load(
        (FIXTURES_DIR / "addon-paperless" / "papaia-app.yaml").read_text(encoding="utf-8")
    )

    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        config_dir = Path(tmp)
        (config_dir / "overrides").mkdir()
        out_path = gen_override.generate_override(manifest, config_dir)

        assert out_path is not None
        assert out_path.name == "docker-compose.paperless.override.yml"
        override = yaml.safe_load(out_path.read_text(encoding="utf-8"))
        assert override["services"]["nginx-proxy-manager"]["networks"] == ["papaia-paperless-net"]
        # Paperless takes the identity from a header: the chat service reaches its MCP
        # server over a front network and is never on the Paperless network itself.
        assert override["services"]["librechat"]["networks"] == ["papaia-paperless-front"]
        assert override["networks"]["papaia-paperless-net"]["external"] is True


def test_generate_override_returns_none_without_networks():
    out_path = gen_override.generate_override({"name": "foo"}, Path("/tmp/unused"))
    assert out_path is None


# ── deployment-scoped app_network (addon_api 2) ──────────────────────────────


def _templated_manifest() -> dict:
    return {
        "name": "docs",
        "networks": {
            "app_network": "${PAPAIA_PROJECT:-papaia}-docs-net",
            "attach": ["librechat", "litellm"],
        },
    }


def _set_papaia_project(config_dir: Path, value: str) -> None:
    env = common.parse_env_file(config_dir / ".env")
    env["PAPAIA_PROJECT"] = value
    common.write_env_file(config_dir / ".env", env)


def test_resolve_app_network_literal_is_returned_unchanged(config_dir, repo_root):
    envtree.init(config_dir, repo_root, env_name="papaia")
    assert (
        gen_override.resolve_app_network("papaia-qdrant-net", config_dir)
        == "papaia-qdrant-net"
    )


def test_resolve_app_network_falls_back_to_default_without_env(tmp_path):
    # No rendered .env yet -> ${PAPAIA_PROJECT:-papaia} takes the default.
    assert (
        gen_override.resolve_app_network(
            "${PAPAIA_PROJECT:-papaia}-qdrant-net", tmp_path
        )
        == "papaia-qdrant-net"
    )


def test_resolve_app_network_scopes_to_papaia_project(config_dir, repo_root):
    envtree.init(config_dir, repo_root, env_name="papaia")
    _set_papaia_project(config_dir, "papaia-dev")
    assert (
        gen_override.resolve_app_network(
            "${PAPAIA_PROJECT:-papaia}-qdrant-net", config_dir
        )
        == "papaia-dev-qdrant-net"
    )


def test_generate_override_resolves_templated_app_network(config_dir, repo_root):
    envtree.init(config_dir, repo_root, env_name="papaia")
    _set_papaia_project(config_dir, "papaia-dev")

    out_path = gen_override.generate_override(_templated_manifest(), config_dir)

    assert out_path is not None
    override = yaml.safe_load(out_path.read_text(encoding="utf-8"))
    assert override["services"]["librechat"]["networks"] == ["papaia-dev-docs-net"]
    # LiteLLM answers to its neutral name there as well (addon_api 32).
    assert override["services"]["litellm"]["networks"] == {
        "papaia-dev-docs-net": {"aliases": ["model-gateway"]}
    }
    assert override["networks"]["papaia-dev-docs-net"]["external"] is True
    # The start-up guard reads the resolved name back out of the file.
    assert gen_override.external_networks(out_path) == ["papaia-dev-docs-net"]


def test_generate_override_templated_default_env_matches_legacy_name(config_dir, repo_root):
    envtree.init(config_dir, repo_root, env_name="papaia")

    out_path = gen_override.generate_override(_templated_manifest(), config_dir)

    override = yaml.safe_load(out_path.read_text(encoding="utf-8"))
    # PAPAIA_PROJECT=papaia (the shipped default) -> the pre-templating name,
    # so single-deployment hosts are unaffected.
    assert override["networks"]["papaia-docs-net"]["external"] is True


def test_generate_ssl_cert_override_creates_file_for_external_oidc(config_dir, repo_root):
    envtree.init(config_dir, repo_root, env_name="papaia")
    gen_override.generate_ssl_cert_override(config_dir, "external_oidc")

    out_path = config_dir / "overrides" / "docker-compose.ssl-cert.override.yml"
    assert out_path.is_file()
    override = yaml.safe_load(out_path.read_text(encoding="utf-8"))
    services = override["services"]
    assert services["oauth2-proxy"]["environment"]["SSL_CERT_FILE"] == ""
    assert services["localai"]["environment"]["SSL_CERT_FILE"] == ""


def test_ssl_cert_override_covers_every_rag_service_that_mounts_the_ca(config_dir, repo_root):
    """qdrant-mcp and qdrant-ingest set SSL_CERT_FILE to the local CA; with an
    external IdP that file does not exist and TLS calls to the issuer would fail."""
    envtree.init(config_dir, repo_root, env_name="papaia")
    gen_override.generate_ssl_cert_override(config_dir, "external_oidc")

    out_path = config_dir / "overrides" / "docker-compose.ssl-cert.override.yml"
    services = yaml.safe_load(out_path.read_text(encoding="utf-8"))["services"]
    assert services["qdrant-mcp"]["environment"]["SSL_CERT_FILE"] == ""
    assert services["qdrant-ingest"]["environment"]["SSL_CERT_FILE"] == ""
    # knowledge-map-mcp mounts the same CA cert; without the cleared variable
    # the module's httpx client crash-loops on the absent file.
    assert services["knowledge-map-mcp"]["environment"]["SSL_CERT_FILE"] == ""


def test_ssl_cert_override_leaves_litellm_on_its_ca_bundle(config_dir, repo_root):
    """LiteLLM's image has no hashed CA directory, so an empty SSL_CERT_FILE leaves
    Python's default SSL context without a single root."""
    envtree.init(config_dir, repo_root, env_name="papaia")
    gen_override.generate_ssl_cert_override(config_dir, "external_oidc")

    out_path = config_dir / "overrides" / "docker-compose.ssl-cert.override.yml"
    assert "litellm" not in yaml.safe_load(out_path.read_text(encoding="utf-8"))["services"]


def test_generate_ssl_cert_override_removes_file_for_internal_keycloak(config_dir, repo_root):
    envtree.init(config_dir, repo_root, env_name="papaia")
    # First create the file as if a prior external-OIDC run wrote it
    gen_override.generate_ssl_cert_override(config_dir, "external_oidc")
    out_path = config_dir / "overrides" / "docker-compose.ssl-cert.override.yml"
    assert out_path.is_file()

    # Switching back to internal_keycloak must remove it
    gen_override.generate_ssl_cert_override(config_dir, "internal_keycloak")
    assert not out_path.exists()


def _localai_override(config_dir: Path) -> Path:
    return config_dir / "overrides" / "docker-compose.localai-gpu.override.yml"


def test_localai_gpu_override_uses_the_pinned_variant_image(config_dir, repo_root):
    envtree.init(config_dir, repo_root, env_name="papaia")
    gen_override.generate_localai_gpu_override(config_dir, repo_root, "nvidia-cuda-13")

    override = yaml.safe_load(_localai_override(config_dir).read_text(encoding="utf-8"))
    localai = override["services"]["localai"]
    # The fixture's pin, with its digest — proof the image is read back from the
    # compose file rather than stored in the config dir.
    assert localai["image"] == "localai/localai:v9.9.9-gpu-nvidia-cuda-13@sha256:" + "2" * 64
    device = localai["deploy"]["resources"]["reservations"]["devices"][0]
    assert device["driver"] == "nvidia"


def test_localai_gpu_override_intel_passes_dri(config_dir, repo_root):
    envtree.init(config_dir, repo_root, env_name="papaia")
    gen_override.generate_localai_gpu_override(config_dir, repo_root, "intel")

    localai = yaml.safe_load(_localai_override(config_dir).read_text(encoding="utf-8"))["services"][
        "localai"
    ]
    assert localai["image"] == "localai/localai:v9.9.9-gpu-intel@sha256:" + "3" * 64
    assert localai["devices"] == ["/dev/dri:/dev/dri"]
    assert "deploy" not in localai


def test_localai_gpu_override_hipblas_passes_kfd(config_dir, repo_root):
    envtree.init(config_dir, repo_root, env_name="papaia")
    gen_override.generate_localai_gpu_override(config_dir, repo_root, "hipblas")

    localai = yaml.safe_load(_localai_override(config_dir).read_text(encoding="utf-8"))["services"][
        "localai"
    ]
    assert localai["image"] == "localai/localai:v9.9.9-gpu-hipblas@sha256:" + "4" * 64
    assert localai["devices"] == ["/dev/dri:/dev/dri", "/dev/kfd:/dev/kfd"]
    assert localai["group_add"] == ["video"]


def test_localai_gpu_override_vulkan_uses_present_devices(config_dir, repo_root, tmp_path):
    envtree.init(config_dir, repo_root, env_name="papaia")
    dev_root = tmp_path / "dev"
    (dev_root / "dri").mkdir(parents=True)

    gen_override.generate_localai_gpu_override(config_dir, repo_root, "vulkan", dev_root)

    localai = yaml.safe_load(_localai_override(config_dir).read_text(encoding="utf-8"))["services"][
        "localai"
    ]
    assert localai["image"] == "localai/localai:v9.9.9-gpu-vulkan@sha256:" + "5" * 64
    assert localai["devices"] == ["/dev/dri:/dev/dri"]


def test_localai_gpu_override_removed_for_cpu(config_dir, repo_root):
    envtree.init(config_dir, repo_root, env_name="papaia")
    gen_override.generate_localai_gpu_override(config_dir, repo_root, "intel")
    assert _localai_override(config_dir).is_file()

    # Switching a host back to CPU has to take the override away again,
    # otherwise the GPU image would keep being pulled.
    gen_override.generate_localai_gpu_override(config_dir, repo_root, "cpu")
    assert not _localai_override(config_dir).exists()


def test_localai_gpu_override_removed_for_unset_variant(config_dir, repo_root):
    envtree.init(config_dir, repo_root, env_name="papaia")
    gen_override.generate_localai_gpu_override(config_dir, repo_root, "intel")
    gen_override.generate_localai_gpu_override(config_dir, repo_root, "")
    assert not _localai_override(config_dir).exists()


def test_localai_gpu_override_ignores_unknown_variant(config_dir, repo_root):
    envtree.init(config_dir, repo_root, env_name="papaia")
    gen_override.generate_localai_gpu_override(config_dir, repo_root, "quantum")
    assert not _localai_override(config_dir).exists()


def test_localai_gpu_override_declares_no_external_networks(config_dir, repo_root):
    """The start-up loop skips overrides whose external networks are absent —
    this one must never be skipped."""
    envtree.init(config_dir, repo_root, env_name="papaia")
    gen_override.generate_localai_gpu_override(config_dir, repo_root, "intel")
    assert gen_override.external_networks(_localai_override(config_dir)) == []


def test_localai_gpu_override_skipped_when_image_is_unpinned(config_dir, repo_root):
    envtree.init(config_dir, repo_root, env_name="papaia")
    compose = repo_root / "src/ai/localai/docker-compose.yml"
    compose.write_text(
        "services:\n  localai:\n    image: localai/localai\n", encoding="utf-8"
    )
    gen_override.generate_localai_gpu_override(config_dir, repo_root, "intel")
    assert not _localai_override(config_dir).exists()


def test_localai_gpu_override_skipped_when_compose_is_missing(config_dir, repo_root):
    envtree.init(config_dir, repo_root, env_name="papaia")
    (repo_root / "src/ai/localai/docker-compose.yml").unlink()
    gen_override.generate_localai_gpu_override(config_dir, repo_root, "intel")
    assert not _localai_override(config_dir).exists()


def _write_addon_deployment(config_dir: Path, addons: list[dict]) -> None:
    deployment_path = config_dir / "deployment.yaml"
    deployment = yaml.safe_load(deployment_path.read_text(encoding="utf-8")) or {}
    deployment["addons"] = addons
    common.atomic_write(
        deployment_path,
        yaml.safe_dump(deployment, sort_keys=False, default_flow_style=False),
    )


def _paperless_entry(active: bool) -> dict:
    return {
        "name": "paperless",
        "active": active,
        "path": str(FIXTURES_DIR / "addon-paperless"),
    }


def test_addon_ssl_cert_override_created_for_external_oidc(config_dir, repo_root):
    envtree.init(config_dir, repo_root, env_name="papaia")
    _write_addon_deployment(config_dir, [_paperless_entry(active=True)])

    gen_override.generate_addon_ssl_cert_overrides(config_dir, "external_oidc", repo_root)

    out_path = (
        config_dir / "overrides" / "addons" / "docker-compose.paperless-ssl-cert.override.yml"
    )
    assert out_path.is_file()
    override = yaml.safe_load(out_path.read_text(encoding="utf-8"))
    assert override["services"]["paperless"]["environment"]["REQUESTS_CA_BUNDLE"] == ""
    assert override["services"]["paperless-mcp"]["environment"]["SSL_CERT_FILE"] == ""


def test_addon_ssl_cert_override_removed_for_internal_keycloak(config_dir, repo_root):
    envtree.init(config_dir, repo_root, env_name="papaia")
    _write_addon_deployment(config_dir, [_paperless_entry(active=True)])

    gen_override.generate_addon_ssl_cert_overrides(config_dir, "external_oidc", repo_root)
    out_path = (
        config_dir / "overrides" / "addons" / "docker-compose.paperless-ssl-cert.override.yml"
    )
    assert out_path.is_file()

    gen_override.generate_addon_ssl_cert_overrides(config_dir, "internal_keycloak", repo_root)
    assert not out_path.exists()


def test_addon_ssl_cert_override_removed_when_addon_inactive(config_dir, repo_root):
    envtree.init(config_dir, repo_root, env_name="papaia")
    _write_addon_deployment(config_dir, [_paperless_entry(active=True)])

    gen_override.generate_addon_ssl_cert_overrides(config_dir, "external_oidc", repo_root)
    out_path = (
        config_dir / "overrides" / "addons" / "docker-compose.paperless-ssl-cert.override.yml"
    )
    assert out_path.is_file()

    _write_addon_deployment(config_dir, [_paperless_entry(active=False)])
    gen_override.generate_addon_ssl_cert_overrides(config_dir, "external_oidc", repo_root)
    assert not out_path.exists()


def test_addon_ssl_cert_override_written_for_an_inactive_addon_named_active(
    config_dir, repo_root
):
    # `addon uninstall --clean-up` runs the clean-up action of an add-on that
    # `addon remove` deactivated, with the overrides of an active add-on.
    envtree.init(config_dir, repo_root, env_name="papaia")
    _write_addon_deployment(config_dir, [_paperless_entry(active=False)])

    gen_override.generate_addon_ssl_cert_overrides(
        config_dir, "external_oidc", repo_root, also_active={"paperless"}
    )

    out_path = (
        config_dir / "overrides" / "addons" / "docker-compose.paperless-ssl-cert.override.yml"
    )
    assert out_path.is_file()


def test_addon_ssl_cert_override_not_created_without_deployment(config_dir, repo_root):
    envtree.init(config_dir, repo_root, env_name="papaia")
    # deployment.yaml has no addons entry → nothing to generate
    gen_override.generate_addon_ssl_cert_overrides(config_dir, "external_oidc", repo_root)
    out_path = (
        config_dir / "overrides" / "addons" / "docker-compose.paperless-ssl-cert.override.yml"
    )
    assert not out_path.exists()


def test_addon_ssl_cert_override_skipped_without_local_ca_env(config_dir, repo_root, tmp_path):
    envtree.init(config_dir, repo_root, env_name="papaia")
    addon_dir = tmp_path / "addon-plain"
    addon_dir.mkdir()
    (addon_dir / "papaia-app.yaml").write_text(
        "name: plain\nnetworks:\n  app_network: papaia-plain-net\n  attach: [librechat]\n",
        encoding="utf-8",
    )
    _write_addon_deployment(
        config_dir, [{"name": "plain", "active": True, "path": str(addon_dir)}]
    )

    gen_override.generate_addon_ssl_cert_overrides(config_dir, "external_oidc", repo_root)

    out_path = config_dir / "overrides" / "addons" / "docker-compose.plain-ssl-cert.override.yml"
    assert not out_path.exists()


def test_addon_ssl_cert_override_generated_per_addon(config_dir, repo_root, tmp_path):
    envtree.init(config_dir, repo_root, env_name="papaia")
    addon_dir = tmp_path / "addon-other"
    addon_dir.mkdir()
    (addon_dir / "papaia-app.yaml").write_text(
        "name: other\nlocal_ca_env:\n  other-svc: [SSL_CERT_FILE]\n",
        encoding="utf-8",
    )
    _write_addon_deployment(
        config_dir,
        [
            _paperless_entry(active=True),
            {"name": "other", "active": True, "path": str(addon_dir)},
        ],
    )

    gen_override.generate_addon_ssl_cert_overrides(config_dir, "external_oidc", repo_root)

    addons_dir = config_dir / "overrides" / "addons"
    assert (addons_dir / "docker-compose.paperless-ssl-cert.override.yml").is_file()
    other = yaml.safe_load(
        (addons_dir / "docker-compose.other-ssl-cert.override.yml").read_text(encoding="utf-8")
    )
    assert other["services"]["other-svc"]["environment"]["SSL_CERT_FILE"] == ""


# ── networks.join_addons ──────────────────────────────────────────────────────


def _write_addon(root: Path, name: str, manifest: dict, compose: dict | None = None) -> Path:
    path = root / name
    path.mkdir(parents=True)
    (path / "papaia-app.yaml").write_text(yaml.safe_dump({"name": name, **manifest}), "utf-8")
    if compose is not None:
        (path / "docker-compose.yml").write_text(yaml.safe_dump(compose), "utf-8")
    return path


def _register(config_dir: Path, *paths: Path, active: bool = True) -> None:
    deployment_path = config_dir / "deployment.yaml"
    deployed = yaml.safe_load(deployment_path.read_text(encoding="utf-8"))
    deployed["addons"] = [{"name": p.name, "path": str(p), "active": active} for p in paths]
    deployment_path.write_text(yaml.safe_dump(deployed), encoding="utf-8")


def _join_override(config_dir: Path, name: str) -> Path:
    return config_dir / "overrides" / "addons" / f"docker-compose.{name}-join.override.yml"


def _joining_pair(tmp_path: Path, *, target_network: str = "papaia-wiki-net") -> tuple[Path, Path]:
    wiki = _write_addon(tmp_path / "addons", "wiki", {"networks": {"app_network": target_network}})
    joiner = _write_addon(
        tmp_path / "addons",
        "joiner",
        {
            "requires": {"addons": ["wiki"]},
            "networks": {"join_addons": [{"addon": "wiki", "services": ["job"]}]},
        },
        compose={
            "services": {
                "job": {"image": "busybox", "networks": ["own"]},
                "web": {"image": "nginx"},
            },
            "networks": {"own": {}},
        },
    )
    return wiki, joiner


def test_join_override_attaches_only_the_listed_services(config_dir, repo_root, tmp_path):
    envtree.init(config_dir, repo_root, env_name="papaia")
    wiki, joiner = _joining_pair(tmp_path)
    _register(config_dir, wiki, joiner)

    gen_override.generate_addon_join_overrides(config_dir, repo_root)

    override = yaml.safe_load(_join_override(config_dir, "joiner").read_text(encoding="utf-8"))
    # The service keeps its own network: a compose `networks:` override replaces the list.
    assert override["services"] == {"job": {"networks": ["own", "papaia-wiki-net"]}}
    assert override["networks"] == {"papaia-wiki-net": {"external": True}}
    assert not _join_override(config_dir, "wiki").exists()


def test_join_override_keeps_the_default_network(config_dir, repo_root, tmp_path):
    envtree.init(config_dir, repo_root, env_name="papaia")
    wiki = _write_addon(tmp_path / "addons", "wiki", {"networks": {"app_network": "wiki-net"}})
    joiner = _write_addon(
        tmp_path / "addons",
        "joiner",
        {
            "requires": {"addons": ["wiki"]},
            "networks": {"join_addons": [{"addon": "wiki", "services": ["job"]}]},
        },
        compose={"services": {"job": {"image": "busybox"}}},
    )
    _register(config_dir, wiki, joiner)

    gen_override.generate_addon_join_overrides(config_dir, repo_root)

    override = yaml.safe_load(_join_override(config_dir, "joiner").read_text(encoding="utf-8"))
    assert override["services"]["job"]["networks"] == ["default", "wiki-net"]


def test_join_override_resolves_a_deployment_scoped_network(config_dir, repo_root, tmp_path):
    envtree.init(config_dir, repo_root, env_name="papaia")
    env_path = config_dir / ".env"
    env_path.write_text(
        env_path.read_text(encoding="utf-8") + "PAPAIA_PROJECT=acme\n", encoding="utf-8"
    )
    wiki, joiner = _joining_pair(tmp_path, target_network="${PAPAIA_PROJECT:-papaia}-wiki-net")
    _register(config_dir, wiki, joiner)

    gen_override.generate_addon_join_overrides(config_dir, repo_root)

    override = yaml.safe_load(_join_override(config_dir, "joiner").read_text(encoding="utf-8"))
    assert "acme-wiki-net" in override["networks"]


def test_join_override_is_removed_for_an_inactive_addon(config_dir, repo_root, tmp_path):
    envtree.init(config_dir, repo_root, env_name="papaia")
    wiki, joiner = _joining_pair(tmp_path)
    _register(config_dir, wiki, joiner)
    gen_override.generate_addon_join_overrides(config_dir, repo_root)
    assert _join_override(config_dir, "joiner").is_file()

    _register(config_dir, wiki, joiner, active=False)
    gen_override.generate_addon_join_overrides(config_dir, repo_root)
    assert not _join_override(config_dir, "joiner").exists()


def test_join_override_written_for_an_inactive_addon_named_active(
    config_dir, repo_root, tmp_path
):
    # The clean-up action of a removed add-on still has to reach the add-ons it wrote into.
    envtree.init(config_dir, repo_root, env_name="papaia")
    wiki, joiner = _joining_pair(tmp_path)
    _register(config_dir, wiki, joiner, active=False)

    gen_override.generate_addon_join_overrides(config_dir, repo_root, also_active={"joiner"})

    override = yaml.safe_load(_join_override(config_dir, "joiner").read_text(encoding="utf-8"))
    assert override["services"] == {"job": {"networks": ["own", "papaia-wiki-net"]}}
    assert not _join_override(config_dir, "wiki").exists()


def test_join_override_skips_a_target_without_app_network(
    config_dir, repo_root, tmp_path, capsys
):
    envtree.init(config_dir, repo_root, env_name="papaia")
    wiki = _write_addon(tmp_path / "addons", "wiki", {})
    _, joiner = _joining_pair(tmp_path / "other")
    _register(config_dir, wiki, joiner)

    gen_override.generate_addon_join_overrides(config_dir, repo_root)

    assert not _join_override(config_dir, "joiner").exists()
    assert "declares no networks.app_network" in capsys.readouterr().err


# ── LocalAI runtime (ADR 0012) ──────────────────────────────────────────────


def test_the_native_runtime_override_keeps_the_services_but_runs_no_container(
    config_dir, tmp_path
):
    home = tmp_path / "workspace" / "localai" / "papaia"
    gen_override.generate_localai_runtime_override(config_dir, "native", home)
    path = config_dir / "overrides" / gen_override.LOCALAI_RUNTIME_OVERRIDE
    override = yaml.safe_load(path.read_text(encoding="utf-8"))

    assert override["services"]["localai"] == {"pull_policy": "never", "deploy": {"replicas": 0}}
    assert override["services"]["localai-model-init"]["volumes"] == [
        {
            "type": "bind",
            "source": str(home / "models"),
            "target": "/models",
            "bind": {"create_host_path": True},
        }
    ]
    # No add-on network: the start loop never skips it.
    assert gen_override.external_networks(path) == []


def test_the_container_runtime_removes_the_override(config_dir, tmp_path):
    gen_override.generate_localai_runtime_override(config_dir, "native", tmp_path)
    gen_override.generate_localai_runtime_override(config_dir, "container", tmp_path)
    assert not (config_dir / "overrides" / gen_override.LOCALAI_RUNTIME_OVERRIDE).exists()
    # Also without a home (no workspace stamped yet).
    gen_override.generate_localai_runtime_override(config_dir, "native", None)
    assert not (config_dir / "overrides" / gen_override.LOCALAI_RUNTIME_OVERRIDE).exists()


# ── voice TTS accelerator override ───────────────────────────────────────────


def _voice_override(config_dir: Path) -> Path:
    return config_dir / "overrides" / "docker-compose.voice-gpu.override.yml"


def test_voice_gpu_override_reads_the_pinned_image_back(config_dir, repo_root):
    envtree.init(config_dir, repo_root, env_name="papaia")
    gen_override.generate_voice_gpu_override(config_dir, repo_root, "nvidia")

    override = yaml.safe_load(_voice_override(config_dir).read_text(encoding="utf-8"))
    chatterbox = override["services"]["chatterbox"]
    # The fixture's fake pin — proof the image is read back from the compose
    # file's x-papaia-voice-tts-gpu-images mapping, never stored elsewhere.
    assert chatterbox["image"].startswith("example/tts:v9.9.9-cu@sha256:")
    device = chatterbox["deploy"]["resources"]["reservations"]["devices"][0]
    assert device["driver"] == "nvidia"


def test_voice_gpu_override_hipblas_passes_kfd(config_dir, repo_root):
    envtree.init(config_dir, repo_root, env_name="papaia")
    gen_override.generate_voice_gpu_override(config_dir, repo_root, "hipblas")

    chatterbox = yaml.safe_load(_voice_override(config_dir).read_text(encoding="utf-8"))[
        "services"
    ]["chatterbox"]
    assert chatterbox["image"].startswith("example/tts:v9.9.9-rocm@sha256:")
    assert chatterbox["devices"] == ["/dev/dri:/dev/dri", "/dev/kfd:/dev/kfd"]
    assert chatterbox["group_add"] == ["video"]


def test_voice_gpu_override_removed_for_cpu_and_unset(config_dir, repo_root):
    envtree.init(config_dir, repo_root, env_name="papaia")
    gen_override.generate_voice_gpu_override(config_dir, repo_root, "nvidia")
    assert _voice_override(config_dir).is_file()

    # Switching a host back to CPU has to take the override away again.
    gen_override.generate_voice_gpu_override(config_dir, repo_root, "cpu")
    assert not _voice_override(config_dir).exists()

    gen_override.generate_voice_gpu_override(config_dir, repo_root, "nvidia")
    gen_override.generate_voice_gpu_override(config_dir, repo_root, "")
    assert not _voice_override(config_dir).exists()


def test_voice_gpu_override_ignores_unknown_variant(config_dir, repo_root):
    envtree.init(config_dir, repo_root, env_name="papaia")
    gen_override.generate_voice_gpu_override(config_dir, repo_root, "vulkan")
    assert not _voice_override(config_dir).exists()


def test_voice_gpu_override_skipped_when_mapping_is_missing(config_dir, repo_root, tmp_path):
    # A repo without the x- mapping (or without the compose file at all) must
    # not produce an override pointing at an unknown image.
    envtree.init(config_dir, repo_root, env_name="papaia")
    bare_repo = tmp_path / "bare-repo"
    (bare_repo / "src" / "ai" / "voice").mkdir(parents=True)
    (bare_repo / "src" / "ai" / "voice" / "docker-compose.yml").write_text(
        "services:\n  chatterbox:\n    image: example/tts:v9.9.9-cpu\n", encoding="utf-8"
    )
    gen_override.generate_voice_gpu_override(config_dir, bare_repo, "nvidia")
    assert not _voice_override(config_dir).exists()
