"""One knowledge-map entry per collection of the profile rag (Fidonis/papaia#870).

The collections are those the ingest catalog names; an entry carries the collection on its
access path and the freshness of the jobs that fill it, and is visible to the collection
administrators only until the operator names its roles, because the grants live in Qdrant.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from lib import knowledge_map


@pytest.fixture
def workspace(tmp_path: Path):
    repo = tmp_path / "papaia"
    (repo / "src/ai/rag").mkdir(parents=True)
    (repo / "src/ai/rag/knowledge.yaml").write_text(
        yaml.safe_dump({"sources": [{"id": "rag.qdrant", "system": "Document search",
                                     "coverage": "every collection"}]}),
        encoding="utf-8",
    )
    config = tmp_path / "config"
    config.mkdir()
    return repo, config


def _catalog(config: Path, jobs: list[dict], defaults: dict | None = None,
             rel: str = "ai/rag/catalog/jobs.yaml") -> None:
    path = config / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    doc = {"version": 1, "jobs": jobs}
    if defaults is not None:
        doc["defaults"] = defaults
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")


def _job(job_id: str, collection: str, **extra) -> dict:
    return {"id": job_id, "target": {"collection": collection, "connection": "default"},
            **extra}


def test_one_entry_per_collection_with_its_freshness(workspace):
    repo, config = workspace
    _catalog(config, [
        _job("finance", "corporate-knowledge", schedule={"cron": "0 2 * * *"}),
        _job("hr", "corporate-knowledge"),
        _job("runbooks", "ops-runbooks", enabled=False, schedule={"every": "1h"}),
    ], defaults={"schedule": {"every": "15m"}})
    entries, warnings = knowledge_map.collect_sources(repo, config, {"rag"}, [])
    assert set(entries) == {"rag.qdrant", "rag.corporate-knowledge", "rag.ops-runbooks"}
    assert warnings == []
    corporate = entries["rag.corporate-knowledge"]
    (path,) = corporate["access"]
    assert path["via"] == "rag" and path["target"] == "Qdrant"
    assert path["collection"] == "corporate-knowledge"
    assert path["key_tools"] == ["search_collection_by_text"]
    assert path["freshness"] == (
        "as of the last ingest run; refreshed by finance (cron 0 2 * * *), hr (every 15m)"
    )
    assert corporate["required_roles"] == ["qdrant-admin"]
    assert corporate["provenance"] == {"declared_by": "module:rag"}
    assert entries["rag.ops-runbooks"]["access"][0]["freshness"] == (
        "as of the last ingest run; no job refreshes it on a schedule"
    )


def test_a_removed_collection_disappears_on_the_next_render(workspace):
    repo, config = workspace
    _catalog(config, [_job("a", "alpha"), _job("b", "beta")])
    first, _ = knowledge_map.collect_sources(repo, config, {"rag"}, [])
    _catalog(config, [_job("a", "alpha")])
    second, _ = knowledge_map.collect_sources(repo, config, {"rag"}, [])
    assert "rag.beta" in first and "rag.beta" not in second and "rag.alpha" in second


def test_nothing_without_the_profile_or_the_catalog(workspace):
    repo, config = workspace
    entries, warnings = knowledge_map.collect_sources(repo, config, {"rag"}, [])
    assert set(entries) == {"rag.qdrant"} and warnings == []
    _catalog(config, [_job("a", "alpha")])
    assert knowledge_map.collect_sources(repo, config, set(), [])[0] == {}


def test_the_earlier_place_of_the_catalog_is_read(workspace):
    repo, config = workspace
    _catalog(config, [_job("a", "alpha")], rel="ai/rag/jobs.yaml")
    entries, _ = knowledge_map.collect_sources(repo, config, {"rag"}, [])
    assert "rag.alpha" in entries


def test_colliding_ids_keep_the_catch_all_and_the_first_collection(workspace):
    repo, config = workspace
    _catalog(config, [_job("a", "Qdrant"), _job("b", "Team_Docs"), _job("c", "team_docs")])
    entries, warnings = knowledge_map.collect_sources(repo, config, {"rag"}, [])
    assert entries["rag.qdrant"]["provenance"]["declared_by"] == "module:rag"
    assert entries["rag.qdrant"].get("access") is None
    assert entries["rag.team_docs"]["access"][0]["collection"] == "Team_Docs"
    assert len(warnings) == 2 and all("gets no entry of its own" in w for w in warnings)


def test_an_operator_override_opens_an_entry_and_adds_topics(workspace):
    repo, config = workspace
    _catalog(config, [_job("a", "alpha")])
    overrides = config / knowledge_map.OVERRIDES_REL_PATH
    overrides.parent.mkdir(parents=True, exist_ok=True)
    overrides.write_text(yaml.safe_dump({"sources": {"rag.alpha": {
        "required_roles": ["finance-readers"],
        "topics": [{"id": "finance.reports", "label": "Finance reports"}],
    }}}), encoding="utf-8")
    entries, _ = knowledge_map.collect_sources(repo, config, {"rag"}, [])
    assert entries["rag.alpha"]["required_roles"] == ["finance-readers"]
    assert entries["rag.alpha"]["topics"][0]["id"] == "finance.reports"


def test_an_operator_entry_with_the_same_id_keeps_its_texts_and_gets_current_fields(
    workspace,
):
    # papaia-manager saves a drafted entry for a collection under rag.<collection>.
    repo, config = workspace
    _catalog(config, [_job("a", "alpha", schedule={"every": "1h"})])
    own = config / knowledge_map.SOURCES_REL_PATH
    own.parent.mkdir(parents=True, exist_ok=True)
    own.write_text(yaml.safe_dump({"sources": [{
        "id": "rag.alpha", "system": "Alpha", "coverage": "the operator's own entry",
        "topics": [{"id": "alpha.reports", "label": "Reports"}],
        "access": [{"via": "rag", "target": "Qdrant", "collection": "alpha",
                    "freshness": "stale text"}],
        "required_roles": ["everyone"],
    }]}), encoding="utf-8")
    entries, warnings = knowledge_map.collect_sources(repo, config, {"rag"}, [])
    alpha = entries["rag.alpha"]
    assert warnings == []
    assert alpha["coverage"] == "the operator's own entry"
    assert alpha["topics"] == [{"id": "alpha.reports", "label": "Reports"}]
    assert alpha["access"][0]["freshness"].endswith("refreshed by a (every 1h)")
    assert alpha["required_roles"] == ["qdrant-admin"]
    assert alpha["provenance"] == {"declared_by": "module:rag", "operator_text": True}


def test_an_add_on_entry_with_the_same_id_wins_with_a_warning(workspace, tmp_path):
    repo, config = workspace
    _catalog(config, [_job("a", "alpha")])
    (repo / "src/ai/rag/knowledge.yaml").write_text(yaml.safe_dump({"sources": [
        {"id": "rag.qdrant", "system": "Document search", "coverage": "every collection"},
        {"id": "rag.alpha", "system": "Alpha", "coverage": "declared by the module"},
    ]}), encoding="utf-8")
    entries, warnings = knowledge_map.collect_sources(repo, config, {"rag"}, [])
    assert entries["rag.alpha"]["coverage"] == "declared by the module"
    assert any("rag.alpha is declared already" in w for w in warnings)


def test_an_unreadable_catalog_is_a_warning(workspace):
    repo, config = workspace
    path = config / "ai/rag/catalog/jobs.yaml"
    path.parent.mkdir(parents=True)
    path.write_text("jobs: [unclosed\n", encoding="utf-8")
    entries, warnings = knowledge_map.collect_sources(repo, config, {"rag"}, [])
    assert set(entries) == {"rag.qdrant"}
    assert warnings and "cannot be read" in warnings[0]
