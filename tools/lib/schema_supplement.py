"""What the core accepts in `exposes:` before the vendored kit release knows it.

The core carries the kit's schemas as an unchanged snapshot (schemas/kit/). A feature of a
model need (`models.needs[].features`) that the core serves before the next kit release would
be refused there. This module adds it from a file of the core, `schema_supplement.json`, to
what the core reads from the snapshot. The snapshot files are never changed.

What the file may add is fixed here, not in the file: the feature `transcription` and nothing
else. The file goes when the vendored kit lists the feature; tests/test_addon_transcription.py
fails from then on.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Mapping
from pathlib import Path

FORMAT = "papaia.schema-supplement/1"
PATH = Path(__file__).with_name("schema_supplement.json")
# The module sends audio to a model that turns speech into text
# (lib/model_gateway.py, transcribes).
TRANSCRIPTION = "transcription"
_MAY_ADD = frozenset({TRANSCRIPTION})
_KEYS = frozenset({"format", "kit", "model_features"})


class InvalidSupplement(ValueError):
    """The file names something the core may not add."""


def parse(document: object) -> tuple[str, ...]:
    """The model features in `document`, or InvalidSupplement beyond the rules."""
    if not isinstance(document, dict) or set(document) != _KEYS:
        raise InvalidSupplement(f"schema supplement: exactly the fields {', '.join(sorted(_KEYS))}")
    if document["format"] != FORMAT or not isinstance(document["kit"], str):
        raise InvalidSupplement(f"schema supplement: format is not {FORMAT}, or kit no version")
    features = document["model_features"]
    if not isinstance(features, list) or any(
        not isinstance(f, str) or f not in _MAY_ADD for f in features
    ):
        raise InvalidSupplement(
            f"schema supplement: only the features {', '.join(sorted(_MAY_ADD))} may be added"
        )
    return tuple(features)


MODEL_FEATURES = parse(json.loads(PATH.read_text(encoding="utf-8")))


def _features(schema: Mapping) -> list:
    need = schema["$defs"]["Models"]["properties"]["needs"]["items"]["properties"]
    return need["features"]["items"]["enum"]


def superseded(schema: Mapping) -> bool:
    """Whether the kit's `exposes.v1` schema lists one of the features itself."""
    return bool(set(MODEL_FEATURES) & set(_features(schema)))


def extend_exposes_schema(schema: Mapping) -> dict:
    """The kit's `exposes.v1` schema that also knows the features of the supplement."""
    result = copy.deepcopy(dict(schema))
    known = _features(result)
    known.extend(f for f in MODEL_FEATURES if f not in known)
    return result
