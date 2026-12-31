"""Prices of the models per one million tokens (docs/model-gateway.md, "Prices").

models.yaml names them as `price` with `input` and `output`. The render hands them to the
active gateway: LiteLLM counts per single token (`input_cost_per_token`), agentgateway per
million in a cost catalog. Neither converts currencies; the currency is a label of the
installation (`papaia-ctl settings`, `models.currency`).

Prices are `Decimal` from the file to the configuration, so that no rounding of binary
floating point shows up in a recorded cost.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from decimal import Decimal, InvalidOperation
from pathlib import Path

import yaml

SIDES = ("input", "output")
LITELLM_KEYS = {"input": "input_cost_per_token", "output": "output_cost_per_token"}
# agentgateway takes at most six decimal places; far above any real price.
_STEP = Decimal("0.000001")
_HIGHEST = Decimal(1_000_000_000)
_MILLION = Decimal(1_000_000)
_WRITTEN = re.compile(r"[0-9]{1,10}(?:\.[0-9]{1,6})?")
# The currency of the installation: a label of the amounts, ISO 4217.
DEFAULT_CURRENCY = "USD"
CURRENCY_FILE = "overlay/platform/models.yaml"
_CURRENCY = re.compile(r"[A-Z]{3}")
# The provider under which agentgateway looks a model's rates up: one per model, so that two
# names with the same upstream model keep their own prices.
PROVIDER = "papaia/"


class PriceError(ValueError):
    """A price that cannot be taken; `field` names it (`price`, `price.input`, ...)."""

    def __init__(self, field: str, message: str):
        super().__init__(f"`{field}` {message}")
        self.field = field


def amount(value: object, *, written: bool = False) -> Decimal:
    """`value` as a price per million tokens: a number of 0 or more with at most six decimal
    places. `written` takes a decimal written as text as well. Raises ValueError."""
    if isinstance(value, bool):
        number = None
    elif isinstance(value, int):
        number = Decimal(value)
    elif isinstance(value, float):
        number = Decimal(repr(value))
    elif isinstance(value, Decimal):
        number = value
    elif written and isinstance(value, str) and _WRITTEN.fullmatch(value):
        number = Decimal(value)
    else:
        number = None
    if number is None or not number.is_finite() or number < 0 or number > _HIGHEST:
        raise ValueError("must be a number of 0 or more")
    if number != number.quantize(_STEP):
        raise ValueError("has more than six decimal places")
    return number


def parse(value: object, *, written: bool = False) -> dict[str, Decimal]:
    """The `price` of an entry: `input` and `output`, either may be left out; empty without
    one. Raises PriceError."""
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise PriceError("price", "must be a mapping of `input` and `output`")
    unknown = sorted(str(k) for k in value if k not in SIDES)
    if unknown:
        raise PriceError(f"price.{unknown[0]}", "is no field; known are input and output")
    found: dict[str, Decimal] = {}
    for side in SIDES:
        if side not in value:
            continue
        try:
            found[side] = amount(value[side], written=written)
        except ValueError as exc:
            raise PriceError(f"price.{side}", str(exc)) from None
    return found


def is_currency(value: object) -> bool:
    return isinstance(value, str) and _CURRENCY.fullmatch(value) is not None


def stored_currency(config_dir: Path) -> str | None:
    """The currency the operator set (`models.currency`), None without one. Raises
    PriceError for a file that holds none."""
    path = Path(config_dir) / CURRENCY_FILE
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        data = False
    if data is None:
        return None
    if isinstance(data, dict) and set(data) == {"currency"} and is_currency(data["currency"]):
        return data["currency"]
    raise PriceError("currency", f"in {CURRENCY_FILE} must be three upper-case letters")


def currency(config_dir: Path) -> str:
    return stored_currency(config_dir) or DEFAULT_CURRENCY


def text(number: Decimal) -> str:
    """`number` as a plain decimal: `0.15`, `600`, never an exponent."""
    return f"{number.normalize():f}" if number else "0"


def shown(price: Mapping[str, Decimal]) -> dict[str, str]:
    return {side: text(price[side]) for side in SIDES if side in price}


def litellm_params(price: Mapping[str, Decimal]) -> dict[str, float]:
    """LiteLLM's costs per single token; a side left out is 0, as agentgateway counts it.
    Empty without a price."""
    if not price:
        return {}
    return {LITELLM_KEYS[side]: float(price.get(side, Decimal(0)) / _MILLION) for side in SIDES}


def of_entry(entry: object) -> dict[str, str]:
    """The price per million tokens of an entry of LiteLLM's model_list, from its
    `litellm_params` (which LiteLLM prefers) or `model_info`; empty without one. A value that
    is no price is left out."""
    if not isinstance(entry, Mapping):
        return {}
    found: dict[str, str] = {}
    for side, key in LITELLM_KEYS.items():
        for section in ("litellm_params", "model_info"):
            part = entry.get(section)
            value = part.get(key) if isinstance(part, Mapping) else None
            if value is None or isinstance(value, bool):
                continue
            try:
                # A cost in a text, as YAML reads `1e-07`, is one LiteLLM takes too.
                number = Decimal(str(value))
                per_million = (number * _MILLION).quantize(_STEP)
            except (InvalidOperation, ValueError):
                continue
            if per_million.is_finite() and 0 <= per_million <= _HIGHEST:
                found[side] = text(per_million)
                break
    return found


def provider(name: str) -> str:
    return PROVIDER + name


def catalog(priced: Mapping[str, tuple[str, Mapping[str, str]]]) -> list[dict]:
    """agentgateway's `config.modelCatalog` for `priced`: gateway name -> (upstream model,
    price per million). An overlay without metadata on the built-in catalog, whose providers
    it does not touch. Each model is listed under both names, since a request is looked up by
    the model the server names, the one asked for and the one the client named."""
    providers = {}
    for name, (upstream, price) in sorted(priced.items()):
        providers[provider(name)] = {
            "models": {model: {"rates": dict(price)} for model in (upstream, name)}}
    return [{"inline": {"providers": providers}}]


def document(priced: Mapping[str, Mapping[str, str]], currency: str) -> str:
    """The prices the manager reads with its key (`GET /papaia/prices`)."""
    return json.dumps(
        {"format": "papaia.model-prices/1", "currency": currency,
         "models": {name: dict(price) for name, price in priced.items()}},
        sort_keys=True, separators=(",", ":"),
    )
