"""Prices of the models (lib/model_prices.py): what is taken, how it is handed to each
gateway, and the currency of the installation."""

from __future__ import annotations

import json
from decimal import Decimal

import pytest

from lib import model_prices


@pytest.mark.parametrize(("value", "text"), [
    (0, "0"), (1, "1"), (600, "600"), (0.15, "0.15"), (0.6, "0.6"), (0.000001, "0.000001"),
    (Decimal("2.50"), "2.5"),
])
def test_a_price_is_kept_as_it_was_written(value, text):
    assert model_prices.text(model_prices.amount(value)) == text


@pytest.mark.parametrize("value", [
    -1, -0.1, True, None, "0.15", "free", float("nan"), float("inf"), 0.0000001, [1],
])
def test_a_value_that_is_no_price_is_refused(value):
    with pytest.raises(ValueError):
        model_prices.amount(value)


def test_the_request_of_the_manager_may_write_a_price_as_text():
    assert model_prices.amount("0.60", written=True) == Decimal("0.60")
    for value in ("-1", "1e-7", "1,5", "", " 1"):
        with pytest.raises(ValueError):
            model_prices.amount(value, written=True)


@pytest.mark.parametrize(("value", "field"), [
    ({"input": -1}, "price.input"),
    ({"output": "much"}, "price.output"),
    ({"input": 1, "cached": 2}, "price.cached"),
    (0.15, "price"),
])
def test_the_field_that_is_wrong_is_named(value, field):
    with pytest.raises(model_prices.PriceError) as refused:
        model_prices.parse(value)
    assert refused.value.field == field and f"`{field}`" in str(refused.value)


def test_litellm_counts_per_token_without_rounding():
    price = model_prices.parse({"input": 0.15, "output": 0.6})
    assert model_prices.litellm_params(price) == {
        "input_cost_per_token": 1.5e-07, "output_cost_per_token": 6e-07}
    # A side left out costs nothing, as agentgateway counts it.
    assert model_prices.litellm_params(model_prices.parse({"input": 2})) == {
        "input_cost_per_token": 2e-06, "output_cost_per_token": 0.0}
    assert model_prices.litellm_params({}) == {}


def test_the_costs_of_a_litellm_entry_are_read_per_million():
    entry = {"litellm_params": {"input_cost_per_token": 1.5e-07},
             "model_info": {"input_cost_per_token": 9, "output_cost_per_token": "6e-07"}}
    # What litellm_params say wins, as in LiteLLM.
    assert model_prices.of_entry(entry) == {"input": "0.15", "output": "0.6"}
    assert model_prices.of_entry({"litellm_params": {"input_cost_per_token": -1}}) == {}
    assert model_prices.of_entry({"litellm_params": {}}) == {}
    assert model_prices.of_entry({"model_info": {"output_cost_per_token": 0}}) == {"output": "0"}


def test_the_catalog_lists_each_model_under_both_names():
    [source] = model_prices.catalog({"team-chat": ("org/model", {"input": "0.15"})})
    models = source["inline"]["providers"]["papaia/team-chat"]["models"]
    assert models == {"org/model": {"rates": {"input": "0.15"}},
                      "team-chat": {"rates": {"input": "0.15"}}}
    # No metadata: an overlay on the built-in catalog, not a catalog of its own.
    assert "metadata" not in source["inline"]


def test_the_price_list_carries_the_currency():
    text = model_prices.document({"a": {"input": "0"}}, "EUR")
    assert json.loads(text) == {"format": "papaia.model-prices/1", "currency": "EUR",
                                "models": {"a": {"input": "0"}}}
    assert "$" not in text


def test_the_currency_is_usd_until_the_operator_sets_one(tmp_path):
    assert model_prices.currency(tmp_path) == "USD"
    path = tmp_path / model_prices.CURRENCY_FILE
    path.parent.mkdir(parents=True)
    path.write_text("currency: CHF\n", encoding="utf-8")
    assert model_prices.currency(tmp_path) == "CHF"
    path.write_text("currency: francs\n", encoding="utf-8")
    with pytest.raises(model_prices.PriceError, match="three upper-case letters"):
        model_prices.currency(tmp_path)
