"""``RuleOut.params_schema``: generated from each rule's own model, so it cannot drift."""

import json
from typing import Any

import pytest
from pydantic import ValidationError

from app.modules.detection.rules import ALL_RULES
from app.modules.detection.rules.base import Rule
from app.modules.detection.rules.web import MAX_DISTINCT_PATHS
from app.modules.detection.schemas import RuleOut
from app.modules.detection.service import EffectiveRule, RulesService

RULES = pytest.mark.parametrize("rule", ALL_RULES, ids=lambda r: r.key)


def out(rule: Rule[Any]) -> RuleOut:
    eff = EffectiveRule(
        rule=rule, enabled=True, params=rule.default_params(), updated_at=None, updated_by=None
    )
    return RulesService.to_out(eff)


@RULES
def test_every_rule_publishes_a_json_serializable_schema(rule: Rule[Any]) -> None:
    schema = out(rule).params_schema
    assert schema["type"] == "object"
    assert json.loads(json.dumps(schema)) == schema


@RULES
def test_the_schema_describes_exactly_the_fields_the_server_accepts(rule: Rule[Any]) -> None:
    schema = out(rule).params_schema
    assert schema["additionalProperties"] is False  # unknown parameters are refused server-side
    assert set(schema["properties"]) == set(rule.default_params().model_dump())
    with pytest.raises(ValidationError):
        rule.params_model.model_validate({**rule.default_params().model_dump(), "extra": 1})


@RULES
def test_the_defaults_satisfy_the_published_schema(rule: Rule[Any]) -> None:
    out_ = out(rule)
    rule.params_model.model_validate(out_.default_params)
    assert set(out_.default_params) == set(out_.params_schema["properties"])


@RULES
def test_every_published_integer_bound_is_the_bound_the_server_enforces(rule: Rule[Any]) -> None:
    """A form built from the schema must agree with the validator at and just past each limit."""
    checked = 0
    base = rule.default_params().model_dump(mode="json")
    for name, spec in out(rule).params_schema["properties"].items():
        if spec.get("type") != "integer":
            continue
        for key, delta, valid in (("minimum", 0, True), ("minimum", -1, False),
                                  ("maximum", 0, True), ("maximum", 1, False)):  # fmt: skip
            if key not in spec:
                continue
            candidate = {**base, name: spec[key] + delta}
            try:
                rule.params_model.model_validate(candidate)
                accepted = True
            except ValidationError:
                accepted = False
            # Another field's cross-constraint can reject an otherwise legal edge; only a value the
            # schema calls illegal and the server accepts is a contradiction.
            assert accepted is False or valid, (rule.key, name, key, delta)
            if valid:
                checked += 1
    assert checked or not any(
        s.get("type") == "integer" for s in out(rule).params_schema["properties"].values()
    )


def test_web_not_found_scan_publishes_its_real_limits() -> None:
    rule = next(r for r in ALL_RULES if r.key == "web.not_found_scan")
    spec = out(rule).params_schema["properties"]["min_distinct_paths"]
    assert (spec["minimum"], spec["maximum"]) == (2, MAX_DISTINCT_PATHS)


def test_the_schema_is_additive_and_does_not_change_the_defaults() -> None:
    rule = next(r for r in ALL_RULES if r.key == "web.not_found_scan")
    value = out(rule)
    assert value.params["min_distinct_paths"] == 10  # Day 13 default, unchanged
    assert value.params == value.default_params
