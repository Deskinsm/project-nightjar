import json

import pytest
from pydantic import ValidationError

from nightjar.models import Mission
from nightjar.planner import PlannerError, parse_planner_output
from nightjar.policy import PolicyEngine


def _plan(altitude_m: float = 5, **extra: object) -> str:
    return json.dumps(
        {
            "description": "Planner proposal",
            "actions": [{"type": "takeoff", "altitude_m": altitude_m}, {"type": "land"}],
            **extra,
        }
    )


def test_valid_output_becomes_a_mission() -> None:
    mission = parse_planner_output(_plan())

    assert isinstance(mission, Mission)
    assert PolicyEngine().evaluate(mission).approved is True


@pytest.mark.parametrize(
    "raw, cause",
    [
        ("{not json", json.JSONDecodeError),
        ("", json.JSONDecodeError),
        # The nesting limit varies by Python build. Below it, the schema refuses.
        ("[" * 100_000 + "]" * 100_000, (RecursionError, ValidationError)),
        # With a relaxed Python digit limit the integer reaches schema validation,
        # whose ValidationError is also a ValueError.
        ("9" * 5_000, ValueError),
        (b"\xff", UnicodeDecodeError),
    ],
    ids=["syntax", "empty", "nesting", "integer", "utf8"],
)
def test_decoding_failures_are_planner_errors(raw, cause) -> None:
    with pytest.raises(PlannerError) as caught:
        parse_planner_output(raw)

    assert isinstance(caught.value.__cause__, cause)


def test_recursion_limit_is_a_planner_error_on_every_build(monkeypatch) -> None:
    limit = RecursionError("maximum recursion depth exceeded")

    def fail(raw):
        raise limit

    monkeypatch.setattr("nightjar.planner.json.loads", fail)
    with pytest.raises(PlannerError) as caught:
        parse_planner_output("[]")

    assert caught.value.__cause__ is limit


@pytest.mark.parametrize(
    "raw",
    [
        "[]",
        "null",
        _plan(altitude_m=0),
        _plan(shell_command="do-not-run"),
        _plan(actions=[{"type": "takeoff", "altitude_m": 5}]),
    ],
    ids=["list", "null", "invalid-value", "unknown-field", "no-landing"],
)
def test_schema_failures_are_planner_errors(raw: str) -> None:
    with pytest.raises(PlannerError, match="violates the mission schema") as caught:
        parse_planner_output(raw)

    assert isinstance(caught.value.__cause__, ValidationError)


def test_policy_violations_are_left_to_the_policy_engine() -> None:
    mission = parse_planner_output(_plan(altitude_m=500))

    assert PolicyEngine().evaluate(mission).approved is False


def test_wrong_argument_type_is_not_a_planner_error() -> None:
    with pytest.raises(TypeError):
        parse_planner_output(None)


@pytest.mark.parametrize("error", [RuntimeError, TypeError, ValueError])
def test_unexpected_validation_errors_propagate(monkeypatch, error) -> None:
    def fail(payload):
        raise error("programming error")

    monkeypatch.setattr(Mission, "model_validate", fail)
    with pytest.raises(error, match="^programming error$") as caught:
        parse_planner_output(_plan())

    assert not isinstance(caught.value, PlannerError)
