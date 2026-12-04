"""The sample validation must stay clean: no regressions, no unreviewed hits."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest
import yaml

from vigil.rules import BUILTIN_DIR, load_rules

SCRIPTS = Path(__file__).parent.parent / "scripts"


def _load_script():
    spec = importlib.util.spec_from_file_location(
        "validate_samples", SCRIPTS / "validate_samples.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses look the module up while it loads
    spec.loader.exec_module(module)
    return module


def test_expectations_cover_every_builtin_rule():
    expectations = yaml.safe_load((SCRIPTS / "validation_expectations.yml").read_text())
    rules, _ = load_rules([BUILTIN_DIR])
    assert set(expectations) == {r.id for r in rules}


@pytest.mark.samples
def test_validation_against_samples_has_no_problems(samples_dir: Path):
    module = _load_script()
    expectations = yaml.safe_load((SCRIPTS / "validation_expectations.yml").read_text())
    rules, _ = load_rules([BUILTIN_DIR])
    validation = module.validate(samples_dir, expectations, rules)
    assert validation.problems == []
    # files named in the expectations must exist, or the review is about nothing
    names = {p.name for p in samples_dir.rglob("*.evtx")}
    for spec in expectations.values():
        for section in ("expected", "reviewed", "known_misses", "checked"):
            for name in (spec or {}).get(section) or {}:
                assert name in names, f"{name} is not in the dataset"
