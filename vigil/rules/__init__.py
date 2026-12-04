"""Detection rules: YAML schema, loading and validation. Built-in rules live in builtin/."""

from vigil.rules.loader import BUILTIN_DIR, RuleError, load_rule_file, load_rules, parse_rule
from vigil.rules.schema import Rule, SingleLogic, ThresholdLogic

__all__ = [
    "BUILTIN_DIR",
    "Rule",
    "RuleError",
    "SingleLogic",
    "ThresholdLogic",
    "load_rule_file",
    "load_rules",
    "parse_rule",
]
