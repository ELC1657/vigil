"""Detection rules: Vigil's YAML format (built-in rules live in builtin/) and Sigma rules."""

from vigil.rules.loader import BUILTIN_DIR, RuleError, load_rule_file, load_rules, parse_rule
from vigil.rules.schema import Rule, SequenceLogic, SingleLogic, ThresholdLogic
from vigil.rules.sigma import SigmaLoad, SigmaUnsupported, load_sigma, parse_sigma

__all__ = [
    "BUILTIN_DIR",
    "Rule",
    "RuleError",
    "SequenceLogic",
    "SigmaLoad",
    "SigmaUnsupported",
    "SingleLogic",
    "ThresholdLogic",
    "load_rule_file",
    "load_rules",
    "load_sigma",
    "parse_rule",
    "parse_sigma",
]
