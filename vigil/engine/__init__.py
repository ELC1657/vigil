"""Rule evaluation: field matching, single-event and threshold detection."""

from vigil.engine.engine import Engine, evaluate_threshold
from vigil.engine.matcher import Block, Condition, Op, Selector
from vigil.engine.postprocess import group_repeats

__all__ = ["Block", "Condition", "Engine", "Op", "Selector", "evaluate_threshold", "group_repeats"]
