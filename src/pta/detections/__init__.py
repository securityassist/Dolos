"""KQL detections (Sentinel analytics rules) and the evaluator that runs them."""

from pta.detections.evaluate import Report, evaluate, to_markdown
from pta.detections.rules import Rule, load_rules

__all__ = ["Report", "Rule", "evaluate", "load_rules", "to_markdown"]
