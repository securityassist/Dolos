"""KQL detections (Sentinel analytics rules) and the evaluator that runs them."""

from pta.detections.evaluate import Report, evaluate, field_report, to_markdown
from pta.detections.rules import Rule, load_rules

__all__ = ["Report", "Rule", "evaluate", "field_report", "load_rules", "to_markdown"]
