"""A step without a target is refused with a message the model can act on."""

import pytest
from pydantic import ValidationError

from pta.cage.actions import PortScan
from pta.planner.llm import SYSTEM_PROMPT


def test_a_port_scan_without_a_target_says_so():
    with pytest.raises(ValidationError, match="no target given: name the host to scan"):
        PortScan(top_ports=100)


def test_a_port_scan_with_both_kinds_of_target_says_so():
    with pytest.raises(ValidationError, match="give either target or targets, not both"):
        PortScan(target="10.0.0.1", targets=["10.0.0.2"])


def test_a_lead_has_one_clear_place_in_the_order():
    assert SYSTEM_PROMPT.count("is always your next step") == 1
    assert SYSTEM_PROMPT.index("Part 1, recon") < SYSTEM_PROMPT.index("is always your next step")
