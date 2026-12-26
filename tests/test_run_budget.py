"""Big networks: a longer run at any pace, a step budget that grows with the hosts found, and a
prompt that still fits the model's context."""

import ipaddress
import json
import random

import pytest
from pydantic import ValidationError
from test_llm_planner import FakeModel

from pta.cli import SCRIPT_STEPS, _step_limit
from pta.config import LlmSettings, RunConfig
from pta.planner.llm import BASE_HOSTS, LlmPlanner
from pta.planner.observe import Service
from pta.planner.subnet_recon import HostState
from pta.setup_wizard import _default_duration, _proposed_duration

LAB = {"scope": ["10.66.0.0/16"], "environment": "lab"}
NET = ipaddress.ip_network("10.66.0.0/16")


def planner(hosts: int = 0, **kw) -> LlmPlanner:
    p = LlmPlanner([NET], random.Random(1), client=FakeModel(), seed=1, **kw)
    for i in range(hosts):
        ip = f"10.66.{i // 250}.{i % 250 + 1}"
        p.hosts[ip] = HostState(ip=ip)
    return p


def test_the_budget_stays_at_max_steps_up_to_thirty_hosts():
    # The lab and a small office keep the budget they were measured with.
    assert planner(BASE_HOSTS, max_steps=30, extra_steps_per_10_hosts=2, step_cap=120).budget == 30


def test_the_budget_grows_per_ten_hosts_beyond_thirty():
    assert planner(40, max_steps=30, extra_steps_per_10_hosts=2, step_cap=120).budget == 32
    assert planner(130, max_steps=30, extra_steps_per_10_hosts=2, step_cap=120).budget == 50


def test_the_budget_never_passes_the_cap():
    assert planner(2000, max_steps=30, extra_steps_per_10_hosts=2, step_cap=120).budget == 120


def test_no_extra_steps_keeps_the_budget():
    assert planner(500, max_steps=30).budget == 30


def test_the_cap_may_not_be_below_max_steps():
    with pytest.raises(ValidationError, match="step_cap"):
        LlmSettings(max_steps=40, step_cap=30)
    assert LlmSettings().step_cap >= LlmSettings().max_steps


def test_the_prompt_shows_the_grown_budget():
    p = planner(130, max_steps=30, extra_steps_per_10_hosts=2, step_cap=120)
    assert "step budget: 50 of 50 left" in p._user_message()


def test_a_small_network_gets_the_full_prompt():
    p = planner(5)
    data = json.loads(p._scan_data())
    assert isinstance(data, list) and len(data) == 5


def test_a_big_network_lists_quiet_hosts_by_address_only():
    p = planner(300)
    p.port_scanned.update(list(p.hosts)[:200])
    busy = "10.66.0.7"
    p.hosts[busy].services[80] = Service(port=80, name="http")
    data = json.loads(p._scan_data())
    assert [h["ip"] for h in data["hosts"]] == [busy]
    assert len(data["port_scanned_no_open_ports"]) == 199
    assert len(data["not_port_scanned_yet"]) == 100
    # Every host is still in the prompt, and it stays far below a 16k-token context.
    assert sum(len(v) for v in data.values()) == 300
    assert len(p._user_message()) < 16384 * 3 // 2


def test_the_hard_step_limit_leaves_room_for_the_script():
    llm = RunConfig(**LAB, planner="llm")
    scripted = RunConfig(**LAB, planner="scripted")
    assert _step_limit(None, llm) == llm.llm.step_cap + SCRIPT_STEPS
    assert _step_limit(None, scripted) == SCRIPT_STEPS
    assert _step_limit(30, llm) == 30          # the lab's fair comparison sets it


def test_the_wizard_proposes_an_hour_per_256_addresses():
    assert _default_duration("llm", "m", ["10.66.2.0/24"]) == 3600
    assert _default_duration("llm", "m", ["10.66.0.0/22"]) == 4 * 3600
    assert _default_duration("llm", "m", ["10.66.2.0/26"]) == 3600
    assert _default_duration("llm", "m", ["10.66.0.0/16"]) == 12 * 3600
    assert _default_duration("scripted", "m", ["10.66.0.0/16"]) == 1800


def test_a_slow_pace_keeps_its_longer_proposal():
    assert _proposed_duration("slow", "llm", "m", ["10.66.2.0/24"]) == 4 * 3600
    assert _proposed_duration("slow", "llm", "m", ["10.66.0.0/21"]) == 8 * 3600
    assert _proposed_duration("crawl", "llm", "m", ["10.66.2.0/24"]) == 12 * 3600
