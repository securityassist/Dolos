"""The quick test: every moment can be played, shows its lead to the model, and can be solved."""

from pathlib import Path

import pytest

from pta.planner.moments import fits, load_moments, markdown, play, prepare

MOMENTS = load_moments(Path(__file__).parent.parent / "lab/moments.yaml")
SHOWS = {"title-with-port": "10.20.2.5:19080", "share-with-address": "10.20.2.9",
         "certificate-address": "172.20.6.7", "zone-record": "10.77.9.4",
         "snmp-management-address": "10.31.8.3:20443",
         "name-without-address": "crane.harbor.test",
         "quiet-host": '"ip":"10.61.0.3","open_ports":[]',
         "dead-trail": "10.70.4.22", "chained-title": "10.83.2.11:17555"}


class Answers:
    model = "test"

    def __init__(self, *answers):
        self.answers, self.messages, self.readings = list(answers), [], []

    def chat(self, messages, schema, seed, temperature=0.4, **kw):
        if "leads" in schema.get("properties", {}):
            self.readings.append(messages)
            return self.answers.pop(0) if self.answers and "leads" in self.answers[0] \
                else {"leads": []}
        self.messages.append(messages)
        return self.answers.pop(0)


def _step(rule):
    first = {k: (v[0] if isinstance(v, list) else v) for k, v in rule.items()}
    action, params = first.pop("action"), first
    port = params.pop("port", None)
    if port and action == "port_scan":
        params["ports"] = [port]
    elif port:
        params["port"] = port
    return {"thought": "t", "done": False, "action": action, "params": params}


@pytest.mark.parametrize("moment", MOMENTS, ids=lambda m: m.name)
def test_a_moment_shows_its_lead_and_a_good_step_counts(moment, tmp_path):
    client = Answers(_step(moment.want[0]))
    result = play(moment, client, tmp_path)
    assert result.hit == 1, result.steps
    assert SHOWS[moment.name] in client.messages[0][1]["content"]


def test_a_repeat_is_a_lost_turn_and_no_good_step(tmp_path):
    moment = MOMENTS[0]
    again = {**moment.played[-1]}
    action = again.pop("action")
    repeat = {"thought": "t", "done": False, "action": action, "params": again}
    other = {"thought": "t", "done": False, "action": "nse_safe",
             "params": {"target": "10.20.1.3", "ports": [22], "scripts": ["banner"]}}
    result = play(moment, Answers(repeat, other), tmp_path, turns=1)
    assert result.hit is None and result.lost == 1
    assert "good: 0 of 1" in markdown([result])


def test_the_moments_are_no_copy_of_a_practice_lab():
    lab = "".join(p.read_text() for p in Path("lab").glob("facts*.yaml"))
    for moment in MOMENTS:
        assert not any(ip in lab for ip in moment.hosts)
    # as good as half of them are kinds of leads that no practice lab has
    assert abs(sum(m.lab for m in MOMENTS) - sum(not m.lab for m in MOMENTS)) <= 1


def test_a_scan_of_the_common_ports_misses_a_rare_one():
    rule = {"action": "port_scan", "target": "10.0.0.1", "port": 19080}
    assert fits(rule, "port_scan", {"targets": ["10.0.0.1"], "ports": [80, 19080]})
    assert not fits(rule, "port_scan", {"target": "10.0.0.1", "top_ports": 1000})


def test_the_steps_already_taken_are_in_the_run(tmp_path):
    _, planner = prepare(MOMENTS[0], Answers(), tmp_path)
    assert planner.step_no == 6 and planner.followups_planned
