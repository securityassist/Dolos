"""`dolos init`: detect this host's network and write a validated config."""

import argparse
import datetime as dt
import json
import os

import pytest

from pta import setup_wizard
from pta.config import load_config

ADDR = json.dumps([
    {"ifname": "lo", "addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8}]},
    {"ifname": "ens33", "addr_info": [
        {"family": "inet", "local": "192.168.20.129", "prefixlen": 24}]},
    {"ifname": "docker0", "addr_info": [
        {"family": "inet", "local": "172.17.0.1", "prefixlen": 16}]},
    {"ifname": "br-c9686c89a644", "addr_info": [
        {"family": "inet", "local": "10.66.2.1", "prefixlen": 24}]},
])
ROUTE = json.dumps([{"dst": "default", "gateway": "192.168.20.2", "dev": "ens33"}])


def fake_ip(argv):
    return ROUTE if "route" in argv else ADDR


def args(tmp_path, **over):
    base = dict(out=str(tmp_path / "scope.yaml"), sensor_env=str(tmp_path / "sensor.env"),
                scope=None, exclude=None, interface=None, no_approve=False, max_duration=1800,
                authorized_by=None, note=None, reference=None, valid_until=None,
                window=None, timezone=None, yes=False, planner="scripted",
                llm_model="qwen2.5:3b", traceroute=False)
    return argparse.Namespace(**{**base, **over})


def test_detection_skips_loopback_and_container_bridges():
    net = setup_wizard.detect(fake_ip)
    assert [i.name for i in net.interfaces] == ["ens33"]
    assert net.gateway == "192.168.20.2"
    assert setup_wizard.propose_scope(net) == (["192.168.20.0/24"], "ens33")


def test_wide_networks_are_narrowed_to_the_hosts_24():
    addr = json.dumps([{"ifname": "eth0", "addr_info": [
        {"family": "inet", "local": "10.20.30.40", "prefixlen": 8}]}])
    net = setup_wizard.detect(lambda a: "[]" if "route" in a else addr)
    assert setup_wizard.propose_scope(net)[0] == ["10.20.30.0/24"]


def test_non_interactive_init_excludes_this_host_and_the_gateway(tmp_path):
    a = args(tmp_path, yes=True, authorized_by="Jane Doe", reference="CHG-1",
             exclude=["192.168.20.10"])
    assert setup_wizard.main(a, ask=None, run=fake_ip) == 0
    cfg = load_config(a.out)
    assert cfg.scope == ["192.168.20.0/24"]
    assert cfg.exclude == ["192.168.20.10", "192.168.20.129", "192.168.20.2"]
    assert cfg.approve_followups is True and cfg.authorization.by == "Jane Doe"
    assert (tmp_path / "sensor.env").read_text() == (
        "ZEEK_INTERFACE=ens33\nZEEK_FILTER=ip and (host 192.168.20.129 or "
        f"{setup_wizard.PASSIVE_FILTER})\n")
    assert cfg.segments.passive is True and cfg.segments.ipv6 is False


def test_the_sensor_only_records_this_hosts_own_traffic():
    net = setup_wizard.detect(fake_ip)
    assert setup_wizard.sensor_filter(net, "ens33") == "ip and (host 192.168.20.129)"
    # A mirror port has no address of its own: use the one on the default route.
    assert setup_wizard.sensor_filter(net, "span0") == "ip and (host 192.168.20.129)"


def test_non_interactive_init_needs_an_authorization(tmp_path):
    with pytest.raises(SystemExit, match="authorized-by"):
        setup_wizard.main(args(tmp_path, yes=True), ask=None, run=fake_ip)


def test_interactive_init(tmp_path):
    answers = iter([
        "",                    # scope: accept 192.168.20.0/24
        "",                    # environment: accept production
        "mon-fri 19:00-07:00", # window
        "",                    # time zone: Europe/Amsterdam
        "192.168.20.50/31",   # extra exclusion
        "n",                   # no approval wait
        "2",                   # the second model on the list (always the model drives)
        "slow",                # pace
        "900",                 # max duration
        "",                    # interface: accept ens33
        "yes",                 # trace the route to the segments
        "",                    # passive names: accept yes
        "yes",                 # IPv6 multicast ping
        "yes",                 # authorized
        "Jane Doe",
        "CHG-42",              # reference
        "2027-01-31",          # valid until
        "SOC informed",
    ])
    a = args(tmp_path)
    assert setup_wizard.main(a, ask=lambda q: next(answers), run=fake_ip) == 0
    cfg = load_config(a.out)
    assert "192.168.20.50/31" in cfg.exclude
    assert cfg.approve_followups is False and cfg.max_duration_s == 900
    assert cfg.pace == "slow" and "pace: slow" in open(a.out).read()
    assert cfg.planner == "llm" and cfg.llm.model == "qwen3.5:4b"
    assert cfg.authorization.reference == "CHG-42" and cfg.authorization.note == "SOC informed"
    assert cfg.environment == "production" and "192.168.20.2" in cfg.exclude   # the gateway
    assert cfg.segments.passive is True and cfg.segments.ipv6 is True
    assert cfg.segments.interface == "ens33"
    assert str(cfg.authorization.valid_until) == "2027-01-31"
    assert cfg.window.days == ["mon", "tue", "wed", "thu", "fri"]
    assert (cfg.window.start, cfg.window.end) == ("19:00", "07:00")
    assert cfg.segments.traceroute is True


def test_interactive_init_for_a_test_network_has_no_window(tmp_path):
    answers = iter(["",                                       # scope
                    "test",                                   # environment: no window
                    "", "", "", "", "", "", "", "", "",       # defaults up to the question
                    "yes", "Jane Doe", "CHG-7", "2027-01-31",
                    ""])                                      # note
    a = args(tmp_path)
    assert setup_wizard.main(a, ask=lambda q: next(answers), run=fake_ip) == 0
    cfg = load_config(a.out)
    assert cfg.environment == "test" and cfg.window is None
    assert "\nwindow:" not in open(a.out).read()
    assert cfg.exclude == ["192.168.20.129"]   # this host; the gateway stays in scope
    assert cfg.authorization.reference == "CHG-7"
    assert cfg.build_policy().max_timing == 4


def test_non_interactive_init_for_a_test_network(tmp_path):
    a = args(tmp_path, yes=True, authorized_by="Jane Doe", reference="CHG-1",
             environment="test")
    assert setup_wizard.main(a, ask=None, run=fake_ip) == 0
    cfg = load_config(a.out)
    assert cfg.environment == "test" and cfg.window is None
    assert "192.168.20.2" not in cfg.exclude and "192.168.20.129" in cfg.exclude
    with pytest.raises(SystemExit, match="no scan window"):
        setup_wizard.main(args(tmp_path, yes=True, authorized_by="Jane Doe",
                               reference="CHG-1", environment="test",
                               window="mon-fri 09:00-17:00"), ask=None, run=fake_ip)


def test_saying_no_to_authorization_writes_nothing(tmp_path):
    answers = iter(["", "", "", "", "", "", "", "", "", "", "", "", "", "no"])
    a = args(tmp_path)
    with pytest.raises(SystemExit, match="not authorized"):
        setup_wizard.main(a, ask=lambda q: next(answers), run=fake_ip)
    assert not (tmp_path / "scope.yaml").exists()


def test_public_or_too_wide_scopes_are_refused(tmp_path):
    for scope in (["8.8.8.0/24"], ["10.0.0.0/8"]):
        a = args(tmp_path, yes=True, authorized_by="Jane Doe", reference="CHG-1", scope=scope)
        assert setup_wizard.main(a, ask=None, run=fake_ip) == 2


def test_target_count():
    assert setup_wizard.count_targets(["10.0.0.0/24"], ["10.0.0.1", "10.0.0.64/30"]) == 249


def test_traceroute_is_off_unless_asked_for(tmp_path):
    base = dict(yes=True, authorized_by="Jane Doe", reference="CHG-1")
    a = args(tmp_path, **base)
    assert setup_wizard.main(a, ask=None, run=fake_ip) == 0
    assert load_config(a.out).segments.traceroute is False
    assert "traceroute: false" in (tmp_path / "scope.yaml").read_text()
    b = args(tmp_path, traceroute=True, **base)
    assert setup_wizard.main(b, ask=None, run=fake_ip) == 0
    cfg = load_config(b.out)
    assert cfg.segments.traceroute is True and cfg.build_policy().traceroute is True


def test_without_ip_the_wizard_stops_instead_of_forgetting_this_host(monkeypatch):
    # Without `ip` it cannot see this host's addresses or gateway, so it could not exclude them.
    monkeypatch.setattr(setup_wizard.shutil, "which", lambda name: None)
    with pytest.raises(SystemExit, match="iproute2"):
        setup_wizard._run_ip(["ip", "-j", "addr"])


@pytest.mark.skipif(os.geteuid() == 0, reason="root can write everywhere")
@pytest.mark.parametrize("locked", ["config/sensor.env", "config/scope.yaml", "out",
                                    "out/field/zeek/conn.log"])
def test_init_stops_before_the_questions_when_it_cannot_write(tmp_path, capsys, locked):
    (tmp_path / "config").mkdir()
    (tmp_path / "out" / "field" / "zeek").mkdir(parents=True)
    path = tmp_path / locked
    if not path.exists():
        path.write_text("old")
    path.chmod(0o500 if path.is_dir() else 0o400)
    a = args(tmp_path / "config")
    try:
        assert setup_wizard.main(a, ask=lambda q: pytest.fail(q), run=fake_ip) == 2
    finally:
        path.chmod(0o700)
    said = capsys.readouterr().out
    assert f"cannot write to: {locked}\n" in said and "sudo chown -R" in said


def test_a_typo_costs_one_question_not_the_wizard(tmp_path, capsys):
    answers = iter([
        "192.168.20.0/33", "8.8.8.0/24", "192.168.20.0/24",
        "prd", "",                                      # environment: a typo, then production
        "weekdays", "mon-fry 09:00-17:00", "mon-fri 9:00-17:00", "mon-fri 09:00-09:00",
        "mon-fri 09:00-17:00",
        "Amsterdam", "Europe/Amsterdam",
        "192.168.20.999", "192.168.20.50",
        "maybe", "yes",
        "2",                                            # model: the second on the list
        "turtle", "",                                   # pace: not a pace, then the default
        "an hour", "99999", "900",
        "",                                             # interface
        "tes", "no",                                    # traceroute
        "", "",                                         # passive, IPv6: the defaults
        "tes", "", "yes",                               # authorized: no default, so ask again
        "", "Jane Doe",
        "", "CHG-42",
        "31-01-2027", "2020-01-01", "2099-01-01", dt.date.today().isoformat(),
        "",
    ])
    a = args(tmp_path)
    assert setup_wizard.main(a, ask=lambda q: next(answers), run=fake_ip) == 0
    assert next(answers, None) is None
    cfg = load_config(a.out)
    assert cfg.scope == ["192.168.20.0/24"] and "192.168.20.50" in cfg.exclude
    assert cfg.max_duration_s == 900 and cfg.approve_followups is True
    assert cfg.planner == "llm" and cfg.llm.model == "qwen3.5:4b"
    assert cfg.segments.traceroute is False and cfg.window.start == "09:00"
    said = capsys.readouterr().out
    assert said.count("please answer yes or no") == 4
    assert "HH:MM" in said and "YYYY-MM-DD" in said and "unknown time zone" in said
    assert "answer production or test" in said


def test_a_question_says_that_enter_takes_the_proposed_value():
    asked = []
    assert setup_wizard._ask(lambda q: asked.append(q) or "", "Pace", "normal") == "normal"
    assert setup_wizard._ask(lambda q: asked.append(q) or "", "Your name") == ""
    assert asked == ["Pace [Enter = normal]: ", "Your name: "]


def test_init_says_when_the_scan_window_is_closed(tmp_path, capsys):
    base = dict(yes=True, authorized_by="Jane Doe", reference="CHG-1")
    other_day = (dt.datetime.now(dt.UTC) + dt.timedelta(days=3)).strftime("%a").lower()
    a = args(tmp_path, window=f"{other_day} 09:00-17:00", **base)
    assert setup_wizard.main(a, ask=None, run=fake_ip) == 0
    assert "scan window is closed now" in capsys.readouterr().out
    b = args(tmp_path, window="mon-sun 00:00-24:00", **base)
    assert setup_wizard.main(b, ask=None, run=fake_ip) == 0
    assert "closed now" not in capsys.readouterr().out


def test_passive_listening_adds_only_name_announcements_to_the_filter():
    net = setup_wizard.detect(fake_ip)
    capture = setup_wizard.sensor_filter(net, "ens33", passive=True)
    assert capture == ("ip and (host 192.168.20.129 or (udp and (port 5353 or port 5355 or "
                       "port 137) and (dst net 224.0.0.0/4 or broadcast)))")


def test_ipv6_is_opt_in_and_asks_on_the_sensor_interface(tmp_path):
    a = args(tmp_path, yes=True, authorized_by="Jane Doe", reference="CHG-1", ipv6=True,
             no_passive=True)
    assert setup_wizard.main(a, ask=None, run=fake_ip) == 0
    cfg = load_config(a.out)
    assert cfg.segments.ipv6 is True and cfg.segments.interface == "ens33"
    assert cfg.segments.passive is False
    assert "5353" not in (tmp_path / "sensor.env").read_text()
