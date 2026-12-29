"""The local web dashboard: its guards, its API, and that it never renders HTML from data."""

import base64
import hashlib
import http.client
import json
import re
import socket
import threading
from pathlib import Path

import pytest

from pta import control
from pta.dashboard import link, make_server
from pta.dashboard.server import TokenFile

TOKEN = "test-token-123"
STATIC = Path("src/pta/dashboard/static")


@pytest.fixture
def dash(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)   # out/report.json etc. are relative paths
    cfg = tmp_path / "scope.yaml"
    cfg.write_text("environment: lab\nscope: [10.66.2.8/29]\nexclude: [10.66.2.12]\n"
                   "authorization: {by: Jane Doe, date: 2026-12-18}\n")
    server, dashboard = make_server(str(cfg), run_dir=str(tmp_path / "run"), port=0,
                                    token=TOKEN)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address[1], dashboard
    server.shutdown()
    server.server_close()


def call(port, method, path, body=None, headers=None, token=TOKEN, host=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    hdrs = {"Host": host or f"127.0.0.1:{port}"}
    if token is not None:
        hdrs["X-Dolos-Token"] = token
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        hdrs["Content-Type"] = "application/json"
    hdrs.update(headers or {})
    conn.request(method, path, body=data, headers=hdrs)
    res = conn.getresponse()
    raw = res.read()
    conn.close()
    try:
        payload = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError):   # a page, a stylesheet, an image
        payload = raw.decode(errors="replace")
    return res.status, payload, dict(res.getheaders())


def test_the_page_is_served_with_a_strict_policy(dash):
    port, _ = dash
    status, body, headers = call(port, "GET", "/", token=None)
    assert status == 200 and "Dolos Recon dashboard" in body
    csp = headers["Content-Security-Policy"]
    assert "default-src 'none'" in csp and "script-src 'self'" in csp
    assert headers["X-Frame-Options"] == "DENY" and headers["Referrer-Policy"] == "no-referrer"
    for asset in ("/app.js", "/view.js", "/app.css", "/logo.png", "/mark.png"):
        assert call(port, "GET", asset, token=None)[0] == 200


def test_the_api_needs_the_token(dash):
    port, _ = dash
    assert call(port, "GET", "/api/state", token=None)[0] == 401
    assert call(port, "GET", "/api/state", token="wrong")[0] == 401
    assert call(port, "POST", "/api/stop", {}, token=None)[0] == 401
    status, body, _ = call(port, "GET", "/api/state")
    assert status == 200
    assert body["config"]["scope"] == ["10.66.2.8/29"]
    assert body["config"]["authorization"]["by"] == "Jane Doe"
    assert body["active"] is False


def test_dns_rebinding_and_cross_site_requests_are_refused(dash):
    port, _ = dash
    assert call(port, "GET", "/", host="evil.example:80", token=None)[0] == 403
    assert call(port, "GET", "/api/state", host=f"evil.example:{port}")[0] == 403
    status, _, _ = call(port, "POST", "/api/stop", {},
                        headers={"Origin": "https://evil.example"})
    assert status == 403
    status, _, _ = call(port, "POST", "/api/stop", {},
                        headers={"Origin": f"http://localhost:{port}"})
    assert status == 200


def test_a_tunnel_may_use_another_local_port(dash):
    port, dashboard = dash
    assert call(port, "GET", "/", host="127.0.0.1:18765", token=None)[0] == 200
    assert call(port, "GET", "/api/state", host="localhost:18765")[0] == 200
    assert call(port, "GET", "/api/state", host="localhost:18765", token="wrong")[0] == 401
    same = {"Origin": "http://127.0.0.1:18765"}
    assert call(port, "POST", "/api/stop", {}, headers=same, host="127.0.0.1:18765")[0] == 200
    # Another site on the same laptop is still another site.
    other = {"Origin": "http://127.0.0.1:3000"}
    assert call(port, "POST", "/api/stop", {}, headers=other, host="127.0.0.1:18765")[0] == 403
    for bad in ("127.0.0.1.evil.example:18765", "localhost.evil.example:1", "127.0.0.1",
                "127.0.0.1:x", "evil@127.0.0.1:18765"):
        assert call(port, "GET", "/api/state", host=bad)[0] == 403, bad
    dashboard.local_only = False          # listening on the network: only its own address
    assert call(port, "GET", "/", host="127.0.0.1:18765", token=None)[0] == 403


def test_posts_must_be_json(dash):
    port, _ = dash
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("POST", "/api/stop", body="a=1", headers={
        "Host": f"127.0.0.1:{port}", "X-Dolos-Token": TOKEN,
        "Content-Type": "application/x-www-form-urlencoded"})
    assert conn.getresponse().status == 415
    conn.close()
    assert call(port, "POST", "/api/start", ["not", "an", "object"])[0] == 400


def test_start_approve_and_stop_go_through_control(dash, monkeypatch):
    port, dashboard = dash
    seen = {}

    def fake_start(config, run_dir, run_args):
        seen["start"] = run_args
        return 4242

    monkeypatch.setattr(control, "start", fake_start)
    status, body, _ = call(port, "POST", "/api/start", {"seed": 7})
    assert status == 200 and body == {"started": 4242}
    assert seen["start"] == ["--speed", "1.0", "--seed", "7"]
    status, _, _ = call(port, "POST", "/api/start", {"planner": "llm"})
    assert status == 200 and seen["start"] == ["--speed", "1.0", "--planner", "llm"]
    assert call(port, "POST", "/api/start", {"planner": "gpt-4"})[0] == 409
    # the scripted planner is test infrastructure: not something the dashboard starts
    assert call(port, "POST", "/api/start", {"planner": "scripted"})[0] == 409
    assert call(port, "POST", "/api/start", {"seed": "7; rm -rf /"})[0] == 409

    # approve needs a run that waits; mimic one
    monkeypatch.setattr(control, "is_alive", lambda pid: True)
    dashboard.run_dir.update_state(status="awaiting_approval", pid=1)
    status, body, _ = call(port, "POST", "/api/approve", {"skip_hosts": ["10.66.2.11"]})
    assert status == 200
    approval = json.loads(dashboard.run_dir.approve_file.read_text())
    assert approval["skip_hosts"] == ["10.66.2.11"] and "dashboard" in approval["by"]
    assert call(port, "POST", "/api/approve", {"skip_hosts": ["<script>"]})[0] == 409
    assert call(port, "POST", "/api/approve", {"skip_hosts": "10.66.2.11"})[0] == 409


def test_start_without_authorization_is_refused(tmp_path, monkeypatch):
    cfg = tmp_path / "scope.yaml"
    cfg.write_text("environment: lab\nscope: [10.66.2.8/29]\n")
    with pytest.raises(control.ControlError, match="authorization"):
        control.start_checked(str(cfg), control.RunDir(tmp_path / "run"))


def test_binding_to_every_interface_is_refused(tmp_path):
    with pytest.raises(ValueError, match="0.0.0.0"):
        make_server("x.yaml", bind="0.0.0.0", port=0)


def test_the_page_never_renders_data_as_html():
    for name in ("app.js", "view.js"):
        js = "\n".join(line for line in (STATIC / name).read_text().splitlines()
                       if not line.lstrip().startswith("//"))   # code only, not the comments
        for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
            assert sink not in js, (name, sink)
        # The policy blocks style attributes: colour and size go through classes or CSSOM.
        assert not re.search(r"""["']style["']\s*[:,]""", js), (name, "style attribute")
    html = (STATIC / "index.html").read_text()
    assert not re.search(r"<script>|\son[a-z]+=|https?://", html), "inline script or remote asset"


def test_the_page_is_light_unless_the_reader_chose_dark():
    css = (STATIC / "app.css").read_text()
    assert "prefers-color-scheme" not in css + (STATIC / "app.js").read_text()
    assert "--bg: #ffffff" in css.split(":root.dark")[0]
    assert "<html lang=\"en\">" in (STATIC / "index.html").read_text()   # no class set


def test_the_fonts_come_from_dolos_itself(dash, tmp_path):
    from pta.dashboard.export import FONTS, _static, write_html

    port, _ = dash
    css = _static("app.css").decode()
    assert sorted(re.findall(r'url\("/([^"]+)"\)', css)) == sorted(FONTS)
    for name in FONTS:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", f"/{name}")
        res = conn.getresponse()
        assert (res.status, res.getheader("Content-Type")) == (200, "font/woff2")
        assert res.read()[:4] == b"wOF2"
        assert "font-src 'self'" in res.getheader("Content-Security-Policy")
    _write_report(tmp_path / "out")
    page = write_html(tmp_path / "out" / "report.json").read_text()
    assert page.count("data:font/woff2;base64,") == len(FONTS) and 'url("/' not in page


def test_every_element_the_scripts_ask_for_is_on_the_page():
    ids = set(re.findall(r'\bid="([^"]+)"', (STATIC / "index.html").read_text()))
    for name in ("app.js", "view.js"):
        asked = set(re.findall(r'(?:\$|byId)\("([^"]+)"\)', (STATIC / name).read_text()))
        assert asked - ids - {"report-data"} == set(), name


def test_a_report_from_an_earlier_run_is_not_shown(dash):
    port, dashboard = dash
    Path("out").mkdir()
    Path("out/report.json").write_text(json.dumps({"rules": [], "coverage": []}))
    dashboard.run_dir.update_state(status="finished", started="2000-01-01T00:00:00Z")
    assert call(port, "GET", "/api/state")[1]["report"]["path"] == "out/report.md"
    assert call(port, "GET", "/api/state")[1]["report"]["query_dir"] == "out"
    dashboard.run_dir.update_state(status="running", started="2999-01-01T00:00:00Z")
    assert call(port, "GET", "/api/state")[1]["report"] is None


@pytest.fixture
def always_on(tmp_path):
    tokens = TokenFile(tmp_path / "run" / "dashboard-token")
    server, _ = make_server(str(tmp_path / "scope.yaml"), run_dir=str(tmp_path / "run"), port=0,
                            token=tokens)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1], tokens
    server.shutdown()
    server.server_close()


def test_the_link_stays_the_same_until_it_is_replaced(always_on, capsys):
    port, tokens = always_on
    assert link(str(tokens.path), port) == 0 and link(str(tokens.path), port) == 0
    old = tokens.read()
    assert capsys.readouterr().out.count(f"http://127.0.0.1:{port}/?token={old}") == 2
    assert tokens.path.stat().st_mode & 0o777 == 0o600
    assert call(port, "GET", "/api/state", token=old)[0] == 200
    assert link(str(tokens.path), port, new=True) == 0
    assert tokens.read() != old
    assert call(port, "GET", "/api/state", token=old)[0] == 401
    assert call(port, "GET", "/api/state", token=tokens.read())[0] == 200


def test_an_empty_or_damaged_token_file_never_opens_the_dashboard(always_on):
    port, tokens = always_on
    for content in ("", "\n", "short"):
        tokens.path.parent.mkdir(exist_ok=True)
        tokens.path.write_text(content)
        assert call(port, "GET", "/api/state", token=content.strip())[0] == 401
        assert len(tokens.read()) >= 32


def test_the_link_says_so_when_nothing_answers(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr("pta.dashboard.server.time.sleep", lambda s: None)
    with socket.socket() as s:      # a free port: bound, not listening
        s.bind(("127.0.0.1", 0))
        assert link(str(tmp_path / "t"), s.getsockname()[1]) == 1
    said = capsys.readouterr().out
    assert "does not answer" in said and "token=" not in said


def test_the_full_report_comes_along_as_text_and_capped(dash, monkeypatch):
    port, dashboard = dash
    Path("out").mkdir()
    Path("out/report.json").write_text(json.dumps({"rules": [], "coverage": []}))
    Path("out/report.md").write_text("# Dolos report\n\n<script>alert(1)</script>\n")
    dashboard.run_dir.update_state(status="finished", started="2000-01-01T00:00:00Z")
    report = call(port, "GET", "/api/state")[1]["report"]
    assert report["markdown"].startswith("# Dolos report") and report["markdown_cut"] is False
    monkeypatch.setattr("pta.dashboard.export.REPORT_MAX_CHARS", 10)
    report = call(port, "GET", "/api/state")[1]["report"]
    assert report["markdown"] == "# Dolos re" and report["markdown_cut"] is True


def test_the_pace_is_checked_before_a_run_starts(dash, monkeypatch):
    port, _ = dash
    seen = {}
    monkeypatch.setattr(control, "start",
                        lambda config, run_dir, run_args: seen.update(args=run_args) or 1)
    assert call(port, "POST", "/api/start", {"pace": "slow"})[0] == 200
    assert seen["args"][-2:] == ["--pace", "slow"]
    assert call(port, "POST", "/api/start", {"pace": "turbo"})[0] == 409


def _write_report(out, **extra):
    out.mkdir(exist_ok=True)
    data = {"run": {"run_id": "abc123def456", "label": "x"}, **extra}
    (out / "report.json").write_text(json.dumps(data))
    (out / "report.md").write_text("# Report\n")


def test_a_run_that_hit_its_time_limit_shows_as_done_once_the_report_is_there(dash):
    _, dashboard = dash
    dashboard.run_dir.update_state(status="finished", phase="followup",
                                   stopped="time limit (3600s)")
    assert dashboard.state()["state"]["phase"] == "followup"    # no report: it stays there
    dashboard.run_dir.update_state(report="out/report.md")
    assert dashboard.state()["state"]["phase"] == "done"


def test_the_report_can_be_saved_as_one_file(dash, tmp_path):
    port, _ = dash
    assert call(port, "GET", "/api/report.html", token="wrong")[0] == 401
    assert call(port, "GET", "/api/report.html")[0] == 404
    _write_report(tmp_path / "out")
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("GET", "/api/report.html", headers={"X-Dolos-Token": TOKEN})
    res = conn.getresponse()
    page = res.read().decode()
    assert res.status == 200
    assert res.getheader("Content-Type").startswith("text/html")
    assert "<title>Dolos Recon report abc123def456</title>" in page


def test_the_saved_report_stands_alone_and_cannot_be_broken_out_of(tmp_path):
    from pta.dashboard.export import write_html

    evil = "</script><script>alert(1)</script><img src=x onerror=alert(1)>"
    _write_report(tmp_path / "out", rules=[{"name": evil}])
    page = write_html(tmp_path / "out" / "report.json").read_text()
    assert "alert(1)</script>" not in page and "<img src=x" not in page
    block = re.search(r'<script type="application/json" id="report-data">(.*?)</script>', page,
                      re.DOTALL).group(1)
    assert json.loads(block)["rules"][0]["name"] == evil        # the text itself is unchanged

    # Nothing is loaded from elsewhere, nothing of the live page is left, and the policy names
    # exactly the scripts and the style that are in the file.
    markup = re.sub(r"<(script|style)[^>]*>.*?</\1>", "", page, flags=re.DOTALL)
    assert not re.search(r'(?:src|href)="(?!data:|#)', markup)
    for live in ("start-btn", "stop-btn", "save-btn", "config-card", "run-card", 'id="log"'):
        assert live not in markup, live
    policy = re.search(r'Content-Security-Policy" content="([^"]*)"', page).group(1)
    assert "default-src 'none'" in policy and "connect-src" not in policy
    assert "unsafe" not in policy
    inline = re.findall(r"<script>(.*?)</script>", page, re.DOTALL)
    assert len(inline) == 2
    for text in [*inline, re.search(r"<style>(.*?)</style>", page, re.DOTALL).group(1)]:
        digest = base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()
        assert f"'sha256-{digest}'" in policy


def test_no_report_gives_no_file(tmp_path):
    from pta.dashboard.export import write_html

    assert write_html(tmp_path / "report.json") is None
