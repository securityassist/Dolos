"""The dashboard's HTTP server: Python's standard library only, nothing from the internet.

It is a thin layer over pta.control, the same functions `dolos start|status|approve|stop`
use, so the CLI and the dashboard can be mixed freely.

Security model. The dashboard can start scans, so it is guarded like a control panel:

  * it listens on 127.0.0.1 by default; reach it from elsewhere with an SSH tunnel;
  * every API call needs a random token, generated at start and printed in the URL (like
    Jupyter). The page moves it out of the address bar into session storage;
  * the Host header must name this server (stops DNS rebinding), a browser Origin header
    must match it, and POSTs must be JSON (a cross-site form cannot send that);
  * the page loads nothing from elsewhere (Content-Security-Policy 'self'), and renders every
    string from scanned hosts as text, never as HTML.
"""

from __future__ import annotations

import hmac
import http.client
import json
import os
import secrets
import threading
import time
from datetime import UTC, datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from pta import control
from pta.config import load_config
from pta.dashboard.export import FONTS, report_data, to_html

MAX_BODY = 16 * 1024
STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
    "/view.js": ("view.js", "text/javascript; charset=utf-8"),
    "/logo.png": ("logo.png", "image/png"),
    "/mark.png": ("mark.png", "image/png"),
    **{f"/{name}": (name, "font/woff2") for name in FONTS},
}
SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "font-src 'self'; "
        "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",       # the token is in the first URL
    "Cache-Control": "no-store",
}


def _loopback_port(netloc: str) -> int | None:
    """The port of '127.0.0.1:18765' or 'localhost:18765'; None for any other name. A tunnel
    (ssh -L, VS Code) may use another local port than ours. The name is what stops DNS
    rebinding: a rebound page still sends its own."""
    name, _, port = netloc.partition(":")
    if name not in {"127.0.0.1", "localhost"} or not (port.isascii() and port.isdigit()):
        return None
    return int(port)




class TokenFile:
    """The token of the always-on dashboard, in a file only its owner can read. The server reads
    it on every request, so a new link works at once and the old one stops at once."""

    def __init__(self, path: str | Path):
        self.path = Path(path)

    def read(self) -> str:
        try:
            token = self.path.read_text(encoding="ascii").strip()
        except (FileNotFoundError, UnicodeDecodeError):
            token = ""
        return token if len(token) >= 32 else self.renew()

    def renew(self) -> str:
        token = secrets.token_urlsafe(24)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(f"{self.path.name}.{secrets.token_hex(4)}")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as f:
            f.write(token + "\n")
        os.replace(tmp, self.path)
        return token


class Dashboard:
    """What the handler needs: paths, the token, and the actions."""

    def __init__(self, config: str, run_dir: str, token: str | TokenFile):
        self.config = config
        self.run_dir = control.RunDir(run_dir)
        self._token = token
        self.allowed_hosts: set[str] = set()
        self.local_only = False
        self._lock = threading.Lock()    # one start/approve/stop at a time

    @property
    def token(self) -> str:
        return self._token.read() if isinstance(self._token, TokenFile) else self._token

    # --- read ---------------------------------------------------------------------

    def config_summary(self) -> dict[str, Any]:
        try:
            cfg = load_config(self.config)
        except FileNotFoundError:
            return {"path": self.config, "error": "no config yet: run `dolos init`"}
        except ValueError as exc:
            return {"path": self.config, "error": f"invalid config: {exc}"}
        return {
            "path": self.config,
            "scope": cfg.scope,
            "exclude": cfg.exclude,
            "approve_followups": cfg.approve_followups,
            "planner": cfg.planner,
            "pace": cfg.pace,
            "llm_model": cfg.llm.model,
            "max_duration_s": cfg.max_duration_s,
            "seed": cfg.seed,
            "sink": cfg.sink,
            "authorization": cfg.authorization.model_dump(mode="json")
            if cfg.authorization else None,
        }

    def state(self) -> dict[str, Any]:
        state = self.run_dir.read_state()
        alive = control.is_alive(state.get("pid"))
        status = state.get("status")
        if status in control.ACTIVE and not alive:
            state["status"] = "crashed"
        # A run that ended on its time limit keeps the phase it was in, but with its report
        # written nothing is left to do: the page shows every phase as done.
        if status == "finished" and state.get("report"):
            state["phase"] = "done"
        return {
            "state": state,
            "active": bool(status in control.ACTIVE and alive),
            "results": self.run_dir.read_results(),
            "config": self.config_summary(),
            "log": self._log_tail(),
            "report": self._report(state),
        }

    def _log_tail(self, lines: int = 40) -> list[str]:
        try:
            text = self.run_dir.log_file.read_text(encoding="utf-8", errors="replace")
        except FileNotFoundError:
            return []
        return text.splitlines()[-lines:]

    def report(self) -> dict[str, Any] | None:
        return self._report(self.run_dir.read_state())

    def _report(self, state: dict[str, Any]) -> dict[str, Any] | None:
        """The report of the current run; not one left over from an earlier run."""
        path = Path(state.get("report") or "out/report.md").with_suffix(".json")
        data = report_data(path)
        if data is None:
            return None
        written = path.stat().st_mtime
        started = state.get("started")
        if started:
            run_start = datetime.strptime(started, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
            if written < run_start.timestamp():
                return None
        return data

    # --- act ----------------------------------------------------------------------

    def start(self, body: dict[str, Any]) -> dict[str, Any]:
        seed = body.get("seed")
        if seed not in (None, "") and not (isinstance(seed, int) and 0 <= seed < 2**31):
            raise control.ControlError("seed must be a whole number (or empty)")
        # The dashboard runs the configured planner, or the local LLM agent. The scripted
        # planner is test infrastructure: only `pta run --planner scripted` chooses it.
        planner = body.get("planner")
        if planner not in (None, "llm"):
            raise control.ControlError("the dashboard only starts the local LLM agent")
        pace = body.get("pace")
        if pace in ("", None):
            pace = None
        elif not isinstance(pace, str):
            raise control.ControlError("pace must be fast, normal, slow or crawl")
        with self._lock:
            pid, _ = control.start_checked(self.config, self.run_dir,
                                           seed=None if seed in (None, "") else seed,
                                           planner=planner, pace=pace)
        return {"started": pid}

    def approve(self, body: dict[str, Any]) -> dict[str, Any]:
        skip = body.get("skip_hosts", [])
        if not isinstance(skip, list) or not all(isinstance(h, str) for h in skip):
            raise control.ControlError("skip_hosts must be a list of IP addresses")
        with self._lock:
            control.approve(self.run_dir, skip, by="operator (dashboard)")
        return {"approved": True, "skip_hosts": skip}

    def stop(self, body: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            return {"result": control.stop(self.run_dir)}


class Handler(BaseHTTPRequestHandler):
    server_version = "Dolos"
    sys_version = ""
    dashboard: Dashboard    # set on the subclass made by make_server

    # Quiet: the run log is what matters, not one line per poll.
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - stdlib signature
        return

    # --- checks -------------------------------------------------------------------

    def _host_ok(self) -> bool:
        host = self.headers.get("Host", "")
        return host in self.dashboard.allowed_hosts or (
            self.dashboard.local_only and _loopback_port(host) is not None)

    def _origin_ok(self) -> bool:
        origin = self.headers.get("Origin")
        if origin is None:
            return True     # not sent by browsers on same-origin GETs, nor by curl
        netloc = urlsplit(origin).netloc
        if netloc in self.dashboard.allowed_hosts:
            return True
        # Through a tunnel: the same local port as the page itself, not another local site.
        port = _loopback_port(netloc)
        return self.dashboard.local_only and port is not None \
            and port == _loopback_port(self.headers.get("Host", ""))

    def _token_ok(self) -> bool:
        sent = self.headers.get("X-Dolos-Token", "")
        return hmac.compare_digest(sent.encode(), self.dashboard.token.encode())

    # --- responses ----------------------------------------------------------------

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, data: Any) -> None:
        self._send(status, json.dumps(data, default=str).encode(), "application/json")

    def _error(self, status: int, message: str) -> None:
        self._json(status, {"error": message})

    # --- routes -------------------------------------------------------------------

    def do_GET(self) -> None:  # noqa: N802 - stdlib name
        if not self._host_ok():
            return self._error(HTTPStatus.FORBIDDEN, "unexpected Host header")
        path = urlsplit(self.path).path
        if path in STATIC:
            name, ctype = STATIC[path]
            body = resources.files("pta.dashboard").joinpath("static", name).read_bytes()
            return self._send(HTTPStatus.OK, body, ctype)
        if path == "/api/state":
            if not (self._origin_ok() and self._token_ok()):
                return self._error(HTTPStatus.UNAUTHORIZED, "missing or wrong token")
            return self._json(HTTPStatus.OK, self.dashboard.state())
        if path == "/api/report.html":      # the page saves it as a file
            if not (self._origin_ok() and self._token_ok()):
                return self._error(HTTPStatus.UNAUTHORIZED, "missing or wrong token")
            report = self.dashboard.report()
            if report is None:
                return self._error(HTTPStatus.NOT_FOUND, "no report yet")
            return self._send(HTTPStatus.OK, to_html(report).encode(), "text/html; charset=utf-8")
        return self._error(HTTPStatus.NOT_FOUND, "not found")

    def do_POST(self) -> None:  # noqa: N802 - stdlib name
        if not self._host_ok():
            return self._error(HTTPStatus.FORBIDDEN, "unexpected Host header")
        if not self._origin_ok():
            return self._error(HTTPStatus.FORBIDDEN, "cross-origin request refused")
        if not self._token_ok():
            return self._error(HTTPStatus.UNAUTHORIZED, "missing or wrong token")
        if self.headers.get("Content-Type", "").split(";")[0].strip() != "application/json":
            return self._error(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "send JSON")
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = -1
        if not 0 <= length <= MAX_BODY:
            return self._error(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "body too large")
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            return self._error(HTTPStatus.BAD_REQUEST, "invalid JSON")
        if not isinstance(body, dict):
            return self._error(HTTPStatus.BAD_REQUEST, "send a JSON object")
        actions = {"/api/start": self.dashboard.start, "/api/approve": self.dashboard.approve,
                   "/api/stop": self.dashboard.stop}
        action = actions.get(urlsplit(self.path).path)
        if action is None:
            return self._error(HTTPStatus.NOT_FOUND, "not found")
        try:
            return self._json(HTTPStatus.OK, action(body))
        except (control.ControlError, ValueError) as exc:
            return self._error(HTTPStatus.CONFLICT, str(exc))


def make_server(
    config: str, *, run_dir: str = control.DEFAULT_RUN_DIR, bind: str = "127.0.0.1",
    port: int = 8765, token: str | TokenFile | None = None,
) -> tuple[ThreadingHTTPServer, Dashboard]:
    if bind in {"0.0.0.0", "::", ""}:  # noqa: S104 - this is the check against it
        raise ValueError("give the address of one interface, not all of them (0.0.0.0)")
    dashboard = Dashboard(config, run_dir, token or secrets.token_urlsafe(24))
    handler = type("BoundHandler", (Handler,), {"dashboard": dashboard})
    server = ThreadingHTTPServer((bind, port), handler)
    real_port = server.server_address[1]
    names = {bind, "localhost", "127.0.0.1"} if bind in {"127.0.0.1", "localhost"} else {bind}
    dashboard.allowed_hosts = {f"{n}:{real_port}" for n in names}
    dashboard.local_only = bind in {"127.0.0.1", "localhost"}
    return server, dashboard


def _print_link(host: str, port: int, token: str) -> None:
    print(f"  http://{host}:{port}/?token={token}", flush=True)
    if host == "127.0.0.1":
        print(f"From another machine: ssh -L {port}:127.0.0.1:{port} <this host>, then open the "
              f"link there.\nIf port {port} is taken on that machine, use another one, such as "
              f"-L 1{port % 10000:04d}:127.0.0.1:{port}, and change the port in the link.",
              flush=True)


def _answers(port: int, token: str) -> bool:
    """Is it our dashboard, with this token, that listens there?"""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request("GET", "/api/state", headers={"X-Dolos-Token": token})
        return conn.getresponse().status == HTTPStatus.OK
    except (OSError, http.client.HTTPException):
        return False
    finally:
        conn.close()


def link(token_file: str, port: int = 8765, new: bool = False) -> int:
    """Show the link of the always-on dashboard; with `new`, replace it first."""
    tokens = TokenFile(token_file)
    try:
        token = tokens.renew() if new else tokens.read()
    except OSError as exc:
        print(f"error: {exc}")
        return 2
    for _ in range(10):     # just after `up` it may still be starting
        if _answers(port, token):
            print("Dolos dashboard, always on while Dolos is up:")
            _print_link("127.0.0.1", port, token)
            return 0
        time.sleep(1)
    print(f"the dashboard does not answer on 127.0.0.1:{port}. Run ./dolos up again; if another "
          "program uses that port, choose one: DOLOS_DASHBOARD_PORT=8766 ./dolos up")
    return 1


def serve(config: str, *, run_dir: str = control.DEFAULT_RUN_DIR, bind: str = "127.0.0.1",
          port: int = 8765, token_file: str | None = None) -> int:
    if bind not in {"127.0.0.1", "localhost"}:
        print(f"WARNING: listening on {bind}, not only this host. Anyone who can reach it and "
              "has the token can start and stop scans. Prefer an SSH tunnel.")
    try:
        token = TokenFile(token_file) if token_file else None
        server, dashboard = make_server(config, run_dir=run_dir, bind=bind, port=port,
                                        token=token)
        dashboard.token   # noqa: B018 - a token file that cannot be written shows now
    except (ValueError, OSError) as exc:
        print(f"error: {exc}")
        return 2
    host = "127.0.0.1" if bind in {"127.0.0.1", "localhost"} else bind
    real_port = server.server_address[1]
    if token_file:      # always on: its output is the container log, so no token in it
        print(f"Dolos dashboard on http://{host}:{real_port}; `dolos dashboard --link` shows "
              "the link", flush=True)
    else:
        print("Dolos dashboard (Ctrl-C to close it; a run keeps going without it):")
        _print_link(host, real_port, dashboard.token)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0
