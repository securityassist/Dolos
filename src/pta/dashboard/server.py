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
import json
import secrets
import threading
from datetime import UTC, datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from pta import control
from pta.config import load_config

MAX_BODY = 16 * 1024
STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
    "/logo.png": ("logo.png", "image/png"),
    "/mark.png": ("mark.png", "image/png"),
}
SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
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


class Dashboard:
    """What the handler needs: paths, the token, and the actions."""

    def __init__(self, config: str, run_dir: str, token: str):
        self.config = config
        self.run_dir = control.RunDir(run_dir)
        self.token = token
        self.allowed_hosts: set[str] = set()
        self.local_only = False
        self._lock = threading.Lock()    # one start/approve/stop at a time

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

    def _report(self, state: dict[str, Any]) -> dict[str, Any] | None:
        """The report of the current run; not one left over from an earlier run."""
        path = Path(state.get("report") or "out/report.md").with_suffix(".json")
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            written = path.stat().st_mtime
        except (FileNotFoundError, json.JSONDecodeError):
            return None
        started = state.get("started")
        if started:
            run_start = datetime.strptime(started, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
            if written < run_start.timestamp():
                return None
        data["path"] = str(path.with_suffix(".md"))
        return data

    # --- act ----------------------------------------------------------------------

    def start(self, body: dict[str, Any]) -> dict[str, Any]:
        seed = body.get("seed")
        if seed not in (None, "") and not (isinstance(seed, int) and 0 <= seed < 2**31):
            raise control.ControlError("seed must be a whole number (or empty)")
        planner = body.get("planner")
        if planner not in (None, "scripted", "llm"):
            raise control.ControlError("planner must be scripted or llm")
        with self._lock:
            pid, _ = control.start_checked(self.config, self.run_dir,
                                           seed=None if seed in (None, "") else seed,
                                           planner=planner)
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
    port: int = 8765, token: str | None = None,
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


def serve(config: str, *, run_dir: str = control.DEFAULT_RUN_DIR, bind: str = "127.0.0.1",
          port: int = 8765) -> int:
    if bind not in {"127.0.0.1", "localhost"}:
        print(f"WARNING: listening on {bind}, not only this host. Anyone who can reach it and "
              "has the token can start and stop scans. Prefer an SSH tunnel.")
    try:
        server, dashboard = make_server(config, run_dir=run_dir, bind=bind, port=port)
    except (ValueError, OSError) as exc:
        print(f"error: {exc}")
        return 2
    host = "127.0.0.1" if bind in {"127.0.0.1", "localhost"} else bind
    url = f"http://{host}:{server.server_address[1]}/?token={dashboard.token}"
    print("Dolos dashboard (Ctrl-C to close it; a run keeps going without it):")
    print(f"  {url}", flush=True)
    if host == "127.0.0.1":
        print(f"From another machine: ssh -L {server.server_address[1]}:127.0.0.1:"
              f"{server.server_address[1]} <this host>, then open the URL there.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0
