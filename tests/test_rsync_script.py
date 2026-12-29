"""rsync_module_list: Dolos's own nmap script, against a stand-in daemon on this machine."""

import shutil
import socketserver
import subprocess
import threading

import pytest

from pta.cage.actions import REGISTRY, bundled_path
from pta.planner.observe import parse_nse_output, parse_rsync_modules

SCRIPT = bundled_path("scripts", "rsync-list-modules")
LIST = b"Welcome\n  to the archive\nbackup         \tNightly copy\noffsite-10.0.0.9\t\n"


def test_the_action_uses_the_bundled_script_and_only_reads():
    spec = REGISTRY["rsync_module_list"]
    [argv] = spec.build(spec.params(target="10.66.2.33"))
    assert f"--script={SCRIPT}" in argv
    # What it sends is the version and the question for the list: no module name, no logon.
    sent = [line for line in open(SCRIPT, encoding="utf-8") if "socket:send(" in line]
    assert [s.strip() for s in sent] == ['socket:send("@RSYNCD: 29\\n#list\\n")']


@pytest.mark.skipif(not shutil.which("nmap"), reason="needs nmap")
@pytest.mark.parametrize(("greeting", "modules"), [
    (b"@RSYNCD: 31.0\n", ["backup", "offsite-10.0.0.9"]),
    (b"@RSYNCD: 32.0 sha512 sha256 sha1 md5 md4\n", ["backup", "offsite-10.0.0.9"]),
    (b"220 mail.example ESMTP\n", []),                  # another service on that port
])
def test_old_and_new_greetings(greeting, modules):
    heard = []

    class Daemon(socketserver.StreamRequestHandler):
        def handle(self):
            self.wfile.write(greeting)
            heard.extend(line for line in (self.rfile.readline(), self.rfile.readline()) if line)
            if heard:
                self.wfile.write(LIST + b"@RSYNCD: EXIT\n")

    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Daemon) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        out = subprocess.run(
            [shutil.which("nmap"), "-sT", "-Pn", "-p", str(server.server_address[1]),
             f"--script=+{SCRIPT}", "-oX", "-", "127.0.0.1"],
            capture_output=True, text=True, timeout=30, check=True)
        server.shutdown()
    found = [m for _, script, text in parse_nse_output(out.stdout)
             if script == "rsync-list-modules" for m in parse_rsync_modules(text)]
    assert found == modules
    assert heard == ([b"@RSYNCD: 29\n", b"#list\n"] if modules else [])
