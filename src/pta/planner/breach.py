"""The assumed-breach reconnaissance pass: the authenticated, read-only reads that only run
when the operator supplied one account (config `assumed_breach`).

It runs after discovery, like the log marker, so the ordinary AI-driven run is unchanged and
credential-free. It logs on to the domain controllers the operator named in the config, never
to a host the run found, and reads two things with the supplied account:

- the members of the privileged groups (ad_admins): who an attacker would try to become;
- the accounts that carry a service principal name (ad_spn_accounts): which are kerberoastable.

Both are read-only LDAP over the authenticated channel. The reads log on, so a successful bind
is a logon event (4624) and the LDAP reads are what Defender for Identity and the directory
logs see. The password is never sent to the planner, the model or the audit log; only the bind
identity is. The follow-up failed-logon marker (planner/marker.py) is sent separately.

The first domain controller that answers is enough: they hold the same directory, and every
extra logon is one more. The first refused logon ends it (the cage then refuses the account for
the rest of the run), so a wrong password costs one failed attempt, not a lockout. Every read
carries its outcome, so a failed logon is never reported as an empty directory.

Nothing here guesses, sprays or harvests a password, requests a Kerberos ticket, or writes. No
model chooses a target.
"""
from __future__ import annotations

from typing import Any

from pta.cage.credentialed import LOGGED_ON, NO_CONNECTION

# The actions this pass runs, in order, against each domain controller.
ACTIONS = ("ad_admins", "ad_spn_accounts")


def _ldif_entries(text: str) -> list[dict[str, list[str]]]:
    """ldapsearch -LLL -o ldif-wrap=no output: entries split on blank lines, each a dn and its
    attributes. A value we cannot read is skipped, never guessed."""
    entries: list[dict[str, list[str]]] = []
    current: dict[str, list[str]] = {}
    for raw in text.splitlines():
        line = raw.rstrip("\r")
        if not line.strip():
            if current:
                entries.append(current)
                current = {}
            continue
        if line.startswith("#") or ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip()
        value = value.lstrip(":").strip()   # ":: " marks base64; keep the raw token, do not decode
        if key and value:
            current.setdefault(key, []).append(value)
    if current:
        entries.append(current)
    return entries


def _rdn(dn: str) -> str:
    """The leading relative name of a DN (CN=Jane Doe,...) -> "Jane Doe"; otherwise the DN."""
    head = dn.split(",", 1)[0]
    return head.split("=", 1)[1].strip() if "=" in head else dn.strip()


def _parse_admins(text: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for e in _ldif_entries(text):
        cn = (e.get("cn") or [_rdn(e.get("dn", [""])[0])])[0]
        members = [_rdn(m) for m in e.get("member", [])]
        out.append({"group": cn, "members": sorted(set(members))})
    return out


def _parse_spn(text: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for e in _ldif_entries(text):
        name = (e.get("sAMAccountName") or [_rdn(e.get("dn", [""])[0])])[0]
        spns = e.get("servicePrincipalName", [])
        out.append({"account": name, "spns": sorted(set(spns))})
    return out


_PARSE = {"ad_admins": ("admins", _parse_admins),
          "ad_spn_accounts": ("spn_accounts", _parse_spn)}


def _outcome(res: Any) -> tuple[str, str]:
    """(status, detail) of one ldapsearch: ok, partial, no connection or logon refused."""
    lines = [x.strip() for x in (res.stderr or "").splitlines() if x.strip()]
    said = " ".join(lines)[:200]
    if res.returncode == 0:
        return "ok", ""
    if res.returncode in LOGGED_ON:
        return "partial", f"the search ended early (LDAP result {res.returncode}): {said}"
    if res.returncode in NO_CONNECTION:
        return "no connection", ("no LDAPS connection, or its certificate was not accepted "
                                 f"(wrong CA or name): {said}")
    return "logon refused", said or f"LDAP result {res.returncode}"


def run(executor: Any, planner: Any) -> dict[str, Any]:
    """Run the credentialed reads against the configured domain controllers, and record
    `breach_result`. The cage still checks scope, window and the policy on every read."""
    cred = executor.credential
    result: dict[str, Any] = {
        "bind_identity": cred.bind_dn, "domain": cred.domain,
        "dcs": [dc.ip for dc in cred.dcs], "reads": [], "admins": [], "spn_accounts": [],
        "reason": "",
    }
    for dc in cred.dcs:
        status = ""
        for action in ACTIONS:
            out = executor.execute(action, {"target": dc.ip, "domain": cred.domain})
            if out.allowed and out.results:
                status, detail = _outcome(out.results[0])
            else:
                status, detail = "refused by the cage", out.reason
            result["reads"].append({"action": action, "target": dc.ip, "allowed": out.allowed,
                                    "reason": out.reason, "status": status, "detail": detail})
            if status not in ("ok", "partial"):
                break
            key, parse = _PARSE[action]
            for item in parse(out.results[0].stdout or ""):
                result[key].append({"dc": dc.ip, **item})
        if status in ("ok", "partial", "logon refused"):
            break
    if not any(r["status"] in ("ok", "partial") for r in result["reads"]):
        last = result["reads"][-1]
        result["reason"] = f"{last['target']}: {last['status']}: {last['detail']}"
    executor.audit.record("breach_result", **result)
    return result
