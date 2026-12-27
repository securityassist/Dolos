"""The assumed-breach reconnaissance pass: the authenticated, read-only reads that only run
when the operator supplied one account (config `assumed_breach`).

It runs after discovery, like the log marker, so the ordinary AI-driven run is unchanged and
credential-free. For each domain controller this run found, with the AD domain it learned, it
reads two things with the supplied account:

- the members of the privileged groups (ad_admins): who an attacker would try to become;
- the accounts that carry a service principal name (ad_spn_accounts): which are kerberoastable.

Both are read-only LDAP over the authenticated channel. The reads log on, so a successful bind
is a logon event (4624) and the LDAP reads are what Defender for Identity and the directory
logs see. The password is never sent to the planner, the model or the audit log; only the bind
identity is. The follow-up failed-logon marker (planner/marker.py) is sent separately.

Nothing here guesses, sprays or harvests a password, requests a Kerberos ticket, or writes. The
targets come only from this run's findings; no model chooses them.
"""
from __future__ import annotations

from typing import Any

from pta.planner import marker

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


def run(executor: Any, planner: Any) -> dict[str, Any]:
    """Run the credentialed reads against the domain controllers this run found, and record
    `breach_result`. The cage still checks scope, window and the policy on every read."""
    cred = getattr(executor, "credential", None)
    result: dict[str, Any] = {
        "bind_identity": getattr(cred, "bind_dn", None),
        "domain": None, "dcs": [], "reads": [], "admins": [], "spn_accounts": [],
        "reason": "",
    }
    dcs = marker.ldap_targets(planner)
    _, _, domain = marker.targets(planner)
    result["domain"] = domain
    result["dcs"] = list(dcs)
    if not dcs:
        result["reason"] = "no domain controller found in this run: nothing read"
        executor.audit.record("breach_result", **result)
        return result
    if not domain:
        result["reason"] = "a domain controller was found, but no AD domain name: the reads " \
                           "need the domain, so nothing was read"
        executor.audit.record("breach_result", **result)
        return result

    for ip in dcs:
        for action in ACTIONS:
            out = executor.execute(action, {"target": ip, "domain": domain})
            record = {"action": action, "target": ip, "allowed": out.allowed,
                      "reason": out.reason}
            result["reads"].append(record)
            if not out.allowed or not out.results:
                continue
            key, parse = _PARSE[action]
            stdout = out.results[0].stdout or ""
            for item in parse(stdout):
                result[key].append({"dc": ip, **item})
    if not any(r["allowed"] for r in result["reads"]):
        result["reason"] = "every credentialed read was refused by the cage"
    executor.audit.record("breach_result", **result)
    return result
