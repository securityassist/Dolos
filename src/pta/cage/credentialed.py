"""The assumed-breach mode: read-only AD reconnaissance with one ordinary account.

A real intruder who has phished a single low-privileged account can read most of Active
Directory with it. This mode lets Dolos do the same, to test the detections that only fire on
a logged-on read (Defender for Identity, the LDAP and share Windows events).

It is off by default and lives in its own registry, so the default mode provably keeps the
same actions and the same fingerprint. Everything here is still read-only: authenticated LDAP
searches with a fixed filter, never a write, never a second account, never a Kerberos ticket
request. The one account comes from the operator; Dolos never guesses, sprays or harvests a
password.

The password never reaches a command line or the audit log: ldapsearch reads it from a file
(`-y`), so the argv (which is logged) carries only the file path. The bind identity is logged,
because the audit trail must show which account did the reads.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal

from pta.cage.actions import ActionSpec, _dn_from_domain, _DomainParams

# A bind identity: a UPN (user@domain) or an LDAP DN. No control characters; it is passed as
# one argv element (never a shell), so spaces in a DN are fine.
_BIND = re.compile(r"^[^\x00-\x1f]{3,256}$")


@dataclass(frozen=True)
class Credential:
    """The one account the operator supplies for this mode. `password_file` is a path to a
    file holding only the password; the cage passes it to ldapsearch with -y and never reads
    or logs its contents."""

    bind_dn: str
    password_file: str

    def __post_init__(self) -> None:
        if not _BIND.fullmatch(self.bind_dn):
            raise ValueError("bind_dn must be a UPN or DN with no control characters")
        if not self.password_file or "\x00" in self.password_file:
            raise ValueError("password_file must be a path")


class AdAdmins(_DomainParams):
    """Members of the built-in privileged groups, read with the account."""

    port: Literal[636, 3269] = 636


# A domain controller requires a protected channel for an authenticated bind (LDAP signing),
# so the bind goes over LDAPS (636), or the global catalog over TLS (3269). The DC's
# certificate is self-signed and recon only reads, so certificate validation is turned off
# (tls_reqcert=never) rather than shipping a trust store. No write, no second account.
def _ldap_base(cred: Credential, target: str, port: int, base: str) -> list[str]:
    return [
        "ldapsearch", "-x", "-LLL", "-o", "ldif-wrap=no", "-o", "tls_reqcert=never",
        "-D", cred.bind_dn, "-y", cred.password_file,
        "-H", f"ldaps://{target}:{port}", "-b", base, "-s", "sub",
    ]


def build_ad_admins(p: AdAdmins, cred: Credential) -> list[list[str]]:
    base = _dn_from_domain(p.domain)
    # adminCount=1 marks the protected (privileged) groups and accounts, language-independent:
    # SDProp sets it on the built-in admin groups and their members. (objectSid=*-512) cannot
    # work, because objectSid is a binary value, not a string ending in the RID.
    return [[
        *_ldap_base(cred, p.target, p.port, base),
        "(&(objectClass=group)(adminCount=1))", "cn", "member",
    ]]


class AdSpnAccounts(_DomainParams):
    """User accounts that carry a service principal name: kerberoastable. Names only; no
    ticket is ever requested."""

    port: Literal[636, 3269] = 636


def build_ad_spn_accounts(p: AdSpnAccounts, cred: Credential) -> list[list[str]]:
    base = _dn_from_domain(p.domain)
    # Users (not computers, not the built-in krbtgt) that advertise a service principal name.
    return [[
        *_ldap_base(cred, p.target, p.port, base),
        "(&(objectClass=user)(!(objectClass=computer))(!(sAMAccountName=krbtgt))"
        "(servicePrincipalName=*))",
        "sAMAccountName", "servicePrincipalName",
    ]]


# A separate registry: the default mode's REGISTRY and its fingerprint do not change.
CREDENTIALED_REGISTRY: dict[str, ActionSpec] = {
    spec.name: spec
    for spec in (
        ActionSpec("ad_admins", AdAdmins, build_ad_admins, ("T1069.002",),
                   "Read the members of the privileged groups (Domain/Enterprise Admins, "
                   "Administrators) with the supplied account. Authenticated LDAP, read-only."),
        ActionSpec("ad_spn_accounts", AdSpnAccounts, build_ad_spn_accounts, ("T1558.003",),
                   "List the user accounts that have a service principal name "
                   "(kerberoastable), with the supplied account. Names only; no ticket is "
                   "requested. Authenticated LDAP, read-only."),
    )
}

def build_ldap_marker(target: str, domain: str, marker: str) -> list[list[str]]:
    """The log marker over the authenticated channel: one logon attempt as the marker name,
    which does not exist (`dolos` plus 12 hex). A domain controller does not log an LDAP search
    filter, but it does log a failed logon with the name that was tried. So the marker becomes a
    unique, searchable token in the authentication log (event 4625, status NT_STATUS_NO_SUCH_USER
    on Windows/Samba).

    No password is sent (`-y /dev/null`, an empty bind), and the name cannot match a real
    account, so nothing is ever locked out and no credential is guessed. One attempt per DC.
    This is the only place assumed-breach mode sends a logon that is meant to fail."""
    return [[
        "ldapsearch", "-x", "-o", "tls_reqcert=never",
        "-D", f"{marker}@{domain}", "-y", "/dev/null",
        "-H", f"ldaps://{target}:636", "-b", "", "-s", "base", "(objectClass=*)",
    ]]


CredentialedBuild = Callable[[object, Credential], list[list[str]]]


def credentialed_fingerprint() -> str:
    """A fingerprint over the credentialed actions, logged only when this mode runs, so an
    auditor sees exactly which extra actions were in force."""
    payload = {
        name: {
            "schema": spec.params.model_json_schema(),
            "mitre": list(spec.mitre),
            "builder": inspect.getsource(spec.build),
        }
        for name, spec in sorted(CREDENTIALED_REGISTRY.items())
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
