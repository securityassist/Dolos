# Assumed breach

Most intrusions do not start at an open port. They start with one phished account. From there an
attacker reads Active Directory and plans a route to a domain admin, long before any exploit.

Assumed-breach mode lets Dolos start from that same place: one ordinary account you supply. It is
the single exception to "Dolos uses no credentials". It is off by default, and everything it does
is still read-only.

## What it does

Given one account, after the ordinary run has found a domain controller and the AD domain, Dolos
reads two things with that account:

- **Privileged group members** (`ad_admins`): who is in Domain Admins, Enterprise Admins,
  Administrators and the other protected groups. These are the accounts an attacker wants to
  become.
- **Kerberoastable accounts** (`ad_spn_accounts`): the user accounts that carry a service
  principal name. An attacker can ask for a ticket for each and try to crack it offline. Dolos
  lists them only; it never requests a ticket.

Both are authenticated LDAP reads over a protected channel (LDAPS). They log on, so a successful
read is a sign-in event (Windows 4624) and the reads are what the directory logs and Defender for
Identity see. This is the point: these detections only fire on a logged-on read, so a
credential-free run cannot test them.

The findings go in the report, under "Assumed breach", with advice: shrink privileged-group
membership, and give service accounts long random passwords or use group managed service
accounts.

## The failed-logon markers

In this mode the [log marker](log-marker.md) also logs on, so you can check whether your
authentication logs reach your SIEM. A server does not log which object an authenticated read
touched, but it does log a failed logon with the name that was tried. So Dolos sends one logon
as a name that does not exist (`dolos` plus the run's id):

- **LDAP**, as `<marker>@<domain>`, to the domain controllers the run found;
- **SMB**, as the bare `<marker>` name, to the SMB servers the run found (a domain controller and
  any file server).

Each appears in your authentication log as a failed logon with status "no such user"
(Windows 4625). No password is sent, and the name cannot match a real account, so nothing is ever
locked out. These are the only logons in Dolos that are meant to fail. They are how you check
whether the domain controller's and the file server's authentication logs reach your SIEM, which
is the log source a SOC cares about most.

The web and DNS markers are unchanged: a GET and a DNS query, no logon. A web or application
sign-in marker is not sent, because most servers do not log the username of a failed sign-in, so
it would prove little.

## The boundary still holds

- **Read-only.** No writes, no changes to ACLs or GPOs, no lateral movement, no password spray.
  Dolos never guesses, sprays or harvests a password.
- **One account you supply.** Its password sits in a file. The cage hands the file to
  `ldapsearch` with `-y`, so the password never reaches a command line, the planner, the model,
  the audit log or the report. The bind identity (the account name) is logged, because the audit
  trail must show which account did the reads.
- **A separate registry.** The two credentialed actions live apart from the default 35, so the
  default set and its fingerprint are provably unchanged. Outside the mode the cage refuses them.
  The run_start record names the mode, the bind identity and a fingerprint of the credentialed
  actions, so an auditor sees exactly what ran.
- **Same cage checks.** Scope, exclusions, the fragile-host list, the scan window and the policy
  apply to these reads like any other action.

## Turning it on

In the config:

```yaml
assumed_breach:
  bind: svc-recon@corp.example       # a UPN or an LDAP DN
  password_file: /run/secrets/recon.pw
  acknowledged: true                 # required in production and test (see below)
```

Give the account the fewest rights possible: an ordinary domain user is enough. Keep the password
file readable only by the user that runs Dolos.

In production and test the engagement must explicitly permit logged-on reads with this account:
set `acknowledged: true`. Without it the config is refused. The ordinary authorization (who
approved the scan, for which period, under which engagement) is required as always.

## What it proves, and what it does not

The reads show what one ordinary account can see in your directory today, and whether your SOC
sees a logged-on read at all. The failed-logon marker proves that your domain controller's
authentication log reaches your SIEM. Neither proves that every AD log source arrives, and Dolos
still does not test what an attacker does after this first read.
